# Release 0.51 (plan 61, ADR-0093): the services of devices. The device web (a device of the profile web) runs the
# service gitlab of an admin: the laptop (a rule to the group of the service) reaches it under its own name and
# address, and gets its names; the device other (no rule) gets no name and no connection; the laptop does not reach
# the host web itself. Then an offer to the profile web: web publishes wiki itself (a name inside the offer: active at
# once) and docs (a name outside the offer: it waits until an admin approves it). A removal stops the service.
{ magratheaModule, magrathea }:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
in
{
  name = "device-services";

  nodes = {
    server = {
      imports = [ common ];
      services.magrathea.server.enable = true;
    };
    laptop =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.agent.enable = true;
        services.magrathea.agent.users = [ "alice" ];
        services.resolved.enable = true;
        users.users.alice.isNormalUser = true;
        environment.systemPackages = [
          pkgs.oath-toolkit
          pkgs.curl
        ];
      };
    other =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.agent.enable = true;
        services.resolved.enable = true;
        environment.systemPackages = [ pkgs.curl ];
      };
    web =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.agent.enable = true;
        environment.systemPackages = [ pkgs.curl ];
        # The backends: only on the loopback address. Port 9000 on all addresses: the host itself.
        services.nginx.enable = true;
        services.nginx.virtualHosts = {
          gitlab = {
            listen = [
              {
                addr = "127.0.0.1";
                port = 8080;
              }
            ];
            locations."/".return = "200 'gitlab'";
          };
          wiki = {
            listen = [
              {
                addr = "127.0.0.1";
                port = 8081;
              }
            ];
            locations."/".return = "200 'wiki'";
          };
          docs = {
            listen = [
              {
                addr = "127.0.0.1";
                port = 8082;
              }
            ];
            locations."/".return = "200 'docs'";
          };
          host = {
            listen = [
              {
                addr = "0.0.0.0";
                port = 9000;
              }
            ];
            locations."/".return = "200 'host'";
          };
        };
        networking.firewall.allowedTCPPorts = [ 9000 ];
      };
  };

  testScript = ''
    import re
    import shlex

    start_all()
    for m in (server, laptop, other, web):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    def copy_text(text, machine, path):
        text = text.strip()
        assert "'" not in text
        machine.succeed(f"printf '%s\\n' '{text}' > {path}")

    def addr(m, dev):
        found = re.search(r"inet (\S+)/", m.succeed(f"ip -4 -o addr show dev {dev}"))
        assert found is not None, dev
        return found.group(1)

    used_codes = []

    def login(step_up=False):
        code = laptop.succeed("oathtool --totp -b $(cat /home/alice/totp)").strip()
        while code in used_codes:
            laptop.sleep(5)
            code = laptop.succeed("oathtool --totp -b $(cat /home/alice/totp)").strip()
        used_codes.append(code)
        flag = "-step-up " if step_up else ""
        laptop.succeed(f"echo {code} | " + as_alice(f"magrathea login {flag}-password-file /tmp/pass"))

    alice = lambda cmd: laptop.succeed(as_alice("magrathea " + cmd))

    def diagnose():
        for m in (server, laptop, other, web):
            for unit in ("magrathea-nebula", "magrathea-agent", "magrathea-server", "magrathea-services"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 40")
                show(f"{m.name} {unit}", out)
        _, out = web.execute("ls -la /var/lib/magrathea/current/; magrathea services list")
        show("web services", out)
        _, out = laptop.execute(as_alice("magrathea admin -yes service list") + " 2>&1")
        show("admin service list", out)

    def identity_ip(service):
        out = alice(f"admin -yes service show {service}")
        show(f"service {service}", out)
        found = re.search(r"^  \S+ (\d+\.\d+\.\d+\.\d+) on web: runs$", out, re.M)
        assert found is not None, out
        return found.group(1)

    def resolves(m, name, want):
        m.wait_until_succeeds(f"resolvectl query --cache=no --legend=no {name} | grep -qw {want}", timeout=120)

    def not_resolved(m, name):
        rc, out = m.execute(f"resolvectl query --cache=no --legend=no {name} 2>&1")
        assert rc != 0, f"{m.name} resolves {name}: {out}"

    def ready(name):
        web.wait_until_succeeds(f"magrathea services list | grep -E '^{name} .* ready '", timeout=180)

    try:
        with subtest("the network, the owner, the host web and the device other"):
            server_ip = addr(server, "eth1")
            server.succeed(f"magrathea-server-init -network home -owner alice -node-name n1 -endpoint {server_ip} "
                           "-cidr4 10.87.0.0/16 -no-offline-root")
            server.wait_for_open_port(4242)
            copy_text(server.succeed("cat /var/lib/magrathea-server/owner.mgjoin"), laptop, "/tmp/owner.mgjoin")
            laptop.succeed("magrathea-join -yes -name laptop /tmp/owner.mgjoin")
            laptop.wait_for_file("/run/magrathea-agent/agent.sock")
            laptop.succeed("echo 'a long password of alice' > /tmp/pass && chmod 0644 /tmp/pass")
            laptop.succeed(
                "mkfifo /tmp/code && chmod 0666 /tmp/code && "
                "(" + as_alice("magrathea credential -password-file /tmp/pass -totp-secret-out /home/alice/totp setup")
                + " 0<>/tmp/code > /tmp/setup.out 2>&1; echo $? > /tmp/setup.rc) & "
                "for i in $(seq 600); do test -s /home/alice/totp && break; sleep 0.1; done; "
                "oathtool --totp -b $(cat /home/alice/totp) > /tmp/code; "
                "for i in $(seq 600); do test -s /tmp/setup.rc && break; sleep 0.1; done"
            )
            assert laptop.succeed("cat /tmp/setup.rc").strip() == "0", laptop.succeed("cat /tmp/setup.out")
            used_codes.append(laptop.succeed("oathtool --totp -b $(cat /home/alice/totp)").strip())
            login()
            alice("admin -yes profile put -name web")
            alice("admin -yes profile put -name clients")
            for name, profile, m in (("web", "web", web), ("other", "clients", other)):
                alice(f"admin -yes token create -profile {profile} -out /tmp/{name}.mgjoin")
                copy_text(laptop.succeed(f"cat /tmp/{name}.mgjoin"), m, f"/tmp/{name}.mgjoin")
                m.succeed(f"magrathea-join -yes -name {name} /tmp/{name}.mgjoin")
                m.wait_until_succeeds("ip -4 addr show dev mg0 | grep -q 10.87", timeout=90)
            # The capability device/service-proxy: the agent of web reports it (the unit magrathea-services).
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes device list") + " | grep -q web", timeout=60)

        web_ip = addr(web, "mg0")

        with subtest("the service gitlab of an admin: the laptop with a rule reaches it, other does not"):
            login(step_up=True)
            alice("admin -yes group create share-git")
            alice("admin -yes group create share-web")
            laptop.succeed("printf 'allow from device:laptop to group:share-git tcp/443\\n"
                           "allow from device:laptop to group:share-web tcp/443\\n"
                           "allow from any to any icmp\\n' > /tmp/policy.mgpolicy")
            alice("admin -yes policy set /tmp/policy.mgpolicy")
            alice("admin -yes service gate profiles")
            laptop.wait_until_succeeds(
                as_alice("magrathea admin -yes service put -name gitlab -hosts web -port 443 -to share-git -zone git"),
                timeout=120)
            web.wait_until_succeeds("magrathea services list | grep -q '^gitlab '", timeout=120)
            web.succeed("magrathea services backend gitlab 443=127.0.0.1:8080")
            ready("gitlab")
            web.wait_for_unit("magrathea-services.service")
            ip = identity_ip("gitlab")
            assert ip != web_ip, ip
            laptop.wait_until_succeeds(f"curl -sf --max-time 3 http://{ip}:443/ | grep -q gitlab", timeout=120)
            resolves(laptop, "gitlab.web.home.internal", ip)
            resolves(laptop, "git.home.internal", ip)
            other.fail(f"curl -sf --max-time 3 http://{ip}:443/")
            not_resolved(other, "gitlab.web.home.internal")
            not_resolved(other, "git.home.internal")
            # The service does not give access to its host.
            laptop.fail(f"curl -sf --max-time 3 http://{web_ip}:9000/")
            laptop.fail(f"curl -sf --max-time 3 http://{ip}:9000/")

        with subtest("an offer to the profile web: web publishes wiki itself"):
            login(step_up=True)
            alice("admin -yes service offer -profile web -to share-web -max 2 -approval none -zone 'wiki,w*'")
            out = web.succeed("magrathea services publish -name wiki -port 443=127.0.0.1:8081 -to share-web -zone wiki")
            show("publish wiki", out)
            assert "is active" in out, out
            ready("wiki")
            ip = identity_ip("wiki")
            laptop.wait_until_succeeds(f"curl -sf --max-time 3 http://{ip}:443/ | grep -q wiki", timeout=120)
            resolves(laptop, "wiki.home.internal", ip)
            # A group outside the offer is refused.
            web.fail("magrathea services publish -name bad -port 443 -to share-git")

        with subtest("a name outside the offer waits for an approver"):
            out = web.succeed("magrathea services publish -name docs -port 443=127.0.0.1:8082 -to share-web -zone docs")
            show("publish docs", out)
            assert "waits for an approver" in out, out
            out = alice("admin -yes service list")
            show("pending", out)
            assert re.search(r"^service docs \(device, pending", out, re.M), out
            login(step_up=True)
            alice("admin -yes service approve docs.web")
            ready("docs")
            ip = identity_ip("docs")
            laptop.wait_until_succeeds(f"curl -sf --max-time 3 http://{ip}:443/ | grep -q docs", timeout=120)
            resolves(laptop, "docs.home.internal", ip)

        with subtest("the removal stops the service"):
            ip = identity_ip("wiki")
            web.succeed("magrathea services remove wiki")
            laptop.wait_until_fails(f"curl -sf --max-time 3 http://{ip}:443/", timeout=120)
            out = alice("admin -yes service list")
            assert "service wiki" not in out, out
    except Exception:
        diagnose()
        raise
  '';
}
