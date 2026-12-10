# Release 0.8 (plans/24): client settings with layers and override rules (ADR-0017). A server node, the laptop of
# the owner (systemd-resolved) and the device dns (a profile device with dnsmasq on its overlay address; its agent
# does not run the stub resolver). Scenarios: a locked setting; an advanced setting (MTU) with the advanced mode,
# "custom settings" through the posture report, reset; the DNS mode full for a group (the review warns without a
# policy rule; then the laptop resolves a name of dnsmasq, and the overlay zone still); a lock removes a value of
# the user.
{ magratheaModule, magrathea }:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
in
{
  name = "settings";

  nodes = {
    server = {
      imports = [ common ];
      services.magrathea.server.enable = true;
    };
    laptop =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.resolved.enable = true;
        services.magrathea.agent.enable = true;
        services.magrathea.agent.users = [ "alice" "carol" ];
        services.magrathea.agent.settingsUsers = [ "alice" ];
        users.users.alice.isNormalUser = true;
        users.users.carol.isNormalUser = true; # the agent socket, but not the settings of the host (F26)
        environment.systemPackages = [ pkgs.oath-toolkit ];
      };
    dns = {
      imports = [ common ];
      services.magrathea.agent.enable = true;
      services.magrathea.agent.dns = false; # dnsmasq has port 53
      services.dnsmasq = {
        enable = true;
        resolveLocalQueries = false;
        settings = {
          interface = "mg0";
          bind-dynamic = true;
          no-resolv = true;
          address = "/example.test/192.0.2.99";
        };
      };
    };
  };

  testScript = ''
    import re
    import shlex

    start_all()
    for m in (server, laptop, dns):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    def copy_join(text, machine, path):
        text = text.strip()
        assert "'" not in text
        machine.succeed(f"echo '{text}' > {path}")

    def addr(m, dev, prefix=r"\S+"):
        found = re.search(r"inet (" + prefix + r")/", m.succeed(f"ip -4 -o addr show dev {dev}"))
        assert found is not None, dev
        return found.group(1)

    def diagnose():
        for m in (server, laptop, dns):
            for unit in ("magrathea-nebula", "magrathea-agent", "magrathea-server"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 25")
                show(f"{m.name} {unit}", out)
        _, out = laptop.execute("cat /var/lib/magrathea/overrides.json /var/lib/magrathea/current/dns.json; "
                                "resolvectl status mg0; ip link show mg0; magrathea settings")
        show("laptop settings", out)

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
    server_ip = addr(server, "eth1")

    try:
        with subtest("network, the laptop of the owner, credentials, the device dns"):
            server.succeed(f"magrathea-server-init -network home -owner alice -node-name n1 -endpoint {server_ip} "
                           "-cidr4 10.87.0.0/16 -no-offline-root")
            server.wait_for_open_port(4242)
            copy_join(server.succeed("cat /var/lib/magrathea-server/owner.mgjoin"), laptop, "/tmp/owner.mgjoin")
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
            alice("admin -yes profile put -name servers")
            alice("admin -yes token create -profile servers -out /tmp/dns.mgjoin")
            copy_join(laptop.succeed("cat /tmp/dns.mgjoin"), dns, "/tmp/dns.mgjoin")
            dns.succeed("magrathea-join -yes -name dns /tmp/dns.mgjoin")
            dns.wait_until_succeeds("ip -4 addr show dev mg0 | grep -q 10.87", timeout=60)
            laptop.wait_until_succeeds("resolvectl query --cache=no laptop.alice.home.internal", timeout=90)

        with subtest("a locked setting: applied, the user can not change it"):
            login(step_up=True)
            out = alice("admin -yes setting set -network -rule locked log.level warning")
            assert "risk high" in out, out
            laptop.wait_until_succeeds("grep -q 'level: warning' /var/lib/magrathea/current/nebula.yml", timeout=90)
            laptop.fail(as_alice("magrathea settings set log.level debug"))
            show("settings", alice("settings"))

        with subtest("an advanced setting: only in the advanced mode; custom settings; reset"):
            alice("admin -yes setting set -network tun.mtu 1400")
            laptop.wait_until_succeeds("ip link show mg0 | grep -q 'mtu 1400'", timeout=90)
            laptop.fail(as_alice("magrathea settings set tun.mtu 1380"))
            alice("settings -yes advanced on")
            alice("settings set tun.mtu 1380")
            laptop.wait_until_succeeds("ip link show mg0 | grep -q 'mtu 1380'", timeout=60)
            # The posture report: with the next step of the agent (after the long-poll, at most about 1 min).
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes device list") + " | grep laptop | grep -q 'custom settings'",
                                       timeout=150)
            alice("settings reset")
            laptop.wait_until_succeeds("ip link show mg0 | grep -q 'mtu 1400'", timeout=60)

        with subtest("the DNS mode full for a group: the review warns without a rule; then all names through dnsmasq"):
            dns_ip = addr(dns, "mg0", r"10\.87\.\S+")
            laptop.fail("resolvectl query --cache=no example.test")
            login(step_up=True)
            alice("admin -yes group create remote")
            alice("admin -yes device groups laptop remote")
            alice("admin -yes setting set -group remote dns.mode full")
            out = alice(f"admin -yes setting set -group remote dns.servers {dns_ip}")
            show("review", out)
            assert "no policy rule lets it reach the DNS server" in out, out
            laptop.succeed("echo 'allow from group:remote to device:dns udp/53,tcp/53' > /tmp/policy.mgpolicy")
            alice("admin -yes policy set /tmp/policy.mgpolicy")
            laptop.wait_until_succeeds("resolvectl query --cache=no example.test | grep -q 192.0.2.99", timeout=120)
            laptop.succeed("resolvectl query --cache=no laptop.alice.home.internal")
            out = laptop.succeed("magrathea status")
            show("status", out)
            assert "full (the other names to" in out, out

        with subtest("F26: the agent socket alone does not give the settings of the host"):
            rc, out = laptop.execute("su - carol -c 'magrathea settings set routes.excluded 198.51.100.0/24' 2>&1")
            show("carol settings set", out)
            assert rc != 0 and "magrathea-settings" in out, out
            rc, out = laptop.execute("su - carol -c 'magrathea exit use off' 2>&1")
            assert rc != 0 and "magrathea-settings" in out, out
            laptop.succeed("su - carol -c 'magrathea settings'")  # reading stays

        with subtest("a lock removes the value of the user"):
            alice("settings set routes.excluded 203.0.113.0/24")
            laptop.succeed("grep -q routes.excluded /var/lib/magrathea/overrides.json")
            login(step_up=True)
            alice("admin -yes setting set -network -rule locked routes.excluded")
            laptop.wait_until_fails("grep -q routes.excluded /var/lib/magrathea/overrides.json", timeout=90)
    except Exception:
        diagnose()
        raise
  '';
}
