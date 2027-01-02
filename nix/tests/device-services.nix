# Release 0.51 (plan 61, ADR-0093): the services of devices. The device web (a device of the profile web) runs the
# service gitlab of an admin: the laptop (a rule to the group of the service) reaches it under its own name and
# address, and gets its names; the device other (no rule) gets no name and no connection; the laptop does not reach
# the host web itself. Then an offer to the profile web: web publishes wiki itself (a name inside the offer: active at
# once) and docs (a name outside the offer: it waits until an admin approves it). A removal stops the service.
# Use 3 (plan 61 step e): an offer to a group of users; the laptop of alice publishes dev for the audience own: the
# desk of alice reaches it, the device other does not; stop and start; the pre-approval; the status line, the device
# list; a disconnect stops the service.
# Release 0.52 (plan 64 §12, ADR-0095): the identity of the caller. The service ident of an admin on other has a backend
# on a unix socket (nix/tests/identity-backend.py writes the identity into its log), a loopback TCP backend and a
# socket of another owner. Without the option the TLV has the kind unknown and the table has no rows; with it, the
# laptop of alice and the device bobpc of bob get their logins and groups. A local process on other is refused by the
# backend, the socket of another owner by the supervisor, and a group change closes an open connection.
# S-474 (SR-2026-12-22): the recipe "a backend without code for the check" of doc/admin/service-identity.md, as on the
# page: the directory of tmpfiles.d, the socket unit (the group magrathea-services, the mode 0660) and a backend
# without the check of the uid. The caller gets its identity, and a local user can not open the socket.
# Plan 69 §7a (question 614): a Go backend with serviceid.FileListener on a socket of systemd (the owner root, the
# group magrathea-services, the mode 0660) runs as a system user. The caller gets its identity; the probe of
# magrathea-serviceid (through a relay as magrathea-services) shows that it refuses false headers, and that the
# recipe backend without the check does not.
# Release 0.60 (plan 77 step g, ADR-0104): the network starts in the past (lib/warm-up.nix). Until "the end of the
# warm-up" each host has the mode table, with the reason in the list of the services. Then the hosts are off for 33
# days and come back: other gets the mode certificate. A caller of a group gets its identity without a row in
# identities.json; after the removal of the group it has a row, and its open connection closes; identity: strict gives
# the table of all callers; the option makes a round trip through the network document. The device bobpc has the
# agent of release 0.59 (the tag): a caller as each other device, and as a host without the capability
# device/service-identity-cert it gets the table.
{
  magratheaModule,
  magrathea,
  oldModule,
  oldMagrathea,
  serviceid,
  filelistenerBackend,
}:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
in
{
  name = "device-services";

  nodes = {
    server =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.server.enable = true;
        # The diagnosis: the service identities and the issue log of the state (read only).
        environment.systemPackages = [ pkgs.sqlite pkgs.curl ];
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
        # The backend of the service dev of alice (use 3): only on the loopback address.
        services.nginx.enable = true;
        services.nginx.virtualHosts.dev = {
          listen = [
            {
              addr = "127.0.0.1";
              port = 3000;
            }
          ];
          locations."/".return = "200 'dev'";
        };
      };
    bobpc =
      { pkgs, ... }:
      {
        imports = [ oldModule ];
        services.magrathea.package = oldMagrathea;
        services.magrathea.agent.enable = true;
        environment.systemPackages = [ pkgs.curl ];
      };
    desk =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.agent.enable = true;
        services.resolved.enable = true;
        environment.systemPackages = [ pkgs.curl ];
      };
    other =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.agent.enable = true;
        services.resolved.enable = true;
        environment.systemPackages = [
          pkgs.curl
          pkgs.python3
          serviceid # plan 69 §7a: the probe
          pkgs.socat
        ];
        # The host of the service ident (plan 64): its own rate limit of the key and certificate requests.
        environment.etc."identity-backend.py".source = ./identity-backend.py;
        # S-474: the recipe of doc/admin/service-identity.md, with the same lines as the page.
        users.users.myapp = {
          isSystemUser = true;
          group = "myapp";
        };
        users.groups.myapp = { };
        systemd.tmpfiles.rules = [
          "d /run/myapp 0750 root magrathea-services -"
          "d /run/goapp 0750 root magrathea-services -" # plan 69 §7a
        ];
        systemd.sockets.myapp-magrathea = {
          description = "The socket of myapp for the proxy of its Magrathea service";
          wantedBy = [ "sockets.target" ];
          listenStreams = [ "/run/myapp/magrathea.sock" ];
          socketConfig = {
            SocketUser = "myapp";
            SocketGroup = "magrathea-services";
            SocketMode = "0660";
            DirectoryMode = "0750";
          };
        };
        systemd.services.myapp-magrathea = {
          serviceConfig = {
            User = "myapp";
            ExecStart = "${pkgs.python3}/bin/python3 /etc/identity-backend.py recipe";
          };
        };
        # Plan 69 §7a: the Go backend goapp with serviceid.FileListener. The socket of systemd has the owner root;
        # the directory (tmpfiles.d above) is the second control.
        users.users.goapp = {
          isSystemUser = true;
          group = "goapp";
        };
        users.groups.goapp = { };
        systemd.sockets.goapp-magrathea = {
          wantedBy = [ "sockets.target" ];
          listenStreams = [ "/run/goapp/magrathea.sock" ];
          socketConfig = {
            SocketUser = "root";
            SocketGroup = "magrathea-services";
            SocketMode = "0660";
            DirectoryMode = "0750";
          };
        };
        systemd.services.goapp-magrathea = {
          serviceConfig = {
            User = "goapp";
            ExecStart = pkgs.writeShellScript "goapp" ''
              # The network and the service: the test writes them from magrathea services identity (plan 74 step d).
              exec ${filelistenerBackend}/bin/serviceid-filelistener "$(${pkgs.coreutils}/bin/id -u magrathea-services)" \
                $(${pkgs.coreutils}/bin/cat /run/goapp-policy)
            '';
          };
        };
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
    import json
    import re
    import shlex
    import time

    ${import ./lib/warm-up.nix}

    start_all()
    for m in (server, laptop, other, web, desk, bobpc):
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
        for m in (server, laptop, other, web, desk, bobpc):
            for unit in ("magrathea-nebula", "magrathea-agent", "magrathea-server", "magrathea-services"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 40")
                show(f"{m.name} {unit}", out)
        _, out = web.execute("ls -la /var/lib/magrathea/current/; magrathea services list")
        show("web services", out)
        _, out = laptop.execute(as_alice("magrathea admin -yes service list") + " 2>&1")
        show("admin service list", out)
        # A handshake with a blocked certificate is only a debug line of Nebula: the fingerprints of the certificates
        # of the services (SHA-256 of the DER of the PEM) and the blocklists of the Nebula configurations.
        for m in (web, laptop):
            _, out = m.execute("for f in $(find /var/lib/magrathea/current/ -name '*.svc.crt' 2>/dev/null); do "
                               "printf '%s ' $f; sed '/^-----/d' $f | base64 -d | sha256sum; done")
            show(f"{m.name}: the fingerprints of the service certificates", out)
        _, out = server.execute(
            "db=$(find /var/lib/magrathea-server -name state.db | head -n 1); "
            "sqlite3 -readonly \"file:$db?mode=ro\" "
            "'SELECT id, device_id, nebula_key_ms, keys_ms, removed_ms FROM service_identities; "
            "SELECT lower(hex(fingerprint)), subject_id, not_before_ms FROM issued_certs WHERE subject_id IS NOT NULL;' 2>&1")
        show("server: the service identities and their certificates", out)
        for m, f in ((server, "/var/lib/magrathea-server/nebula/current/nebula.yml"),
                     (web, "/var/lib/magrathea/current/nebula.yml"), (laptop, "/var/lib/magrathea/current/nebula.yml")):
            _, out = m.execute(f"grep -A8 blocklist {f}")
            show(f"{m.name}: the blocklist of {f}", out)
        _, out = server.execute("journalctl -u magrathea-server --no-pager | grep -iE 'service|renew|block' | tail -n 40")
        show("server: the service lines of magrathea-server", out)
        _, out = other.execute("cat /run/idb/log; cat /var/lib/magrathea/current/identities.json")
        show("other: the log of the identity backend and the table", out)

    def identity_ip(service, host="web"):
        # "runs": the identity is in the overlay and the host reports that its proxy runs (S-430). The report of the
        # host can come some seconds after the identity. The line can go on with "; " and the signing key or the
        # state of the identity of the caller (plan 74 step f).
        pattern = rf"^  \S+ (\d+\.\d+\.\d+\.\d+) on {host}: runs(; .*)?$"
        for _ in range(60):
            out = alice(f"admin -yes service show {service}")
            found = re.search(pattern, out, re.M)
            if found is not None:
                break
            time.sleep(2)
        show(f"service {service}", out)
        assert found is not None, out
        return found.group(1)

    def resolves(m, name, want):
        m.wait_until_succeeds(f"resolvectl query --cache=no --legend=no {name} | grep -qw {want}", timeout=120)

    def not_resolved(m, name):
        rc, out = m.execute(f"resolvectl query --cache=no --legend=no {name} 2>&1")
        assert rc != 0, f"{m.name} resolves {name}: {out}"

    def ready(name, m=None):
        (m or web).wait_until_succeeds(f"magrathea services list | grep -E '^{name} .* ready '", timeout=180)

    try:
        with subtest("the network, the owner, the host web and the device other"):
            clock_back(server, laptop, other, web, bobpc)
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
            # S-432: the admin can not open a local port; without a local backend the port is closed.
            web.succeed("magrathea services list | grep '^gitlab ' | grep -q 'no backend'")
            web.succeed("magrathea services backend gitlab 443=127.0.0.1:8080")
            ready("gitlab")
            # The unit starts through its path unit when the generation has a port with a backend (S-432: only after
            # the backend), so it can still be inactive here: wait until it is active.
            web.wait_until_succeeds("systemctl is-active magrathea-services.service", timeout=60)
            # S-437: the proxies do not see the sockets of the host (the control socket of its Nebula, the agent).
            pid = web.succeed("systemctl show -p MainPID --value magrathea-services.service").strip()
            web.succeed(f"nsenter -t {pid} -m test ! -e /run/magrathea/nebula.sock")
            web.succeed(f"nsenter -t {pid} -m test ! -e /run/magrathea-agent/agent.sock")
            web.succeed("test -e /run/magrathea/nebula.sock")
            ip = identity_ip("gitlab")
            assert ip != web_ip, ip
            # S-430: the host reports the state of the proxy; the metric of the server node shows it.
            server.wait_until_succeeds("curl -sf http://127.0.0.1:9464/metrics | grep -E "
                                       + shlex.quote(r'^magrathea_service_proxy_up\{host="web",service="gitlab"\} 1$'),
                                       timeout=120)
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

        def idlog():
            return other.succeed("cat /run/idb/log")

        def callers(service):
            # The rows of the table of a service in the generation of other.
            out = other.succeed("python3 -c 'import json,sys; t=json.load(open(sys.argv[1])); "
                              "print(sum(len(x.get(\"callers\") or []) for x in t.values() "
                              "if x[\"service\"] == sys.argv[2]))' "
                              f"/var/lib/magrathea/current/identities.json {service}")
            return int(out.strip())

        with subtest("the identity of the caller: a service without the option gives the kind unknown"):
            login(step_up=True)
            alice("admin -yes user create -login bob -name Bob")
            alice("admin -yes token create -user bob -out /tmp/bobpc.mgjoin")
            copy_text(laptop.succeed("cat /tmp/bobpc.mgjoin"), bobpc, "/tmp/bobpc.mgjoin")
            bobpc.succeed("magrathea-join -yes -name bobpc /tmp/bobpc.mgjoin")
            bobpc.wait_until_succeeds("ip -4 addr show dev mg0 | grep -q 10.87", timeout=90)
            login(step_up=True)
            alice("admin -yes group create share-id")
            alice("admin -yes group create idall")
            alice("admin -yes group create idops")
            alice("admin -yes group members idall alice bob")
            alice("admin -yes group members idops alice")
            laptop.succeed("printf 'allow from device:laptop to group:share-git tcp/443\\n"
                           "allow from device:laptop to group:share-web tcp/443\\n"
                           "allow from group:idall to group:share-id tcp/443\\n"
                           "allow from group:idops to group:share-id tcp/443\\n"
                           "allow from group:idall to group:share-id tcp/8443\\n"
                           "allow from group:idall to group:share-id tcp/9443\\n"
                           "allow from any to any icmp\\n' > /tmp/policy.mgpolicy")
            alice("admin -yes policy set /tmp/policy.mgpolicy")
            alice("admin -yes service put -name ident -hosts other -port 443,8443,9443 -to share-id")
            other.succeed("mkdir -m 0755 -p /run/idb && touch /run/idb/log")
            other.succeed("systemd-run --unit idb-good python3 /etc/identity-backend.py good")
            other.succeed("systemd-run --unit idb-bad python3 /etc/identity-backend.py bad")
            other.wait_for_file("/run/idb/magrathea.sock")
            other.wait_for_file("/run/idb/bad.sock")
            other.wait_until_succeeds("magrathea services list | grep -q '^ident '", timeout=120)
            other.succeed("magrathea services backend ident 443=unix:/run/idb/magrathea.sock")
            other.succeed("magrathea services backend ident 8443=127.0.0.1:8090")
            other.succeed("magrathea services backend ident 9443=unix:/run/idb/bad.sock")
            out = other.succeed("magrathea services list")
            show("other: services with unix backends", out)
            assert "unix:/run/idb/magrathea.sock (owner uid 0)" in out, out
            # A path that the unit can not see is refused.
            other.fail("magrathea services backend ident 443=unix:/tmp/x.sock")
            ready("ident", other)
            ip = identity_ip("ident", "other")
            laptop.wait_until_succeeds(f"curl -sf --max-time 3 http://{ip}:443/ | grep -q 'kind.:.unknown'", timeout=180)
            out = laptop.succeed(f"curl -sf --max-time 3 http://{ip}:443/")
            show("laptop: the identity without the option", out)
            assert '"kind":"unknown"' in out and "alice" not in out and '"service":"ident.other"' in out, out
            assert callers("ident.other") == 0
            # A loopback TCP backend gets no header.
            laptop.wait_until_succeeds(f"curl -sf --max-time 3 http://{ip}:8443/ | grep -q 'tcp plain'", timeout=60)
            # A local process of other that connects to the socket: the backend refuses its uid.
            other.fail("curl -sf --max-time 3 --unix-socket /run/idb/magrathea.sock http://x/")
            other.wait_until_succeeds("grep -q 'refused uid 0' /run/idb/log", timeout=30)
            # A socket of another owner: the supervisor refuses it, and the caller gets no connection.
            laptop.fail(f"curl -sf --max-time 3 http://{ip}:9443/")
            other.wait_until_succeeds("journalctl -u magrathea-services --no-pager | "
                                    "grep -q 'not the recorded owner'", timeout=30)
            assert "refused uid 65534" not in idlog()

        with subtest("the identity of the caller: two users, their logins and groups"):
            login(step_up=True)
            alice("admin -yes service put -name ident -hosts other -port 443,8443,9443 -to share-id -identity")
            out = alice("admin -yes service list")
            show("service list with the identity", out)
            assert re.search(r"^service ident .*identity of the caller", out, re.M), out
            # Plan 77: a new network starts with the warm-up, so the host has the table.
            assert re.search(r"on \(active; mode table: waits for the warm-up until \d{4}-", out), out
            # The groups need the new certificate of the laptop (the group idops): wait for them, not only the login.
            laptop.wait_until_succeeds(f"curl -sf --max-time 3 http://{ip}:443/ | "
                                       "grep -q 'groups.:..idall.,.idops..,.*login.:.alice'", timeout=180)
            out = laptop.succeed(f"curl -sf --max-time 3 http://{ip}:443/")
            show("laptop: the identity", out)
            assert '"device":"laptop"' in out and '"groups":["idall","idops"]' in out and '"kind":"device"' in out, out
            # Plan 74 step b (question 633): service is <service>.<device> also on a unix socket.
            assert '"service":"ident.other"' in out, out
            bobpc.wait_until_succeeds(f"curl -sf --max-time 3 http://{ip}:443/ | grep -q 'login.:.bob'", timeout=180)
            out = bobpc.succeed(f"curl -sf --max-time 3 http://{ip}:443/")
            show("bobpc: the identity", out)
            assert '"device":"bobpc"' in out and '"groups":["idall"]' in out, out
            assert callers("ident.other") >= 2

        with subtest("the identity of the caller: the socket recipe of the documentation (S-474)"):
            out = other.succeed("stat -c '%a %U %G' /run/myapp /run/myapp/magrathea.sock")
            show("other: the directory and the socket of the recipe", out)
            assert out.split("\n")[:2] == ["750 root magrathea-services", "660 myapp magrathea-services"], out
            other.succeed("magrathea services backend ident 9443=unix:/run/myapp/magrathea.sock")
            laptop.wait_until_succeeds(f"curl -sf --max-time 3 http://{ip}:9443/ | grep -q 'login.:.alice'",
                                       timeout=120)
            out = laptop.succeed(f"curl -sf --max-time 3 http://{ip}:9443/")
            show("laptop: the identity through the recipe", out)
            assert '"device":"laptop"' in out and '"kind":"device"' in out, out
            # A local user is not in the group magrathea-services: the directory refuses it.
            out = other.fail("runuser -u nobody -- curl -sS --max-time 3 --unix-socket /run/myapp/magrathea.sock "
                             "http://x/ 2>&1")
            show("other: nobody and the socket of the recipe", out)
            _, out = other.execute("journalctl -u myapp-magrathea --no-pager | tail -n 5")
            show("other: the log of the recipe backend", out)
            assert "recipe " in out, out

        with subtest("the identity of the caller: a Go backend with serviceid.FileListener on a socket of systemd"):
            out = other.succeed("stat -c '%a %U %G' /run/goapp /run/goapp/magrathea.sock")
            show("other: the directory and the socket of goapp", out)
            assert out.split("\n")[:2] == ["750 root magrathea-services", "660 root magrathea-services"], out
            # Plan 74 step d: the values of the policy, also for a unix socket (the port 443 has one already). The
            # file exists before the first connect to the socket of goapp.
            pol = json.loads(other.succeed("magrathea services identity -json ident"))["result"]
            assert pol["service"] == "ident.other" and len(pol["network"]) == 64, pol
            other.succeed(f"echo {pol['network']} {pol['service']} > /run/goapp-policy")
            other.succeed("magrathea services backend ident 9443=unix:/run/goapp/magrathea.sock")
            out = other.succeed("magrathea services identity -json ident")
            show("other: magrathea services identity ident", out)
            assert {"port": 9443, "destination": "unix:/run/goapp/magrathea.sock",
                    "sender": "magrathea-services"} in json.loads(out)["result"]["ports"], out
            laptop.wait_until_succeeds(f"curl -sf --max-time 3 http://{ip}:9443/ | "
                                       "grep -q '^filelistener .*login.:.alice'", timeout=120)
            out = laptop.succeed(f"curl -sf --max-time 3 http://{ip}:9443/")
            show("laptop: the identity through FileListener", out)
            assert out.startswith("filelistener ") and '"device":"laptop"' in out and '"kind":"device"' in out, out
            _, out = other.execute("systemctl status --no-pager goapp-magrathea.socket goapp-magrathea.service 2>&1")
            show("other: the units of the Go backend", out)
            out = other.succeed("pgrep -u goapp -a -f bin/serviceid-filelistener")
            show("other: the Go backend runs as goapp", out)
            # Root connects (not the uid of magrathea-services): FileListener closes the connection.
            other.fail("curl -sf --max-time 3 --unix-socket /run/goapp/magrathea.sock http://x/")
            # The probe: a relay on TCP as magrathea-services (the probe connects to a TCP port). The uid gets through;
            # the backend must refuse each false header itself.
            other.succeed("systemd-run --unit relay-goapp -p User=magrathea-services socat "
                          "TCP-LISTEN:7443,bind=127.0.0.1,reuseaddr,fork UNIX-CONNECT:/run/goapp/magrathea.sock")
            other.succeed("systemd-run --unit relay-myapp -p User=magrathea-services socat "
                          "TCP-LISTEN:7444,bind=127.0.0.1,reuseaddr,fork UNIX-CONNECT:/run/myapp/magrathea.sock")
            other.wait_for_open_port(7443)
            other.wait_for_open_port(7444)
            probe = "magrathea-serviceid probe -network " + "ab" * 32 + " -service ident.other"
            rc, out = other.execute(probe + " 127.0.0.1:7443 2>&1")
            show("other: the probe of the Go backend", out)
            assert rc == 0 and "The backend refused each false header." in out, (rc, out)
            assert out.count("refused (correct)") == 4 and "ACCEPTED" not in out, out
            # The control: the recipe backend without code for the check accepts the false headers.
            rc, out = other.execute(probe + " 127.0.0.1:7444 2>&1")
            show("other: the probe of the recipe backend (no check)", out)
            assert rc == 1 and "ACCEPTED" in out, (rc, out)
            other.succeed("systemctl stop relay-goapp relay-myapp")
            _, out = other.execute("journalctl -u goapp-magrathea --no-pager | tail -n 5")
            show("other: the log of the Go backend", out)
            assert "magrathea-probe" not in out, out

        with subtest("the identity of the caller: a group change closes the open connection"):
            laptop.succeed(f"(curl -sN --max-time 600 http://{ip}:443/hold > /tmp/hold.out 2>&1; "
                           "echo $? > /tmp/hold.rc) >/dev/null 2>&1 &")
            other.wait_until_succeeds("grep -q '^hold .*alice' /run/idb/log", timeout=60)
            login(step_up=True)
            alice("admin -yes group members idops")
            other.wait_until_succeeds("grep -q '^closed .*alice' /run/idb/log", timeout=180)
            laptop.wait_for_file("/tmp/hold.rc")
            laptop.wait_until_succeeds(f"curl -sf --max-time 3 http://{ip}:443/ | grep -q 'groups.:..idall..,'",
                                       timeout=180)
            out = laptop.succeed(f"curl -sf --max-time 3 http://{ip}:443/")
            show("laptop: the identity after the group change", out)
            assert '"groups":["idall"]' in out, out

        def table(service, m=other):
            # The mode and the names of the full rows of the devices (without the server node n1, which has a row in each
            # mode when a rule admits it) of a service in the generation of the host.
            tables = json.loads(m.succeed("cat /var/lib/magrathea/current/identities.json"))
            found = [t for t in tables.values() if t["service"] == service]
            assert len(found) == 1, (service, tables)
            entry = found[0]
            return entry.get("mode"), sorted(c["name"] for c in entry.get("callers") or [] if c.get("cert_name") and c["name"] != "n1")

        def wait_table(service, want, m=other, timeout=180):
            for _ in range(timeout // 2):
                got = table(service, m)
                if got == want:
                    break
                time.sleep(2)
            show(f"{m.name}: the table of {service}", str(got))
            assert got == want, (got, want)

        def mode_of(service, mode):
            laptop.wait_until_succeeds(as_alice(f"magrathea admin -yes service show {service}") + " | grep -qF "
                                       + shlex.quote(mode), timeout=180)

        ident = "admin -yes service put -name ident -hosts other -port 443,8443,9443 -to share-id"
        caller = f"curl -sf --max-time 3 http://{ip}:443/"

        with subtest("the end of the warm-up: the hosts were off for 33 days; the mode certificate"):
            mode, rows = table("ident.other")
            assert mode == "table" and {"laptop", "bobpc"} <= set(rows), (mode, rows)
            end_warm_up(server, laptop, other, web, bobpc)
            login()
            login(step_up=True)
            mode_of("ident", "on (active; mode certificate)")
            # The reduction of the laptop has ended: no device has a row.
            wait_table("ident.other", ("certificate", []))
            ready("ident", other)
            for m, login_name in ((laptop, "alice"), (bobpc, "bob")):
                m.wait_until_succeeds(f"{caller} | grep -q 'login.:.{login_name}'", timeout=180)
                out = m.succeed(caller)
                show(f"{m.name}: the identity from the certificate, without a row", out)
                assert f'"device":"{m.name}"' in out and '"groups":["idall"]' in out and '"kind":"device"' in out, out

        with subtest("the mode certificate: a new group without a row; its removal makes a row and closes the connection"):
            alice("admin -yes group members idops alice")
            laptop.wait_until_succeeds(f"{caller} | grep -q 'groups.:..idall.,.idops..,.*login.:.alice'", timeout=180)
            assert table("ident.other") == ("certificate", []), table("ident.other")
            other.succeed("echo '--- the mode certificate' >> /run/idb/log")
            laptop.succeed("rm -f /tmp/hold.rc")
            laptop.succeed(f"(curl -sN --max-time 600 http://{ip}:443/hold > /tmp/hold.out 2>&1; "
                           "echo $? > /tmp/hold.rc) >/dev/null 2>&1 &")
            part = "sed '1,/^--- the mode certificate/d' /run/idb/log"
            other.wait_until_succeeds(f"{part} | grep -q '^hold .*alice'", timeout=60)
            login(step_up=True)
            alice("admin -yes group members idops")
            other.wait_until_succeeds(f"{part} | grep -q '^closed .*alice'", timeout=180)
            laptop.wait_for_file("/tmp/hold.rc")
            wait_table("ident.other", ("certificate", ["laptop"]))
            laptop.wait_until_succeeds(f"{caller} | grep -q 'groups.:..idall..,'", timeout=180)

        with subtest("identity: strict gives the table of all callers; the round trip of the network document"):
            login(step_up=True)
            alice(ident + " -identity-strict")
            mode_of("ident", "mode strict: only the table of the callers")
            mode, rows = "", []
            for _ in range(90):
                mode, rows = table("ident.other")
                if mode == "table":
                    break
                time.sleep(2)
            show("other: the table of the strict service", f"{mode} {rows}")
            assert mode == "table" and {"laptop", "bobpc"} <= set(rows), (mode, rows)
            bobpc.wait_until_succeeds(f"{caller} | grep -q 'login.:.bob'", timeout=180)
            alice("config export -types services -out /tmp/services.yaml")
            doc = laptop.succeed("cat /tmp/services.yaml")
            show("the document with the strict service", doc)
            assert "identityStrict: true" in doc, doc
            rc, out = laptop.execute(as_alice("magrathea config plan -detailed-exitcode /tmp/services.yaml") + " 2>&1")
            assert rc == 0, (rc, out)
            # Without the key the option is off: the plan shows the change, and the proposal turns it off.
            laptop.succeed("sed -E '/identityStrict: true$/d; s/, identityStrict: true//' /tmp/services.yaml "
                           "> /tmp/relaxed.yaml && chmod 0644 /tmp/relaxed.yaml && ! grep -q identityStrict /tmp/relaxed.yaml")
            rc, out = laptop.execute(as_alice("magrathea config plan -detailed-exitcode /tmp/relaxed.yaml") + " 2>&1")
            show("the plan without the key", out)
            assert rc == 2 and "~ service ident" in out, (rc, out)
            rc, out = laptop.execute(as_alice("magrathea config propose /tmp/relaxed.yaml") + " 2>&1")
            show("the proposal", out)
            found = re.search(r"Proposed: (?:change set )?(chg_[0-9A-Z]+)", out)
            assert rc == 3 and found is not None, (rc, out)
            # The approval of a proposal with an origin: the step-up for this change set.
            code = laptop.succeed("oathtool --totp -b $(cat /home/alice/totp)").strip()
            while code in used_codes:
                laptop.sleep(5)
                code = laptop.succeed("oathtool --totp -b $(cat /home/alice/totp)").strip()
            used_codes.append(code)
            show("the approval", laptop.succeed(f"echo {code} | " + as_alice(
                f"magrathea change -yes approve -password-file /tmp/pass {found.group(1)}")))
            mode_of("ident", "on (active; mode certificate)")
            wait_table("ident.other", ("certificate", ["laptop"]))
            alice("admin -yes service remove ident")

        with subtest("use 3: an offer to a group of users, and the desk of alice"):
            login(step_up=True)
            alice("admin -yes group create devs")
            alice("admin -yes group members devs alice")
            alice("admin -yes service gate all")
            alice("admin -yes service offer -group devs -own -max 2 -lifetime 8h -approval none")
            alice("admin -yes token create -user alice -out /tmp/desk.mgjoin")
            copy_text(laptop.succeed("cat /tmp/desk.mgjoin"), desk, "/tmp/desk.mgjoin")
            desk.succeed("magrathea-join -yes -name desk /tmp/desk.mgjoin")
            desk.wait_until_succeeds("ip -4 addr show dev mg0 | grep -q 10.87", timeout=90)

        with subtest("use 3: a host without the capability (the agent of 0.59) gets the table"):
            login(step_up=True)
            show("bobpc", bobpc.succeed("magrathea version"))
            # A device of a user: the service comes from an offer with the option identity.
            alice("admin -yes service offer -group idall -to share-id -identity -max 1 -lifetime 8h -approval none")
            show("publish old", bobpc.succeed("magrathea services publish -name old -port 8443 -to share-id -for 1h"))
            mode_of("old", "mode table: waits for the capability device/service-identity-cert of the agent of the host")
            rows = []
            for _ in range(60):
                rc, _ = bobpc.execute("grep -q old.bobpc /var/lib/magrathea/current/identities.json")
                if rc == 0:
                    _, rows = table("old.bobpc.bob", bobpc)
                    if rows:
                        break
                time.sleep(2)
            show("bobpc: the table of the old agent", str(rows))
            assert "laptop" in rows, rows
            alice("admin -yes service offer -group idall -clear")

        with subtest("own: the desk of alice reaches the service dev of the laptop, other does not"):
            # The laptop is a device of alice. Zone names and groups outside the offer are refused.
            laptop.fail("magrathea services publish -name bad -port 3000 -to own -zone bad")
            laptop.fail("magrathea services publish -name bad -port 3000 -to share-web")
            laptop.fail("magrathea services publish -name bad -port 3000 -to own -for 9h")
            out = laptop.succeed("magrathea services publish -name dev -port 3000 -to own -for 1h")
            show("publish dev", out)
            assert re.search(r"is active until \S+", out), out
            ready("dev", laptop)
            ip = identity_ip("dev.laptop", "laptop")
            desk.wait_until_succeeds(f"curl -sf --max-time 3 http://{ip}:3000/ | grep -q dev", timeout=120)
            resolves(desk, "dev.laptop.alice.home.internal", ip)
            other.fail(f"curl -sf --max-time 3 http://{ip}:3000/")
            not_resolved(other, "dev.laptop.alice.home.internal")
            out = laptop.succeed("magrathea status")
            show("status", out)
            assert "this device offers 1 service in the network" in out, out
            out = alice("admin -yes device list")
            show("device list", out)
            assert re.search(r"^dev\.laptop\.alice\.home\.internal\s+active .*\(active, service dev of laptop\)$", out, re.M), out

        with subtest("stop and start"):
            laptop.succeed("magrathea services stop dev")
            desk.wait_until_fails(f"curl -sf --max-time 3 http://{ip}:3000/", timeout=120)
            out = laptop.succeed("magrathea services list")
            show("list after the stop", out)
            assert re.search(r"^dev\s+stopped\s+3000\s+own\s+-$", out, re.M), out
            out = laptop.succeed("magrathea services start -for 2h dev")
            show("start dev", out)
            assert "is active until" in out, out
            desk.wait_until_succeeds(f"curl -sf --max-time 3 http://{ip}:3000/ | grep -q dev", timeout=120)

        with subtest("the pre-approval"):
            laptop.fail("magrathea services allow -ports 1-65535 -to own -until 2h")
            laptop.succeed("magrathea services allow -ports 3000-3999 -to own -until 3h")
            out = laptop.succeed("magrathea services list")
            show("list with the pre-approval", out)
            assert "Pre-approval: ports 3000-3999, audience own, until" in out, out
            laptop.succeed("magrathea services allow -clear")
            assert "Pre-approval" not in laptop.succeed("magrathea services list")

        with subtest("a disconnect stops the services of the device"):
            laptop.succeed("magrathea disconnect")
            desk.wait_until_fails(f"curl -sf --max-time 3 http://{ip}:3000/", timeout=120)
            laptop.succeed("magrathea connect")
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes service list") + " | grep -q 'service dev (device, stopped'",
                                       timeout=120)
            out = laptop.succeed("magrathea services list")
            assert re.search(r"^dev\s+stopped", out, re.M), out
    except Exception:
        diagnose()
        raise
  '';
}
