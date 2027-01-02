# Plan 71 step f (ADR-0101): the signed identity of the caller for a TCP backend of a service of a device. The host web
# runs the service app of an admin with four ports:
#   443   signed:127.0.0.1:8080: a Go backend (testdata/signed-backend) with the policy of the documentation
#   8443  signed:127.0.0.1:8081: the port of a local attacker (signed-thief.py)
#   9443  signed:127.0.0.1:8082: the same backend in a container of Podman as root, with a published port
#   10443 signed:127.0.0.1:8083: the same in a container of Podman without root (the user app)
# The test: the states of a port, the identity of the laptop of alice; a header of a local process, a header that it
# got on the port before the backend started, and a header of another port are refused; the procedure of the
# documentation for the source address behind a published port; the containers continue after a restart of the agent
# and after a rotation of the keys of the server node (the mounted folder has the new chain); a change of a group closes
# an open connection.
# Release 0.60 (plan 77 step g, ADR-0104): the network starts in the past (lib/warm-up.nix), so the warm-up has ended
# when the host web joins. The port has the mode certificate: the signed header comes from the certificate of the
# tunnel, without a row of the laptop, with the same values; after the change of a group it comes from the row.
{
  magratheaModule,
  magrathea,
  serviceid,
  signedBackend,
}:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
in
{
  name = "signed-identity";

  nodes = {
    server =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.server.enable = true;
        environment.systemPackages = [ pkgs.sqlite ]; # lib/warm-up.nix
      };
    laptop =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.agent.enable = true;
        services.magrathea.agent.users = [ "alice" ];
        users.users.alice.isNormalUser = true;
        environment.systemPackages = [
          pkgs.oath-toolkit
          pkgs.curl
        ];
      };
    web =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.agent.enable = true;
        virtualisation.memorySize = 2048;
        virtualisation.diskSize = 4096;
        virtualisation.podman.enable = true;
        users.users.app = {
          isNormalUser = true;
          linger = true;
        };
        environment.etc."signed-thief.py".source = ./signed-thief.py;
        environment.etc."backend-image.tar.gz".source = pkgs.dockerTools.buildImage {
          name = "signed-backend";
          tag = "test";
          copyToRoot = [ signedBackend ];
          config.Entrypoint = [ "/bin/signed-backend" ];
        };
        environment.systemPackages = [
          pkgs.python3
          serviceid
          signedBackend
        ];
      };
  };

  testScript = ''
    import json
    import re
    import shlex
    import time

    ${import ./lib/warm-up.nix}

    start_all()
    for m in (server, laptop, web):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def as_user(user, cmd):
        return f"su - {user} -c " + shlex.quote(cmd)

    def as_alice(cmd):
        return as_user("alice", cmd)

    def as_app(cmd):
        return as_user("app", "export XDG_RUNTIME_DIR=/run/user/$(id -u); " + cmd)

    def copy_text(text, machine, path):
        text = text.strip()
        assert "'" not in text
        machine.succeed(f"printf '%s\\n' '{text}' > {path}")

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

    def port_state(backend, state, timeout=180):
        want = shlex.quote(f"{backend} (identity: {state})")
        web.wait_until_succeeds(f"magrathea services list | grep -qF {want}", timeout=timeout)

    def curl(port):
        return f"curl -sf --max-time 5 http://{ip}:{port}/"

    def reaches(port, timeout=180):
        laptop.wait_until_succeeds(curl(port) + " | grep -q '^signed .*login.:.alice'", timeout=timeout)
        out = laptop.succeed(curl(port))
        show(f"laptop: the port {port}", out)
        assert '"device":"laptop"' in out and '"service":"app.web"' in out and '"v":1' in out, out

    def diagnose():
        for m in (server, laptop, web):
            for unit in ("magrathea-nebula", "magrathea-agent", "magrathea-server", "magrathea-services", "backend"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 40")
                show(f"{m.name} {unit}", out)
        _, out = web.execute("magrathea services list; magrathea services identity app; ls -laR /var/lib/magrathea-identity; "
                             "ss -tnlp; podman ps -a; podman logs root-app 2>&1 | tail -n 30; "
                             "cat /tmp/thief.out")
        show("web", out)
        _, out = web.execute(as_app("podman ps -a; podman logs user-app 2>&1 | tail -n 30"))
        show("web: the container of app", out)
        _, out = laptop.execute(as_alice("magrathea admin -yes service list") + " 2>&1")
        show("admin service list", out)

    try:
        with subtest("the network, the laptop of alice, the host web"):
            clock_back(server, laptop)
            found = re.search(r"inet (\S+)/", server.succeed("ip -4 -o addr show dev eth1"))
            assert found is not None
            server.succeed(f"magrathea-server-init -network home -owner alice -node-name n1 -endpoint {found.group(1)} "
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
            end_warm_up(server, laptop)
            login()
            login(step_up=True)
            alice("admin -yes profile put -name web")
            alice("admin -yes token create -profile web -out /tmp/web.mgjoin")
            copy_text(laptop.succeed("cat /tmp/web.mgjoin"), web, "/tmp/web.mgjoin")
            web.succeed("magrathea-join -yes -name web /tmp/web.mgjoin")
            web.wait_until_succeeds("ip -4 addr show dev mg0 | grep -q 10.87", timeout=90)
            for g in ("share-app", "apps", "ops"):
                alice(f"admin -yes group create {g}")
            alice("admin -yes group members apps alice")
            alice("admin -yes group members ops alice")
            ports = "443,8443,9443,10443"
            laptop.succeed(f"printf 'allow from group:apps to group:share-app tcp/{ports}\\n"
                           f"allow from group:ops to group:share-app tcp/{ports}\\n"
                           "allow from any to any icmp\\n' > /tmp/policy.mgpolicy")
            alice("admin -yes policy set /tmp/policy.mgpolicy")
            alice("admin -yes service gate profiles")

        with subtest("the port waits without the option identity; no signing key"):
            laptop.wait_until_succeeds(as_alice(f"magrathea admin -yes service put -name app -hosts web -port {ports} "
                                                "-to share-app"), timeout=120)
            web.wait_until_succeeds("magrathea services list | grep -q '^app '", timeout=120)
            # Only a loopback address.
            web.fail("magrathea services backend app 443=signed:192.0.2.1:8080")
            for port, backend in ((443, 8080), (8443, 8081), (9443, 8082), (10443, 8083)):
                out = web.succeed(f"magrathea services backend app {port}=signed:127.0.0.1:{backend} 2>&1")
                assert "must verify the signature" in out, out
            port_state("signed:127.0.0.1:8080", "waits: identity off")
            assert "signing key" not in alice("admin -yes service list")

        with subtest("the option identity: the statement, the values for the verifier"):
            login(step_up=True)
            alice(f"admin -yes service put -name app -hosts web -port {ports} -to share-app -identity")
            for backend in (8080, 8081, 8082, 8083):
                port_state(f"signed:127.0.0.1:{backend}", "ready")
            out = alice("admin -yes service list")
            show("service list", out)
            assert "it has a signing key" in out, out
            show("services identity", web.succeed("magrathea services identity app"))
            policy = json.loads(web.succeed("magrathea services identity -json app"))["result"]
            assert policy["service"] == "app.web" and policy["chain"] == "/var/lib/magrathea-identity/chain", policy
            assert {p["port"]: p["destination"] for p in policy["ports"]}[443] == "127.0.0.1:8080", policy
            out = web.succeed("stat -c '%a %U' /var/lib/magrathea-identity /var/lib/magrathea-identity/chain")
            assert out.split("\n")[:2] == ["755 magrathea", "644 magrathea"], out
            found = re.search(r"(\d+\.\d+\.\d+\.\d+) on web:", alice("admin -yes service show app"))
            assert found is not None
            ip = found.group(1)
            flags = f"-network {policy['network']} -service {policy['service']}"

        with subtest("a local process takes a header before the backend starts: before-start"):
            web.succeed("systemd-run --unit thief-before -p User=nobody -p StandardOutput=file:/tmp/thief.out "
                        "python3 /etc/signed-thief.py 8080 8080 wait")
            web.wait_until_succeeds("grep -q listens /tmp/thief.out", timeout=30)
            for _ in range(60):
                rc, _ = web.execute("grep -q 'took a header' /tmp/thief.out")
                if rc == 0:
                    break
                laptop.execute(curl(443))
                time.sleep(1)
            web.succeed("systemd-run --unit backend signed-backend -listen 127.0.0.1:8080 -destination 127.0.0.1:8080 "
                        f"-chain /var/lib/magrathea-identity/chain {flags}")
            web.wait_until_succeeds("grep -E '^(refused|ANSWER)' /tmp/thief.out", timeout=60)
            show("the attacker", web.succeed("cat /tmp/thief.out"))
            show("the backend", web.succeed("journalctl -u backend --no-pager -o cat"))
            web.succeed("grep -q '^refused' /tmp/thief.out && journalctl -u backend -o cat | grep -q '^refused before-start'")

        def callers():
            # The rows of the service in the generation of the host, and the mode.
            t = json.loads(web.succeed("cat /var/lib/magrathea/current/identities.json"))
            entry, = [x for x in t.values() if x["service"] == "app.web"]
            return entry.get("mode"), [c["name"] for c in entry.get("callers") or [] if c.get("cert_name")]

        with subtest("the mode certificate: no row of the laptop (plan 77)"):
            out = alice("admin -yes service list")
            show("service list", out)
            assert "identity of the caller on (active; mode certificate)" in out, out
            assert callers() == ("certificate", []), callers()

        with subtest("the identity of the caller on a loopback TCP port"):
            reaches(443)
            out = laptop.succeed(curl(443))
            assert '"login":"alice"' in out and '"groups":["apps","ops"]' in out, out

        with subtest("false headers of a local process"):
            out = web.succeed(f"magrathea-serviceid probe {flags} 127.0.0.1:8080 2>&1")
            show("the probe", out)
            assert "The backend refused each false header." in out, out
            web.fail("curl -sf --max-time 3 http://127.0.0.1:8080/")

        with subtest("the header of another port of the service: wrong-destination"):
            web.succeed("systemd-run --unit thief-port -p User=nobody -p StandardOutput=file:/tmp/thief2.out "
                        "python3 /etc/signed-thief.py 8081 8080")
            web.wait_until_succeeds("grep -q listens /tmp/thief2.out", timeout=30)
            laptop.execute(curl(8443))
            web.wait_until_succeeds("grep -E '^(refused|ANSWER)' /tmp/thief2.out", timeout=60)
            show("the attacker", web.succeed("cat /tmp/thief2.out"))
            show("the backend", web.succeed("journalctl -u backend --no-pager -o cat | tail -n 20"))
            web.succeed("grep -q '^refused' /tmp/thief2.out && "
                        "journalctl -u backend -o cat | grep -q '^refused wrong-destination'")

        # The containers: the run as root and the run of the user app.
        def container(name, publish, wrap, extra="", prefix=""):
            cmd = (f"podman run -d --replace --name {name} -p 127.0.0.1:{publish}:8080 {extra} "
                   "-v /var/lib/magrathea-identity:/identity:ro localhost/signed-backend:test "
                   f"-listen 0.0.0.0:8080 -destination 127.0.0.1:{publish} -chain /identity/chain {flags}")
            web.succeed(wrap(cmd + (f" -prefix {prefix}" if prefix else "")))

        root = lambda cmd: cmd
        containers = (("root-app", 8082, 9443, root, "--network appnet"), ("user-app", 8083, 10443, as_app, ""))

        with subtest("a container with a published port: the procedure for the source address"):
            web.wait_until_succeeds("test -d /run/user/$(id -u app)", timeout=60)
            web.succeed("podman network create --subnet 10.89.77.0/24 appnet")
            for name, publish, port, wrap, extra in containers:
                show(f"podman load for {name}", web.succeed(wrap("podman load -i /etc/backend-image.tar.gz 2>&1")))
                container(name, publish, wrap, extra)
                for _ in range(30):
                    laptop.execute(curl(port))
                    _, out = web.execute(wrap(f"podman logs {name} 2>&1"))
                    found = re.search(r"^refused src-mismatch (\S+):\d+ ", out, re.M)
                    if found is not None:
                        break
                    time.sleep(2)
                show(f"{name}: without a prefix", out)
                if found is None and "identity " in out:
                    # The port forwarder keeps the source address and port: no prefix is necessary.
                    show(name, "no src-mismatch")
                    reaches(port)
                    continue
                assert found is not None, out
                remote = found.group(1).strip("[]")
                show(f"{name}: the source address", remote)
                container(name, publish, wrap, extra, f"{remote}/{128 if ':' in remote else 32}")
                reaches(port)

        def running(wrap, name):
            return web.succeed(wrap(f"podman inspect -f '{{{{.State.StartedAt}}}}' {name}")).strip()

        started = {name: running(wrap, name) for name, _, _, wrap, _ in containers}

        with subtest("a restart of the agent while the containers run"):
            web.succeed("systemctl restart magrathea-agent.service")
            web.wait_for_file("/run/magrathea-agent/agent.sock")
            port_state("signed:127.0.0.1:8080", "ready")
            for port in (443, 9443, 10443):
                reaches(port)

        with subtest("a rotation of the keys of the server node: the new chain reaches the backends"):
            chain = web.succeed("sha256sum < /var/lib/magrathea-identity/chain")
            login(step_up=True)
            show("rotate-keys", alice("admin -yes node rotate-keys n1"))
            begin = time.time()
            web.wait_until_succeeds("test \"$(sha256sum < /var/lib/magrathea-identity/chain)\" != "
                                    + shlex.quote(chain.strip()), timeout=300)
            show("the new chain", f"after {time.time() - begin:.0f} s")
            # The backends have the new chain when they log it a second time.
            web.wait_until_succeeds("test $(journalctl -u backend -o cat | grep -c '^chain ') -ge 2", timeout=30)
            for name, _, _, wrap, _ in containers:
                web.wait_until_succeeds(wrap(f"podman logs {name} 2>&1 | grep -c '^chain ' | grep -vqx 1"), timeout=30)
            for port in (443, 9443, 10443):
                reaches(port, timeout=300)
            took = time.time() - begin
            show("the identity again", f"after {took:.0f} s")
            # The first call of the host comes while the server node starts again: the next one is after 15 s.
            assert took < 45, took
            show("the backend", web.succeed("journalctl -u backend --no-pager -o cat | tail -n 30"))
            # The containers did not restart: the mounted folder gave the new file.
            assert started == {name: running(wrap, name) for name, _, _, wrap, _ in containers}

        with subtest("a change of a group closes the open connection"):
            laptop.succeed(f"(curl -sN --max-time 600 http://{ip}:443/hold > /tmp/hold.out 2>&1; "
                           "echo $? > /tmp/hold.rc) >/dev/null 2>&1 &")
            web.wait_until_succeeds("journalctl -u backend -o cat | grep -q '^hold .*alice'", timeout=60)
            login()  # the rotation of the node keys ended the session
            login(step_up=True)
            alice("admin -yes group members ops")
            web.wait_until_succeeds("journalctl -u backend -o cat | grep -q '^closed .*alice'", timeout=180)
            laptop.wait_for_file("/tmp/hold.rc")
            laptop.wait_until_succeeds(curl(443) + " | grep -q 'groups.:..apps..'", timeout=180)
            # The same values, now from the row of the reduced caller.
            assert callers() == ("certificate", ["laptop"]), callers()
            reaches(443)

        with subtest("without the option, the verifier refuses the connection"):
            login(step_up=True)
            alice(f"admin -yes service put -name app -hosts web -port {ports} -to share-app -identity=false")
            port_state("signed:127.0.0.1:8080", "waits: identity off")
            laptop.wait_until_fails(curl(443), timeout=120)
            web.wait_until_succeeds("journalctl -u backend -o cat | tail -n 3 | grep -qE '^refused (bad-header|no-signature)'",
                                    timeout=60)
    except Exception:
        diagnose()
        raise
  '';
}
