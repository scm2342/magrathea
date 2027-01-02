# Release 0.58 (plan 73 step f): an application with the library libmagrathea-embed as an instance of a workload class.
# The host of the instances has no agent, no root process of Magrathea and no TUN device; it is behind a NAT router
# that passes UDP only to n1 (as the client of the owner), so the connections go through the relay n1. The C example
# of doc/admin/workload-library.md (as it is in the page) runs as the user app and gives the identity of the caller;
# a Python instance (ctypes) holds connections. The test covers: the enrollment with a class token, the identity,
# a used token, the maximum of the class, an idle connection, a start from the key directory without the server
# process, the removal of the rule (the connection stops), leave, and the removal of the class.
# Release 0.60 (plan 78 §6, ADR-0106): `magrathea workload run` of the minimal build magrathea-agent on the same host,
# with the teapot of doc/admin/workload-run.md (as it is in the page) and a handler of the test (/hang, /env): the
# identity, a large body, the time limit, the maximum of handlers, no secret in the handler, the stop and the restart,
# a separate user of the handlers (a unit as in the page), and the stop of a handler when the identity changes.
# Release 0.60 (plan 77 step g, ADR-0104): the network starts in the past (lib/warm-up.nix), so the warm-up has ended
# when the instances enroll. Each instance has the mode certificate: the caller clienta has no row, and its identity
# comes from the certificate of its tunnel; a start without the server process gives the kind unknown.
{
  magratheaModule,
  magrathea,
  magratheaAgent,
  embedLib,
  libraryPage,
  runPage,
}:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
  router = lan: {
    virtualisation.vlans = [
      1
      lan
    ];
    networking.nat = {
      enable = true;
      externalInterface = "eth1";
      internalInterfaces = [ "eth2" ];
    };
    networking.firewall.enable = false;
  };
  # The C example of the page, as it is, linked with the library.
  example =
    pkgs:
    pkgs.runCommandCC "embed-example" { } ''
      awk '$0 == "<!-- example: example.c -->" { p = 1; next } p && /^```/ { if (n++) exit; next } p' \
        ${libraryPage} > example.c
      [ -s example.c ] || { echo "the page has no example.c"; exit 1; }
      mkdir -p $out/bin
      $CC -std=gnu11 -Wall -Wextra -Werror -I${embedLib}/include example.c -L${embedLib}/lib -lmagrathea-embed \
        -Wl,-rpath,${embedLib}/lib -o $out/bin/embed-example
    '';
  # The teapot of doc/admin/workload-run.md, as it is in the page.
  teapot =
    pkgs:
    pkgs.runCommand "teapot" { } ''
      awk '$0 == "<!-- example: teapot.sh -->" { p = 1; next } p && /^```/ { if (n++) exit; next } p' \
        ${runPage} > teapot.sh
      [ -s teapot.sh ] || { echo "the page has no teapot.sh"; exit 1; }
      mkdir -p $out/bin
      install -m 0755 teapot.sh $out/bin/teapot.sh
    '';
  # The handler of the test: /hang (a child and the handler sleep), /env (the environment, the descriptors, and whether
  # the handler can read the key directory $1); each other request goes to the teapot of the page.
  handlerTest =
    pkgs:
    pkgs.writeShellScript "handler-test" ''
      read -r method path rest || exit 0
      case "$path" in
      /hang)
        sleep 1000 &
        sleep 1000
        ;;
      /env)
        printf 'HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n'
        env
        # find runs as a child: a glob of bash would open the directory as its own fd 3, and $(…) a pipe.
        find /proc/$$/fd -mindepth 1 -printf 'fd %f %l\n'
        grep -E '^(Cap|NoNewPrivs)' /proc/$$/status
        if ls "$1" > /dev/null 2>&1; then echo "keys: readable"; else echo "keys: not readable"; fi
        ;;
      *) exec ${teapot pkgs}/bin/teapot.sh < <(printf '%s %s %s\n' "$method" "$path" "$rest"; exec cat) ;;
      esac
    '';
in
{
  name = "embed";

  nodes = {
    n1 =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.server.enable = true;
        environment.systemPackages = [ pkgs.sqlite ]; # lib/warm-up.nix
      };
    routera = router 2;
    routerb = router 3;
    clienta =
      { pkgs, ... }:
      {
        imports = [ common ];
        virtualisation.vlans = [ 2 ];
        services.magrathea.agent.enable = true;
        services.magrathea.agent.users = [ "alice" ];
        users.users.alice.isNormalUser = true;
        environment.systemPackages = [
          pkgs.oath-toolkit
          pkgs.python3
        ];
      };
    # The host of the instances: no service of Magrathea, only the library, the example, Python, and the binary of the
    # minimal build (workload run) with the handler of the test.
    inst =
      { pkgs, ... }:
      {
        virtualisation.vlans = [ 3 ];
        users.users.app = {
          isNormalUser = true;
          home = "/var/lib/app";
          createHome = true;
          homeMode = "700";
        };
        # The user of the handlers of -handler-user (plan 78 §4.9).
        users.users.teapot = {
          isSystemUser = true;
          group = "teapot";
        };
        users.groups.teapot = { };
        environment.systemPackages = [
          pkgs.python3
          pkgs.procps
          (example pkgs)
        ];
        environment.etc."magrathea-test/handler-test".source = handlerTest pkgs;
      };
  };

  testScript = ''
    import json
    import re
    import shlex

    ${import ./lib/warm-up.nix}

    start_all()
    for m in (n1, routera, routerb, clienta, inst):
        m.wait_for_unit("multi-user.target")

    LIB = "${embedLib}/lib/libmagrathea-embed.so.0"
    AGENT = "${magratheaAgent}/bin/magrathea"
    HANDLER = "/etc/magrathea-test/handler-test"
    INSTANCE = "${./embed-instance.py}"
    CLIENT = "${./embed-client.py}"

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def diagnose():
        for unit in ("magrathea-server", "magrathea-server-nebula"):
            _, out = n1.execute(f"journalctl -u {unit} --no-pager | tail -n 60")
            show(f"n1 {unit}", out)
        for unit in ("magrathea-agent", "magrathea-nebula"):
            _, out = clienta.execute(f"journalctl -u {unit} --no-pager | tail -n 30")
            show(f"clienta {unit}", out)
        _, out = inst.execute("for f in /var/lib/app/*.log /var/lib/app/*.status; do echo \"== $f\"; tail -n 60 $f; done")
        show("inst: the logs and the status of the instances", out)

    def journal(unit):
        _, out = inst.execute(f"journalctl -u {unit}.service --no-pager")
        return out

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    def admin(cmd):
        return clienta.succeed(as_alice("magrathea admin -yes " + cmd))

    def copy(src, path, dst, dpath, mode="0644"):
        data = src.succeed(f"base64 -w0 {path}").strip()
        dst.succeed(f"echo {data} | base64 -d > {dpath} && chmod {mode} {dpath}")

    def ip_of(m, dev="eth1"):
        found = re.search(r"inet (\S+)/", m.succeed(f"ip -4 -o addr show dev {dev}"))
        assert found is not None
        return found.group(1)

    def instances():
        out = json.loads(admin("device list -json"))
        return [d for d in out.get("result", {}).get("devices", []) if d.get("workload_class") == "app" and d.get("state") != "revoked"]

    def instance_ip(name):
        for d in instances():
            if d.get("name", "").split(".")[0] == name:
                return d["ip4"]
        raise Exception(f"no instance {name}: {instances()}")

    def status(name):
        _, out = inst.execute(f"cat /var/lib/app/{name}.status")
        try:
            return json.loads(out)
        except ValueError:
            return {}

    def run_as_app(unit, cmd, env=""):
        # A transient unit of the user app (no root process for the instance); the output into a file.
        envs = " ".join(f"-E {e}" for e in env.split())
        inst.succeed(f"systemd-run --collect -u {unit} --uid app --gid users -p WorkingDirectory=/var/lib/app "
                     f"-p StandardOutput=append:/var/lib/app/{unit}.log -p StandardError=append:/var/lib/app/{unit}.log "
                     f"{envs} {cmd}")

    def start_py(name, join, extra=""):
        inst.succeed(f"rm -f /var/lib/app/{name}.status")  # no status of an earlier process
        run_as_app(name, f"$(command -v python3) -u {INSTANCE} {LIB} /var/lib/app/{join} /var/lib/app/{name}-keys "
                         f"/var/lib/app/{name}.status", extra)

    def stop_py(name):
        inst.succeed(f"systemctl stop {name}.service")
        inst.wait_until_fails(f"systemctl is-active {name}.service", timeout=60)

    def token(uses, instance=""):
        flag = f"-instance {instance} " if instance else ""
        out = admin(f"workload token create -uses {uses} {flag}app")
        found = re.search(r"^(MGJ1:.*)$", out, re.M)
        assert found is not None, out
        return found.group(1)

    def put_join(text, file):
        inst.succeed(f"echo {shlex.quote(text)} > /var/lib/app/{file} && chown app /var/lib/app/{file} "
                     f"&& chmod 0600 /var/lib/app/{file}")

    n1_ip = ip_of(n1)
    used_codes = []

    try:
        with subtest("the networks: the client of the owner and the instances behind NAT; UDP only to n1"):
            for m, rtr in ((clienta, routera), (inst, routerb)):
                m.succeed(f"ip route replace default via {ip_of(rtr, 'eth2')} dev eth1")
                rtr.succeed("sysctl -w net.ipv4.ip_forward=1")
                rtr.succeed(f"iptables -I FORWARD -i eth2 -p udp ! -d {n1_ip} -j DROP")
                m.succeed(f"ping -c 1 -W 5 {n1_ip}")

        with subtest("setup: n1, the owner on client a, the relay n1"):
            clock_back(n1, clienta)
            n1.succeed("magrathea-server-init -network home -owner alice -node-name n1 "
                       f"-endpoint {n1_ip} -cidr4 10.87.0.0/16 -no-offline-root")
            n1.wait_for_unit("magrathea-server.service")
            n1.wait_for_open_port(4242)
            copy(n1, "/var/lib/magrathea-server/owner.mgjoin", clienta, "/tmp/owner.mgjoin")
            clienta.succeed("magrathea-join -yes -name clienta /tmp/owner.mgjoin")
            clienta.wait_for_file("/run/magrathea-agent/agent.sock")
            clienta.succeed("echo 'correct horse battery staple' > /tmp/pass && chmod 0644 /tmp/pass")
            secret = "/home/alice/totp.secret"
            clienta.succeed(
                "mkfifo /tmp/code && chmod 0666 /tmp/code && "
                "(" + as_alice("magrathea credential -password-file /tmp/pass -totp-secret-out " + secret + " setup")
                + " 0<>/tmp/code > /tmp/setup.out 2>&1; echo $? > /tmp/setup.rc) & "
                "for i in $(seq 600); do test -s " + secret + " && break; sleep 0.1; done; "
                "oathtool --totp -b $(cat " + secret + ") > /tmp/code; "
                "for i in $(seq 600); do test -s /tmp/setup.rc && break; sleep 0.1; done"
            )
            assert clienta.succeed("cat /tmp/setup.rc").strip() == "0", clienta.succeed("cat /tmp/setup.out")
            used_codes.append(clienta.succeed(f"oathtool --totp -b $(cat {secret})").strip())

            def login(step_up=False):
                code = clienta.succeed(f"oathtool --totp -b $(cat {secret})").strip()
                while code in used_codes:
                    clienta.sleep(5)
                    code = clienta.succeed(f"oathtool --totp -b $(cat {secret})").strip()
                used_codes.append(code)
                flag = "-step-up " if step_up else ""
                clienta.succeed(f"echo {code} | " + as_alice(f"magrathea login {flag}-password-file /tmp/pass"))

            end_warm_up(n1, clienta)
            login()
            login(step_up=True)
            admin("node relay n1 on")
            clienta.wait_until_succeeds("curl -skf -o /dev/null https://10.87.0.1:4242/healthz", timeout=120)

        with subtest("the class app: a group, a profile with strict outbound, the class, the rule"):
            login(step_up=True)
            admin("group create app")
            admin("profile put -name app -groups app -strict-outbound -outage-budget 24h")
            show("class put", admin("workload class put -name app -profile app -max-instances 2 -identity on"))
            clienta.succeed("echo 'allow from user:alice to group:app tcp/443' > /tmp/policy.mgpolicy")
            admin("policy set /tmp/policy.mgpolicy")
            show("class list", admin("workload class list"))

        with subtest("the C example of the page as the user app: enrollment with a class token, identity"):
            put_join(token(1, "web"), "join.txt")
            run_as_app("example", "$(command -v embed-example)")
            clienta.wait_until_succeeds(as_alice("magrathea admin -yes device list -json") + " | grep -q workload_class",
                                        timeout=180)
            web = instance_ip("web")
            show("the instances", json.dumps(instances(), indent=1))
            # No process of the instance host runs as root for Magrathea, and it has no TUN device.
            inst.fail("ip -o link | grep -q nebula")
            inst.succeed("test \"$(stat -c %U:%a /var/lib/app/magrathea)\" = app:700")
            out = clienta.wait_until_succeeds(f"python3 -c \"import socket; s = socket.create_connection(('{web}', 443), "
                                              "timeout=10); print(s.makefile().readline())\"", timeout=180)
            show("the answer of the C example", out)
            assert out.startswith("hello {") and '"login":"alice"' in out and '"kind":"device"' in out, out
            assert '"service":"app"' in out, out

        with subtest("the mode certificate: clienta has no row (plan 77)"):
            clienta.wait_until_succeeds(as_alice("magrathea admin -yes workload class list")
                                        + " | grep -q 'on (active; mode certificate)'", timeout=120)
            show("class list", admin("workload class list"))
            assert reductions_of(n1, "clienta") == 0

        with subtest("a used token: the second instance with the same join text is refused"):
            start_py("used", "join.txt")
            inst.wait_until_succeeds("grep -q 'no uses left' /var/lib/app/used.status", timeout=60)
            show("the status of the refused instance", inst.succeed("cat /var/lib/app/used.status"))
            stop_py("used")

        with subtest("the maximum of the class (2): the second instance enrolls, the third is refused"):
            put_join(token(2), "join2.txt")
            start_py("py1", "join2.txt", "INSTANCE=api")
            inst.wait_until_succeeds("grep -q '\"running\":true' /var/lib/app/py1.status", timeout=120)
            start_py("py2", "join2.txt", "INSTANCE=db")
            inst.wait_until_succeeds("grep -q 'maximum of 2 instances' /var/lib/app/py2.status", timeout=60)
            stop_py("py2")
            assert len(instances()) == 2, instances()

        with subtest("an idle connection stays open; the echo through the relay"):
            api = instance_ip("api")
            out = clienta.succeed(f"python3 -u {CLIENT} {api} 2 1 60")
            show("the idle connection", out)
            assert out.splitlines() == ["hello alice device", "echo ping 0", "echo ping 1"], out
            assert '"running":true' in inst.succeed("cat /var/lib/app/py1.status")

        with subtest("a start from the key directory without the server process"):
            stop_py("py1")
            # The path unit first: it starts the stopped service again.
            n1.succeed("systemctl stop magrathea-server.path magrathea-server.service")
            n1.fail("systemctl is-active magrathea-server.service")
            device = status("py1").get("device")
            start_py("py1", "join2.txt", "INSTANCE=api")
            inst.wait_until_succeeds("grep -q '\"running\":true' /var/lib/app/py1.status", timeout=120)
            assert status("py1").get("device") == device, (device, status("py1"))
            out = clienta.wait_until_succeeds(f"python3 -u {CLIENT} {api} 1", timeout=120)
            # The key directory keeps no mode and no rows: the secure answer until a server node gives them.
            assert "hello - unknown" in out and "echo ping 0" in out, out
            n1.succeed("systemctl start magrathea-server.path magrathea-server.service")
            n1.wait_for_open_port(4242)
            clienta.wait_until_succeeds("curl -skf -o /dev/null https://10.87.0.1:4242/healthz", timeout=120)
            clienta.wait_until_succeeds(f"python3 -u {CLIENT} {api} 1 > /tmp/again.out; "
                                        "grep -q 'hello alice device' /tmp/again.out", timeout=300)

        with subtest("the removal of the rule: the open connection stops, a new one fails"):
            clienta.succeed(f"python3 -u {CLIENT} {api} 600 1 > /tmp/held.out 2>&1 & echo $! > /tmp/held.pid")
            clienta.wait_until_succeeds("grep -q 'echo ping 2' /tmp/held.out", timeout=60)
            login()
            clienta.succeed("echo 'allow from user:alice to device:clienta icmp' > /tmp/policy.mgpolicy")
            admin("policy set /tmp/policy.mgpolicy")
            clienta.wait_until_fails("kill -0 $(cat /tmp/held.pid)", timeout=180)
            show("the held connection", clienta.succeed("cat /tmp/held.out"))
            assert re.search(r"^(closed|error: .*)$", clienta.succeed("cat /tmp/held.out"), re.M), "no end"
            clienta.fail(f"python3 -u {CLIENT} {api} 1")
            clienta.succeed("echo 'allow from user:alice to group:app tcp/443' > /tmp/policy.mgpolicy")
            admin("policy set /tmp/policy.mgpolicy")
            clienta.wait_until_succeeds(f"python3 -u {CLIENT} {api} 1", timeout=180)

        with subtest("leave: the instance removes its device and its key directory"):
            stop_py("py1")
            start_py("py1", "join2.txt", "INSTANCE=api LEAVE=1")
            inst.wait_until_succeeds("grep -q '\"running\":true' /var/lib/app/py1.status", timeout=120)
            stop_py("py1")
            show("the log of leave", inst.succeed("grep '^leave' /var/lib/app/py1.log"))
            assert inst.succeed("grep '^leave' /var/lib/app/py1.log").startswith("leave: 0"), "leave failed"
            inst.succeed("test ! -e /var/lib/app/py1-keys/instance")
            names = [d.get("name", "").split(".")[0] for d in instances()]
            assert names == ["web"], instances()

        with subtest("the removal of the class revokes its instances"):
            login(step_up=True)
            show("class remove", admin("workload class remove app"))
            assert instances() == [], instances()
            clienta.wait_until_fails(f"python3 -c \"import socket; socket.create_connection(('{web}', 443), timeout=10)"
                         ".makefile().readline()\"", timeout=180)

        # Release 0.60 (plan 78 §6): magrathea workload run of the minimal build, the class teapot.
        def teapot_instances():
            out = json.loads(admin("device list -json"))
            return [d for d in out.get("result", {}).get("devices", [])
                    if d.get("workload_class") == "teapot" and d.get("state") != "revoked"]

        def teapot_instance(name):
            for d in teapot_instances():
                if d.get("name", "").split(".")[0] == name:
                    return d
            raise Exception(f"no instance {name}: {teapot_instances()}")

        def teapot_token(name):
            out = admin(f"workload token create -uses 1 -instance {name} teapot")
            found = re.search(r"^(MGJ1:.*)$", out, re.M)
            assert found is not None, out
            return found.group(1)

        def start_tea():
            # A transient unit of the user app: Type=notify (systemd-run waits for READY=1), the join file and the
            # wrapping key as credentials, MAGRATHEA_LOGIN=evil and a variable with the path of the join file.
            inst.succeed("systemd-run --collect -u tea --uid app --gid users -p Type=notify -p TimeoutStartSec=300 "
                         "-p LoadCredential=join:/root/tea.join -p LoadCredential=wrap:/root/tea.wrap "
                         "-E PATH=/run/current-system/sw/bin -E MAGRATHEA_LOGIN=evil "
                         "-E JOIN_PATH=/run/credentials/tea.service/join "
                         f"{AGENT} workload run -join-file /run/credentials/tea.service/join "
                         "-wrapping-key-file /run/credentials/tea.service/wrap -state-dir /var/lib/app/tea-keys "
                         f"-port 80 -timeout 5s -max-handlers 2 -log-format text -- {HANDLER} /var/lib/app/tea-keys")

        def curl(url, extra=""):
            # The HTTP code and the time of a request from the device of alice.
            out = clienta.succeed(f"curl -s -m 60 -o /tmp/curl.out -w '%{{http_code}} %{{time_total}}' {extra} {url}"
                                  " || true")
            code, secs = out.split()
            return code, float(secs), clienta.succeed("cat /tmp/curl.out")

        with subtest("workload run: the class teapot, the minimal build, the start as the user app (Type=notify)"):
            show("the minimal build", inst.succeed(f"{AGENT} version"))
            assert "minimal build magrathea-agent" in inst.succeed(f"{AGENT} version")
            login(step_up=True)
            admin("group create teapot")
            admin("group create tea")
            admin("group members tea alice")
            admin("profile put -name teapot -groups teapot -strict-outbound -outage-budget 24h")
            admin("workload class put -name teapot -profile teapot -max-instances 3 -identity on")
            clienta.succeed("printf 'allow from user:alice to group:app tcp/443\\nallow from group:tea to group:teapot "
                            "tcp/80\\n' > /tmp/policy.mgpolicy")
            admin("policy set /tmp/policy.mgpolicy")
            inst.succeed(f"echo {shlex.quote(teapot_token('tea'))} > /root/tea.join && chmod 0600 /root/tea.join")
            inst.succeed("head -c 32 /dev/urandom > /root/tea.wrap && chmod 0600 /root/tea.wrap")
            start_tea()
            show("the log of tea", journal("tea"))
            assert "use -handler-user" in journal("tea")
            tea = teapot_instance("tea")["ip4"]

        with subtest("workload run 1: the teapot of the page and the identity of the caller"):
            code, _, body = curl(f"http://{tea}/")
            assert code == "418", (code, body)
            code, _, body = curl(f"http://{tea}/id")
            show("/id", body)
            ident = json.loads(body)
            assert ident["kind"] == "device" and ident["login"] == "alice" and ident["device"] == "clienta", ident
            assert "tea" in ident.get("groups", []), ident

        with subtest("workload run 2: a body of 8 MiB that the teapot does not read: the full answer, no reset"):
            clienta.succeed("head -c 8M /dev/zero > /tmp/big")
            out = clienta.succeed(f"curl -s -m 60 -H 'Expect:' --data-binary @/tmp/big -o /tmp/big.out "
                                  f"-w '%{{http_code}}' http://{tea}/; echo \" rc=$?\"")
            show("the large body", out)
            assert out.startswith("418") and "rc=0" in out, out

        with subtest("workload run 3: a handler that hangs ends after -timeout, with its child"):
            code, secs, _ = curl(f"http://{tea}/hang")
            show("/hang", f"{code} {secs}")
            assert 4 <= secs < 30, secs
            inst.wait_until_fails("pgrep -u app -x sleep", timeout=10)
            assert "it reached the time limit" in journal("tea")

        # With -max-handlers 2 the limit of one caller is 2 too (the default: 8, or -max-handlers when it is smaller).
        # The only caller of this test is alice on clienta, so her third connection meets the limit of one caller
        # and ends at once. The wait at -max-handlers needs a second caller: TestHandlerMax (internal/workloadrun).
        with subtest("workload run 4: the limit of one caller: the third connection ends, the command goes on"):
            for _ in range(2):
                clienta.succeed(f"curl -s -m 60 http://{tea}/hang > /dev/null 2>&1 &")
            inst.wait_until_succeeds("test $(pgrep -u app -x sleep | wc -l) -ge 4", timeout=30)
            code, secs, _ = curl(f"http://{tea}/")
            show("the third connection", f"{code} {secs}")
            assert code != "418" and secs < 2, (code, secs)
            assert "the caller has its maximum of open connections" in journal("tea")
            inst.wait_until_fails("pgrep -u app -x sleep", timeout=30)
            code, secs, _ = curl(f"http://{tea}/")
            assert code == "418" and secs < 2, (code, secs)
            inst.succeed("systemctl is-active tea.service")

        with subtest("workload run 5: no secret in the handler"):
            join_text = inst.succeed("cat /root/tea.join").strip()
            code, _, body = curl(f"http://{tea}/env")
            show("/env", body)
            assert code == "200", code
            for leaked in (join_text, "mgw_", "/run/credentials", "CREDENTIALS_DIRECTORY", "NOTIFY_SOCKET",
                           "JOIN_PATH", "tea-keys", "MAGRATHEA_LOGIN=evil"):
                assert leaked not in body, leaked
            assert "MAGRATHEA_LOGIN=alice" in body and "MAGRATHEA_KIND=device" in body, body
            for line in body.splitlines():
                if line.startswith("fd "):
                    _, num, target = (line.split(" ", 2) + [""])[:3]
                    assert int(num) <= 2 or target.endswith("handler-test"), line

        with subtest("workload run 6: stop (exit code 0) and restart with the same key directory"):
            device = teapot_instance("tea")["id"]
            inst.succeed("systemctl stop tea.service")
            inst.wait_until_fails("systemctl is-active tea.service", timeout=30)
            out = journal("tea")
            assert "the command stopped" in out and "status=1" not in out, out
            start_tea()
            names = [d.get("name", "").split(".")[0] for d in teapot_instances()]
            assert names.count("tea") == 1 and teapot_instance("tea")["id"] == device, teapot_instances()
            code, _, _ = curl(f"http://{tea}/")
            assert code == "418", code

        # The unit, its state directory and the handler user have the names of the page: with DynamicUser, a unit with the
        # name of the handler user would run as that user (S-683).
        with subtest("workload run: -handler-user in a unit as in the page (DynamicUser, credentials)"):
            login(step_up=True)
            inst.succeed(f"echo {shlex.quote(teapot_token('teau'))} > /root/teau.join && chmod 0600 /root/teau.join")
            inst.succeed("systemd-run --collect -u teapot-run -p Type=notify -p TimeoutStartSec=300 -p DynamicUser=yes "
                         "-p StateDirectory=teapot -p StateDirectoryMode=0700 -p LoadCredential=join:/root/teau.join "
                         "-p 'AmbientCapabilities=CAP_SETUID CAP_SETGID CAP_KILL' "
                         "-p 'CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_KILL' -p KillMode=control-group "
                         "-p MemoryMax=256M -p TasksMax=64 -E PATH=/run/current-system/sw/bin "
                         f"{AGENT} workload run -join-file /run/credentials/teapot-run.service/join "
                         "-state-dir /var/lib/teapot/keys -port 80 -timeout 120s -handler-user teapot "
                         f"-log-format text -- {HANDLER} /var/lib/teapot/keys")
            teau = teapot_instance("teau")["ip4"]
            code, _, body = curl(f"http://{teau}/env")
            show("/env with -handler-user", body)
            assert "keys: not readable" in body, body
            # The unit has ambient capabilities: only the clear in the command keeps them out of the handler (S-688).
            for line in ("CapInh:\t" + "0" * 16, "CapPrm:\t" + "0" * 16, "CapEff:\t" + "0" * 16,
                         "CapAmb:\t" + "0" * 16, "NoNewPrivs:\t1"):
                assert line in body.splitlines(), (line, body)
            assert "use -handler-user" not in journal("teapot-run")

        with subtest("workload run: the identity of the caller changes: the handler stops"):
            clienta.succeed(f"curl -s -m 100 http://{teau}/hang > /dev/null 2>&1 &")
            inst.wait_until_succeeds("pgrep -u teapot -x sleep", timeout=30)
            login(step_up=True)
            admin("group members tea")
            inst.wait_until_succeeds("journalctl -u teapot-run.service --no-pager | "
                                     "grep -q 'a handler stopped: the identity of the caller changed'", timeout=120)
            inst.wait_until_fails("pgrep -u teapot -x sleep", timeout=10)
            show("the log of teapot-run", journal("teapot-run"))
    except Exception:
        diagnose()
        for unit in ("tea", "teapot-run"):
            show(f"inst {unit}", journal(unit))
        raise
  '';
}
