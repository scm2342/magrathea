# Release 0.58 (plan 73 step f): an application with the library libmagrathea-embed as an instance of a workload class.
# The host of the instances has no agent, no root process of Magrathea and no TUN device; it is behind a NAT router
# that passes UDP only to n1 (as the client of the owner), so the connections go through the relay n1. The C example
# of doc/admin/workload-library.md (as it is in the page) runs as the user app and gives the identity of the caller;
# a Python instance (ctypes) holds connections. The test covers: the enrollment with a class token, the identity,
# a used token, the maximum of the class, an idle connection, a start from the key directory without the server
# process, the removal of the rule (the connection stops), leave, and the removal of the class.
{
  magratheaModule,
  magrathea,
  embedLib,
  libraryPage,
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
in
{
  name = "embed";

  nodes = {
    n1 = {
      imports = [ common ];
      services.magrathea.server.enable = true;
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
    # The host of the instances: no Magrathea, only the library, the example and Python.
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
        environment.systemPackages = [
          pkgs.python3
          (example pkgs)
        ];
      };
  };

  testScript = ''
    import json
    import re
    import shlex

    start_all()
    for m in (n1, routera, routerb, clienta, inst):
        m.wait_for_unit("multi-user.target")

    LIB = "${embedLib}/lib/libmagrathea-embed.so.0"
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
            n1.succeed("systemctl stop magrathea-server.service")
            device = status("py1").get("device")
            start_py("py1", "join2.txt", "INSTANCE=api")
            inst.wait_until_succeeds("grep -q '\"running\":true' /var/lib/app/py1.status", timeout=120)
            assert status("py1").get("device") == device, (device, status("py1"))
            out = clienta.wait_until_succeeds(f"python3 -u {CLIENT} {api} 1", timeout=120)
            assert "echo ping 0" in out, out
            n1.succeed("systemctl start magrathea-server.service")
            n1.wait_for_open_port(4242)
            clienta.wait_until_succeeds("curl -skf -o /dev/null https://10.87.0.1:4242/healthz", timeout=120)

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
    except Exception:
        diagnose()
        raise
  '';
}
