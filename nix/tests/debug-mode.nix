# Release 0.17 (plans/29, questions 135, 143, 144, 146): the debug mode. The user of a device turns on a debug
# session; a user with the role debugger reads the state and the logs of the device. A query without the role, without
# a session, or for a scope that the session does not give, is refused; each query is in the audit log.
{ magratheaModule, magrathea }:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
in
{
  name = "debug-mode";

  nodes = {
    n1 = {
      imports = [ common ];
      services.magrathea.server.enable = true;
    };
    laptop =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.agent.enable = true;
        services.magrathea.agent.users = [ "alice" ];
        users.users.alice.isNormalUser = true;
        environment.systemPackages = [ pkgs.oath-toolkit ];
      };
    box = {
      imports = [ common ];
      services.magrathea.agent.enable = true;
    };
  };

  testScript = ''
    import re
    import shlex

    start_all()
    for m in (n1, laptop, box):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def diagnose():
        for m in (n1, laptop, box):
            for unit in ("magrathea-agent", "magrathea-server"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 60")
                show(f"{m.name} {unit}", out)

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    def copy(src, path, dst, dpath):
        data = src.succeed(f"base64 -w0 {path}").strip()
        dst.succeed(f"echo -n {data} | base64 -d > {dpath} && chmod 0644 {dpath}")

    used_codes = []

    def login(step_up=False):
        code = laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip()
        while code in used_codes:
            laptop.sleep(5)
            code = laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip()
        used_codes.append(code)
        flag = "-step-up " if step_up else ""
        laptop.succeed(f"echo {code} | " + as_alice(f"magrathea login {flag}-password-file /tmp/pass"))

    def alice(cmd):
        return laptop.succeed(as_alice("magrathea " + cmd))

    def alice_fails(cmd):
        rc, out = laptop.execute(as_alice("magrathea " + cmd) + " 2>&1")
        show(f"refused: {cmd}", out)
        assert rc != 0, out
        return out

    found = re.search(r"inet (\S+)/", n1.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    n1_ip = found.group(1)
    secret = "/home/alice/totp.secret"

    try:
        with subtest("setup: n1, the owner on the laptop, the box of alice"):
            n1.succeed("magrathea-server-init -network home -owner alice -node-name n1 "
                       f"-endpoint {n1_ip} -cidr4 10.87.0.0/16 -no-offline-root")
            n1.wait_for_unit("magrathea-server.service")
            n1.wait_for_open_port(4242)
            copy(n1, "/var/lib/magrathea-server/owner.mgjoin", laptop, "/tmp/owner.mgjoin")
            laptop.succeed("magrathea-join -yes -name laptop /tmp/owner.mgjoin")
            laptop.wait_for_file("/run/magrathea-agent/agent.sock")
            laptop.succeed("echo 'correct horse battery staple' > /tmp/pass && chmod 0644 /tmp/pass")
            laptop.succeed(
                "mkfifo /tmp/code && chmod 0666 /tmp/code && "
                "(" + as_alice("magrathea credential -password-file /tmp/pass -totp-secret-out " + secret + " setup")
                + " 0<>/tmp/code > /tmp/setup.out 2>&1; echo $? > /tmp/setup.rc) & "
                "for i in $(seq 600); do test -s " + secret + " && break; sleep 0.1; done; "
                "oathtool --totp -b $(cat " + secret + ") > /tmp/code; "
                "for i in $(seq 600); do test -s /tmp/setup.rc && break; sleep 0.1; done"
            )
            assert laptop.succeed("cat /tmp/setup.rc").strip() == "0", laptop.succeed("cat /tmp/setup.out")
            used_codes.append(laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip())
            login()
            alice("admin token create -user alice -out /tmp/box.mgjoin")
            copy(laptop, "/tmp/box.mgjoin", box, "/tmp/box.mgjoin")
            box.succeed("magrathea-join -yes -name box /tmp/box.mgjoin")
            box.wait_for_file("/run/magrathea-agent/agent.sock")
            box.wait_for_file("/var/lib/magrathea/current/operational.crt")

        with subtest("without the role debugger, and without a session: refused"):
            assert "role" in alice_fails("admin debug state box")
            assert "No device has an open debug session" in alice("admin debug list")
            login(step_up=True)
            out = alice("admin -yes user roles alice owner debugger")
            show("roles", out)
            out = alice_fails("admin debug state box")
            assert "no open debug session" in out, out
            assert "Debug session: off" in box.succeed("magrathea debug status")

        with subtest("the user of the box turns on a session: state and logs, not metrics"):
            out = box.succeed("magrathea debug on -for 1h -scope state,logs")
            show("debug on", out)
            assert "Debug session: on until" in out and "logs, state" in out, out
            listing = alice("admin debug list")
            show("debug list", listing)
            assert listing.startswith("box ") and "logs,state" in listing, listing
            state = alice("admin debug state box")
            show("debug state", state)
            assert '"config_version"' in state and '"device_name": "box"' in state, state
            logs = alice("admin debug logs -level debug box")
            show("debug logs", logs)
            assert "debug session" in logs, logs
            out = alice_fails("admin debug metrics box")
            assert "scope metrics" in out, out
            status = box.succeed("magrathea debug status")
            show("debug status on the box", status)
            assert "state" in status and "alice" in status and "answered" in status, status

        with subtest("each query is in the audit log"):
            # The audit events come to the cluster asynchronously (ReplicateLogs): wait for all three queries (a race of
            # the check of 2026-11-30 saw only two).
            laptop.wait_until_succeeds(as_alice("magrathea admin audit list -since 2h") +
                                       " | grep -c 'debug.query' | grep -qvE '^[0-2]$'", timeout=90)
            audit = alice("admin audit list -since 2h")
            show("audit", audit)
            assert audit.count("debug.query") >= 3, audit
            assert "device.debug_session" in audit, audit

        with subtest("debug off: refused again"):
            box.succeed("magrathea debug off")
            out = alice_fails("admin debug state box")
            assert "no open debug session" in out, out
    except Exception:
        diagnose()
        raise
  '';
}
