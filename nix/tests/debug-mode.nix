# Release 0.17 (plans/29, questions 135, 143, 144, 146): the debug mode. The user of a device turns on a debug
# session; a user with the role debugger reads the state and the logs of the device. A query without the role, without
# a session, or for a scope that the session does not give, is refused; each query is in the audit log.
# Release 0.40 (plan 47 §6.1, ADR-0077): the debug grant. The owner publishes it; the box accepts it; then the owner
# starts a session on the box without its user, in the limits; the user ends it, and the pause refuses a new one; the
# withdrawal.
# Plan 75 (ADR-0103): the local diagnostic capture on the box across an outage of the network and a restart of the
# agent: the events, the log at the level debug of the agent and of Nebula, a DNS query with its name, the restart
# record, the export and the files only for the agent.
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
    box =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.agent.enable = true;
        environment.systemPackages = [ pkgs.dig ];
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
            alice("admin -yes token create -user alice -out /tmp/box.mgjoin")
            copy(laptop, "/tmp/box.mgjoin", box, "/tmp/box.mgjoin")
            box.succeed("magrathea-join -yes -name box /tmp/box.mgjoin")
            box.wait_for_file("/run/magrathea-agent/agent.sock")
            box.wait_for_file("/var/lib/magrathea/current/operational.crt")

        with subtest("without the role debugger, and without a session: refused"):
            assert "role" in alice_fails("admin -yes debug state box")
            assert "No device has an open debug session" in alice("admin -yes debug list")
            login(step_up=True)
            out = alice("admin -yes user roles alice owner debugger")
            show("roles", out)
            out = alice_fails("admin -yes debug state box")
            assert "no open debug session" in out, out
            assert "Debug session: off" in box.succeed("magrathea debug status")

        with subtest("the user of the box turns on a session: state, network and logs, not metrics"):
            out = box.succeed("magrathea debug on -for 1h -scope state,network,logs")
            show("debug on", out)
            assert "Debug session: on until" in out and "logs, network, state" in out, out
            listing = alice("admin -yes debug list")
            show("debug list", listing)
            assert listing.splitlines()[1].startswith("box ") and "logs,network,state" in listing, listing  # line 0: the header
            state = alice("admin -yes debug state box")
            show("debug state", state)
            assert '"config_version"' in state and '"device_name": "box"' in state, state
            logs = alice("admin -yes debug logs -level debug box")
            show("debug logs", logs)
            assert "debug session" in logs, logs
            # Question 535: the lines of magrathea nebula after the lines of the agent (its file in /run/magrathea).
            show("nebula-log.txt", box.succeed("ls -l /run/magrathea/ && tail -n 5 /run/magrathea/nebula-log.txt"))
            assert "# The log of magrathea nebula" in logs, logs
            # Question 535: the host configuration in the scope network: the routes and the DNS of Magrathea, the
            # connected networks and the DNS servers of the underlay.
            network = alice("admin -yes debug network box")
            show("debug network", network)
            assert '"host"' in network and '"underlay"' in network and '"kind": "overlay"' in network, network
            # Plan 65 step b: the new tunnels of the box (the recorder of magrathea nebula, /run/magrathea).
            assert '"connects"' in network and '"duration_ms"' in network, network
            out = alice_fails("admin -yes debug metrics box")
            assert "scope metrics" in out, out
            status = box.succeed("magrathea debug status")
            show("debug status on the box", status)
            assert "state" in status and "alice" in status and "answered" in status, status

        with subtest("each query is in the audit log"):
            # The audit events come to the cluster asynchronously (ReplicateLogs): wait for all three queries (a race of
            # the check of 2026-11-30 saw only two).
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes audit list -since 2h") +
                                       " | grep -c 'debug.query' | grep -qvE '^[0-2]$'", timeout=90)
            audit = alice("admin -yes audit list -since 2h")
            show("audit", audit)
            assert audit.count("debug.query") >= 3, audit
            assert "device.debug_session" in audit, audit

        with subtest("debug off: refused again"):
            box.succeed("magrathea debug off")
            out = alice_fails("admin -yes debug state box")
            assert "no open debug session" in out, out

        with subtest("the local diagnostic capture: an outage of the network and a restart of the agent"):
            out = box.succeed("magrathea debug capture start -for 10m 2>&1")
            show("capture start", out)
            assert "Capture: runs until" in out, out
            status = box.succeed("magrathea status 2>&1")
            assert "local diagnostic capture runs on this device" in status, status
            # A query of a name of the zone to the stub resolver on the overlay address of the box.
            found = re.search(r"inet (\S+)/", box.succeed("ip -4 -o addr show dev mg0"))
            assert found is not None
            show("dig", box.succeed(f"dig +short @{found.group(1)} n1.home.internal A"))
            # The outage: the underlay interface goes down for a few seconds.
            box.succeed("ip link set eth1 down && sleep 4 && ip link set eth1 up")
            box.sleep(3)
            box.succeed("systemctl restart magrathea-agent")
            box.wait_for_file("/run/magrathea-agent/agent.sock")
            box.wait_until_succeeds("magrathea debug capture status | grep 'Capture: runs until'", timeout=60)
            box.sleep(3)
            out = box.succeed("magrathea debug capture stop 2>&1")
            show("capture stop", out)
            assert "Export it with" in out, out
            assert box.succeed("stat -c %a /var/lib/magrathea/capture").strip() == "700"
            box.succeed("magrathea debug capture export /tmp/capture.gz 2>&1")
            assert box.succeed("stat -c %a /tmp/capture.gz").strip() == "600"
            text = box.succeed("magrathea debug capture show /tmp/capture.gz")
            show("capture show (the first and last lines)", "\n".join(text.splitlines()[:40] + ["…"] + text.splitlines()[-40:]))
            events = box.succeed("magrathea debug capture show -kind event /tmp/capture.gz")
            show("capture events", events)
            assert "eth1" in events, events
            assert re.search(r" restart ", text), "no restart record"
            assert re.search(r" log nebula DEBUG ", text), "no line of Nebula at the level debug"
            # After the restart, the agent goes on after the lines of Nebula that the capture has (a line has its time).
            nebula = [l.split(" ", 1)[1] for l in text.splitlines() if " log nebula " in l]
            assert len(nebula) == len(set(nebula)), "a line of Nebula is in the capture twice"
            dns = box.succeed("magrathea debug capture show -kind dns /tmp/capture.gz")
            show("capture dns", dns)
            assert "n1.home.internal A zone" in dns, dns
            assert re.search(r" end ", text.splitlines()[-1]), text.splitlines()[-1]
            box.succeed("magrathea debug capture delete")
            assert "Capture: none" in box.succeed("magrathea debug capture status")
            # After the capture, the level of the client setting comes back.
            box.wait_until_succeeds("! grep -q 'level: debug' /var/lib/magrathea/current/nebula.yml", timeout=60)

        with subtest("the debug grant: an admin starts a session in its limits"):
            login(step_up=True)
            out = alice("admin -yes document put -type debug-grant -title 'Help desk' -max-session 1h "
                        "-scope state,network -pause 2h")
            show("the debug grant", out)
            out = alice_fails("admin -yes debug session -for 30m -scope state box on")
            assert "did not accept the debug grant" in out, out
            text = box.succeed("magrathea debug grant show -no-pager")
            show("the grant on the box", text)
            assert "at most 1 hour" in text and "did not accept" in text, text
            # Plan 65 step b: the text of the generator version 3 names the new tunnels.
            assert "the new tunnels of this device" in text, text
            out = box.succeed("echo yes | magrathea debug grant accept")
            show("accept", out)
            assert "Debug grant: \"Help desk\" version 1 accepted" in out, out
            out = alice_fails("admin -yes debug session -for 2h -scope state box on")
            assert "at most 1 hour" in out, out
            alice("admin -yes debug session -for 30m -scope state,network box on")
            state = alice("admin -yes debug state box")
            assert '"device_name": "box"' in state, state
            network = alice("admin -yes debug network box")
            assert '"connects"' in network, network
            out = alice_fails("admin -yes debug logs box")
            assert "scope logs" in out, out
            status = box.succeed("magrathea debug status")
            show("debug status with the session of the admin", status)
            assert "started by the admin alice" in status, status
            status = box.succeed("magrathea status 2>&1")
            show("status on the box", status)
            assert "Debug:       an admin started a debug session" in status, status

        with subtest("the user ends the session of the admin: the pause, then the withdrawal"):
            box.succeed("magrathea debug off")
            out = alice_fails("admin -yes debug state box")
            assert "no open debug session" in out, out
            out = alice_fails("admin -yes debug session -for 30m -scope state box on")
            assert "ended a debug session" in out, out
            assert "Pause: no session of an admin until" in box.succeed("magrathea debug status")
            out = box.succeed("echo yes | magrathea debug grant withdraw")
            show("withdraw", out)
            assert "Debug grant:" not in out, out
            listing = alice("admin -yes consent list")
            show("the documents", listing)
            assert "Help desk" in listing, listing

        # Plan 65 §5, §6: a required grant without the end of a session and without the end by the user; the voters
        # sign the session; debug off is refused; the withdrawal ends the session and restricts the box at once.
        with subtest("a required debug grant without the end by the user"):
            found_doc = re.search(r"(doc_\w+).*Help desk", listing)
            assert found_doc is not None, listing
            doc = found_doc.group(1)
            alice("admin -yes feature enable device/debug-grant")
            out = alice("admin -yes document put -id " + doc + " -no-session-end -no-user-end -scope state,network "
                        "-end 30d")
            show("the next version without an end", out)
            alice("admin -yes document require -grace 1d " + doc + " on")
            show("the grant after the requirement", alice("admin -yes consent show " + doc))
            # A withdrawal before the requirement keeps the grace period.
            # grep reads all the output: with pipefail, grep -q can stop the CLI with SIGPIPE on a long status.
            box.wait_until_succeeds("magrathea status 2>&1 | grep 'to accept before'", timeout=60)
            out = box.succeed("echo yes | magrathea debug grant accept")
            show("accept the required grant", out)
            assert "sessions of an admin without an end" in out, out
            alice("admin -yes debug session -no-end -scope state,network box on")
            # The first query wakes the long-poll of the box; the server gives the statement of the new session (not
            # the one of the session before). An old pause (the user ended a session above) does not block a grant
            # without the end by the user.
            state = alice("admin -yes debug state box")
            assert '"device_name": "box"' in state, state
            out = box.succeed("magrathea debug status")
            show("debug status with a session without an end", out)
            # A session without an end ends with the grant (-end 30d).
            assert "Debug session: on until" in out and "only the withdrawal" in out and "Pause:" not in out, out
            show("the sessions of the admins", alice("admin -yes debug list"))
            out = box.fail("magrathea debug off 2>&1")
            show("debug off under the grant without the end by the user", out)
            assert "magrathea debug grant withdraw" in out, out
            status = box.succeed("magrathea status 2>&1")
            show("status with a session without an end", status)
            assert "only the withdrawal" in status, status
            box.succeed("echo yes | magrathea debug grant withdraw")
            out = alice_fails("admin -yes debug state box")
            assert "no open debug session" in out or "refused" in out, out
            show("the grant on the server after the withdrawal", alice("admin -yes consent show " + doc))
            box.wait_until_succeeds("magrathea status 2>&1 | grep 'this device is restricted'", timeout=120)
            show("status after the withdrawal", box.succeed("magrathea status 2>&1"))
    except Exception:
        diagnose()
        raise
  '';
}
