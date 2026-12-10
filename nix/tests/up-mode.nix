# The end-user mode (questions 74–76): `sudo magrathea up` without systemd units on the device. The state is in the
# home directory of the user; Nebula runs as the user with only CAP_NET_ADMIN, the agent as the user with only
# CAP_NET_BIND_SERVICE (the stub resolver, plans/21). Ctrl-C and `magrathea down` stop both; a crash of the agent or of `up` does not stop Nebula.
# `magrathea disconnect` stops Nebula, and `up` does not start it again until `magrathea connect` (release 0.33).
{ magratheaModule, magrathea }:
{
  name = "up-mode";

  nodes = {
    server = {
      imports = [ magratheaModule ];
      services.magrathea.package = magrathea;
      services.magrathea.server.enable = true;
    };
    laptop =
      { pkgs, ... }:
      {
        networking.firewall.trustedInterfaces = [ "mg0" ];
        # The keeper of up (root) sets the link DNS from dns.json (plans/21; F25: read only below the state directory).
        services.resolved.enable = true;
        users.users.alice.isNormalUser = true;
        environment.systemPackages = [
          magrathea
          pkgs.oath-toolkit
          pkgs.curl
        ];
      };
  };

  testScript = ''
    import re
    import shlex

    start_all()
    for m in (server, laptop):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    state = "/home/alice/.local/state/magrathea"
    api = "curl -skf -o /dev/null https://10.87.0.1:4242/healthz"

    def pid(name):
        return laptop.succeed(f"cat {state}/run/{name}.pid").strip()

    def creds(p):
        status = laptop.succeed(f"grep -E '^(Uid|CapEff)' /proc/{p}/status")
        uid = status.split()[1]
        capm = re.search(r"CapEff:\s+(\S+)", status)
        assert capm is not None, status
        return uid, int(capm.group(1), 16)

    def up(args=""):
        # sudo sets SUDO_USER; the test sets it directly. setsid: `up` runs in the background of the test.
        laptop.succeed(f"SUDO_USER=alice setsid magrathea up {args} >> /tmp/up.log 2>&1 &")
        laptop.wait_until_succeeds(f"test -s {state}/run/up.pid && test -s {state}/run/agent.pid", timeout=60)

    def diagnose():
        _, out = laptop.execute(f"cat /tmp/up.log; tail -n 30 {state}/nebula.log")
        show("laptop up.log and nebula.log", out)
        _, out = server.execute("journalctl -u magrathea-server --no-pager | tail -n 30")
        show("server", out)

    found = re.search(r"inet (\S+)/", server.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    server_ip = found.group(1)

    try:
        with subtest("server node and the first join with magrathea up"):
            server.succeed(f"magrathea-server-init -network home -owner alice -endpoint {server_ip} "
                           "-cidr4 10.87.0.0/16 -no-offline-root")
            server.wait_for_open_port(4242)
            text = server.succeed("cat /var/lib/magrathea-server/owner.mgjoin").strip()
            laptop.succeed(f"echo '{text}' > /root/owner.mgjoin && chmod 0600 /root/owner.mgjoin")
            # Without a user (no sudo): a clear message.
            out = laptop.fail("magrathea up /root/owner.mgjoin 2>&1")
            assert "sudo" in out, out
            # root reads the join file; the state belongs to alice.
            up("-yes -name laptop /root/owner.mgjoin")
            laptop.wait_until_succeeds(api, timeout=60)
            show("up.log", laptop.succeed("cat /tmp/up.log"))
            laptop.succeed(f"test -z \"$(find {state} ! -user alice)\"")
            laptop.wait_until_succeeds("resolvectl domain mg0 | grep -q 'home.internal'", timeout=60)
            show("resolvectl mg0", laptop.succeed("resolvectl status mg0"))

        with subtest("privileges: up as root, Nebula with only CAP_NET_ADMIN, the agent with only CAP_NET_BIND_SERVICE"):
            alice = laptop.succeed("id -u alice").strip()
            uid, cap = creds(pid("up"))
            assert uid == "0", uid
            uid, cap = creds(pid("nebula"))
            assert uid == alice and cap == 1 << 12, (uid, cap)
            uid, cap = creds(pid("agent"))
            assert uid == alice and cap == 1 << 10, (uid, cap)  # only CAP_NET_BIND_SERVICE (stub resolver, plans/21)

        with subtest("status, credentials and login as alice (the default directory is the state of up)"):
            out = laptop.succeed(as_alice("magrathea status"))
            show("status", out)
            assert "Nebula:      running" in out and "Mode:        magrathea up" in out, out
            laptop.succeed("echo 'correct horse battery staple' > /tmp/pass && chmod 0644 /tmp/pass")
            secret = "/home/alice/totp.secret"
            laptop.succeed(
                "mkfifo /tmp/code && chmod 0666 /tmp/code && "
                "(" + as_alice("magrathea credential -password-file /tmp/pass -totp-secret-out " + secret + " setup")
                + " 0<>/tmp/code > /tmp/setup.out 2>&1; echo $? > /tmp/setup.rc) & "
                "for i in $(seq 600); do test -s " + secret + " && break; sleep 0.1; done; "
                "oathtool --totp -b $(cat " + secret + ") > /tmp/code; "
                "for i in $(seq 600); do test -s /tmp/setup.rc && break; sleep 0.1; done"
            )
            assert laptop.succeed("cat /tmp/setup.rc").strip() == "0", laptop.succeed("cat /tmp/setup.out")
            laptop.succeed(f"oathtool --totp -b $(cat {secret}) | " + as_alice("magrathea login -password-file /tmp/pass"))
            show("device list", laptop.succeed(as_alice("magrathea admin -yes device list")))
            # The frontends use the agent of up (its socket in the state directory), not the paths of the systemd
            # installation: the local settings and the exit node, and the Nebula of up in the status of the agent.
            show("settings", laptop.succeed(as_alice("magrathea settings")))
            show("exit", laptop.succeed(as_alice("magrathea exit")))

        with subtest("disconnect and connect as alice (release 0.33, ADR-0066): up does not start Nebula again"):
            neb = pid("nebula")
            show("disconnect", laptop.succeed(as_alice("magrathea disconnect")))
            laptop.wait_until_fails(f"kill -0 {neb}", timeout=30)
            laptop.succeed(f"test -s {state}/disconnected")
            # up checks every 5 seconds: Nebula stays off.
            laptop.sleep(12)
            laptop.fail("pgrep -u alice -f 'magrathea nebula'")
            out = laptop.succeed(as_alice("magrathea status"))
            show("status (disconnected)", out)
            assert "disconnected by" in out, out
            show("connect", laptop.succeed(as_alice("magrathea connect")))
            laptop.wait_until_succeeds("pgrep -u alice -f 'magrathea nebula'", timeout=60)
            laptop.wait_until_succeeds(api, timeout=60)
            laptop.fail(f"test -e {state}/disconnected")
            assert pid("nebula") != neb, "the old Nebula runs"

        with subtest("a crash of the agent: Nebula continues, up starts the agent again"):
            neb, agent = pid("nebula"), pid("agent")
            laptop.succeed(f"kill -9 {agent}")
            laptop.wait_until_succeeds(f"test \"$(cat {state}/run/agent.pid)\" != {agent} && kill -0 $(cat {state}/run/agent.pid)", timeout=60)
            assert pid("nebula") == neb, "Nebula restarted"
            laptop.succeed(api)

        with subtest("a crash of up: the agent stops, Nebula continues; the next up re-adopts it"):
            neb, agent = pid("nebula"), pid("agent")
            laptop.succeed(f"kill -9 {pid('up')}")
            laptop.wait_until_fails(f"kill -0 {agent}", timeout=30)
            laptop.succeed(f"kill -0 {neb}")
            laptop.succeed("ip link show mg0")
            up()
            laptop.wait_until_succeeds("grep -q 'nebula re-adopted' /tmp/up.log", timeout=30)
            assert pid("nebula") == neb, "Nebula was not re-adopted"
            laptop.wait_until_succeeds(api, timeout=60)

        with subtest("magrathea down as alice stops both"):
            neb = pid("nebula")
            show("down", laptop.succeed(as_alice("magrathea down")))
            laptop.fail(f"kill -0 {neb}")
            laptop.fail("ip link show mg0")
            laptop.fail(f"test -e {state}/run/up.pid")

        with subtest("Ctrl-C stops both"):
            up()
            laptop.wait_until_succeeds(api, timeout=60)
            neb = pid("nebula")
            upid = pid("up")
            laptop.succeed(f"kill -INT {upid}")
            laptop.wait_until_fails(f"kill -0 {upid}", timeout=30)
            laptop.fail(f"kill -0 {neb}")
            laptop.fail("ip link show mg0")
            out = laptop.fail("SUDO_USER=alice magrathea up /root/owner.mgjoin 2>&1")
            assert "already enrolled" in out, out

        with subtest("F25: root follows no symbolic link of alice and signals only up or a process of alice"):
            laptop.succeed("echo 'root:secret' > /etc/f25-target && chmod 0600 /etc/f25-target")
            for f in ("run/nebula.pid", "run/agent.pid", "nebula.log"):
                laptop.succeed(as_alice(f"rm -f {state}/{f} && ln -s /etc/f25-target {state}/{f}"))
            # A pid file of alice with a process of root (pid 1): down as root does not signal it.
            laptop.succeed(as_alice(f"echo 1 > {state}/run/up.pid"))
            out = laptop.fail("SUDO_USER=alice magrathea down 2>&1")
            show("down with a forged up.pid", out)
            assert "not magrathea up" in out, out
            laptop.succeed(as_alice(f"rm {state}/run/up.pid"))
            # A join file that is a link to a secret of root: up does not give the content to alice.
            laptop.succeed(as_alice("ln -sf /etc/f25-target /home/alice/evil.mgjoin"))
            out = laptop.fail("cd /home/alice && SUDO_USER=alice magrathea up evil.mgjoin 2>&1")
            assert "secret" not in out, out
            up()
            laptop.wait_until_succeeds(api, timeout=60)
            target = laptop.succeed("stat -c '%U %a' /etc/f25-target; cat /etc/f25-target")
            assert target.split() == ["root", "600", "root:secret"], target
            laptop.succeed(f"test -f {state}/nebula.log -a ! -L {state}/nebula.log")
            laptop.succeed(f"test -z \"$(find {state} ! -user alice)\"")
            neb = pid("nebula")
            show("down as root", laptop.succeed("SUDO_USER=alice magrathea down"))
            laptop.fail(f"kill -0 {neb}")
            laptop.fail(f"test -e {state}/run/up.pid")

        with subtest("down -purge as root: up stops, the state goes; a link of alice is removed, not followed"):
            up()
            laptop.wait_until_succeeds(api, timeout=60)
            laptop.succeed("mkdir -p /etc/f25-dir && echo keep > /etc/f25-dir/keep")
            laptop.succeed(as_alice(f"ln -s /etc/f25-dir {state}/evil"))
            out = laptop.succeed("SUDO_USER=alice magrathea down -purge -yes")
            show("down -purge", out)
            assert "magrathea admin -yes device revoke" in out, out
            laptop.fail(f"test -e {state}")
            laptop.succeed("test \"$(cat /etc/f25-dir/keep)\" = keep")
            laptop.fail("pgrep -u alice -f 'magrathea (agent|nebula)'")
    except Exception:
        diagnose()
        raise
  '';
}
