# Release 0.33 (plan 41 §2.2, ADR-0066, ADR-0070 P-01, P-07, P-12): "Forget network".
#  - db joins declaratively (services.magrathea.agent.joinFile). Without a node (the server drops its packets), root
#    runs magrathea forget: the state stays, the answer has the reason and the signed text; with -local the state is
#    deleted on db only, the marker "forgotten" stays, and the join file is named. After a reboot the declarative join
#    does not run again. An admin sends the text (magrathea admin device left): db is revoked.
#  - alice forgets her laptop with the node: the device revokes itself, the agent deletes its state and starts again
#    in the mode "not joined"; the server node logs the self-revocation.
{ magratheaModule, magrathea }:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
in
{
  name = "forget";

  nodes = {
    server = {
      imports = [ common ];
      services.magrathea.server.enable = true;
    };
    laptop =
      { pkgs, ... }:
      {
        imports = [ common ];
        environment.systemPackages = [ pkgs.oath-toolkit ];
        services.magrathea.agent.enable = true;
        services.magrathea.agent.users = [ "alice" ];
        users.users.alice.isNormalUser = true;
      };
    db = {
      imports = [ common ];
      services.magrathea.agent = {
        enable = true;
        joinFile = "/var/keys/magrathea-join";
        joinName = "db";
        # The test does not know the fingerprint before the server init: a drop-in sets it.
        networkFingerprint = "00";
      };
    };
  };

  testScript = ''
    import re
    import shlex

    start_all()
    for m in (server, laptop, db):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    def addr(m, dev):
        found = re.search(r"inet (\S+)/", m.succeed(f"ip -4 -o addr show dev {dev}"))
        assert found is not None, dev
        return found.group(1)

    def diagnose():
        for m in (laptop, db):
            _, out = m.execute("journalctl -u magrathea-agent -u magrathea-agent-join -u magrathea-nebula --no-pager | tail -n 60")
            show(f"{m.name} journal", out)
        _, out = server.execute("journalctl -u magrathea-server --no-pager | tail -n 40")
        show("server journal", out)

    server_ip = addr(server, "eth1")
    db_ip = addr(db, "eth1")
    try:
        with subtest("the network, the laptop of the owner, the login"):
            out = server.succeed("magrathea-server-init -network home -owner alice -node-name n1 "
                                 f"-endpoint {server_ip} -cidr4 10.87.0.0/16 -no-offline-root")
            found = re.search(r"Network fingerprint: ([0-9a-f]{64})", out)
            assert found is not None, out
            fingerprint = found.group(1)
            server.wait_for_open_port(4242)
            data = server.succeed("base64 -w0 /var/lib/magrathea-server/owner.mgjoin").strip()
            laptop.succeed(f"echo {data} | base64 -d > /tmp/owner.mgjoin")
            laptop.succeed("magrathea-join -yes -name laptop /tmp/owner.mgjoin")
            laptop.wait_until_succeeds("curl -skf -o /dev/null https://10.87.0.1:4242/healthz", timeout=120)
            secret = "/home/alice/totp.secret"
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
            used = laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip()
            code = used
            while code == used:
                laptop.sleep(5)
                code = laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip()
            laptop.succeed(f"echo {code} | " + as_alice("magrathea login -password-file /tmp/pass"))

        with subtest("db joins declaratively"):
            laptop.succeed(as_alice("magrathea admin -yes token create -user alice -out /tmp/db.mgjoin"))
            data = laptop.succeed("base64 -w0 /tmp/db.mgjoin").strip()
            db.succeed(f"mkdir -p /var/keys && umask 077 && echo {data} | base64 -d > /var/keys/magrathea-join")
            db.succeed("mkdir -p /run/systemd/system/magrathea-agent-join.service.d && printf '[Service]\\n"
                       f"Environment=MAGRATHEA_JOIN_FINGERPRINT={fingerprint}\\n' "
                       "> /run/systemd/system/magrathea-agent-join.service.d/fingerprint.conf")
            db.succeed("systemctl daemon-reload && systemctl restart magrathea-agent-join")
            db.wait_for_file("/var/lib/magrathea/agent.json")
            db.wait_until_succeeds("systemctl is-active magrathea-nebula", timeout=60)

        with subtest("forget without a node: the state stays; -local deletes it on db only (P-12, P-07)"):
            server.succeed(f"iptables -I INPUT -s {db_ip} -j DROP")
            db.fail("magrathea forget -network other 2>&1")
            out = db.fail("magrathea forget -network home 2>&1")
            show("forget without a node", out)
            assert "The revocation was not sent" in out and "MGL1:" in out and "the state stays" in out, out
            db.succeed("test -e /var/lib/magrathea/agent.json")
            out = db.succeed("magrathea forget -network home -local 2>&1")
            show("forget -local", out)
            found = re.search(r"(MGL1:\S+)", out)
            assert found is not None, out
            statement = found.group(1)
            assert "Deleted" in out and "Revoked" not in out and "/var/keys/magrathea-join" in out, out
            db.wait_until_fails("systemctl is-active magrathea-nebula", timeout=30)
            db.succeed("test -e /var/lib/magrathea/forgotten")
            db.fail("test -e /var/lib/magrathea/agent.json")
            db.fail("test -e /var/lib/magrathea/current")
            db.succeed("ls /var/lib/magrathea/*.cred")  # the wrapping credentials of the host stay (ADR-0062)
            server.succeed(f"iptables -D INPUT -s {db_ip} -j DROP")

        with subtest("after a reboot the declarative join does not run again (P-07)"):
            db.shutdown()
            db.start()
            db.wait_for_unit("multi-user.target")
            db.sleep(5)
            db.fail("test -e /var/lib/magrathea/agent.json")
            out = db.succeed("journalctl -b -u magrathea-agent-join --no-pager")
            show("db join unit after the reboot", out)
            assert "ConditionPathExists=!/var/lib/magrathea/forgotten" in out, out
            db.wait_for_unit("magrathea-agent.service")  # the mode "not joined"

        with subtest("an admin sends the text: db is revoked"):
            out = laptop.succeed(as_alice(f"magrathea admin -yes device left {statement}"))
            show("device left", out)
            assert "Revoked" in out, out
            out = laptop.succeed(as_alice(f"magrathea admin -yes device left {statement}"))
            assert "revoked before" in out, out
            out = laptop.succeed(as_alice("magrathea admin -yes device list -state all"))
            show("devices", out)
            line = [l for l in out.splitlines() if " db " in f" {l} "]
            assert line and "revoked" in line[0], out

        with subtest("alice forgets her laptop with the node"):
            laptop.fail(as_alice("magrathea forget -network other 2>&1"))
            out = laptop.succeed(as_alice("magrathea forget -network home"))
            show("forget", out)
            assert "Revoked" in out and "Deleted" in out and "MGL1:" not in out, out
            laptop.wait_until_fails("systemctl is-active magrathea-nebula", timeout=30)
            laptop.fail("test -e /var/lib/magrathea/agent.json")
            laptop.succeed("test -e /var/lib/magrathea/forgotten")
            server.wait_until_succeeds("journalctl -u magrathea-server | grep -q 'device left the network'", timeout=30)
            # systemd starts the agent again in the mode "not joined": the socket answers.
            laptop.wait_until_succeeds("journalctl -u magrathea-agent | grep -q 'the device did not join'", timeout=60)
            laptop.wait_until_succeeds("test -S /run/magrathea-agent/agent.sock", timeout=60)
            # Nebula waits for a new join: its path unit runs again.
            state = laptop.succeed("systemctl show -p ActiveState --value magrathea-nebula.path").strip()
            assert state == "active", state
    except Exception:
        diagnose()
        raise
  '';
}
