# Phase 1 step 7e: the first end-to-end test (plans/05, plans/14): init, join, renew, revoke with the NixOS
# module. Three machines on one network: a server node (also the lighthouse), the owner's laptop, and a server db.
{ magratheaModule, magrathea }:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
in
{
  name = "e2e-basic";

  nodes = {
    server =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.server.enable = true;
        # Release 0.19 (plan 33): the presence report every 20 s, not every 5 minutes.
        systemd.services.magrathea-server.environment.MAGRATHEA_PRESENCE_INTERVAL = "20s";
        environment.systemPackages = [ pkgs.iptables pkgs.nebula ]; # nebula-cert print: the CA of the node
        # The export of the audit events (F22): a syslog receiver on the loopback.
        services.magrathea.server.auditSyslog = "tcp://127.0.0.1:5514";
        systemd.services.syslog-receiver = {
          wantedBy = [ "multi-user.target" ];
          before = [ "magrathea-server.service" ];
          serviceConfig.ExecStart = "${pkgs.socat}/bin/socat -u TCP-LISTEN:5514,bind=127.0.0.1,fork,reuseaddr OPEN:/root/audit-syslog.log,creat,append";
        };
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
    db = {
      imports = [ common ];
      services.magrathea.agent.enable = true;
    };
  };

  testScript = ''
    import base64
    import json
    import re
    import shlex
    import time

    start_all()
    for m in (server, laptop, db):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def diagnose():
        for m in (server, laptop, db):
            for unit in ("magrathea-nebula", "magrathea-agent", "magrathea-server", "magrathea-server-nebula"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 25")
                show(f"{m.name} {unit}", out)
            _, out = m.execute("ls -la /run/magrathea /run/magrathea-server 2>&1")
            show(f"{m.name} sockets", out)

    found = re.search(r"inet (\S+)/", server.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None, "no address on eth1"
    server_ip = found.group(1)
    show("server underlay address", server_ip)

    try:
        with subtest("server init with an offline root"):
            server.succeed("echo 'correct horse battery staple' > /tmp/pass && chmod 0644 /tmp/pass")
            out = server.succeed(
                "magrathea-server-init -network home -owner alice -node-name n1 "
                f"-endpoint {server_ip} -cidr4 10.87.0.0/16 -root-on-node -root-key /tmp/root.key -root-passphrase-file /tmp/pass"
            )
            show("server init", out)
            assert "MGJ1:" in out
            server.wait_for_unit("magrathea-server.service")
            server.wait_for_unit("magrathea-server-nebula.service")
            server.wait_for_open_port(4242)
            show("server files", server.succeed("ls -lR /var/lib/magrathea-server | head -n 60"))
            show("server nebula.yml", server.succeed("cat /var/lib/magrathea-server/nebula/current/nebula.yml"))

        def copy_join(text, machine, path):
            text = text.strip()
            assert "'" not in text
            machine.succeed(f"echo '{text}' > {path}")

        with subtest("owner joins with the invitation"):
            copy_join(server.succeed("cat /var/lib/magrathea-server/owner.mgjoin"), laptop, "/tmp/owner.mgjoin")
            out = laptop.succeed("magrathea-join -yes -name laptop /tmp/owner.mgjoin")
            show("laptop join", out)
            assert "State: active" in out and "Offline root: " in out and "none" not in out
            laptop.wait_for_unit("magrathea-nebula.service")
            laptop.wait_for_unit("magrathea-agent.service")
            show("laptop files", laptop.succeed("ls -lR /var/lib/magrathea | head -n 40"))
            # The API of the node through the overlay (tcp/4242 is open for mg:member).
            laptop.wait_until_succeeds("curl -skf -o /dev/null https://10.87.0.1:4242/healthz", timeout=60)
            laptop.wait_until_succeeds("test -S /run/magrathea/nebula.sock", timeout=30)
            show("laptop hostmap", laptop.succeed("magrathea nebula -config /var/lib/magrathea/current/nebula.yml ctl list-hostmap"))

        with subtest("credentials and login through the agent socket (as the user alice)"):
            def as_alice(cmd):
                return "su - alice -c " + shlex.quote(cmd)
            laptop.wait_for_file("/run/magrathea-agent/agent.sock")
            show("agent socket", laptop.succeed("ls -la /run/magrathea-agent"))
            # alice can not reach the Nebula control socket, and not the device key.
            laptop.fail(as_alice("ls /run/magrathea"))
            laptop.fail(as_alice("cat /var/lib/magrathea/keys/signing.key"))
            laptop.fail(as_alice("magrathea admin -yes device list"))
            laptop.succeed("echo 'correct horse battery staple' > /tmp/pass && chmod 0644 /tmp/pass")
            secret = "/home/alice/totp.secret"
            # The TOTP code depends on the new secret of the same command: a FIFO gives it the code later.
            laptop.succeed(
                "mkfifo /tmp/code && chmod 0666 /tmp/code && "
                "(" + as_alice("magrathea credential -password-file /tmp/pass -totp-secret-out " + secret + " setup")
                + " 0<>/tmp/code > /tmp/setup.out 2>&1; echo $? > /tmp/setup.rc) & "
                "for i in $(seq 600); do test -s " + secret + " && break; sleep 0.1; done; "
                "oathtool --totp -b $(cat " + secret + ") > /tmp/code; "
                "for i in $(seq 600); do test -s /tmp/setup.rc && break; sleep 0.1; done"
            )
            show("credential setup", laptop.succeed("cat /tmp/setup.out"))
            assert laptop.succeed("cat /tmp/setup.rc").strip() == "0"
            laptop.succeed(f"oathtool --totp -b $(cat {secret}) | " + as_alice("magrathea login -password-file /tmp/pass"))
            used_codes = [laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip()]

            # A medium or higher change needs a step-up within 10 minutes (plans/19). Each TOTP code works once:
            # wait for a new 30 s step if necessary.
            def step_up():
                code = laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip()
                while code in used_codes:
                    laptop.sleep(5)
                    code = laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip()
                used_codes.append(code)
                laptop.succeed(f"echo {code} | " + as_alice("magrathea login -step-up -password-file /tmp/pass"))
            who = laptop.succeed(as_alice("magrathea whoami"))
            show("whoami", who)
            assert "operating-system user: alice" in who and "Session: ses_" in who
            # root has no session: the session belongs to alice.
            laptop.fail("magrathea admin -yes -socket /run/magrathea-agent/agent.sock device list")

        with subtest("admin: profile and token; db joins quarantined"):
            show("profile", laptop.succeed(as_alice("magrathea admin -yes profile put -name server -mode holding -outage-budget 6m -key-rotation 5m")))
            out = laptop.succeed(as_alice("magrathea admin -yes token create -profile server -mode holding -uses 0 -out /tmp/db.mgjoin"))
            show("token", out)
            copy_join(laptop.succeed("cat /tmp/db.mgjoin"), db, "/tmp/db.mgjoin")
            out = db.succeed("magrathea-join -yes -name db /tmp/db.mgjoin")
            show("db join", out)
            assert "State: quarantined" in out
            db.wait_for_unit("magrathea-nebula.service")
            # The bootstrap certificate reaches only the API of the node.
            db.wait_until_succeeds("curl -skf -o /dev/null https://10.87.0.1:4242/healthz", timeout=60)
            laptop.fail("ping -c 2 -W 2 10.87.0.17")
            show("device list", laptop.succeed(as_alice("magrathea admin -yes device list")))

        with subtest("approve and policy: the laptop reaches db"):
            laptop.succeed(as_alice("magrathea admin -yes device approve db"))
            laptop.succeed("echo 'allow from user:alice to device:db icmp, tcp/22' > /tmp/policy.mgpolicy")
            laptop.succeed(as_alice("magrathea admin -yes policy set /tmp/policy.mgpolicy"))
            db.wait_until_succeeds("test -s /var/lib/magrathea/current/operational.crt", timeout=90)
            laptop.wait_until_succeeds("ping -c 1 -W 1 10.87.0.17", timeout=90)
            show("db nebula.yml", db.succeed("cat /var/lib/magrathea/current/nebula.yml"))
            show("db certificate", db.succeed("magrathea nebula -config /var/lib/magrathea/current/nebula.yml ctl print-cert || true"))

        with subtest("monitoring: health and metrics of the node and the agents"):
            server.succeed("curl -sf http://127.0.0.1:9464/healthz")
            server.wait_until_succeeds("curl -sf http://127.0.0.1:9464/readyz", timeout=30)
            m = server.succeed("curl -sf http://127.0.0.1:9464/metrics")
            show("server metrics (magrathea_)", "\n".join(l for l in m.splitlines() if l.startswith("magrathea_")))
            for want in ["magrathea_raft_leader 1", "magrathea_fsm_stopped 0", 'magrathea_devices{state="active"} 2',
                         'magrathea_enrollments_total{result="ok"} 2', 'magrathea_logins_total{result="ok"}']:
                assert want in m, want
            # Not on the overlay address (plans/12: local by default).
            laptop.fail("curl -sf --max-time 5 http://10.87.0.1:9464/metrics")
            for machine in [laptop, db]:
                machine.wait_until_succeeds("curl -sf http://127.0.0.1:9465/readyz", timeout=30)
                m = machine.succeed("curl -sf http://127.0.0.1:9465/metrics")
                show(machine.name + " agent metrics (magrathea_)", "\n".join(l for l in m.splitlines() if l.startswith("magrathea_")))
                assert 'magrathea_agent_cert_expiry_seconds{kind="operational"}' in m
                assert "magrathea_agent_host_cert_operational 1" in m

        with subtest("renewal at 1/4 of the lifetime (outage budget 6 min: lifetime 10 min 40 s, renewal after 2 min 8 s to 2 min 40 s)"):
            before = db.succeed("sha256sum /var/lib/magrathea/current/operational.crt").split()[0]
            # Not before 1/4 of the lifetime from the issue time (the certificate is backdated by 1 hour, 08).
            db.sleep(60)
            same = db.succeed("sha256sum /var/lib/magrathea/current/operational.crt").split()[0]
            assert same == before, "the operational certificate was renewed too early"
            db.wait_until_succeeds(
                f"test \"$(sha256sum /var/lib/magrathea/current/operational.crt | cut -d' ' -f1)\" != {before}",
                timeout=300,
            )
            # One reply within 20 s: a new handshake after the reload is permitted; when a lighthouse closed the old
            # tunnel, it knows db again after db's next report (lighthouse.interval 10 s). Longer is an error.
            laptop.succeed("ping -c 1 -w 20 10.87.0.17")
            show("db agent", db.succeed("journalctl -u magrathea-agent --no-pager | tail -n 30"))

        with subtest("key rotation of db (profile: after 5 min)"):
            def blocked():
                return int(laptop.succeed("(grep -o '[0-9a-f]\\{64\\}' /var/lib/magrathea/current/nebula.yml || true) | wc -l").strip())
            before = blocked()
            db.wait_until_succeeds("grep -q '\"key_epoch\": 1' /var/lib/magrathea/agent.json", timeout=420)
            show("db agent after the rotation", db.succeed("journalctl -u magrathea-agent --no-pager | tail -n 10"))
            # The old certificates go on the blocklist: the tunnels with them close. Within 20 s (as above), db is
            # reachable again with the new key.
            laptop.succeed("ping -c 1 -w 20 10.87.0.17")
            # The bootstrap and the operational certificate of the old key go to the blocklist.
            laptop.wait_until_succeeds(
                f"test $(grep -o '[0-9a-f]\\{{64\\}}' /var/lib/magrathea/current/nebula.yml | wc -l) -ge {before + 2}", timeout=90)
            laptop.succeed("ping -c 1 -w 20 10.87.0.17")
            db.succeed("test ! -e /var/lib/magrathea/keys/next")

        with subtest("dead-man rollback: db can not reach the API through the overlay after a change"):
            # The tunnel stays, but the API of the node does not answer db through the overlay.
            server.succeed("iptables -I INPUT -i mg-server -s 10.87.0.17 -p tcp --dport 4242 -j DROP")
            laptop.succeed("echo 'allow from user:alice to device:db icmp, tcp/22, tcp/80' > /tmp/policy.mgpolicy")
            step_up()
            laptop.succeed(as_alice("magrathea admin -yes policy set /tmp/policy.mgpolicy"))
            db.wait_until_succeeds("journalctl -u magrathea-agent | grep -q 'dead-man check failed'", timeout=180)
            show("db agent after the rollback", db.succeed("journalctl -u magrathea-agent --no-pager | tail -n 15"))
            # The restored generation has not the new rule (tcp/80). Not "the same file as before": a key rotation of db
            # (every 5 minutes in this test) can write a generation between the two.
            assert 'port: "80"' not in db.succeed("cat /var/lib/magrathea/current/nebula.yml"), "no rollback to the old generation"
            db.succeed("grep -q failed_config_hash /var/lib/magrathea/agent.json")
            # The report reaches the node through the underlay.
            server.wait_until_succeeds("journalctl -u magrathea-server | grep 'agent status' | grep -q '\"rollback\":true'", timeout=90)
            laptop.succeed("ping -c 1 -w 6 10.87.0.17")
            # After the repair, a newer configuration is applied.
            server.succeed("iptables -D INPUT -i mg-server -s 10.87.0.17 -p tcp --dport 4242 -j DROP")
            laptop.succeed("echo 'allow from user:alice to device:db icmp, tcp/22, tcp/443' > /tmp/policy.mgpolicy")
            step_up()
            laptop.succeed(as_alice("magrathea admin -yes policy set /tmp/policy.mgpolicy"))
            db.wait_until_succeeds("! grep -q failed_config_hash /var/lib/magrathea/agent.json", timeout=150)
            # Another configuration can pass the check first (a renewal): wait for the one with tcp/443 (a race of the
            # check of 2026-12-01).
            db.wait_until_succeeds("grep -q 443 /var/lib/magrathea/current/nebula.yml", timeout=150)

        with subtest("revoke: the tunnel closes"):
            before = blocked()
            step_up()
            laptop.succeed(as_alice("magrathea admin -yes device revoke db"))
            laptop.wait_until_succeeds(
                f"test $(grep -o '[0-9a-f]\\{{64\\}}' /var/lib/magrathea/current/nebula.yml | wc -l) -gt {before}", timeout=90)
            laptop.wait_until_fails("ping -c 1 -W 1 10.87.0.17", timeout=60)
            show("laptop nebula.yml after revoke", laptop.succeed("cat /var/lib/magrathea/current/nebula.yml"))
            show("device list", laptop.succeed(as_alice("magrathea admin -yes device list")))
            show("revisions", laptop.succeed(as_alice("magrathea change list")))
            show("server journal", server.succeed("journalctl -u magrathea-server --no-pager | tail -n 40"))

        with subtest("runbook \"A device revoked by mistake\" (doc/admin/runbooks-devices.md): a token that replaces it"):
            step_up()
            laptop.succeed(as_alice("magrathea admin -yes token create -replace db -mode auto -out /tmp/db2.mgjoin"))
            copy_join(laptop.succeed("cat /tmp/db2.mgjoin"), db, "/tmp/db2.mgjoin")
            # The host joins again: its old state goes (the wrapping keys stay), the agent waits in the mode "not joined".
            db.succeed("systemctl stop magrathea-agent.path magrathea-nebula.path magrathea-agent magrathea-nebula")
            db.succeed("find /var/lib/magrathea -mindepth 1 -maxdepth 1 ! -name '*.cred' ! -name key-protection "
                       "-exec rm -rf {} +")
            db.succeed("systemctl start magrathea-agent")
            out = db.succeed("magrathea-join -yes -name db /tmp/db2.mgjoin 2>&1")
            show("db joins again", out)
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes device list") + " | grep -E '^db +active +10.87.0.17 '",
                                       timeout=120)
            show("device list after the replacement", laptop.succeed(as_alice("magrathea admin -yes device list -state all")))

        with subtest("the signer has the keys (F12, ADR-0049): encrypted, its own user, no network"):
            server.fail("test -e /var/lib/magrathea-server/keys/node.key")
            server.fail("test -e /var/lib/magrathea-server/keys/ca.key")
            server.succeed("test -s /var/lib/magrathea-signer/wrapping-key.cred")
            # S-366: the seal of the credential (the VM has no TPM): host.
            assert server.succeed("cat /var/lib/magrathea-signer/key-protection").strip() == "host"
            server.succeed("head -c 7 /var/lib/magrathea-signer/keys/node.key | grep -q MGKEY1")
            server.fail("grep -q 'PRIVATE KEY' /var/lib/magrathea-signer/keys/node.key")
            server.succeed("test $(stat -c %U /var/lib/magrathea-signer/keys/node.key) = magrathea-signer")
            props = server.succeed("systemctl show -p PrivateNetwork -p User magrathea-signer")
            assert "PrivateNetwork=yes" in props and "User=magrathea-signer" in props, props
            show("signer security", server.succeed("systemd-analyze security magrathea-signer | tail -n 1"))
            # Release 0.18 (ADR-0052, question 179): the signer pinned the network fingerprint of node.json at its first
            # start and keeps the newest verified manifest chain (a new network requires the entitlements).
            pinned = server.succeed("cat /var/lib/magrathea-signer/network-fingerprint").strip()
            node_fp = server.succeed("grep -o '\"network_fingerprint\": *\"[0-9a-f]*' "
                                     "/var/lib/magrathea-server/node.json | grep -o '[0-9a-f]*$'").strip()
            assert pinned and pinned == node_fp, (pinned, node_fp)
            server.succeed("test -s /var/lib/magrathea-signer/manifest-chain.pb")

        with subtest("which devices are connected, the versions and the feature gate (release 0.19, plan 33)"):
            # The laptop has a tunnel to the server node and an open long-poll: "online via" the node.
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes device list") + " | grep -E '^laptop .*online via '",
                                       timeout=120)
            out = laptop.succeed(as_alice("magrathea admin -yes device list"))
            show("device list (presence)", out)
            out = laptop.succeed(as_alice("magrathea admin -yes feature list"))
            show("feature list", out)
            assert "Versions: server nodes: " in out and "enabled  cmd/39/1" in out and "waits" not in out, out

        with subtest("a compromised server process gets no certificate without an entitlement (S-01b, ADR-0052)"):
            # As the user of the server process, straight to the socket of the signer: a certificate for the address
            # of the laptop with the group admins, for another key. The CA is the CA of the node (its host certificate).
            host = server.succeed("nebula-cert print -json -path /var/lib/magrathea-server/nebula/current/host.crt")
            ca_fp = re.search(r'"issuer":\s*"([0-9a-f]{64})"', host)
            assert ca_fp is not None, host
            seq_before = server.succeed("cat /var/lib/magrathea-signer/issued.seq").strip()
            body = json.dumps({
                "caFingerprint": base64.b64encode(ca_fp.group(1).encode()).decode(),
                "name": "laptop.alice.home.internal", "networks": ["10.87.0.16/16"], "groups": ["admins", "mg:member"],
                "publicKey": base64.b64encode(bytes(32)).decode(), "lifetimeMs": "3600000",
                "nowMs": str(int(time.time() * 1000)), "kind": "operational", "subjectId": "dev_forged",
            })
            server.succeed(f"echo {shlex.quote(body)} > /tmp/forged.json && chmod 0644 /tmp/forged.json")
            out = server.succeed(
                "runuser -u magrathea -- curl -s -w '\\n%{http_code}' --unix-socket /run/magrathea-signer/signer.sock "
                "-H 'Content-Type: application/json' --data @/tmp/forged.json "
                "http://signer/magrathea.signer.v1.SignerService/Issue")
            show("forged request", out)
            assert out.rstrip().endswith("403") and "permission_denied" in out, out
            # The refused request took no number; the signer numbers the lines of the certificates (S-01a), and the
            # state has them (the metric of the newest line of the node).
            assert server.succeed("cat /var/lib/magrathea-signer/issued.seq").strip() == seq_before
            server.wait_until_succeeds("curl -sf http://127.0.0.1:9464/metrics | grep -q '^magrathea_issue_log_last_line_seconds{issuer=\"nod_'",
                                       timeout=120)
            show("issue log metrics", server.succeed("curl -sf http://127.0.0.1:9464/metrics | grep magrathea_issue_log"))

        with subtest("the units are sandboxed (F29): read-only system, no home, the helpers with full paths"):
            for m, units in ((server, ["magrathea-server", "magrathea-server-nebula"]), (laptop, ["magrathea-agent", "magrathea-nebula"])):
                for unit in units:
                    props = m.succeed(f"systemctl show -p ProtectSystem -p ProtectHome -p Environment {unit}")
                    assert "ProtectSystem=strict" in props and "ProtectHome=yes" in props, f"{unit}: {props}"
                    assert "MAGRATHEA_NFT=/nix/store/" in props, f"{unit}: {props}"
                    show(f"{m.name} {unit} security", m.succeed(f"systemd-analyze security {unit} | tail -n 1"))

        with subtest("audit log: the events of the node are replicated and listed"):
            for action in ["device.enrolled", "login", "change_set.applied", "device.keys_rotated", "agent.config_rollback"]:
                laptop.wait_until_succeeds(as_alice("magrathea admin -yes audit list -since 2h") + f" | grep ' {action} ' >/dev/null", timeout=90)
            show("audit log", laptop.succeed(as_alice("magrathea admin -yes audit list -since 2h")))

        with subtest("audit log: the node exports its own events to syslog (RFC 5424, with the hash chain)"):
            server.wait_until_succeeds("grep -q 'magrathea - login \\[audit@32473 .* seq=\"[0-9]*\"' /root/audit-syslog.log", timeout=90)
            show("syslog", server.succeed("tail -c 3000 /root/audit-syslog.log"))
            show("export metric", server.succeed("curl -s 127.0.0.1:9464/metrics | grep magrathea_audit_exported_total"))
    except Exception:
        diagnose()
        raise
  '';
}
