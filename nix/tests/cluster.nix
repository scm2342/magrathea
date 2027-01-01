# Release 0.6, step 0.6i1: the multi-node rows of the resilience matrix of plans/08 with real hosts (plans/23).
# Three server nodes (n1 with an offline root; n2 and n3 join with the commands of the README), the owner's laptop
# and web (outage budget 3 min). Scenarios: the join of two nodes, a device that uses the other nodes, a partition
# 2/1 (both sides renew, only the majority accepts changes), the loss of 2 of 3 voters and `server recover`.
{ magratheaModule, magrathea }:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
  server =
    { pkgs, ... }:
    {
      imports = [ common ];
      services.magrathea.server.enable = true;
      environment.systemPackages = [ pkgs.nebula ]; # nebula-cert print: the issuers (ADR-0047)
      # The CA rotation of ADR-0047 at once (a CA of 2 years ends within 3 years) and an overlap of 2 minutes.
      systemd.services.magrathea-server.environment = {
        MAGRATHEA_TEST_CA_ROTATE_BEFORE = "26280h";
        MAGRATHEA_TEST_CA_OVERLAP = "2m";
        MAGRATHEA_TEST_GUARD_EVERY = "30s"; # ADR-0063: the guard against old voters while the node runs
      };
    };
in
{
  name = "cluster";

  nodes = {
    n1 = server;
    n2 = server;
    n3 = server;
    laptop =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.agent.enable = true;
        services.magrathea.agent.users = [ "alice" ];
        users.users.alice.isNormalUser = true;
        environment.systemPackages = [ pkgs.oath-toolkit ];
      };
    web =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.agent.enable = true;
        environment.systemPackages = [ pkgs.nebula ];
      };
  };

  testScript = ''
    import base64
    import re
    import shlex

    start_all()
    nodes = (n1, n2, n3)
    for m in (*nodes, laptop, web):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def diagnose():
        for m in (*nodes, laptop, web):
            for unit in ("magrathea-agent", "magrathea-server", "magrathea-server-nebula"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 30")
                show(f"{m.name} {unit}", out)
            # The API and the change sets of the node, without the lines of Raft.
            _, out = m.execute("journalctl -u magrathea-server --no-pager | grep -v '\"@module\":\"raft\"' | "
                               "grep -i 'change set\\|raft apply\\|forward\\|not apply' | tail -n 30")
            show(f"{m.name} change sets", out)

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    def copy(src, path, dst, dpath, mode="0644"):
        data = base64.b64encode(src.succeed(f"cat {path}").encode()).decode()
        dst.succeed(f"echo {data} | base64 -d > {dpath} && chmod {mode} {dpath}")

    def ip_of(m):
        found = re.search(r"inet (\S+)/", m.succeed("ip -4 -o addr show dev eth1"))
        assert found is not None
        return found.group(1)

    def cert_of(m):
        return m.succeed("sha256sum /var/lib/magrathea/current/operational.crt").split()[0]

    def node_list():
        out = laptop.succeed(as_alice("magrathea admin -yes node list"))
        show("node list", out)
        return out

    def raft_role(out, name):
        for line in out.splitlines():
            f = line.split()
            if f and f[0] == name:
                return f[3]
        return ""

    def stop_node(m):
        m.succeed("systemctl stop magrathea-server.path magrathea-server-nebula.path magrathea-server magrathea-server-nebula")

    def start_node(m):
        m.succeed("systemctl start magrathea-server.path magrathea-server-nebula.path")
        m.wait_for_open_port(4242)

    ips = {m.name: ip_of(m) for m in nodes}
    used_codes = []

    try:
        with subtest("setup: n1 with an offline root, the owner, web"):
            n1.succeed("echo 'root passphrase' > /tmp/pass && chmod 0644 /tmp/pass")
            n1.succeed("magrathea-server-init -network home -owner alice -node-name n1 "
                       f"-endpoint {ips['n1']} -cidr4 10.87.0.0/16 -root-on-node -root-key /tmp/root.key -root-passphrase-file /tmp/pass")
            n1.wait_for_unit("magrathea-server.service")
            n1.wait_for_open_port(4242)
            copy(n1, "/var/lib/magrathea-server/owner.mgjoin", laptop, "/tmp/owner.mgjoin")
            laptop.succeed("magrathea-join -yes -name laptop /tmp/owner.mgjoin")
            laptop.wait_for_file("/run/magrathea-agent/agent.sock")
            # The root key on the laptop of the owner (for `admin node add`), as in the README.
            copy(n1, "/tmp/root.key", laptop, "/tmp/root.key")
            copy(n1, "/tmp/pass", laptop, "/tmp/rootpass")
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
            used_codes.append(laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip())  # the setup used it

            def login(step_up=False):
                code = laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip()
                while code in used_codes:
                    laptop.sleep(5)
                    code = laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip()
                used_codes.append(code)
                flag = "-step-up " if step_up else ""
                laptop.succeed(f"echo {code} | " + as_alice(f"magrathea login {flag}-password-file /tmp/pass"))

            login()
            laptop.succeed(as_alice("magrathea admin -yes profile put -name short -outage-budget 3m"))
            laptop.succeed(as_alice("magrathea admin -yes token create -profile short -mode auto -out /tmp/web.mgjoin"))
            copy(laptop, "/tmp/web.mgjoin", web, "/tmp/join.mgjoin")
            web.succeed("magrathea-join -yes -name web /tmp/join.mgjoin")
            web.wait_for_file("/var/lib/magrathea/current/operational.crt")

        with subtest("n2 and n3 join (prepare, admin node add with the root key, complete)"):
            fp = re.search(r"Network fingerprint ([0-9a-f]{64})", node_list())
            assert fp is not None
            fingerprint = fp.group(1)
            for m in (n2, n3):
                show(f"{m.name} prepare", m.succeed(f"magrathea-server-join prepare -name {m.name} -endpoint {ips[m.name]}"))
                copy(m, "/var/lib/magrathea-server/join-request.mgnode", laptop, f"/tmp/{m.name}.mgnode")
                login(step_up=True)
                show(f"add {m.name}", laptop.succeed(as_alice(
                    f"magrathea admin -yes node add -voter -root-key /tmp/root.key -root-passphrase-file /tmp/rootpass /tmp/{m.name}.mgnode")))
                m.succeed(f"magrathea-server-join complete -fingerprint {fingerprint} https://{ips['n1']}:4242")
                m.wait_for_unit("magrathea-server.service")
                m.wait_for_open_port(4242)
                laptop.wait_until_succeeds(as_alice("magrathea admin -yes node list") + f" | grep -E '^{m.name} +voter +raft voter'", timeout=180)
            out = node_list()
            assert all(raft_role(out, n) == "voter" for n in ("n1", "n2", "n3")), out
            assert out.count("credentials") >= 3, out  # voters are credential nodes

        with subtest("freshness: the voters confirm the newest manifest; web gets the statement (ADR-0043)"):
            # The keepers check each minute; the agent at its start and each 10 minutes: a restart asks at once.
            for attempt in range(20):
                web.succeed("systemctl restart magrathea-agent")
                web.sleep(20)
                out = web.succeed("magrathea status")
                if "confirmed by the voters" in out:
                    break
                show(f"web status (attempt {attempt})", out)
                show("web agent.json", web.succeed("cat /var/lib/magrathea/agent.json"))
                show("web agent log", web.succeed("journalctl -u magrathea-agent --no-pager | tail -n 8"))
                for m in (n1, n2, n3):
                    show(f"{m.name} freshness log", m.succeed("journalctl -u magrathea-server --no-pager | "
                                                             "grep -i fresh | tail -n 5 || true"))
            show("web status", out)
            assert "confirmed by the voters" in out, out

        with subtest("CA rotation with the offline root (ADR-0047): the root signs the new CAs; after the overlap they sign"):
            def bundle_fingerprints():
                out = web.succeed("nebula-cert print -json -path /var/lib/magrathea/current/ca.crt")
                return set(re.findall(r'"fingerprint":\s*"([0-9a-f]{64})"', out))
            before = bundle_fingerprints()
            assert len(before) == 3, before
            for m in nodes:
                login(step_up=True)
                laptop.wait_until_succeeds(as_alice(
                    f"magrathea admin -yes node rotate-ca -root-key /tmp/root.key -root-passphrase-file /tmp/rootpass {m.name}"),
                    timeout=180)
            out = node_list()
            assert out.count("next CA until") == 3, out
            # The CA files are in the signer (encrypted, ADR-0049): the next CA there, no proposed one.
            for m in nodes:
                m.wait_until_succeeds("test -f /var/lib/magrathea-signer/keys/ca-next.key && "
                                      "! test -e /var/lib/magrathea-signer/keys/ca-proposed.crt", timeout=60)
                m.fail("test -e /var/lib/magrathea-server/keys/ca.key")
            # The bundle of web has both CAs of each node; after the overlap, web renews with a new CA.
            web.wait_until_succeeds("test $(grep -c 'BEGIN NEBULA CERTIFICATE' /var/lib/magrathea/current/ca.crt) -eq 6", timeout=240)
            nexts = bundle_fingerprints() - before
            assert len(nexts) == 3, nexts
            def web_issuer():
                out = web.succeed("nebula-cert print -json -path /var/lib/magrathea/current/operational.crt")
                found = re.search(r'"issuer":\s*"([0-9a-f]{64})"', out)
                assert found is not None, out
                return found.group(1)
            for attempt in range(60):
                if web_issuer() in nexts:
                    break
                web.sleep(10)
            assert web_issuer() in nexts, (web_issuer(), nexts)
            show("node list after the rotation", node_list())

        with subtest("node keys (F11c, ADR-0048): the root signs the new keys of n3; the cluster works on"):
            login(step_up=True)
            show("rotate-keys", laptop.succeed(as_alice("magrathea admin -yes node rotate-keys n3")))
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes node list") + " | grep '^n3 .*new keys wait for signatures'",
                                       timeout=120)
            login(step_up=True)
            laptop.succeed(as_alice(
                "magrathea admin -yes node rotate-keys -root-key /tmp/root.key -root-passphrase-file /tmp/rootpass n3"))
            n3.wait_until_succeeds("test -f /var/lib/magrathea-signer/keys/node-old.key", timeout=120)
            n3.wait_until_succeeds("journalctl -u magrathea-server --no-pager | grep -q 'starts again with its new keys'",
                                   timeout=60)
            login()  # the sessions of the old key of n3 end
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes node list") + " | grep -E '^n3 +voter +raft voter'", timeout=180)
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes group create after-key-rotation"), timeout=120)
            show("node list after the key rotation", node_list())

        with subtest("web uses the other nodes when n1 is down"):
            stop_node(n1)
            before = cert_of(web)
            # Outage budget 3 min: the operational certificate is renewed after at most 1/4 of 4/3 × (3 + 2) min.
            web.wait_until_succeeds(f"test $(sha256sum /var/lib/magrathea/current/operational.crt | cut -d' ' -f1) != {before}", timeout=240)
            show("web agent", web.succeed("journalctl -u magrathea-agent --no-pager | tail -n 15"))
            start_node(n1)

        with subtest("partition 2/1: both sides renew, only the majority accepts changes"):
            for other in ("n1", "n2"):
                n3.succeed(f"iptables -I INPUT -s {ips[other]} -j DROP && iptables -I OUTPUT -d {ips[other]} -j DROP")
            n3.wait_until_succeeds("curl -sf http://127.0.0.1:9464/metrics | grep -q '^magrathea_raft_quorum 0'", timeout=60)
            # The majority accepts a change.
            laptop.succeed(as_alice("magrathea admin -yes group create during-partition"))
            # n3 renews from its replica (web reaches it directly; its state is fresh for the outage budget).
            before = cert_of(web)
            web.succeed(f"iptables -I OUTPUT -d {ips['n1']} -j DROP && iptables -I OUTPUT -d {ips['n2']} -j DROP")
            web.wait_until_succeeds(f"test $(sha256sum /var/lib/magrathea/current/operational.crt | cut -d' ' -f1) != {before}", timeout=240)
            show("n3 during the partition", n3.succeed("journalctl -u magrathea-server --no-pager | tail -n 20"))
            web.succeed("iptables -F OUTPUT")
            n3.succeed("iptables -F INPUT && iptables -F OUTPUT")
            n3.wait_until_succeeds("curl -sf http://127.0.0.1:9464/metrics | grep -q '^magrathea_raft_quorum 1'", timeout=120)
            # n3 has the change of the majority: the same revision as n1.
            rev = n1.succeed("curl -sf http://127.0.0.1:9464/metrics | sed -n 's/^magrathea_revision //p'").strip()
            n3.wait_until_succeeds(f"curl -sf http://127.0.0.1:9464/metrics | grep -q '^magrathea_revision {rev}$'", timeout=60)

        with subtest("2 of 3 voters destroyed: recover with the root key, changes work again"):
            stop_node(n2)
            stop_node(n3)
            laptop.fail(as_alice("timeout 60 magrathea admin -yes group create without-quorum"))
            stop_node(n1)
            show("recover", n1.succeed("magrathea server recover -dir /var/lib/magrathea-server -root-on-node -root-key /tmp/root.key "
                                       "-root-passphrase-file /tmp/pass -yes"))
            n1.succeed("chown -R magrathea:magrathea /var/lib/magrathea-server")
            start_node(n1)
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes group create after-recovery"), timeout=120)
            out = node_list()
            assert re.search(r"^n2 +nonvoter", out, re.M) and re.search(r"^n3 +nonvoter", out, re.M), out
            before = cert_of(web)
            web.wait_until_succeeds(f"test $(sha256sum /var/lib/magrathea/current/operational.crt | cut -d' ' -f1) != {before}", timeout=240)

        with subtest("ADR-0063: an old voter that sees the recovered cluster does not start its Raft"):
            # n2 starts with its old data and reaches n1: it sees the manifest of the recovery (exit 78, no restart).
            n2.succeed("systemctl start magrathea-server-nebula.path magrathea-server.path")
            n2.wait_until_succeeds("test -f /var/lib/magrathea-server/stale-voter", timeout=60)
            n2.wait_until_succeeds("systemctl show -p ExecMainStatus magrathea-server | grep -q '=78'", timeout=60)
            show("n2 marker", n2.succeed("cat /var/lib/magrathea-server/stale-voter"))
            n2.sleep(15)
            n2.fail("systemctl is-active magrathea-server")
            n2.succeed("journalctl -u magrathea-server --no-pager | grep -q 'an old voter'")

        with subtest("ADR-0063: two old voters without the recovered cluster; the network opens"):
            # n2 (without its marker) and n3 start with their old data and do not reach n1: two of three old voters
            # make an old cluster (a leader with quorum; its election applies an entry). When the network opens, n1
            # refuses their Raft connections (non-voters, ADR-0042) and sends them its log. Their logs differ from the
            # log of n1 in applied entries (the recovery increased the term of n1): each one stops as an old voter
            # (the marker, exit 78), or the guard stops it first. It does not take the log of n1 on top of its state.
            n2.succeed("rm /var/lib/magrathea-server/stale-voter && systemctl reset-failed magrathea-server")
            for m in (n2, n3):
                m.succeed(f"iptables -I INPUT -s {ips['n1']} -j DROP && iptables -I OUTPUT -d {ips['n1']} -j DROP")
            for m in (n2, n3):
                m.succeed("systemctl start magrathea-server-nebula.path magrathea-server.path")
            for m in (n2, n3):
                m.wait_for_open_port(4242)
            n3.wait_until_succeeds("curl -sf http://127.0.0.1:9464/metrics | grep -q '^magrathea_raft_quorum 1'", timeout=120)
            show("n3 (the old cluster)", n3.succeed("curl -sf http://127.0.0.1:9464/metrics | grep -E '^magrathea_raft_' || true"))
            for m in (n2, n3):
                m.succeed("iptables -F INPUT && iptables -F OUTPUT")
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes group create after-old-voters"), timeout=120)
            for m in (n2, n3):
                m.wait_until_succeeds("test -f /var/lib/magrathea-server/stale-voter", timeout=120)
                m.wait_until_succeeds("systemctl show -p ExecMainStatus magrathea-server | grep -q '=78'", timeout=60)
                show(f"{m.name} marker", m.succeed("cat /var/lib/magrathea-server/stale-voter"))
            for m in (n2, n3):
                m.sleep(15)
                m.fail("systemctl is-active magrathea-server")
                m.succeed("journalctl -u magrathea-server --no-pager | grep -q 'an old voter'")
            out = node_list()
            assert re.search(r"^n1 +voter", out, re.M) and re.search(r"^n2 +nonvoter", out, re.M) and \
                re.search(r"^n3 +nonvoter", out, re.M), out
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes group create after-old-voters-stopped"), timeout=120)

        with subtest("runbook \"An old voter\" (doc/admin/runbooks-server-nodes.md): rejoin, then the start of the units"):
            n2.succeed(f"sudo -u magrathea magrathea server rejoin https://{ips['n1']}:4242")
            n2.succeed("test ! -e /var/lib/magrathea-server/stale-voter")
            n2.succeed("systemctl reset-failed magrathea-server")
            n2.succeed("systemctl restart magrathea-server.path magrathea-server")
            n2.wait_for_open_port(4242)
            rev = n1.succeed("curl -sf http://127.0.0.1:9464/metrics | sed -n 's/^magrathea_revision //p'").strip()
            n2.wait_until_succeeds(f"curl -sf http://127.0.0.1:9464/metrics | grep -q '^magrathea_revision {rev}$'",
                                   timeout=180)
            assert re.search(r"^n2 +nonvoter", node_list(), re.M)

        with subtest("runbook \"A compromised server node\": stop it, then node remove"):
            stop_node(n3)
            login(step_up=True)
            laptop.succeed(as_alice("magrathea admin -yes node remove -root-key /tmp/root.key "
                                    "-root-passphrase-file /tmp/rootpass n3"))
            out = node_list()
            assert not re.search(r"^n3 ", out, re.M), out
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes group create after-node-remove"), timeout=120)
    except Exception:
        diagnose()
        raise
  '';
}
