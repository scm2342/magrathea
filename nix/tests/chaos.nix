# Release 0.20 (plan 30, M-04, question 207): a chaos test, NOT part of check (it runs long; the release procedure
# runs it every few releases: vm-test chaos). The setup of the VM test cluster (three server nodes, the owner's
# laptop, web), then: a node dies during an enrollment; a partition during a policy change; packet loss during a
# Raft election. After each step the cluster converges (the same revision on all nodes, a complete hash chain) and
# the devices keep their tunnels.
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
      };
    };
in
{
  name = "chaos";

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
    web = {
      imports = [ common ];
      services.magrathea.agent.enable = true;
    };
    kiosk = {
      imports = [ common ];
      services.magrathea.agent.enable = true;
    };
  };

  testScript = ''
    import base64
    import re
    import shlex

    start_all()
    nodes = (n1, n2, n3)
    for m in (*nodes, laptop, web, kiosk):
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

        def revisions():
            return {m.name: m.succeed("curl -sf http://127.0.0.1:9464/metrics | sed -n 's/^magrathea_revision //p'").strip()
                    for m in nodes}

        def converged(what):
            # All nodes have the same newest revision, the hash chain is complete, and the laptop reaches web.
            for _ in range(60):
                revs = revisions()
                if len(set(revs.values())) == 1:
                    break
                n1.sleep(5)
            show(f"{what}: revisions", str(revs))
            assert len(set(revs.values())) == 1, revs
            show(f"{what}: change list", laptop.succeed(as_alice("magrathea change list -n 100")))  # fails on a broken chain
            laptop.wait_until_succeeds(f"ping -c 1 -W 2 {web_ip}", timeout=120)

        def leader():
            out = node_list()
            for line in out.splitlines():
                f = line.split()
                if f and f[0] in ("n1", "n2", "n3") and "leader" in f:
                    return f[0]
            return ""

        listing = laptop.succeed(as_alice("magrathea admin -yes device list"))
        web_ip = next(l for l in listing.splitlines() if l.startswith("web ")).split()[2]
        laptop.succeed(as_alice("echo 'allow from user:alice to device:web icmp' > policy.mgpolicy"))
        login(step_up=True)
        laptop.succeed(as_alice("magrathea admin -yes policy set policy.mgpolicy"))
        converged("start")

        with subtest("chaos 1: the leader dies during an enrollment"):
            login()
            laptop.succeed(as_alice("magrathea admin -yes token create -profile short -mode auto -out /tmp/kiosk.mgjoin"))
            copy(laptop, "/tmp/kiosk.mgjoin", kiosk, "/tmp/kiosk.mgjoin")
            first = leader()
            victim = {"n1": n1, "n2": n2, "n3": n3}[first]
            kiosk.execute("(magrathea-join -yes -name kiosk /tmp/kiosk.mgjoin > /tmp/join.out 2>&1; echo $? > /tmp/join.rc) &")
            victim.succeed("systemctl kill -s KILL magrathea-server")
            # The join ends; when it failed (the node died in the middle), the user tries again: the token is still valid.
            kiosk.wait_until_succeeds("test -s /tmp/join.rc", timeout=180)
            show("kiosk join (first)", kiosk.succeed("cat /tmp/join.out; cat /tmp/join.rc"))
            if kiosk.succeed("cat /tmp/join.rc").strip() != "0" and not kiosk.execute("test -e /var/lib/magrathea/agent.json")[0] == 0:
                kiosk.wait_until_succeeds("magrathea-join -yes -name kiosk /tmp/kiosk.mgjoin", timeout=240)
            kiosk.wait_for_file("/var/lib/magrathea/current/operational.crt", timeout=240)
            start_node(victim)
            converged("chaos 1")

        with subtest("chaos 2: a partition during a policy change"):
            for other in ("n1", "n2"):
                n3.succeed(f"iptables -I INPUT -s {ips[other]} -j DROP && iptables -I OUTPUT -d {ips[other]} -j DROP")
            n3.wait_until_succeeds("curl -sf http://127.0.0.1:9464/metrics | grep -q '^magrathea_raft_quorum 0'", timeout=60)
            login(step_up=True)
            laptop.succeed(as_alice("printf 'allow from user:alice to device:web icmp\\nallow from user:alice to device:kiosk icmp\\n' > policy.mgpolicy"))
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes policy set policy.mgpolicy"), timeout=120)
            n3.succeed("iptables -F INPUT && iptables -F OUTPUT")
            n3.wait_until_succeeds("curl -sf http://127.0.0.1:9464/metrics | grep -q '^magrathea_raft_quorum 1'", timeout=120)
            converged("chaos 2")

        with subtest("chaos 3: packet loss during a Raft election"):
            for m in nodes:
                m.succeed("modprobe sch_netem && tc qdisc add dev eth1 root netem loss 20% delay 50ms")
            first = leader()
            {"n1": n1, "n2": n2, "n3": n3}[first].succeed("systemctl restart magrathea-server")
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes node list") + " | grep -q leader", timeout=240)
            login(step_up=True)
            # Under packet loss an answer can get lost: the result counts (the group exists), not one answer.
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes group create after-chaos || "
                                                "magrathea admin -yes group list | grep -q after-chaos"), timeout=240)
            for m in nodes:
                m.succeed("tc qdisc del dev eth1 root")
            converged("chaos 3")
    except Exception:
        diagnose()
        raise
  '';
}
