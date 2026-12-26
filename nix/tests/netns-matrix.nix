# Phase 1 step 9f: the integration harness (ADR-0032, plans/14). One VM; a server node and four agents, each in
# its own network namespace on one bridge, with real Nebula. The test compares the reachability matrix with the
# matrix that the policy gives (written by hand: an oracle that does not use the compiler), then changes the
# policy and revokes a device.
{ magrathea }:
{
  name = "netns-matrix";

  nodes.machine =
    { pkgs, ... }:
    {
      virtualisation.memorySize = 2048;
      environment.systemPackages = [
        magrathea
        pkgs.iproute2
        pkgs.netcat
        pkgs.oath-toolkit
      ];
    };

  testScript = ''
    import itertools

    machine.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    hosts = {"srv": "10.0.0.1", "laptop": "10.0.0.11", "web1": "10.0.0.12", "web2": "10.0.0.13", "db1": "10.0.0.14"}
    devices = ["laptop", "web1", "web2", "db1"]

    def ns(name, cmd):
        return f"ip netns exec {name} " + cmd

    def run_unit(unit, name, cmd):
        machine.succeed(f"systemd-run --unit {unit} -E PATH=/run/current-system/sw/bin " + ns(name, cmd))

    def admin(cmd):
        return machine.succeed("MAGRATHEA_SESSION_FILE=/root/session.pb " +
                               ns("laptop", "magrathea " + cmd.replace("admin ", "admin -dir /var/lib/mg-laptop ", 1)))

    with subtest("namespaces on one bridge"):
        machine.succeed("ip link add br0 type bridge && ip link set br0 up")
        for name, ip in hosts.items():
            machine.succeed(f"ip netns add {name}")
            machine.succeed(f"ip link add v-{name} type veth peer name eth0 netns {name}")
            machine.succeed(f"ip link set v-{name} master br0 up")
            machine.succeed(ns(name, f"ip addr add {ip}/24 dev eth0"))
            machine.succeed(ns(name, "ip link set eth0 up"))
            machine.succeed(ns(name, "ip link set lo up"))
        machine.succeed(ns("db1", "ping -c 1 -W 2 10.0.0.1"))

    with subtest("server node"):
        out = machine.succeed(ns("srv", "magrathea server init -dir /var/lib/srv -network home -owner alice "
                                 "-node-name n1 -endpoint 10.0.0.1 -cidr4 10.87.0.0/16 -no-offline-root "
                                 "-nebula-socket /run/srv/neb.sock"))
        show("server init", out)
        machine.succeed("mkdir -p /run/srv")
        run_unit("mg-srv", "srv", "magrathea server run -dir /var/lib/srv -metrics-listen 127.0.0.1:9464 -allow-plain-keys")
        run_unit("neb-srv", "srv", "magrathea nebula -config /var/lib/srv/nebula/current/nebula.yml")
        machine.wait_until_succeeds(ns("srv", "curl -skf https://10.0.0.1:4242/readyz"), timeout=60)

    def join(name, file):
        d = f"/var/lib/mg-{name}"
        out = machine.succeed(ns(name, f"magrathea join -dir {d} -nebula-socket /run/mg-{name}/neb.sock -yes -name {name} {file}"))
        show(f"join {name}", out)
        machine.succeed(f"mkdir -p /run/mg-{name}")
        run_unit(f"neb-{name}", name, f"magrathea nebula -config {d}/current/nebula.yml")
        run_unit(f"mg-{name}", name, f"magrathea agent -dir {d} -nebula-socket /run/mg-{name}/neb.sock -socket ''' -metrics-listen '''")

    with subtest("owner joins and logs in"):
        join("laptop", "/var/lib/srv/owner.mgjoin")
        machine.wait_until_succeeds(ns("laptop", "curl -skf https://10.87.0.1:4242/healthz"), timeout=60)
        machine.succeed("echo 'correct horse battery staple' > /root/pass")
        secret = "/root/totp.secret"
        machine.succeed(
            "mkfifo /tmp/code && "
            "(MAGRATHEA_SESSION_FILE=/root/session.pb " + ns("laptop", "magrathea credential -dir /var/lib/mg-laptop "
            "-password-file /root/pass -totp-secret-out " + secret + " setup")
            + " 0<>/tmp/code > /tmp/setup.out 2>&1; echo $? > /tmp/setup.rc) & "
            "for i in $(seq 600); do test -s " + secret + " && break; sleep 0.1; done; "
            "oathtool --totp -b $(cat " + secret + ") > /tmp/code; "
            "for i in $(seq 600); do test -s /tmp/setup.rc && break; sleep 0.1; done"
        )
        assert machine.succeed("cat /tmp/setup.rc").strip() == "0", machine.succeed("cat /tmp/setup.out")
        machine.succeed(f"oathtool --totp -b $(cat {secret}) | MAGRATHEA_SESSION_FILE=/root/session.pb " +
                        ns("laptop", "magrathea login -dir /var/lib/mg-laptop -password-file /root/pass"))
        used_codes = [machine.succeed(f"oathtool --totp -b $(cat {secret})").strip()]

    # A medium or higher change needs a step-up within 10 minutes (plans/19); each TOTP code works once.
    def step_up():
        code = machine.succeed(f"oathtool --totp -b $(cat {secret})").strip()
        while code in used_codes:
            machine.sleep(5)
            code = machine.succeed(f"oathtool --totp -b $(cat {secret})").strip()
        used_codes.append(code)
        machine.succeed(f"echo {code} | MAGRATHEA_SESSION_FILE=/root/session.pb " +
                        ns("laptop", "magrathea login -step-up -dir /var/lib/mg-laptop -password-file /root/pass"))

    with subtest("groups, profiles and service devices"):
        admin("admin -yes group create web")
        admin("admin -yes group create db")
        admin("admin -yes profile put -name web -groups web")
        admin("admin -yes profile put -name db -groups db")
        for name, profile in [("web1", "web"), ("web2", "web"), ("db1", "db")]:
            admin(f"admin -yes token create -profile {profile} -mode auto -out /root/{name}.mgjoin")
            join(name, f"/root/{name}.mgjoin")
        listing = admin("admin -yes device list")
        show("devices", listing)
        overlay = {}
        for line in listing.splitlines():
            f = line.split()
            if f and f[0] in devices:
                overlay[f[0]] = f[2]
        assert sorted(overlay) == sorted(devices), overlay
        show("overlay addresses", overlay)

    with subtest("listeners in each namespace"):
        for name in devices:
            for port in (22, 80, 5432):
                run_unit(f"nc-{name}-{port}", name, f"nc -lk {port}")

    services = ["icmp", "tcp/22", "tcp/80", "tcp/5432"]

    def probe(src, dst, svc):
        ip = overlay[dst]
        if svc == "icmp":
            cmd = f"ping -c 1 -W 1 {ip}"
        else:
            cmd = f"nc -z -w 1 {ip} {svc.split('/')[1]}"
        status, _ = machine.execute(ns(src, cmd))
        return status == 0

    def measure(expected):
        # Tunnels first: the first packet of a new tunnel can get lost in the handshake.
        for src, dst in itertools.permutations(devices, 2):
            machine.execute(ns(src, f"ping -c 1 -W 1 {overlay[dst]}"))
        rows, wrong = [], []
        for src, dst in itertools.permutations(devices, 2):
            for svc in services:
                want = (src, dst, svc) in expected
                got = probe(src, dst, svc)
                if want and not got:
                    got = probe(src, dst, svc)
                rows.append(f"{src:7} -> {dst:7} {svc:9} want {'yes' if want else 'no ':3} got {'yes' if got else 'no'}")
                if got != want:
                    wrong.append(rows[-1])
        return rows, wrong

    def matrix(expected, title):
        # The new configuration reaches the agents within some seconds: measure again until it matches.
        for attempt in range(4):
            machine.sleep(10)
            rows, wrong = measure(expected)
            show(f"{title}, attempt {attempt + 1}", "\n".join(rows))
            if not wrong:
                return
        raise AssertionError("reachability differs from the policy:\n" + "\n".join(wrong))

    def expect(rules):
        out = set()
        for srcs, dsts, svcs in rules:
            for s in srcs:
                for d in dsts:
                    if s != d:
                        for v in svcs:
                            out.add((s, d, v))
        return out

    web, db, everyone = ["web1", "web2"], ["db1"], devices

    def set_policy(text):
        machine.succeed(f"cat > /root/policy.mgpolicy << 'EOF'\n{text}EOF")
        admin("admin -yes policy set /root/policy.mgpolicy")

    with subtest("matrix 1: the policy"):
        set_policy("allow from user:alice to any icmp, tcp/22\n"
                   "allow from group:web to group:db tcp/5432\n"
                   "allow from any to group:web tcp/80\n")
        matrix(expect([(["laptop"], everyone, ["icmp", "tcp/22"]),
                       (web, db, ["tcp/5432"]),
                       (everyone, web, ["tcp/80"])]), "matrix 1")

    with subtest("matrix 2: a changed policy"):
        step_up()
        set_policy("allow from user:alice to any icmp, tcp/22\n"
                   "allow from group:db to group:web icmp\n")
        matrix(expect([(["laptop"], everyone, ["icmp", "tcp/22"]),
                       (db, web, ["icmp"])]), "matrix 2")

    with subtest("matrix 3: web2 revoked"):
        step_up()
        admin("admin -yes device revoke web2")
        devices.remove("web2")
        everyone = devices
        matrix(expect([(["laptop"], everyone, ["icmp", "tcp/22"]),
                       (db, ["web1"], ["icmp"])]), "matrix 3")
        # web2 reaches nobody, and nobody reaches web2.
        for other in devices:
            assert not probe("web2", other, "icmp") and not probe(other, "web2", "icmp"), other
        show("server metrics", machine.succeed(ns("srv", "curl -sf http://127.0.0.1:9464/metrics | grep '^magrathea_'")))
  '';
}
