# Spikes gateway and exit-node (ADR-0016, ADR-0027; plans/spikes/routing.md).
# Underlay: devices (dev, guest) behind a router r; servers (lighthouse a, gateways gw1 gw2, exit node e) on a
# second subnet. Site LAN behind gw1/gw2 with host h. Exit node e has a private LAN (host p) and an "internet"
# (host w). The test checks unsafe_routes with local_cidr rules, two gateways, and a full tunnel through e
# without routing loops (listen.so_mark + policy routing).
{ nebula }:
{
  name = "spike-routing";

  nodes.machine =
    { pkgs, ... }:
    {
      environment.systemPackages = [
        pkgs.iproute2
        pkgs.iptables
        pkgs.jq
        nebula
      ];
      virtualisation.memorySize = 2048;
    };

  testScript = ''
    import ipaddress, json, re, time
    from typing import Any

    results = {}
    OVL = "192.168.100"

    def until(cmd, ok=True, timeout=45):
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout:
            rc, _ = machine.execute(cmd)
            if (rc == 0) == ok:
                return round(time.monotonic() - t0, 1)
            time.sleep(0.5)
        return None

    def ping(ns, dst, w=1):
        return f"ip netns exec {ns} ping -c 1 -W {w} {dst}"

    def during_ping(ns, dst, action, count=50, interval=0.2):
        unit = f"ping-{time.monotonic_ns()}"
        machine.succeed(f"systemd-run --unit {unit} -p StandardOutput=file:/tmp/{unit}.txt ip netns exec {ns} $(command -v ping) -i {interval} -c {count} -W 1 {dst}")
        time.sleep(2)
        action()
        machine.wait_until_fails(f"systemctl is-active {unit}", timeout=int(count * interval) + 20)
        out = machine.succeed(f"cat /tmp/{unit}.txt")
        m = re.search(r"(\d+) packets transmitted, (\d+) received", out)
        assert m is not None, out
        return int(m.group(1)) - int(m.group(2))

    def rx_packets(ns):
        out = machine.succeed(f"ip -n {ns} -s -j link show nebula1")
        return json.loads(out)[0]["stats64"]["rx"]["packets"]

    def write(path, text):
        machine.succeed(f"cat > {path} <<'EOF'\n{text}\nEOF")

    def bridge(name):
        machine.succeed(f"ip link add {name} type bridge && ip link set {name} up")

    def attach(ns, ifname, br, addr):
        peer = f"{ns}-{ifname}"[:15]
        machine.succeed(f"ip link add {peer}x type veth peer name {peer}")
        machine.succeed(f"ip link set {peer}x netns {ns} && ip -n {ns} link set {peer}x name {ifname}")
        machine.succeed(f"ip link set {peer} master {br} && ip link set {peer} up")
        machine.succeed(f"ip -n {ns} addr add {addr} dev {ifname} && ip -n {ns} link set {ifname} up")

    # Public IPv4 ranges: everything without the private, link-local, loopback and metadata ranges (ADR-0027).
    def public_cidrs():
        nets = [ipaddress.IPv4Network("0.0.0.0/0")]
        for x in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8", "100.64.0.0/10", "0.0.0.0/8"]:
            ex = ipaddress.IPv4Network(x)
            nxt: list[ipaddress.IPv4Network] = []
            for n in nets:
                nxt.extend(n.address_exclude(ex) if ex.subnet_of(n) else [n])
            nets = nxt
        return sorted(str(n) for n in nets)

    LH: dict[str, Any] = {"static_host_map": {f"{OVL}.1": ["10.2.0.1:4242"]}, "lighthouse": {"am_lighthouse": False, "hosts": [f"{OVL}.1"]}}

    def config(name: str, inbound: list, extra: dict[str, Any] | None = None) -> None:
        c: dict[str, Any] = {
            "pki": {"ca": "/var/lib/nt/ca.crt", "cert": f"/var/lib/nt/{name}.crt", "key": f"/var/lib/nt/{name}.key"},
            "listen": {"host": "0.0.0.0", "port": 4242},
            "tun": {"dev": "nebula1"},
            "local_api": {"control": {"socket": f"/run/nebula-{name}.sock"}},
            "logging": {"level": "info"},
            "firewall": {"outbound": [{"port": "any", "proto": "any", "host": "any"}], "inbound": inbound},
        }
        c.update(LH if name != "a" else {"lighthouse": {"am_lighthouse": True}})
        for k, v in (extra or {}).items():
            c[k] = v if not isinstance(v, dict) or k not in c else {**c[k], **v}
        write(f"/var/lib/nt/{name}.yml", json.dumps(c, indent=1))

    def start(name):
        machine.succeed(f"systemd-run --unit nebula-{name} ip netns exec {name} ${nebula}/bin/nebula -config /var/lib/nt/{name}.yml")
        machine.wait_until_succeeds(f"ip -n {name} link show nebula1", timeout=30)

    machine.wait_for_unit("multi-user.target")

    with subtest("underlay: two subnets with a router, site LAN, private LAN and internet of the exit node"):
        for br in ["brD", "brS", "brL", "brX", "brI"]:
            bridge(br)
        for ns in ["r", "dev", "guest", "a", "gw1", "gw2", "e", "h", "p", "w"]:
            machine.succeed(f"ip netns add {ns} && ip -n {ns} link set lo up")
        attach("r", "rd", "brD", "10.1.0.254/24")
        attach("r", "rs", "brS", "10.2.0.254/24")
        machine.succeed("ip netns exec r sysctl -qw net.ipv4.ip_forward=1")
        for ns, i in [("dev", 2), ("guest", 3)]:
            attach(ns, "u", "brD", f"10.1.0.{i}/24")
            machine.succeed(f"ip -n {ns} route add default via 10.1.0.254")
        for ns, i in [("a", 1), ("gw1", 11), ("gw2", 12), ("e", 21)]:
            attach(ns, "u", "brS", f"10.2.0.{i}/24")
            machine.succeed(f"ip -n {ns} route add default via 10.2.0.254")
        attach("gw1", "lan", "brL", "172.16.0.1/24")
        attach("gw2", "lan", "brL", "172.16.0.2/24")
        attach("h", "lan", "brL", "172.16.0.10/24")
        attach("e", "priv", "brX", "192.168.50.1/24")
        attach("p", "priv", "brX", "192.168.50.10/24")
        attach("e", "wan", "brI", "198.51.100.1/24")
        attach("w", "wan", "brI", "198.51.100.10/24")
        for ns, lan in [("gw1", "lan"), ("gw2", "lan"), ("e", "wan"), ("e", "priv")]:
            machine.succeed(f"ip netns exec {ns} sysctl -qw net.ipv4.ip_forward=1")
            machine.succeed(f"ip netns exec {ns} iptables -t nat -A POSTROUTING -o {lan} -j MASQUERADE")
        machine.succeed(ping("dev", "10.2.0.1"))

    with subtest("certificates and configurations"):
        machine.succeed("mkdir -p /var/lib/nt && cd /var/lib/nt && nebula-cert ca -name spike")
        certs = [
            ("a", 1, "lighthouse", ""),
            ("dev", 2, "dev,remote", ""),
            ("guest", 3, "guest", ""),
            ("gw1", 11, "gateway", "172.16.0.0/24"),
            ("gw2", 12, "gateway", "172.16.0.0/24"),
            ("e", 21, "exit", "0.0.0.0/0"),
        ]
        for name, i, groups, unsafe in certs:
            extra = f" -unsafe-networks {unsafe}" if unsafe else ""
            machine.succeed(f"cd /var/lib/nt && nebula-cert sign -name {name} -networks {OVL}.{i}/24 -groups {groups}{extra}")
        icmp_any = [{"port": "any", "proto": "icmp", "host": "any"}]
        any_any = [{"port": "any", "proto": "any", "host": "any"}]
        site = [{"port": "any", "proto": "icmp", "group": "dev", "local_cidr": "172.16.0.0/24"}]
        pub = public_cidrs()
        exit_rules = [{"port": "any", "proto": "any", "group": "remote", "local_cidr": c} for c in pub]
        results["exit node: public local_cidr rules"] = len(exit_rules)
        site_route = {"unsafe_routes": [{"route": "172.16.0.0/24", "via": [{"gateway": f"{OVL}.11", "weight": 1}, {"gateway": f"{OVL}.12", "weight": 1}]}]}
        config("a", icmp_any)
        config("gw1", site)
        config("gw2", site)
        config("e", exit_rules)
        exit_route = {"route": "0.0.0.0/0", "via": f"{OVL}.21", "install": False}
        dev_routes = {"unsafe_routes": site_route["unsafe_routes"] + [exit_route]}
        config("dev", any_any, {"tun": dev_routes, "listen": {"so_mark": 0x51}})
        config("guest", any_any, {"tun": site_route})
        for name in ["a", "gw1", "gw2", "e", "dev", "guest"]:
            start(name)

    with subtest("G1: subnet route with local_cidr rules on the gateway"):
        results["G1 dev -> site host h after (s)"] = until(ping("dev", "172.16.0.10"))
        results["G1 guest -> h blocked (no rule)"] = until(ping("guest", "172.16.0.10"), timeout=8) is None
        results["G1 dev -> gw1 overlay IP blocked (rule only for local_cidr)"] = until(ping("dev", f"{OVL}.11"), timeout=6) is None

    with subtest("G2: two gateways, traffic distribution"):
        before = {g: rx_packets(g) for g in ["gw1", "gw2"]}
        for _ in range(20):
            machine.execute(ping("dev", "172.16.0.10"))
        results["G2 packets via gw1 / gw2"] = "%d / %d" % tuple(rx_packets(g) - before[g] for g in ["gw1", "gw2"])

    with subtest("G3: failover when gw1 stops"):
        machine.succeed("systemctl stop nebula-gw1")
        t0 = time.monotonic()
        ok = 0
        first_ok = None
        while time.monotonic() - t0 < 60 and ok < 5:
            rc, _ = machine.execute(ping("dev", "172.16.0.10"))
            ok = ok + 1 if rc == 0 else 0
            if rc == 0 and first_ok is None:
                first_ok = round(time.monotonic() - t0, 1)
        results["G3 first success after gw1 stop (s)"] = first_ok
        results["G3 5 successes in a row after (s)"] = round(time.monotonic() - t0, 1) if ok >= 5 else None
        start("gw1")

    with subtest("E0: full tunnel without so_mark exception -> routing loop"):
        machine.succeed("ip -n dev route add default dev nebula1 table 100")
        machine.succeed("ip -n dev rule add table main suppress_prefixlength 0 priority 99")
        machine.succeed("ip -n dev rule add lookup 100 priority 100")
        rc, _ = machine.execute("ip netns exec dev ping -c 3 -W 1 198.51.100.10")
        results["E0 internet via exit without mark works"] = rc == 0
        results["E0 overlay to lighthouse after 15 s"] = until(ping("dev", f"{OVL}.1"), timeout=15) is not None
        results["E0 nebula traffic goes into the tunnel (route get 10.2.0.21)"] = "nebula1" in machine.succeed("ip -n dev route get 10.2.0.21")
        machine.succeed("ip -n dev rule del lookup 100 priority 100")

    with subtest("E1: full tunnel with listen.so_mark and 'not fwmark' rule"):
        machine.succeed("ip -n dev rule add not fwmark 0x51 lookup 100 priority 100")
        results["E1 route get 10.2.0.21 mark 0x51 uses underlay"] = "dev u" in machine.succeed("ip -n dev route get 10.2.0.21 mark 0x51")
        results["E1 dev -> internet w after (s)"] = until(ping("dev", "198.51.100.10"), timeout=60)
        rx = rx_packets("e")
        results["E1 lost packets dev -> w (of 50)"] = during_ping("dev", "198.51.100.10", lambda: None)
        results["E1 packets on exit node tun"] = rx_packets("e") - rx
        results["E1 overlay to lighthouse still works"] = until(ping("dev", f"{OVL}.1"), timeout=10) is not None
        results["E1 site LAN still via gateways"] = until(ping("dev", "172.16.0.10"), timeout=10) is not None

    with subtest("E2: exit node does not give access to its private LAN (ADR-0027)"):
        results["E2 dev -> private host p blocked"] = until(ping("dev", "192.168.50.10"), timeout=8) is None

    with subtest("E3: a device without permission sets the route itself"):
        machine.succeed("ip -n guest route add 198.51.100.0/24 dev nebula1")
        config("guest", any_any, {"tun": {"unsafe_routes": [{"route": "198.51.100.0/24", "via": f"{OVL}.21"}]}})
        machine.succeed("systemctl restart nebula-guest")
        time.sleep(3)
        machine.execute("ip -n guest route replace 198.51.100.0/24 dev nebula1")
        results["E3 guest -> internet via exit blocked"] = until(ping("guest", "198.51.100.10"), timeout=10) is None

    print(machine.succeed("journalctl -u 'nebula-*' --no-pager -o cat | grep -E -i 'error|warn|unsafe|route' | sed -E 's/time=[^ ]+ //' | cut -c1-200 | sort | uniq -c | sort -rn | head -n 25 || true"))

    print("\n===== spike routing: results =====")
    for k, v in results.items():
        print(f"{k:62} {v}")
    print("==================================\n")

    assert results["G1 dev -> site host h after (s)"] is not None, "subnet route does not operate"
    assert results["G1 guest -> h blocked (no rule)"], "gateway does not enforce the policy"
    assert results["E1 dev -> internet w after (s)"] is not None, "full tunnel does not operate"
    assert results["E1 lost packets dev -> w (of 50)"] <= 2, "full tunnel is not stable"
    assert results["E2 dev -> private host p blocked"], "exit node gives access to its private LAN"
    assert results["E3 guest -> internet via exit blocked"], "exit node accepts a device without permission"
  '';
}
