# Spike WireGuard bridge (IDEA-0050): standard WireGuard clients reach the Nebula overlay through a bridge.
# One VM with network namespaces. Underlay 10.2.0.0/24: lighthouse lh, bridge br, destination dst, WireGuard
# clients wga and wgb. Overlay 192.168.100.0/24; the pool of the WireGuard peers is 172.30.0.0/24 (outside the
# overlay), an unsafe network in the certificate of the bridge. The questions:
#   W1: a peer reaches a Nebula host through the bridge, without NAT (the source address of the peer stays).
#   W2: the Nebula firewall of the destination permits one peer with a cidr rule (/32) and refuses the other.
#   W3: the destination reaches a peer (the route to the pool through the bridge).
#   W4: WireGuard on the bridge drops a packet that a peer sends from the address of another peer.
#   W5: a pool address inside the overlay network: the destination drops it (Nebula: UnsafeVPNOverlap).
#   W6: a rule with the group of the bridge permits each peer (groups, host and cidr of a rule are alternatives).
#   W7: the Nebula firewall of the bridge is a control for each peer: an outbound rule with local_cidr = the address
#       of the peer (Nebula: a rule without local_cidr covers only the own overlay address of a host with unsafe
#       networks).
#   W8: the same with IPv6 (dual stack, as the devices of Magrathea): the overlay fd00:100::/64, the IPv6 pool
#       fd30::/64; a destination rule with cidr = the /128 of a peer permits A and refuses B.
{ nebula }:
{
  name = "spike-wireguard";

  nodes.machine =
    { pkgs, ... }:
    {
      boot.kernelModules = [ "wireguard" ];
      environment.systemPackages = [
        pkgs.curl
        pkgs.iproute2
        pkgs.jq
        pkgs.tcpdump
        pkgs.wireguard-tools
        nebula
      ];
      virtualisation.memorySize = 2048;
    };

  testScript = ''
    import json, time
    from typing import Any

    results = {}
    OVL = "192.168.100"
    POOL = "172.30.0"
    OVL6 = "fd00:100:"
    POOL6 = "fd30:"

    def until(cmd, ok=True, timeout=45):
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout:
            rc, _ = machine.execute(cmd)
            if (rc == 0) == ok:
                return round(time.monotonic() - t0, 1)
            time.sleep(0.5)
        return None

    def ping(ns, dst, src=None, w=1):
        i = f" -I {src}" if src else ""
        return f"ip netns exec {ns} ping -c 1 -W {w}{i} {dst}"

    def write(path, text):
        machine.succeed(f"cat > {path} <<'EOF'\n{text}\nEOF")

    def attach(ns, addr):
        peer = f"{ns}-u"
        machine.succeed(f"ip link add {peer}x type veth peer name {peer}")
        machine.succeed(f"ip link set {peer}x netns {ns} && ip -n {ns} link set {peer}x name u")
        machine.succeed(f"ip link set {peer} master brU && ip link set {peer} up")
        machine.succeed(f"ip -n {ns} addr add {addr} dev u && ip -n {ns} link set u up")

    def config(name: str, inbound: list, extra: dict[str, Any] | None = None) -> None:
        c: dict[str, Any] = {
            "pki": {"ca": "/var/lib/nt/ca.crt", "cert": f"/var/lib/nt/{name}.crt", "key": f"/var/lib/nt/{name}.key"},
            "listen": {"host": "0.0.0.0", "port": 4242},
            "tun": {"dev": "nebula1"},
            "logging": {"level": "info"},
            "firewall": {"outbound": [{"port": "any", "proto": "any", "host": "any"}], "inbound": inbound},
        }
        if name == "lh":
            c["lighthouse"] = {"am_lighthouse": True}
        else:
            c["static_host_map"] = {f"{OVL}.1": ["10.2.0.1:4242"]}
            c["lighthouse"] = {"am_lighthouse": False, "hosts": [f"{OVL}.1"]}
        for k, v in (extra or {}).items():
            c[k] = v if not isinstance(v, dict) or k not in c else {**c[k], **v}
        write(f"/var/lib/nt/{name}.yml", json.dumps(c, indent=1))

    def start(name):
        machine.succeed(f"systemd-run --unit nebula-{name} ip netns exec {name} ${nebula}/bin/nebula -config /var/lib/nt/{name}.yml")
        machine.wait_until_succeeds(f"ip -n {name} link show nebula1", timeout=30)

    def restart(name):
        machine.succeed(f"systemctl stop nebula-{name}")
        machine.wait_until_fails(f"ip -n {name} link show nebula1", timeout=30)
        start(name)

    def sign(name, i, groups, unsafe=""):
        extra = f" -unsafe-networks {unsafe}" if unsafe else ""
        machine.succeed(f"cd /var/lib/nt && rm -f {name}.crt {name}.key && nebula-cert sign -name {name} -networks {OVL}.{i}/24,{OVL6}:{i}/64 -groups {groups}{extra}")

    def dropped_remote_addr():
        out = machine.succeed("ip netns exec dst curl -s http://127.0.0.1:8080/metrics")
        for line in out.splitlines():
            if "incoming_dropped_remote_addr" in line and not line.startswith("#"):
                return float(line.split()[-1])
        return 0.0

    def diag():
        for cmd in ["ip -n br route", "ip -n dst route", "ip -n wga route", "ip netns exec br wg show",
                    "ip -n br -s link show nebula1", "ip -n dst -s link show nebula1",
                    "journalctl -u nebula-br --no-pager | grep -iE 'drop|reject|error' | tail -n 15", "journalctl -u nebula-dst --no-pager | grep -iE 'drop|reject|error' | tail -n 15",
                    "ip netns exec br curl -s http://127.0.0.1:8081/metrics | grep -i drop | grep -v '^#'",
                    "ip netns exec dst curl -s http://127.0.0.1:8080/metrics | grep -i drop | grep -v '^#'",
                    "ip -n br -6 route", "ip -n dst -6 route", "ip -n wga -6 addr",
                    "ip netns exec br sysctl net.ipv4.ip_forward net.ipv4.conf.all.rp_filter net.ipv6.conf.all.forwarding"]:
            print(f"DIAG $ {cmd}\n" + machine.execute(cmd)[1])

    machine.wait_for_unit("multi-user.target")

    with subtest("underlay and WireGuard keys"):
        machine.succeed("ip link add brU type bridge && ip link set brU up")
        for ns, i in [("lh", 1), ("br", 2), ("dst", 3), ("wga", 11), ("wgb", 12)]:
            machine.succeed(f"ip netns add {ns} && ip -n {ns} link set lo up")
            attach(ns, f"10.2.0.{i}/24")
        machine.succeed("ip netns exec br sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1")
        machine.succeed("mkdir -p /var/lib/nt && cd /var/lib/nt && for k in br wga wgb; do wg genkey > $k.wg && wg pubkey < $k.wg > $k.pub; done")

    def pub(k):
        return machine.succeed(f"cat /var/lib/nt/{k}.pub").strip()

    def wg_bridge(a_extra=""):
        # The bridge: one peer for each client; AllowedIPs is the address of the peer (cryptokey routing).
        a_allowed = f"{POOL}.2/32,{POOL6}:2/128" + (f",{a_extra}" if a_extra else "")
        machine.succeed(f"ip netns exec br wg set wg0 peer {pub('wga')} allowed-ips {a_allowed}")
        machine.succeed(f"ip netns exec br wg set wg0 peer {pub('wgb')} allowed-ips {POOL}.3/32,{POOL6}:3/128")
        machine.succeed(f"ip -n br route replace {POOL}.0/24 dev wg0 && ip -n br -6 route replace {POOL6}:/64 dev wg0")
        if a_extra:
            machine.succeed(f"ip -n br route replace {a_extra} dev wg0")

    with subtest("WireGuard: the bridge and two standard clients"):
        machine.succeed("ip -n br link add wg0 type wireguard")
        machine.succeed("ip netns exec br wg set wg0 listen-port 51820 private-key /var/lib/nt/br.wg")
        machine.succeed(f"ip -n br addr add {POOL}.1/24 dev wg0 && ip -n br addr add {POOL6}:1/64 dev wg0 nodad && ip -n br link set wg0 up")
        wg_bridge()
        for ns, i in [("wga", 2), ("wgb", 3)]:
            # What a wg-quick file gives: Address, the peer of the bridge, AllowedIPs = the overlay network.
            machine.succeed(f"ip -n {ns} link add wg0 type wireguard")
            machine.succeed(f"ip netns exec {ns} wg set wg0 private-key /var/lib/nt/{ns}.wg peer {pub('br')} endpoint 10.2.0.2:51820 allowed-ips {OVL}.0/24,{POOL}.0/24,{OVL6}:/64,{POOL6}:/64 persistent-keepalive 5")
            machine.succeed(f"ip -n {ns} addr add {POOL}.{i}/32 dev wg0 && ip -n {ns} addr add {POOL6}:{i}/128 dev wg0 nodad && ip -n {ns} link set wg0 up")
            machine.succeed(f"ip -n {ns} route add {OVL}.0/24 dev wg0 && ip -n {ns} route add {POOL}.0/24 dev wg0")
            machine.succeed(f"ip -n {ns} -6 route add {OVL6}:/64 dev wg0 && ip -n {ns} -6 route add {POOL6}:/64 dev wg0")
        assert until(ping("wga", f"{POOL}.1"), timeout=20) is not None, "no handshake of A"
        assert until(ping("wgb", f"{POOL}.1"), timeout=20) is not None, "no handshake of B"

    icmp_any = [{"port": "any", "proto": "icmp", "host": "any"}]
    any_any = [{"port": "any", "proto": "any", "host": "any"}]
    # The bridge: the rules for the peers need local_cidr (the default is only the own overlay address).
    bridge_any = {"outbound": [{"port": "any", "proto": "any", "host": "any", "local_cidr": "any"}],
                  "inbound": [{"port": "any", "proto": "any", "host": "any", "local_cidr": "any"}]}
    only_a = [{"port": "any", "proto": "icmp", "cidr": f"{POOL}.2/32"}, {"port": "any", "proto": "icmp", "host": "lh"}]
    pool_route = {"unsafe_routes": [{"route": f"{POOL}.0/24", "via": f"{OVL}.2"}, {"route": f"{POOL6}:/64", "via": f"{OVL6}:2"}]}
    stats = {"type": "prometheus", "listen": "127.0.0.1:8080", "path": "/metrics", "namespace": "nebula", "interval": "1s"}

    with subtest("Nebula: certificates and configurations"):
        machine.succeed("cd /var/lib/nt && nebula-cert ca -name spike")
        sign("lh", 1, "lighthouse")
        sign("br", 2, "wg-bridge", f"{POOL}.0/24,{POOL6}:/64")
        sign("dst", 3, "server")
        config("lh", icmp_any)
        # The bridge: the controls for each peer are on the bridge (nftables in the design) and on the destination.
        config("br", any_any, {"stats": {**stats, "listen": "127.0.0.1:8081"}, "firewall": bridge_any})
        config("dst", only_a, {"tun": pool_route, "stats": stats})
        for name in ["lh", "br", "dst"]:
            start(name)

    with subtest("W1: peer A reaches the destination through the bridge, with its own address"):
        results["W1 wga -> dst after (s)"] = until(ping("wga", f"{OVL}.3"))
        if results["W1 wga -> dst after (s)"] is None:
            diag()
        assert results["W1 wga -> dst after (s)"] is not None, "peer A does not reach the destination"
        seen = machine.succeed(f"ip netns exec dst timeout 4 tcpdump -n -c 1 -i nebula1 icmp 2>/dev/null & sleep 1; {ping('wga', OVL + '.3')}; wait; true")
        results["W1 source address on dst"] = seen.strip().splitlines()[-1] if seen.strip() else "?"

    with subtest("W2: the cidr rule of the destination permits A and refuses B"):
        results["W2 wgb -> dst refused"] = until(ping("wgb", f"{OVL}.3"), timeout=8) is None
        assert results["W2 wgb -> dst refused"], "peer B passes the cidr rule of A"

    with subtest("W3: the destination reaches peer A"):
        results["W3 dst -> wga after (s)"] = until(ping("dst", f"{POOL}.2"))
        assert results["W3 dst -> wga after (s)"] is not None

    with subtest("W4: WireGuard drops a packet of A with the address of B"):
        machine.succeed(f"ip -n wga addr add {POOL}.3/32 dev wg0")
        results["W4 wga as B -> bridge dropped"] = until(ping("wga", f"{POOL}.1", src=f"{POOL}.3"), timeout=6) is None
        assert results["W4 wga as B -> bridge dropped"], "the bridge accepts a packet of A from the address of B"
        machine.succeed(f"ip -n wga addr del {POOL}.3/32 dev wg0")

    with subtest("W5: a pool address inside the overlay network is dropped by the destination"):
        sign("br", 2, "wg-bridge", f"{POOL}.0/24,{POOL6}:/64,{OVL}.200/32")
        restart("br")
        wg_bridge(f"{OVL}.200/32")
        machine.succeed(f"ip -n wga addr add {OVL}.200/32 dev wg0")
        config("dst", any_any, {"tun": pool_route, "stats": stats})
        restart("dst")
        until(ping("wga", f"{OVL}.3"))
        before = dropped_remote_addr()
        for _ in range(3):
            machine.execute(ping("wga", f"{OVL}.3", src=f"{OVL}.200"))
        results["W5 drops (remote_addr) for the overlay address"] = dropped_remote_addr() - before
        assert results["W5 drops (remote_addr) for the overlay address"] >= 3, "the destination accepts an unsafe address inside the overlay"
        machine.succeed(f"ip -n wga addr del {OVL}.200/32 dev wg0")

    with subtest("W6: a rule with the group of the bridge permits each peer"):
        config("dst", [{"port": "any", "proto": "icmp", "group": "wg-bridge"}], {"tun": pool_route, "stats": stats})
        restart("dst")
        results["W6 wgb -> dst with the group rule after (s)"] = until(ping("wgb", f"{OVL}.3"))
        assert results["W6 wgb -> dst with the group rule after (s)"] is not None

    def br_out_no_rule():
        out = machine.succeed("ip netns exec br curl -s http://127.0.0.1:8081/metrics")
        for line in out.splitlines():
            if line.startswith("nebula_firewall_outgoing_dropped_no_rule"):
                return float(line.split()[-1])
        return 0.0

    with subtest("W7: the outbound rule of the bridge with local_cidr permits A and refuses B"):
        only_a_out = {"outbound": [{"port": "any", "proto": "icmp", "host": "dst", "local_cidr": f"{POOL}.2/32"},
                                   {"port": "any", "proto": "any", "host": "any"}],
                      "inbound": bridge_any["inbound"]}
        config("br", any_any, {"stats": {**stats, "listen": "127.0.0.1:8081"}, "firewall": only_a_out})
        restart("br")
        results["W7 wga -> dst after (s)"] = until(ping("wga", f"{OVL}.3"))
        assert results["W7 wga -> dst after (s)"] is not None
        before = br_out_no_rule()
        results["W7 wgb -> dst refused by the bridge"] = until(ping("wgb", f"{OVL}.3"), timeout=8) is None
        results["W7 drops on the bridge (no rule)"] = br_out_no_rule() - before
        assert results["W7 wgb -> dst refused by the bridge"] and results["W7 drops on the bridge (no rule)"] > 0

    with subtest("W8: IPv6: the cidr rule of the destination permits A and refuses B"):
        config("br", any_any, {"stats": {**stats, "listen": "127.0.0.1:8081"}, "firewall": bridge_any})
        restart("br")
        only_a6 = [{"port": "any", "proto": "any", "cidr": f"{POOL6}:2/128"}, {"port": "any", "proto": "icmp", "host": "lh"}]
        config("dst", only_a6, {"tun": pool_route, "stats": stats})
        restart("dst")
        results["W8 wga -> dst over IPv6 after (s)"] = until(ping("wga", f"{OVL6}:3"))
        if results["W8 wga -> dst over IPv6 after (s)"] is None:
            diag()
        assert results["W8 wga -> dst over IPv6 after (s)"] is not None, "peer A does not reach the destination over IPv6"
        results["W8 wgb -> dst over IPv6 refused"] = until(ping("wgb", f"{OVL6}:3"), timeout=8) is None
        assert results["W8 wgb -> dst over IPv6 refused"], "peer B passes the IPv6 cidr rule of A"
        results["W8 dst -> wga over IPv6 after (s)"] = until(ping("dst", f"{POOL6}:2"))
        assert results["W8 dst -> wga over IPv6 after (s)"] is not None

    print("SPIKE RESULTS: " + json.dumps(results, indent=1))
  '';
}
