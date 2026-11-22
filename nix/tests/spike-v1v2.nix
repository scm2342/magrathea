# Spike v1-v2 (plans/spikes/v1-v2.md): mixed v1 and v2 certificates, and IPv6 in the overlay with v2.
# h1: v1 only. h2: v2 only (IPv4 + IPv6). h12: v1 and v2 (same key and IPv4; v2 also IPv6). a: lighthouse with both.
{ nebula }:
{
  name = "spike-v1v2";

  nodes.machine =
    { pkgs, ... }:
    {
      environment.systemPackages = [
        pkgs.iproute2
        nebula
      ];
    };

  testScript = ''
    import json, time
    from typing import Any

    results: dict[str, Any] = {}
    V4 = "192.168.100"
    V6 = "fd00:100::"

    def until(cmd, ok=True, timeout=30):
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout:
            rc, _ = machine.execute(cmd)
            if (rc == 0) == ok:
                return round(time.monotonic() - t0, 1)
            time.sleep(0.5)
        return None

    def ping(ns, dst):
        return f"ip netns exec {ns} ping -c 1 -W 1 {dst}"

    def write(path, text):
        machine.succeed(f"cat > {path} <<'EOF'\n{text}\nEOF")

    def config(name: str) -> None:
        c: dict[str, Any] = {
            "pki": {"ca": "/var/lib/nt/ca.crt", "cert": f"/var/lib/nt/{name}.crt", "key": f"/var/lib/nt/{name}.key"},
            "listen": {"host": "0.0.0.0", "port": 4242},
            "tun": {"dev": "nebula1"},
            "local_api": {"control": {"socket": f"/run/nebula-{name}.sock"}},
            "logging": {"level": "info"},
            "firewall": {
                "outbound": [{"port": "any", "proto": "any", "host": "any"}],
                "inbound": [{"port": "any", "proto": "any", "group": "dev"}],
            },
        }
        if name == "a":
            c["lighthouse"] = {"am_lighthouse": True}
        else:
            c["static_host_map"] = {f"{V4}.1": ["10.0.0.1:4242"]}
            c["lighthouse"] = {"am_lighthouse": False, "hosts": [f"{V4}.1"]}
        write(f"/var/lib/nt/{name}.yml", json.dumps(c, indent=1))

    machine.wait_for_unit("multi-user.target")

    with subtest("network"):
        machine.succeed("ip link add br0 type bridge && ip link set br0 up")
        for i, ns in [(1, "a"), (2, "h1"), (3, "h2"), (4, "h12")]:
            machine.succeed(f"ip netns add {ns} && ip -n {ns} link set lo up")
            machine.succeed(f"ip link add v{ns} type veth peer name v{ns}-br && ip link set v{ns} netns {ns}")
            machine.succeed(f"ip link set v{ns}-br master br0 && ip link set v{ns}-br up")
            machine.succeed(f"ip -n {ns} addr add 10.0.0.{i}/24 dev v{ns} && ip -n {ns} link set v{ns} up")

    with subtest("CAs and certificates"):
        d = "cd /var/lib/nt && "
        machine.succeed("mkdir -p /var/lib/nt")
        machine.succeed(d + "nebula-cert ca -name ca-v1 -version 1 -out-crt ca1.crt -out-key ca1.key")
        machine.succeed(d + "nebula-cert ca -name ca-v2 -version 2 -out-crt ca2.crt -out-key ca2.key")
        machine.succeed(d + "cat ca1.crt ca2.crt > ca.crt")
        rc, out = machine.execute(d + "nebula-cert keygen -out-key x.key -out-pub x.pub && nebula-cert sign -ca-crt ca1.crt -ca-key ca1.key -version 2 -name x -networks 192.168.100.99/24 -in-pub x.pub -out-crt x.crt")
        results["v1 CA can sign a v2 certificate"] = rc == 0
        print(out)

        def sign(name, ver, nets):
            ca = "ca1" if ver == 1 else "ca2"
            return (d + f"nebula-cert sign -ca-crt {ca}.crt -ca-key {ca}.key -version {ver} -name {name} -groups dev "
                    f"-networks {nets} -in-pub {name}.pub -out-crt {name}-v{ver}.crt")

        for name, i in [("a", 1), ("h1", 2), ("h2", 3), ("h12", 4)]:
            machine.succeed(d + f"nebula-cert keygen -out-key {name}.key -out-pub {name}.pub")
        for name, i in [("a", 1), ("h1", 2), ("h12", 4)]:
            machine.succeed(sign(name, 1, f"{V4}.{i}/24"))
        machine.succeed(sign("a", 2, f"{V4}.1/24"))
        machine.succeed(sign("h2", 2, f"{V4}.3/24,{V6}3/64"))
        machine.succeed(sign("h12", 2, f"{V4}.4/24,{V6}4/64"))
        machine.succeed(d + "cat a-v1.crt a-v2.crt > a.crt && cp h1-v1.crt h1.crt && cp h2-v2.crt h2.crt && cat h12-v1.crt h12-v2.crt > h12.crt")
        for name in ["a", "h1", "h2", "h12"]:
            config(name)
            machine.succeed(f"systemd-run --unit nebula-{name} ip netns exec {name} ${nebula}/bin/nebula -config /var/lib/nt/{name}.yml")
            machine.wait_until_succeeds(f"ip -n {name} link show nebula1", timeout=30)

    with subtest("pairs"):
        results["h1(v1) <-> h12(v1+v2)"] = until(ping("h1", f"{V4}.4")) is not None
        results["h2(v2) <-> h12(v1+v2) IPv4"] = until(ping("h2", f"{V4}.4")) is not None
        results["h2(v2) <-> h12(v1+v2) IPv6"] = until(ping("h2", f"{V6}4")) is not None
        results["h12 -> h2 IPv6"] = until(ping("h12", f"{V6}3")) is not None
        results["h1(v1) <-> h2(v2)"] = until(ping("h1", f"{V4}.3"), timeout=15) is not None
        results["h2(v2) -> h1(v1)"] = until(ping("h2", f"{V4}.2"), timeout=15) is not None
        print(machine.succeed("ip -n h12 addr show nebula1"))

    print(machine.succeed("journalctl -u 'nebula-*' --no-pager -o cat | grep -E 'Handshake message received|Failed|error|version' | grep -o -E 'certName=[a-z0-9]+ certVersion=[0-9]|error=\"[^\"]*\"|msg=\"[^\"]*\"' | sort | uniq -c | sort -rn | head -n 20"))

    print("\n===== spike v1-v2: results =====")
    for k, v in results.items():
        print(f"{k:40} {v}")
    print("================================\n")

    assert results["h1(v1) <-> h12(v1+v2)"] and results["h2(v2) <-> h12(v1+v2) IPv4"], "mixed versions fail"
    assert results["h2(v2) <-> h12(v1+v2) IPv6"], "IPv6 overlay with v2 fails"
  '';
}
