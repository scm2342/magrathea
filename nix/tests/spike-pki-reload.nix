# Spikes hot-reload and multi-ca (ADR-0006, ADR-0009; plans/spikes/pki-reload.md).
# Three hosts in network namespaces: a (lighthouse, CA_A), b (CA_A), c (CA_B). Each host trusts a CA bundle.
# The test reloads the firewall, the CA bundle and the blocklist with SIGHUP while traffic runs, and measures
# packet loss, re-handshakes and the time until a removal has an effect.
# daemon: the command that runs Nebula. Default: the pinned `nebula`; the check embedded-pki-reload uses
# `magrathea nebula` (Phase 1 step 1).
{
  nebula,
  daemon ? "${nebula}/bin/nebula",
  name ? "spike-pki-reload",
}:
let
  net = n: "192.168.100.${toString n}";
  base =
    name: lighthouse:
    builtins.toJSON (
      {
        pki = {
          ca = "/var/lib/nt/${name}-ca.crt";
          cert = "/var/lib/nt/${name}.crt";
          key = "/var/lib/nt/${name}.key";
          disconnect_invalid = true;
        };
        listen = {
          host = "0.0.0.0";
          port = 4242;
        };
        tun.dev = "nebula1";
        local_api.control.socket = "/run/nebula-${name}.sock";
        logging.level = "info";
        firewall = {
          outbound = [
            {
              port = "any";
              proto = "any";
              host = "any";
            }
          ];
          inbound = [
            {
              port = "any";
              proto = "icmp";
              group = "dev";
            }
          ];
        };
      }
      // (
        if lighthouse then
          { lighthouse.am_lighthouse = true; }
        else
          {
            static_host_map."${net 1}" = [ "10.0.0.1:4242" ];
            lighthouse = {
              am_lighthouse = false;
              hosts = [ (net 1) ];
            };
          }
      )
    );
in
{
  inherit name;

  nodes.machine =
    { pkgs, ... }:
    {
      environment.systemPackages = [
        pkgs.iproute2
        pkgs.jq
        pkgs.socat
        nebula
      ];
      # H2b: the server of a TCP flow that sends a line each 0.2 s (the server sends, the client only acknowledges).
      environment.etc."nt/ticks.sh" = {
        mode = "0755";
        text = ''
          #!${pkgs.runtimeShell}
          while true; do echo tick; ${pkgs.coreutils}/bin/sleep 0.2; done
        '';
      };
      environment.etc."nt/a.json".text = base "a" true;
      environment.etc."nt/b.json".text = base "b" false;
      environment.etc."nt/c.json".text = base "c" false;
    };

  testScript = ''
    import re, time

    results = {}

    def until(cmd, ok=True, timeout=45):
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout:
            rc, _ = machine.execute(cmd)
            if (rc == 0) == ok:
                return round(time.monotonic() - t0, 1)
            time.sleep(0.5)
        return None

    def ping(src, dst):
        return f"ip netns exec {src} ping -c 1 -W 1 192.168.100.{dst}"

    def edit(host, jq_filter):
        """Change the configuration of a host with jq, then reload it."""
        machine.succeed(f"jq '{jq_filter}' /var/lib/nt/{host}.yml > /tmp/{host}.yml && mv /tmp/{host}.yml /var/lib/nt/{host}.yml")
        machine.succeed(f"systemctl kill -s HUP nebula-{host}")

    def handshakes(host):
        out = machine.succeed(f"journalctl -u nebula-{host} --no-pager -o cat | grep -c 'Handshake message received' || true")
        return int(out.strip() or 0)

    def start_flow(name, src, dst):
        """Start a continuous ping into a file (not the journal: under load, journald stamps late lines as new)."""
        machine.succeed(f"systemd-run --unit {name} -p StandardOutput=file:/tmp/{name}.txt ip netns exec {src} $(command -v ping) -i 0.2 192.168.100.{dst}")
        # The flow must have replies before the change (else the check below proves nothing, for example with a
        # buffered output).
        machine.wait_until_succeeds(f"test $(grep -c 'bytes from' /tmp/{name}.txt) -ge 3", timeout=20)

    def flow_blocked(name, timeout=30, pattern="bytes from"):
        """Seconds until the replies of the flow stop (no new reply for 1.5 s), or None. Prints the output if not."""
        def replies():
            return int(machine.succeed(f"grep -c '{pattern}' /tmp/{name}.txt || true").strip() or 0)
        t0 = time.monotonic()
        last, since = replies(), time.monotonic()
        while time.monotonic() - t0 < timeout:
            time.sleep(0.5)
            n = replies()
            if n != last:
                last, since = n, time.monotonic()
            elif time.monotonic() - since >= 1.5:
                return round(since - t0, 1)
        print(machine.succeed(f"tail -n 20 /tmp/{name}.txt"))
        print(machine.succeed("journalctl -u nebula-b -u nebula-c --no-pager -o cat | tail -n 40 | cut -c1-220"))
        return None

    def during_ping(src, dst, action, count=50, interval=0.2):
        """Run a continuous ping, run action after 2 s, return the number of lost packets."""
        unit = f"ping-{time.monotonic_ns()}"
        machine.succeed(f"systemd-run --unit {unit} -p StandardOutput=file:/tmp/{unit}.txt ip netns exec {src} $(command -v ping) -i {interval} -c {count} -W 1 192.168.100.{dst}")
        time.sleep(2)
        action()
        machine.wait_until_fails(f"systemctl is-active {unit}", timeout=int(count * interval) + 20)
        out = machine.succeed(f"cat /tmp/{unit}.txt")
        m = re.search(r"(\d+) packets transmitted, (\d+) received", out)
        assert m is not None, out
        return int(m.group(1)) - int(m.group(2))

    machine.wait_for_unit("multi-user.target")

    with subtest("network and certificates: CA_A for a and b, CA_B for c, all trust A+B"):
        machine.succeed("ip link add br0 type bridge && ip link set br0 up")
        for i, ns in [(1, "a"), (2, "b"), (3, "c")]:
            machine.succeed(f"ip netns add {ns} && ip link add v{ns} type veth peer name v{ns}-br")
            machine.succeed(f"ip link set v{ns} netns {ns} && ip link set v{ns}-br master br0 && ip link set v{ns}-br up")
            machine.succeed(f"ip -n {ns} addr add 10.0.0.{i}/24 dev v{ns} && ip -n {ns} link set v{ns} up && ip -n {ns} link set lo up")
        machine.succeed("mkdir -p /var/lib/nt")
        for ca in ["a", "b", "c"]:
            machine.succeed(f"cd /var/lib/nt && nebula-cert ca -name ca-{ca} -out-crt ca-{ca}.crt -out-key ca-{ca}.key")
        for host, i, ca in [("a", 1, "a"), ("b", 2, "a"), ("c", 3, "b")]:
            machine.succeed(f"cd /var/lib/nt && nebula-cert sign -ca-crt ca-{ca}.crt -ca-key ca-{ca}.key -name {host} -networks 192.168.100.{i}/24 -groups dev")
            machine.succeed(f"cd /var/lib/nt && cat ca-a.crt ca-b.crt > {host}-ca.crt && cp /etc/nt/{host}.json {host}.yml")
        for host in ["a", "b", "c"]:
            machine.succeed(f"systemd-run --unit nebula-{host} ip netns exec {host} ${daemon} -config /var/lib/nt/{host}.yml")

    with subtest("M1: hosts of different CAs communicate"):
        results["M1 b(CA_A) -> c(CA_B) after (s)"] = until(ping("b", 3))
        results["M1 c(CA_B) -> a(CA_A) after (s)"] = until(ping("c", 1))

    with subtest("H1: firewall reload (add a rule) during traffic"):
        hs = handshakes("c")
        results["H1 lost packets of 50"] = during_ping("b", 3, lambda: edit("c", '.firewall.inbound += [{"port": 22, "proto": "tcp", "group": "dev"}]'))
        results["H1 new handshakes on c"] = handshakes("c") - hs

    with subtest("H2: firewall reload removes the rule of a running flow"):
        start_flow("flow-h2", "b", 3)
        time.sleep(2)
        edit("c", '.firewall.inbound = [{"port": 22, "proto": "tcp", "group": "dev"}]')
        results["H2 running flow blocked after (s)"] = flow_blocked("flow-h2")
        machine.succeed("systemctl stop flow-h2")
        results["H2 new ping blocked"] = until(ping("b", 3), timeout=5) is None
        edit("c", '.firewall.inbound = [{"port": "any", "proto": "icmp", "group": "dev"}]')
        results["H2 ping again after restore (s)"] = until(ping("b", 3))

    with subtest("H2b: firewall reload removes the rule of a running TCP flow in which the server sends"):
        # The first packet of the flow after the reload is always an outgoing packet of c. Upstream Nebula 1.12.0
        # deleted the entry that failed the new inbound rules and made a new entry from the outbound rule "any": the
        # flow continued (patch third_party/patches/nebula/0001-conntrack-denied.patch).
        edit("c", '.firewall.inbound += [{"port": 5000, "proto": "tcp", "group": "dev"}]')
        machine.succeed("systemd-run --unit srv-h2b ip netns exec c $(command -v socat) TCP-LISTEN:5000,reuseaddr EXEC:/etc/nt/ticks.sh")
        machine.wait_until_succeeds("ip netns exec c ss -ltn | grep -q ':5000'", timeout=20)
        machine.succeed("systemd-run --unit flow-h2b -p StandardOutput=file:/tmp/flow-h2b.txt ip netns exec b $(command -v socat) -u TCP:192.168.100.3:5000 STDOUT")
        machine.wait_until_succeeds("test $(grep -c tick /tmp/flow-h2b.txt) -ge 3", timeout=20)
        time.sleep(2)
        edit("c", '.firewall.inbound = [{"port": "any", "proto": "icmp", "group": "dev"}]')
        results["H2b running TCP flow blocked after (s)"] = flow_blocked("flow-h2b", pattern="tick")
        machine.succeed("systemctl stop flow-h2b srv-h2b")

    with subtest("H3: add a CA to the bundle during traffic"):
        hs = handshakes("b")
        def add_ca():
            machine.succeed("cd /var/lib/nt && cat ca-a.crt ca-b.crt ca-c.crt > b-ca.crt && systemctl kill -s HUP nebula-b")
        results["H3 lost packets of 50"] = during_ping("b", 3, add_ca)
        results["H3 new handshakes on b"] = handshakes("b") - hs

    with subtest("H4: blocklist the certificate of c on b"):
        fp = machine.succeed("nebula-cert print -json -path /var/lib/nt/c.crt | jq -r '.. | .fingerprint? // empty' | head -n 1").strip()
        start_flow("flow-h4", "b", 3)
        time.sleep(2)
        edit("b", f'.pki.blocklist = ["{fp}"]')
        results["H4 running flow b->c blocked after (s)"] = flow_blocked("flow-h4")
        machine.succeed("systemctl stop flow-h4")
        results["H4 b->a still works"] = until(ping("b", 1), timeout=10) is not None
        edit("b", 'del(.pki.blocklist)')
        results["H4 b->c again after unblock (s)"] = until(ping("b", 3))

    with subtest("H5: remove CA_B from the bundles of a and b"):
        start_flow("flow-h5", "b", 3)
        time.sleep(2)
        def remove_ca_b():
            for host in ["a", "b"]:
                machine.succeed(f"cd /var/lib/nt && cat ca-a.crt ca-c.crt > {host}-ca.crt && systemctl kill -s HUP nebula-{host}")
        lost = during_ping("b", 1, remove_ca_b)
        results["H5 lost packets b->a (same CA) of 50"] = lost
        results["H5 running flow b->c blocked after (s)"] = flow_blocked("flow-h5")
        machine.succeed("systemctl stop flow-h5")
        results["H5 c->a blocked after (s)"] = until(ping("c", 1), ok=False, timeout=60)
        print(machine.succeed("journalctl -u nebula-a --no-pager -o cat | grep -E -i 'HUP|reload|ca pool|no longer valid|tearing|certName=c' | sed -E 's/time=[^ ]+ //' | cut -c1-200 | tail -n 25"))

    with subtest("control socket (ctl) of the running daemon"):
        out = machine.succeed("${daemon} -config /var/lib/nt/b.yml ctl version")
        results["ctl version"] = out.strip()
        machine.succeed("${daemon} -config /var/lib/nt/b.yml ctl reload")
        results["ctl reload ok"] = True
        hm = machine.succeed("${daemon} -config /var/lib/nt/b.yml ctl list-hostmap")
        results["ctl list-hostmap has the lighthouse"] = "192.168.100.1" in hm

    print(machine.succeed("journalctl -u nebula-a -u nebula-b -u nebula-c --no-pager -o cat | grep -E -i 'reload|refreshed|re-handshak|no longer valid|blocked|tearing|conntrack|firewall changed|ca pool|restart' | sed -E 's/time=[^ ]+ //' | cut -c1-220 | tail -n 50 || true"))

    print("\n===== spike pki-reload: results =====")
    for k, v in results.items():
        print(f"{k:50} {v}")
    print("=====================================\n")

    assert results["M1 b(CA_A) -> c(CA_B) after (s)"] is not None, "no communication across CAs"
    assert results["H1 lost packets of 50"] <= 2, "firewall reload loses traffic"
    assert results["H2 running flow blocked after (s)"] is not None, "removed firewall rule does not stop a running flow"
    assert results["H2b running TCP flow blocked after (s)"] is not None, "removed firewall rule does not stop a running TCP flow"
    assert results["H3 lost packets of 50"] <= 2, "CA reload loses traffic"
    assert results["H4 running flow b->c blocked after (s)"] is not None, "blocklist has no effect on a running tunnel"
    assert results["H5 lost packets b->a (same CA) of 50"] <= 2, "CA removal disturbs tunnels of other CAs"
    assert results["H5 running flow b->c blocked after (s)"] is not None, "CA removal does not close the tunnels of that CA"
    assert results["H5 c->a blocked after (s)"] is not None, "the lighthouse keeps the tunnel of a removed CA"
    assert "1.12.0" in results["ctl version"], "control socket: wrong version"
    assert results["ctl list-hostmap has the lighthouse"], "control socket: hostmap without the lighthouse"
  '';
}
