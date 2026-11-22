# Spike two-certs (ADR-0007, plans/spikes/two-certs.md).
# One device (b) has one key and two certificates with the same IP: a bootstrap certificate (group mg:bootstrap)
# and an operational certificate (group dev). The test changes between them with SIGHUP and measures when the
# peers see the change. a is the lighthouse and the "Magrathea API" (tcp/4443). c is a peer that permits only dev.
{ nebula }:
let
  net = n: "192.168.100.${toString n}";
  # YAML accepts JSON. Thus, builtins.toJSON makes valid Nebula configurations without indentation problems.
  config =
    {
      name,
      lighthouse ? false,
      inbound,
    }:
    builtins.toJSON (
      {
        pki = {
          ca = "/var/lib/nt/ca.crt";
          cert = "/var/lib/nt/${name}-active.crt";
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
          inherit inbound;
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
  rule = port: proto: who: { inherit port proto; } // who;
in
{
  name = "spike-two-certs";

  nodes.machine =
    { pkgs, ... }:
    {
      environment.systemPackages = [
        pkgs.iproute2
        pkgs.socat
        nebula
      ];
      environment.etc."nt/a.yml".text = config {
        name = "a";
        lighthouse = true;
        inbound = [
          (rule 4443 "tcp" { group = "mg:bootstrap"; })
          (rule 4443 "tcp" { group = "dev"; })
          (rule "any" "icmp" { group = "dev"; })
        ];
      };
      environment.etc."nt/b.yml".text = config {
        name = "b";
        inbound = [ (rule "any" "any" { host = "any"; }) ];
      };
      environment.etc."nt/c.yml".text = config {
        name = "c";
        inbound = [ (rule "any" "icmp" { group = "dev"; }) ];
      };
    };

  testScript = ''
    import time

    results = {}

    def until(cmd, ok=True, timeout=45):
        """Seconds until cmd succeeds (ok=True) or fails (ok=False); None after the timeout."""
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout:
            rc, _ = machine.execute(cmd)
            if (rc == 0) == ok:
                return round(time.monotonic() - t0, 1)
            time.sleep(0.5)
        return None

    def never(cmd, seconds=8):
        """True if cmd does not succeed in the given time."""
        return until(cmd, ok=True, timeout=seconds) is None

    def use(cert):
        machine.succeed(f"cp /var/lib/nt/{cert}.crt /var/lib/nt/b-active.crt")
        machine.succeed("systemctl kill -s HUP nebula-b")

    PING_A = "ip netns exec b ping -c 1 -W 1 ${net 1}"
    PING_C = "ip netns exec b ping -c 1 -W 1 ${net 3}"
    API_A = "ip netns exec b socat -T 2 - TCP:${net 1}:4443,connect-timeout=2 </dev/null | grep -q api-ok"

    machine.wait_for_unit("multi-user.target")

    with subtest("network: three namespaces on a bridge"):
        machine.succeed("ip link add br0 type bridge && ip link set br0 up")
        for i, ns in [(1, "a"), (2, "b"), (3, "c")]:
            machine.succeed(f"ip netns add {ns}")
            machine.succeed(f"ip link add v{ns} type veth peer name v{ns}-br")
            machine.succeed(f"ip link set v{ns} netns {ns} && ip link set v{ns}-br master br0 && ip link set v{ns}-br up")
            machine.succeed(f"ip -n {ns} addr add 10.0.0.{i}/24 dev v{ns} && ip -n {ns} link set v{ns} up && ip -n {ns} link set lo up")
        machine.succeed("ip netns exec b ping -c 1 -W 2 10.0.0.1 && ip netns exec b ping -c 1 -W 2 10.0.0.3")

    with subtest("certificates: one key for b, two certificates"):
        machine.succeed("mkdir -p /var/lib/nt && cd /var/lib/nt && nebula-cert ca -name spike")
        machine.succeed("cd /var/lib/nt && nebula-cert sign -name a -networks ${net 1}/24 -groups mg:server && cp a.crt a-active.crt")
        machine.succeed("cd /var/lib/nt && nebula-cert sign -name c -networks ${net 3}/24 -groups srv && cp c.crt c-active.crt")
        machine.succeed("cd /var/lib/nt && nebula-cert keygen -out-key b.key -out-pub b.pub")
        machine.succeed("cd /var/lib/nt && nebula-cert sign -name b -networks ${net 2}/24 -groups mg:bootstrap -in-pub b.pub -out-crt b-boot.crt")
        machine.succeed("cd /var/lib/nt && nebula-cert sign -name b -networks ${net 2}/24 -groups dev -in-pub b.pub -out-crt b-op.crt")
        print(machine.succeed("cd /var/lib/nt && nebula-cert print -path b-boot.crt && nebula-cert print -path b-op.crt"))

    with subtest("start a (lighthouse + API) and c"):
        for ns in ["a", "c"]:
            machine.succeed(f"systemd-run --unit nebula-{ns} ip netns exec {ns} ${nebula}/bin/nebula -config /etc/nt/{ns}.yml")
        machine.wait_until_succeeds("ip -n a addr show nebula1 | grep -q ${net 1}", timeout=30)
        machine.succeed("systemd-run --unit api-a ip netns exec a ${"$"}(command -v socat) TCP-LISTEN:4443,bind=${net 1},fork,reuseaddr SYSTEM:'echo api-ok'")
        machine.succeed("cp /var/lib/nt/b-boot.crt /var/lib/nt/b-active.crt")
        machine.succeed("systemd-run --unit nebula-b ip netns exec b ${nebula}/bin/nebula -config /etc/nt/b.yml")

    with subtest("P1: bootstrap certificate: only the API"):
        results["P1 api reachable after (s)"] = until(API_A)
        results["P1 ping a blocked"] = never(PING_A)
        results["P1 ping c blocked"] = never(PING_C)

    with subtest("P2: upgrade to the operational certificate (SIGHUP)"):
        use("b-op")
        results["P2 ping a after (s)"] = until(PING_A)
        results["P2 ping c after (s)"] = until(PING_C)
        results["P2 api still reachable"] = until(API_A, timeout=10) is not None

    with subtest("P3: downgrade to the bootstrap certificate (SIGHUP)"):
        use("b-boot")
        # Keep traffic on the tunnels: a rehandshake needs incoming traffic (connection_manager.go).
        results["P3 ping c blocked after (s)"] = until(PING_C, ok=False)
        results["P3 ping a blocked after (s)"] = until(PING_A, ok=False)
        results["P3 api still reachable"] = until(API_A, timeout=15) is not None

    with subtest("P4: operational certificate expires; recovery with the bootstrap certificate"):
        machine.succeed("cd /var/lib/nt && nebula-cert sign -name b -networks ${net 2}/24 -groups dev -duration 60s -in-pub b.pub -out-crt b-short.crt")
        t_signed = time.monotonic()
        use("b-short")
        results["P4 ping c with short cert after (s)"] = until(PING_C)
        # Keep traffic; wait for the expiry. Measure from the time of signing.
        t = until(PING_C, ok=False, timeout=120)
        results["P4 ping c blocked, seconds after signing"] = None if t is None else round(time.monotonic() - t_signed, 1)
        results["P4 api with expired own cert"] = until(API_A, timeout=10) is not None
        use("b-boot")
        results["P4 api after fallback to bootstrap (s)"] = until(API_A)

    print(machine.succeed("journalctl -u nebula-a -u nebula-b -u nebula-c --no-pager -o cat | grep -E -i 'refreshed|re-handshak|no longer valid|tearing|refus|expired|invalid|restart' | cut -c1-260 | tail -n 60 || true"))

    print("\n===== spike two-certs: results =====")
    for k, v in results.items():
        print(f"{k:50} {v}")
    print("====================================\n")

    # The properties that ADR-0007 needs.
    assert results["P1 api reachable after (s)"] is not None, "bootstrap certificate cannot reach the API"
    assert results["P1 ping a blocked"] and results["P1 ping c blocked"], "bootstrap certificate reaches more than the API"
    assert results["P2 ping a after (s)"] is not None and results["P2 ping c after (s)"] is not None, "upgrade failed"
    assert results["P3 ping c blocked after (s)"] is not None, "downgrade did not remove access"
    assert results["P3 api still reachable"], "API not reachable after downgrade"
    assert results["P4 ping c blocked, seconds after signing"] is not None, "expired certificate keeps access"
    assert results["P4 api after fallback to bootstrap (s)"] is not None, "no recovery with the bootstrap certificate"
  '';
}
