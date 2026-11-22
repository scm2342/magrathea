# Spike re-adopt (ADR-0009, plans/spikes/re-adopt.md).
# A throwaway agent (spikes/readopt) starts Nebula as a child process in namespace b, or re-adopts a Nebula that
# runs, and supervises it through the local control socket. The test kills the agent under systemd with different
# settings and measures if the tunnel b -> a (lighthouse) survives.
{ nebula, agent }:
let
  net = n: "192.168.100.${toString n}";
  base =
    name: lighthouse:
    builtins.toJSON (
      {
        pki = {
          ca = "/var/lib/nt/ca.crt";
          cert = "/var/lib/nt/${name}.crt";
          key = "/var/lib/nt/${name}.key";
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
              host = "any";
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
  name = "spike-readopt";

  nodes.machine =
    { pkgs, ... }:
    {
      environment.systemPackages = [
        pkgs.iproute2
        pkgs.procps
        nebula
        agent
      ];
      environment.etc."nt/a.json".text = base "a" true;
      environment.etc."nt/b.json".text = base "b" false;
    };

  testScript = ''
    import re, time

    results = {}
    NEBULA_B = "bin/nebula -config /var/lib/nt/b.yml$"

    def until(cmd, ok=True, timeout=45):
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout:
            rc, _ = machine.execute(cmd)
            if (rc == 0) == ok:
                return round(time.monotonic() - t0, 1)
            time.sleep(0.5)
        return None

    def nebula_pid():
        rc, out = machine.execute(f"pgrep -f '{NEBULA_B}'")
        return out.strip() if rc == 0 else None

    def during_ping(action, count=75, interval=0.2):
        unit = f"ping-{time.monotonic_ns()}"
        machine.succeed(f"systemd-run --unit {unit} -p StandardOutput=file:/tmp/{unit}.txt ip netns exec b $(command -v ping) -i {interval} -c {count} -W 1 ${net 1}")
        time.sleep(2)
        action()
        machine.wait_until_fails(f"systemctl is-active {unit}", timeout=int(count * interval) + 20)
        out = machine.succeed(f"cat /tmp/{unit}.txt")
        m = re.search(r"(\d+) packets transmitted, (\d+) received", out)
        assert m is not None, out
        return int(m.group(1)) - int(m.group(2))

    def start_agent(unit, killmode, output):
        machine.succeed(
            f"systemd-run --unit {unit} -p Restart=always -p RestartSec=1 -p KillMode={killmode} "
            f"ip netns exec b ${agent}/bin/readopt -nebula ${nebula}/bin/nebula -config /var/lib/nt/b.yml -output {output}"
        )
        machine.wait_until_succeeds("ip netns exec b ping -c 1 -W 1 ${net 1}", timeout=60)

    def stop_agent(unit):
        machine.succeed(f"systemctl stop {unit}")
        machine.execute(f"pkill -f '{NEBULA_B}'")
        machine.wait_until_fails(f"pgrep -f '{NEBULA_B}'", timeout=30)

    def agent_log(unit):
        return machine.succeed(f"journalctl -u {unit} --no-pager -o cat | grep -E 'AGENT|STARTED|READOPTED|RELOAD|UNREACHABLE|RESTART|CHILD-EXIT' || true")

    def kill_agent(unit):
        return lambda: machine.succeed(f"systemctl kill -s KILL --kill-whom=main {unit}")

    machine.wait_for_unit("multi-user.target")

    with subtest("setup: namespaces, certificates, lighthouse a"):
        machine.succeed("ip netns add a && ip netns add b && ip link add va type veth peer name vb")
        machine.succeed("ip link set va netns a && ip link set vb netns b")
        machine.succeed("ip -n a addr add 10.0.0.1/24 dev va && ip -n a link set va up && ip -n a link set lo up")
        machine.succeed("ip -n b addr add 10.0.0.2/24 dev vb && ip -n b link set vb up && ip -n b link set lo up")
        machine.succeed("mkdir -p /var/lib/nt && cd /var/lib/nt && nebula-cert ca -name spike")
        for host, i in [("a", 1), ("b", 2)]:
            machine.succeed(f"cd /var/lib/nt && nebula-cert sign -name {host} -networks 192.168.100.{i}/24 && cp /etc/nt/{host}.json {host}.yml")
        machine.succeed("systemd-run --unit nebula-a ip netns exec a ${nebula}/bin/nebula -config /var/lib/nt/a.yml")

    with subtest("S1: KillMode=control-group (default), agent killed"):
        start_agent("agent-s1", "control-group", "file")
        pid = nebula_pid()
        results["S1 lost packets of 75"] = during_ping(kill_agent("agent-s1"))
        results["S1 same nebula process"] = nebula_pid() == pid
        print(agent_log("agent-s1"))
        stop_agent("agent-s1")

    with subtest("S2: KillMode=process, child logs to a file, agent killed"):
        start_agent("agent-s2", "process", "file")
        pid = nebula_pid()
        results["S2 lost packets of 75"] = during_ping(kill_agent("agent-s2"))
        results["S2 same nebula process"] = nebula_pid() == pid
        log = agent_log("agent-s2")
        print(log)
        results["S2 re-adopted"] = "READOPTED" in log
        results["S2 reload through socket"] = "RELOAD-OK" in log

    with subtest("S4: re-adopted Nebula crashes; the agent restarts it"):
        pid = nebula_pid()
        machine.succeed(f"kill -9 {pid}")
        t = until("ip netns exec b ping -c 1 -W 1 ${net 1}", ok=False, timeout=10)
        results["S4 tunnel back after crash (s)"] = until("ip netns exec b ping -c 1 -W 1 ${net 1}", timeout=60)
        results["S4 new nebula process"] = nebula_pid() not in (None, pid)
        print(agent_log("agent-s2"))
        stop_agent("agent-s2")

    with subtest("S3: KillMode=process, child logs through a pipe of the agent, agent killed"):
        start_agent("agent-s3", "process", "pipe")
        pid = nebula_pid()
        results["S3 lost packets of 75"] = during_ping(kill_agent("agent-s3"))
        results["S3 same nebula process"] = nebula_pid() == pid
        print(agent_log("agent-s3"))
        stop_agent("agent-s3")

    print("\n===== spike re-adopt: results =====")
    for k, v in results.items():
        print(f"{k:45} {v}")
    print("===================================\n")

    assert results["S2 lost packets of 75"] <= 2, "tunnel lost although Nebula should survive"
    assert results["S2 same nebula process"] and results["S2 re-adopted"], "no re-adoption"
    assert results["S2 reload through socket"], "reload through the control socket failed"
    assert results["S4 tunnel back after crash (s)"] is not None and results["S4 new nebula process"], "no restart after crash"
  '';
}
