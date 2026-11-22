# Smoke test for the test environment (ADR-0032): two network namespaces in one VM, connected by a veth pair.
# Nebula runs in each namespace. Host b reaches the lighthouse a through the overlay.
{ nebula }:
let
  common = ''
    listen:
      host: 0.0.0.0
      port: 4242
    tun:
      dev: nebula1
    firewall:
      outbound:
        - { port: any, proto: any, host: any }
      inbound:
        - { port: any, proto: icmp, host: any }
  '';
in
{
  name = "netns-smoke";

  nodes.machine =
    { pkgs, ... }:
    {
      environment.systemPackages = [
        pkgs.iproute2
        nebula
      ];
      environment.etc."nebula-test/a.yml".text = ''
        pki: { ca: /var/lib/nt/ca.crt, cert: /var/lib/nt/a.crt, key: /var/lib/nt/a.key }
        lighthouse: { am_lighthouse: true }
        ${common}
      '';
      environment.etc."nebula-test/b.yml".text = ''
        pki: { ca: /var/lib/nt/ca.crt, cert: /var/lib/nt/b.crt, key: /var/lib/nt/b.key }
        static_host_map: { "192.168.100.1": ["10.0.0.1:4242"] }
        lighthouse: { am_lighthouse: false, hosts: ["192.168.100.1"] }
        ${common}
      '';
    };

  testScript = ''
    machine.wait_for_unit("multi-user.target")

    with subtest("namespaces and veth"):
        machine.succeed("ip netns add a && ip netns add b")
        machine.succeed("ip link add va type veth peer name vb")
        machine.succeed("ip link set va netns a && ip link set vb netns b")
        machine.succeed("ip -n a addr add 10.0.0.1/24 dev va && ip -n a link set va up && ip -n a link set lo up")
        machine.succeed("ip -n b addr add 10.0.0.2/24 dev vb && ip -n b link set vb up && ip -n b link set lo up")
        machine.succeed("ip netns exec a ping -c 1 -W 2 10.0.0.2")

    with subtest("certificates"):
        print(machine.succeed("nebula-cert -version"))
        machine.succeed("mkdir -p /var/lib/nt && cd /var/lib/nt && nebula-cert ca -name smoke")
        machine.succeed("cd /var/lib/nt && nebula-cert sign -name a -networks 192.168.100.1/24")
        machine.succeed("cd /var/lib/nt && nebula-cert sign -name b -networks 192.168.100.2/24")

    with subtest("nebula in each namespace"):
        machine.succeed("systemd-run --unit nebula-a ip netns exec a ${nebula}/bin/nebula -config /etc/nebula-test/a.yml")
        machine.succeed("systemd-run --unit nebula-b ip netns exec b ${nebula}/bin/nebula -config /etc/nebula-test/b.yml")
        machine.wait_until_succeeds("ip netns exec b ping -c 1 -W 1 192.168.100.1", timeout=60)
        print(machine.succeed("ip -n b addr show nebula1"))
        print(machine.succeed("journalctl -u nebula-b --no-pager | tail -n 20"))
  '';
}
