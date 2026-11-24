# Spike resolved (release 0.4, plans/21, questions 86-87; plans/spikes/resolved.md).
# One Nebula host (lighthouse) makes the tun device mg0 with 10.87.0.1. dnsmasq stands in for the stub resolver of
# the agent. The test sets the link DNS of systemd-resolved for mg0 and checks:
#   R1 a per-link server on the own overlay address, port 53, answers the routing domain ~home.internal;
#   R2 the high-port variants (127.0.0.1:5353, 10.87.0.1:5353);
#   R3 only the zone goes to the link server (split);
#   R4 resolvectl works from a process with only CAP_NET_ADMIN, and fails without it;
#   R5 the link DNS after a restart of Nebula (a new tun device);
#   R6 resolvectl revert;
#   R7 a polkit rule for one system user (the user of `magrathea nebula`) permits resolvectl without root.
{ nebula }:
let
  conf = builtins.toJSON {
    pki = {
      ca = "/var/lib/nt/ca.crt";
      cert = "/var/lib/nt/a.crt";
      key = "/var/lib/nt/a.key";
    };
    listen = {
      host = "0.0.0.0";
      port = 4242;
    };
    tun.dev = "mg0";
    lighthouse.am_lighthouse = true;
    firewall = {
      outbound = [
        {
          port = "any";
          proto = "any";
          host = "any";
        }
      ];
      inbound = [ ];
    };
  };
in
{
  name = "spike-resolved";

  nodes.machine =
    { pkgs, ... }:
    {
      services.resolved.enable = true;
      networking.useNetworkd = true;
      environment.systemPackages = [
        pkgs.dnsmasq
        pkgs.dig
        nebula
      ];
      environment.etc."nt/a.yml".text = conf;
      users.users.neb = {
        isSystemUser = true;
        group = "neb";
      };
      users.groups.neb = { };
      # R7: only the user neb, only the link settings of resolved.
      security.polkit.enable = true;
      security.polkit.extraConfig = ''
        polkit.addRule(function(action, subject) {
          if (subject.user == "neb" &&
              (action.id == "org.freedesktop.resolve1.set-dns-servers" ||
               action.id == "org.freedesktop.resolve1.set-domains" ||
               action.id == "org.freedesktop.resolve1.revert")) {
            return polkit.Result.YES;
          }
        });
      '';
    };

  testScript = ''
    results = {}

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def resolves(name, want="10.87.0.9"):
        rc, out = machine.execute(f"resolvectl query --cache=no --legend=no {name} 2>&1")
        return rc == 0 and want in out, out.strip()

    def dnsmasq(addr, port, name):
        machine.succeed("systemctl stop dnsmasq-spike 2>/dev/null || true")
        machine.succeed(
            "systemd-run --unit dnsmasq-spike dnsmasq --keep-in-foreground --no-resolv --no-hosts --log-queries "
            f"--log-facility=- --bind-interfaces --listen-address={addr} --port={port} "
            f"--address=/{name}/10.87.0.9"
        )
        machine.wait_until_succeeds(f"ss -lun | grep -q '{addr}:{port}'", timeout=20)

    def queries():
        return machine.succeed("journalctl -u dnsmasq-spike -o cat --no-pager | grep -c 'query\\[' || true").strip()

    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("systemd-resolved.service")

    with subtest("Nebula with mg0"):
        machine.succeed("mkdir -p /var/lib/nt && cd /var/lib/nt && nebula-cert ca -name ca -out-crt ca.crt -out-key ca.key")
        machine.succeed("cd /var/lib/nt && nebula-cert sign -ca-crt ca.crt -ca-key ca.key -name a -networks 10.87.0.1/16")
        machine.succeed("systemd-run --unit nebula-a ${nebula}/bin/nebula -config /etc/nt/a.yml")
        machine.wait_until_succeeds("ip -4 addr show dev mg0 | grep -q 10.87.0.1", timeout=30)

    with subtest("R1: link server on the own overlay address :53"):
        dnsmasq("10.87.0.1", 53, "x.home.internal")
        machine.succeed("resolvectl dns mg0 10.87.0.1 && resolvectl domain mg0 '~home.internal'")
        show("resolvectl status mg0", machine.succeed("resolvectl status mg0"))
        ok, out = resolves("x.home.internal")
        results["R1 own overlay address :53"] = ok
        show("R1 query", out)
        rc, out = machine.execute("getent ahosts x.home.internal")
        results["R1 getent (nss-resolve or stub 127.0.0.53)"] = rc == 0 and "10.87.0.9" in out

    with subtest("R3: only the zone goes to the link server"):
        before = queries()
        machine.execute("resolvectl query --cache=no example.org 2>&1")
        machine.execute("resolvectl query --cache=no y.other.internal 2>&1")
        results["R3 queries outside the zone at the link server"] = int(queries()) - int(before)
        show("dnsmasq log", machine.succeed("journalctl -u dnsmasq-spike -o cat --no-pager | tail -n 10"))

    with subtest("R2: high ports"):
        for addr in ["127.0.0.1", "10.87.0.1"]:
            dnsmasq(addr, 5353, "x.home.internal")
            machine.succeed(f"resolvectl dns mg0 {addr}:5353")
            ok, out = resolves("x.home.internal")
            results[f"R2 {addr}:5353"] = ok
            show(f"R2 {addr}:5353", out)
        dnsmasq("10.87.0.1", 53, "x.home.internal")
        machine.succeed("resolvectl dns mg0 10.87.0.1")

    with subtest("R4: resolvectl with only CAP_NET_ADMIN, and without it"):
        run = "systemd-run --wait --pipe -p User=nobody -p DynamicUser=no "
        rc, out = machine.execute(run + "-p AmbientCapabilities=CAP_NET_ADMIN -p CapabilityBoundingSet=CAP_NET_ADMIN "
                                  "resolvectl domain mg0 '~home.internal' 2>&1")
        results["R4 with CAP_NET_ADMIN"] = rc == 0
        show("R4 with", out)
        rc, out = machine.execute(run + "resolvectl domain mg0 '~home.internal' 2>&1")
        results["R4 without a capability: refused"] = rc != 0
        show("R4 without", out)

    with subtest("R7: polkit rule for the user neb"):
        run = "systemd-run --wait --pipe -p User=neb "
        rc, out = machine.execute(run + "sh -c 'resolvectl dns mg0 10.87.0.1 && resolvectl domain mg0 ~home.internal' 2>&1")
        results["R7 user neb with the polkit rule"] = rc == 0
        show("R7 neb", out)
        rc, out = machine.execute(run + "resolvectl dns eth0 10.87.0.1 2>&1")
        results["R7 neb can also change another link (eth0)"] = rc == 0
        show("R7 neb eth0", out)
        machine.execute("resolvectl revert eth0")
        rc, out = machine.execute(run + "resolvectl llmnr mg0 no 2>&1")
        results["R7 neb: other actions refused (llmnr)"] = rc != 0

    with subtest("R5: link DNS after a restart of Nebula"):
        machine.succeed("systemctl stop nebula-a")
        machine.wait_until_fails("ip link show mg0", timeout=30)
        machine.succeed("systemctl reset-failed nebula-a || true")
        machine.succeed("systemd-run --unit nebula-a ${nebula}/bin/nebula -config /etc/nt/a.yml")
        machine.wait_until_succeeds("ip -4 addr show dev mg0 | grep -q 10.87.0.1", timeout=30)
        machine.sleep(2)
        out = machine.succeed("resolvectl status mg0")
        show("R5 status after restart", out)
        results["R5 link DNS kept after restart"] = "10.87.0.1" in out
        dnsmasq("10.87.0.1", 53, "x.home.internal")
        machine.succeed("resolvectl dns mg0 10.87.0.1 && resolvectl domain mg0 '~home.internal'")
        ok, _ = resolves("x.home.internal")
        results["R5 resolves after setting it again"] = ok

    with subtest("R6: revert"):
        machine.succeed("resolvectl revert mg0")
        out = machine.succeed("resolvectl status mg0")
        show("R6 status after revert", out)
        results["R6 revert removes the link DNS"] = "10.87.0.1" not in out
        ok, _ = resolves("x.home.internal")
        results["R6 the zone does not resolve after revert"] = not ok

    print("\n===== spike resolved: results =====")
    for k, v in results.items():
        print(f"{k:55} {v}")
    print("===================================\n")

    assert results["R1 own overlay address :53"], "resolved does not use a link server on the own overlay address"
    assert results["R3 queries outside the zone at the link server"] == 0, "split DNS sends other names to the link"
    assert results["R7 user neb with the polkit rule"], "the polkit rule does not permit resolvectl"
    assert results["R4 without a capability: refused"], "resolvectl works without a capability"
    assert results["R5 resolves after setting it again"]
    assert results["R6 revert removes the link DNS"]
  '';
}
