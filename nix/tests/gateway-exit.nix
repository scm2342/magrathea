# Release 0.15 (plan 31): one host (gwx) is the gateway of a route to its own uplink network (homelan, VLAN 2) and an
# exit node (home): the setup of a home gateway of a plain Nebula network. The laptop has the route and the full
# tunnel at the same time: it reaches the NAS of the home network through the route and the "internet" through the
# exit node. The phone has only the exit node: it reaches the internet, not the home network (the exit node blocks
# the networks on its links, F27). Release 0.40 (plan 47 §6.2): the laptop of alice as an exit node waits for its
# carrier grant, and the withdrawal stops the role at once. Release 0.41 (plan 54): the local hooks on gwx (the
# events, the data of the exit node, a hook that the group can write does not run), and the diagnosis of a drop of
# another firewall (the warning in the device list, without the names of the host firewall).
{ magratheaModule, magrathea }:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
  nginx = text: {
    services.nginx.enable = true;
    services.nginx.virtualHosts.default = {
      default = true;
      locations."/".return = "200 '${text}'";
    };
    networking.firewall.allowedTCPPorts = [ 80 ];
  };
in
{
  name = "gateway-exit";

  nodes = {
    server = {
      imports = [ common ];
      services.magrathea.server.enable = true;
    };
    laptop =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.agent.enable = true;
        services.magrathea.agent.users = [ "alice" ];
        services.magrathea.agent.settingsUsers = [ "alice" ]; # magrathea exit use
        users.users.alice.isNormalUser = true;
        environment.systemPackages = [
          pkgs.oath-toolkit
          pkgs.nftables # the kill switch
        ];
      };
    phone = {
      imports = [ common ];
      services.magrathea.agent.enable = true;
    };
    # The home gateway: the overlay on eth1 (VLAN 1), its uplink network on eth2 (VLAN 2) with the default route.
    gwx =
      { pkgs, ... }:
      {
        imports = [ common ];
        environment.systemPackages = [ pkgs.nftables ];
        virtualisation.vlans = [
          1
          2
        ];
        # eth2 has the address of the test driver (192.168.2.<number of the VM>); no second one (a conflict).
        networking.defaultGateway = {
          address = "192.168.2.254";
          interface = "eth2";
        };
        services.magrathea.agent.enable = true;
        # Plan 54: the local hooks; a hook that the group can write does not run.
        services.magrathea.hooks.enable = true;
        environment.etc."magrathea/hooks.d/10-log" = {
          mode = "0755";
          text = ''
            #!/bin/sh
            echo "$1 $MAGRATHEA_HOOK_VERSION" >> /run/hook-events
            cat > "/run/hook-$1.json"
          '';
        };
        environment.etc."magrathea/hooks.d/20-group-writable" = {
          mode = "0775";
          text = ''
            #!/bin/sh
            touch /run/hook-group-writable-ran
          '';
        };
      };
    # The NAS in the home network.
    nas = {
      imports = [ (nginx "nas") ];
      virtualisation.vlans = [ 2 ];
      networking.interfaces.eth1.ipv4.addresses = [
        {
          address = "192.168.2.10";
          prefixLength = 24;
        }
      ];
    };
    # The router of the home network and a service of the "internet" behind it.
    inet = {
      imports = [ (nginx "web") ];
      virtualisation.vlans = [ 2 ];
      networking.interfaces.eth1.ipv4.addresses = [
        {
          address = "192.168.2.254";
          prefixLength = 24;
        }
        {
          address = "203.0.113.80";
          prefixLength = 32;
        }
      ];
    };
  };

  testScript = ''
    import json
    import re
    import shlex

    start_all()
    for m in (server, laptop, phone, gwx, nas, inet):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    def copy_join(text, machine, path):
        text = text.strip()
        assert "'" not in text
        machine.succeed(f"echo '{text}' > {path}")

    def addr(m, dev):
        found = re.search(r"inet (\S+)/", m.succeed(f"ip -4 -o addr show dev {dev}"))
        assert found is not None, dev
        return found.group(1)

    def diagnose():
        for m in (server, laptop, phone, gwx):
            for unit in ("magrathea-nebula", "magrathea-agent", "magrathea-server"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 25")
                show(f"{m.name} {unit}", out)
        _, out = gwx.execute("cat /var/lib/magrathea/current/routing.json; nft list table inet magrathea; "
                             "sysctl net.ipv4.ip_forward; ip route; ip rule")
        show("gwx routing", out)
        for m in (laptop, phone):
            _, out = m.execute("ip route; ip rule; ip route show table 4647; "
                               "grep -A12 unsafe_routes /var/lib/magrathea/current/nebula.yml; magrathea exit")
            show(f"{m.name} routes", out)

    used_codes = []

    def login(step_up=False):
        code = laptop.succeed("oathtool --totp -b $(cat /home/alice/totp)").strip()
        while code in used_codes:
            laptop.sleep(5)
            code = laptop.succeed("oathtool --totp -b $(cat /home/alice/totp)").strip()
        used_codes.append(code)
        flag = "-step-up " if step_up else ""
        laptop.succeed(f"echo {code} | " + as_alice(f"magrathea login {flag}-password-file /tmp/pass"))

    alice = lambda cmd: laptop.succeed(as_alice("magrathea " + cmd))
    server_ip = addr(server, "eth1")
    nas_get = "curl -sf --max-time 3 http://192.168.2.10/ | grep -q nas"
    web_get = "curl -sf --max-time 3 http://203.0.113.80/ | grep -q web"

    try:
        with subtest("network, the owner, the home gateway and the phone"):
            server.succeed(f"magrathea-server-init -network home -owner alice -node-name n1 -endpoint {server_ip} "
                           "-cidr4 10.87.0.0/16 -no-offline-root")
            server.wait_for_open_port(4242)
            copy_join(server.succeed("cat /var/lib/magrathea-server/owner.mgjoin"), laptop, "/tmp/owner.mgjoin")
            for m in (laptop, phone, gwx):
                m.wait_until_succeeds(f"ping -c 1 -W 1 {server_ip}", timeout=120)
            # gwx reaches both directly (its uplink network and its default route).
            show("gwx routes", gwx.succeed("ip -4 addr; ip route"))
            gwx.wait_until_succeeds(nas_get, timeout=60)
            gwx.wait_until_succeeds(web_get, timeout=60)
            laptop.succeed("magrathea-join -yes -name laptop /tmp/owner.mgjoin")
            laptop.wait_for_file("/run/magrathea-agent/agent.sock")
            laptop.succeed("echo 'a long password of alice' > /tmp/pass && chmod 0644 /tmp/pass")
            laptop.succeed(
                "mkfifo /tmp/code && chmod 0666 /tmp/code && "
                "(" + as_alice("magrathea credential -password-file /tmp/pass -totp-secret-out /home/alice/totp setup")
                + " 0<>/tmp/code > /tmp/setup.out 2>&1; echo $? > /tmp/setup.rc) & "
                "for i in $(seq 600); do test -s /home/alice/totp && break; sleep 0.1; done; "
                "oathtool --totp -b $(cat /home/alice/totp) > /tmp/code; "
                "for i in $(seq 600); do test -s /tmp/setup.rc && break; sleep 0.1; done"
            )
            assert laptop.succeed("cat /tmp/setup.rc").strip() == "0", laptop.succeed("cat /tmp/setup.out")
            used_codes.append(laptop.succeed("oathtool --totp -b $(cat /home/alice/totp)").strip())
            login()
            alice("admin -yes profile put -name gateways")
            alice("admin -yes profile put -name phones")
            alice("admin -yes token create -profile gateways -out /tmp/gwx.mgjoin")
            copy_join(laptop.succeed("cat /tmp/gwx.mgjoin"), gwx, "/tmp/gwx.mgjoin")
            gwx.succeed("magrathea-join -yes -name gwx /tmp/gwx.mgjoin")
            gwx.wait_until_succeeds("ip -4 addr show dev mg0 | grep -q 10.87", timeout=60)
            alice("admin -yes token create -profile phones -out /tmp/phone.mgjoin")
            copy_join(laptop.succeed("cat /tmp/phone.mgjoin"), phone, "/tmp/phone.mgjoin")
            phone.succeed("magrathea-join -yes -name phone /tmp/phone.mgjoin")
            phone.wait_until_succeeds("ip -4 addr show dev mg0 | grep -q 10.87", timeout=60)
            for m in (laptop, phone):
                m.fail(nas_get)
                m.fail(web_get)

        with subtest("gwx: the gateway of homelan (its uplink network) and the exit node home"):
            login(step_up=True)
            show("route put", alice("admin -yes route put -name homelan -cidr 192.168.2.0/24 -gateway gwx"))
            login(step_up=True)
            alice("admin -yes group create remote")
            alice("admin -yes device groups laptop remote")
            alice("admin -yes device groups phone remote")
            alice("admin -yes exit put -name home -device gwx")
            alice("admin -yes exit offer -group remote -mode default-on -exits home")
            laptop.succeed("printf 'allow from group:remote to exit:home any\\n"
                           "allow from device:laptop to route:homelan tcp/80\\n' > /tmp/policy.mgpolicy")
            alice("admin -yes policy set /tmp/policy.mgpolicy")
            show("route list", alice("admin -yes route list"))
            show("exit list", alice("admin -yes exit list"))

        with subtest("the laptop: the full tunnel and the route at the same time"):
            laptop.wait_until_succeeds(web_get, timeout=120)
            assert "Exit node:   home" in alice("exit")
            laptop.wait_until_succeeds(nas_get, timeout=120)
            # Both at once, several times.
            for _ in range(3):
                laptop.succeed(web_get)
                laptop.succeed(nas_get)
            show("gwx routing", gwx.succeed("nft list table inet magrathea; ip rule; ip route"))

        with subtest("the phone: the internet through the exit node, not the home network"):
            phone.wait_until_succeeds(web_get, timeout=120)
            phone.fail(nas_get)
            # Also not the router of the home network (a network on a link of the exit node, F27).
            phone.fail("curl -sf --max-time 3 http://192.168.2.254/")

        with subtest("S-243: the forwarding of Magrathea is only for the overlay, not between the other interfaces"):
            # Magrathea turned the forwarding of gwx on; the server (VLAN 1) sends to the NAS (VLAN 2) through gwx,
            # outside the overlay, and the NAS has the route back. The table magrathea drops it.
            show("gwx forwarding", gwx.succeed("sysctl net.ipv4.ip_forward; nft list table inet magrathea"))
            assert "chain forwarding_v4" in gwx.succeed("nft list table inet magrathea"), "the forwarding was on before"
            server.succeed(f"ip route replace 192.168.2.10/32 via {addr(gwx, 'eth1')}")
            nas.succeed(f"ip route replace {addr(server, 'eth1')}/32 via {addr(gwx, 'eth2')}")
            server.fail(nas_get)
            out = gwx.succeed("nft list table inet magrathea | grep 'other forwarding'")
            show("gwx other forwarding", out)
            assert re.search(r"packets [1-9]", out), out
            server.succeed("ip route del 192.168.2.10/32")

        with subtest("the route alone: without the full tunnel, the laptop still reaches the NAS"):
            alice("exit use off")
            laptop.wait_until_fails(web_get, timeout=60)
            laptop.succeed(nas_get)
            alice("exit use home")
            laptop.wait_until_succeeds(web_get, timeout=60)
            laptop.succeed(nas_get)

        with subtest("a fixed listen port (question 167) with the kill switch: the tunnels and the full tunnel work"):
            login(step_up=True)
            alice("admin -yes exit offer -group remote -mode required -exits home")
            alice("admin -yes setting set -device laptop listen.port 4243")
            alice("admin -yes setting set -device laptop listen.advertise 192.0.2.7:4243")
            laptop.wait_until_succeeds("ss -ulpn | grep -q ':4243 '", timeout=90)
            # Two change sets, two configurations: the port can come first (the full check found it).
            laptop.wait_until_succeeds("grep -q '192.0.2.7:4243' /var/lib/magrathea/current/nebula.yml", timeout=90)
            laptop.wait_until_succeeds("nft list table inet magrathea | grep -q 'chain output'", timeout=60)
            laptop.wait_until_succeeds(web_get, timeout=90)
            laptop.succeed(nas_get)
            show("laptop listen", laptop.succeed("ss -ulpn | grep 4243; nft list table inet magrathea"))

        with subtest("plan 47 §6.2: a device of a user as an exit node waits for the carrier grant; the withdrawal stops it"):
            # A new network requires the carrier grant (question 339); the laptop is the device of alice.
            alice("admin -yes exit put -name lap -device laptop")
            laptop.wait_until_succeeds("magrathea consent show carrier -no-pager | grep -q 'the exit node lap'", timeout=90)
            show("the carrier grant of the laptop", laptop.succeed("magrathea consent show carrier -no-pager"))
            laptop.sleep(10)
            laptop.fail("grep -q '\"exit\": true' /var/lib/magrathea/current/routing.json")
            out = laptop.succeed("echo yes | magrathea consent accept carrier")
            show("accept", out)
            laptop.wait_until_succeeds("grep -q '\"exit\": true' /var/lib/magrathea/current/routing.json", timeout=90)
            out = laptop.succeed("echo yes | magrathea consent withdraw carrier")
            show("withdraw", out)
            # At once (the agent writes the generation again before the report to a node).
            laptop.wait_until_fails("grep -q '\"exit\": true' /var/lib/magrathea/current/routing.json", timeout=10)

        with subtest("plan 54: the local hooks of gwx have the events and the data of the exit node"):
            gwx.wait_until_succeeds("grep -q '^routes-changed 1' /run/hook-events", timeout=60)
            show("gwx hook events", gwx.succeed("cat /run/hook-events; journalctl -u magrathea-hooks --no-pager | tail -n 20"))
            gwx.succeed("grep -q '^start 1' /run/hook-events")
            ev = json.loads(gwx.succeed("cat /run/hook-routes-changed.json"))
            assert ev["version"] == 1 and ev["event"] == "routes-changed", ev
            assert ev["gateway"]["exit_node"] and ev["interface"] == "mg0", ev
            assert any(r["name"] == "homelan" for r in ev["gateway"]["routes"]), ev
            gwx.fail("test -e /run/hook-group-writable-ran")
            gwx.succeed("journalctl -u magrathea-hooks --no-pager | grep -q 'the group or the others can write it'")
            print(gwx.succeed("magrathea hooks -print"))

        with subtest("plan 54: a forward chain of another table with the policy drop: a warning without its names"):
            gwx.succeed("nft add table ip hostfw && "
                        "nft add chain ip hostfw hostforward '{ type filter hook forward priority 0; policy drop; }'")
            gwx.wait_until_succeeds("grep -q other-drop-forward /run/magrathea/firewall.json", timeout=60)
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes device list") + " | grep gwx | grep -q "
                                       "'another firewall of the host can drop the forwarded traffic'", timeout=240)
            out = alice("admin -yes device list")
            show("device list", out)
            assert "hostfw" not in out and "hostforward" not in out, out
            gwx.succeed("journalctl -u magrathea-nebula --no-pager | grep 'another firewall' | grep -q 'table ip hostfw'")
            gwx.succeed("magrathea gateway check | grep -q 'table ip hostfw, chain hostforward (policy drop)'")
            rules = gwx.succeed("magrathea gateway rules -mode protect")
            assert "table inet magrathea_host {" in rules and "masquerade" not in rules, rules
            gwx.succeed("magrathea gateway rules | nft -c -f -")  # S-246: a valid script for the table magrathea_host
            gwx.succeed("nft delete table ip hostfw")
    except Exception:
        diagnose()
        raise
  '';
}
