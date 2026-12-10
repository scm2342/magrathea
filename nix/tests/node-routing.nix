# Release 0.9.5 (plan 27, ADR-0038): a server node as a subnet gateway and as an exit node, behind a gate. The
# server node n1 is also on a site network (VLAN 2, the web server site) and on an "internet" (VLAN 3, the web
# server web with a public test address). Without the gate, the FSM refuses the route; with the gate (critical), the
# laptop reaches the site through n1 (NAT) and the internet through n1 (the full tunnel of the exit node); with the
# gate off again, the compiler ignores them and n1 removes its table.
{ magratheaModule, magrathea }:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
in
{
  name = "node-routing";

  nodes = {
    server =
      { pkgs, ... }:
      {
        imports = [ common ];
        environment.systemPackages = [ pkgs.nftables ]; # the test reads the table
        virtualisation.vlans = [
          1
          2
          3
        ];
        networking.interfaces.eth3.ipv4.addresses = [
          {
            address = "198.51.100.1";
            prefixLength = 24;
          }
        ];
        networking.defaultGateway = {
          address = "198.51.100.10";
          interface = "eth3";
        };
        services.magrathea.server.enable = true;
      };
    laptop =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.agent.enable = true;
        services.magrathea.agent.users = [ "alice" ];
        users.users.alice.isNormalUser = true;
        environment.systemPackages = [
          pkgs.oath-toolkit
          pkgs.curl
        ];
      };
    # The site: no route to the overlay (NAT on the server node).
    site = {
      virtualisation.vlans = [ 2 ];
      services.nginx.enable = true;
      services.nginx.virtualHosts.site = {
        default = true;
        locations."/".return = "200 'site'";
      };
      networking.firewall.allowedTCPPorts = [ 80 ];
    };
    # The "internet" behind the exit node.
    web = {
      virtualisation.vlans = [ 3 ];
      networking.interfaces.eth1.ipv4.addresses = [
        {
          address = "198.51.100.10";
          prefixLength = 24;
        }
        # The service of the "internet": an address that the exit node reaches through its default route (web is
        # its router), not on its link: from release 0.14 (F27), the exit node blocks the networks on its links.
        {
          address = "203.0.113.80";
          prefixLength = 32;
        }
      ];
      services.nginx.enable = true;
      services.nginx.virtualHosts.web = {
        default = true;
        locations."/".return = "200 'web'";
      };
      networking.firewall.allowedTCPPorts = [ 80 ];
    };
  };

  testScript = ''
    import re
    import shlex

    start_all()
    for m in (server, laptop, site, web):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    def copy_join(text, machine, path):
        text = text.strip()
        assert "'" not in text
        machine.succeed(f"echo '{text}' > {path}")

    def addr(m, dev, prefix=r"\S+"):
        found = re.search(r"inet (" + prefix + r")/", m.succeed(f"ip -4 -o addr show dev {dev}"))
        assert found is not None, dev
        return found.group(1)

    def diagnose():
        for m, units in ((server, ("magrathea-server", "magrathea-server-nebula")),
                         (laptop, ("magrathea-agent", "magrathea-nebula"))):
            for unit in units:
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 30")
                show(f"{m.name} {unit}", out)
        _, out = server.execute("cat /var/lib/magrathea-server/nebula/current/routing.json; nft list table inet magrathea; "
                                "sysctl net.ipv4.ip_forward; ip route")
        show("server routing", out)
        _, out = laptop.execute("ip route; ip rule; ip route show table 4647; "
                                "grep -A12 unsafe_routes /var/lib/magrathea/current/nebula.yml; magrathea exit")
        show("laptop routes", out)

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
    site_ip = addr(site, "eth1")
    server_site_ip = addr(server, "eth2")
    web_get = "curl -sf --max-time 3 http://203.0.113.80/ | grep -q web"

    try:
        with subtest("network, the laptop of the owner, credentials"):
            server.succeed(f"magrathea-server-init -network home -owner alice -node-name n1 -endpoint {server_ip} "
                           "-cidr4 10.87.0.0/16 -no-offline-root")
            server.wait_for_open_port(4242)
            copy_join(server.succeed("cat /var/lib/magrathea-server/owner.mgjoin"), laptop, "/tmp/owner.mgjoin")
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
            laptop.fail(f"curl -sf --max-time 3 http://{site_ip}/")

        with subtest("the gate is off: the route with the server node as a gateway is refused"):
            login(step_up=True)
            rc, out = laptop.execute(as_alice("magrathea admin -yes route put -name office -cidr 192.168.2.0/24 -gateway n1")
                                     + " 2>&1")
            show("route put without the gate", out)
            assert rc != 0 and "off in this network" in out, out
            out = alice("admin -yes node routing on")
            show("node routing on", out)
            assert "critical" in out, out
            assert "Gateways and exit nodes on server nodes: on" in alice("admin -yes node list")

        with subtest("the server node as a gateway (critical): the laptop reaches the site with NAT"):
            login(step_up=True)
            out = alice("admin -yes route put -name office -cidr 192.168.2.0/24 -gateway n1")
            show("route put", out)
            assert "critical" in out and "(a CA host)" in out, out
            login(step_up=True)
            laptop.succeed("echo 'allow from device:laptop to route:office tcp/80' > /tmp/policy.mgpolicy")
            alice("admin -yes policy set /tmp/policy.mgpolicy")
            out = alice("admin -yes route list")
            show("route list", out)
            assert "server node" in out, out
            # The node renews its certificate for the network, and its Nebula sets forwarding and NAT.
            server.wait_until_succeeds("journalctl -u magrathea-server-nebula | "
                                       "grep -q 'gateway: forwarding, NAT and the site block set'", timeout=90)
            server.succeed("grep -q 192.168.2.0/24 /var/lib/magrathea-server/nebula/current/routing.json")
            laptop.wait_until_succeeds(f"curl -sf --max-time 3 http://{site_ip}/ | grep -q site", timeout=90)
            access = site.succeed("cat /var/log/nginx/access.log")
            show("site access log", access)
            assert server_site_ip in access, access

        with subtest("the server node as an exit node (critical): the laptop reaches the internet through it"):
            laptop.fail(web_get)
            login(step_up=True)
            alice("admin -yes group create remote")
            alice("admin -yes device groups laptop remote")
            out = alice("admin -yes exit put -name eu-1 -device n1")
            show("exit put", out)
            assert "critical" in out, out
            login(step_up=True)
            alice("admin -yes exit offer -group remote -mode default-on -exits eu-1")
            laptop.succeed("printf 'allow from device:laptop to route:office tcp/80\\nallow from group:remote to exit:eu-1 any\\n' "
                           "> /tmp/policy.mgpolicy")
            login(step_up=True)
            alice("admin -yes policy set /tmp/policy.mgpolicy")
            out = alice("admin -yes exit list")
            show("exit list", out)
            assert "server node" in out, out
            laptop.wait_until_succeeds(web_get, timeout=120)
            access = web.succeed("cat /var/log/nginx/access.log")
            show("web access log", access)
            assert "198.51.100.1 " in access, access

        with subtest("the gate off: the node is no gateway and no exit node any more"):
            login(step_up=True)
            alice("admin -yes node routing off")
            server.wait_until_succeeds("! nft list table inet magrathea", timeout=90)
            laptop.wait_until_fails(f"curl -sf --max-time 3 http://{site_ip}/", timeout=90)
            # The routes stay in the state.
            assert "office" in alice("admin -yes route list")
    except Exception:
        diagnose()
        raise
  '';
}
