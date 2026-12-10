# Release 0.7 (plans/24): subnet gateways. A server node, the laptop of the owner, a gateway gw (a device of a
# profile) between the overlay and a site network (VLAN 2) with the web server site. Step 0.7a: the route with NAT,
# the policy rule on the gateway (local_cidr), the block of new connections from the site, and the permission of
# them (-site-connections). Step 0.7b: the exit node exitn between the overlay and an "internet" (VLAN 3, the host
# web with a public test address and a private address); the full tunnel of the laptop with the modes default-on
# and required, magrathea exit use, the kill switch and the fallback without it. Step 0.7d: a second gateway gw2
# for the site (the flows move when gw stops), and the reachability matrix (laptop, gw2, exitn to the site and to
# the internet) agrees with the policy.
{ magratheaModule, magrathea }:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
in
{
  name = "routing";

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
        services.magrathea.agent.settingsUsers = [ "alice" ];
        users.users.alice.isNormalUser = true;
        environment.systemPackages = [
          pkgs.oath-toolkit
          pkgs.nftables
        ];
      };
    gw =
      { pkgs, ... }:
      {
      imports = [ common ];
      environment.systemPackages = [ pkgs.nftables ]; # the test reads the table
      virtualisation.vlans = [
        1
        2
      ];
      services.magrathea.agent.enable = true;
    };
    gw2 =
      { pkgs, ... }:
      {
        imports = [ common ];
        environment.systemPackages = [ pkgs.nftables ];
        virtualisation.vlans = [
          1
          2
        ];
        services.magrathea.agent.enable = true;
      };
    exitn =
      { pkgs, ... }:
      {
        imports = [ common ];
        environment.systemPackages = [
          pkgs.nftables
          pkgs.python3 # a service on the exit host (F27)
        ];
        virtualisation.vlans = [
          1
          3
        ];
        networking.interfaces.eth2.ipv4.addresses = [
          {
            address = "198.51.100.1";
            prefixLength = 24;
          }
          {
            address = "192.168.50.1";
            prefixLength = 24;
          }
        ];
        networking.defaultGateway = {
          address = "198.51.100.10";
          interface = "eth2";
        };
        services.magrathea.agent.enable = true;
      };
    # The "internet" behind the exit node: a public test address, and a private network of the exit node.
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
        {
          address = "192.168.50.10";
          prefixLength = 24;
        }
      ];
      services.nginx.enable = true;
      services.nginx.virtualHosts.web = {
        default = true;
        locations."/".return = "200 'web'";
      };
      networking.firewall.allowedTCPPorts = [ 80 ];
    };
    # The site: no route to the overlay (NAT on the gateway).
    site = {
      virtualisation.vlans = [ 2 ];
      services.nginx.enable = true;
      services.nginx.virtualHosts.site = {
        default = true;
        locations."/".return = "200 'site'";
      };
      networking.firewall.allowedTCPPorts = [ 80 ];
    };
  };

  testScript = ''
    import re
    import shlex

    start_all()
    for m in (server, laptop, gw, gw2, site, exitn, web):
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
        for m in (server, laptop, gw, exitn):
            for unit in ("magrathea-nebula", "magrathea-agent", "magrathea-server"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 25")
                show(f"{m.name} {unit}", out)
        _, out = gw.execute("cat /var/lib/magrathea/current/routing.json; nft list table inet magrathea; "
                            "sysctl net.ipv4.ip_forward; ip route")
        show("gw routing", out)
        _, out = laptop.execute("ip route; ip rule; ip route show table 4647; grep -A12 unsafe_routes /var/lib/magrathea/current/nebula.yml; "
                                "cat /var/lib/magrathea/current/routing.json; nft list ruleset; magrathea exit")
        show("laptop routes", out)
        _, out = exitn.execute("cat /var/lib/magrathea/current/routing.json; nft list table inet magrathea")
        show("exitn routing", out)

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
    gw_site_ip = addr(gw, "eth2")

    try:
        with subtest("network, the laptop of the owner, credentials, the gateway"):
            server.succeed(f"magrathea-server-init -network home -owner alice -node-name n1 -endpoint {server_ip} "
                           "-cidr4 10.87.0.0/16 -no-offline-root")
            server.wait_for_open_port(4242)
            copy_join(server.succeed("cat /var/lib/magrathea-server/owner.mgjoin"), laptop, "/tmp/owner.mgjoin")
            # Under the load of check, the first packets between the VMs can fail ("no route to host": the address
            # resolution): wait until the laptop reaches the server.
            for m in (laptop, gw, exitn, gw2):
                m.wait_until_succeeds(f"ping -c 1 -W 1 {server_ip}", timeout=120)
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
            alice("admin -yes token create -profile gateways -out /tmp/gw.mgjoin")
            copy_join(laptop.succeed("cat /tmp/gw.mgjoin"), gw, "/tmp/gw.mgjoin")
            gw.succeed("magrathea-join -yes -name gw /tmp/gw.mgjoin")
            gw.wait_until_succeeds("ip -4 addr show dev mg0 | grep -q 10.87", timeout=60)
            alice("admin -yes token create -profile gateways -out /tmp/exitn.mgjoin")
            copy_join(laptop.succeed("cat /tmp/exitn.mgjoin"), exitn, "/tmp/exitn.mgjoin")
            exitn.succeed("magrathea-join -yes -name exitn /tmp/exitn.mgjoin")
            exitn.wait_until_succeeds("ip -4 addr show dev mg0 | grep -q 10.87", timeout=60)
            alice("admin -yes token create -profile gateways -out /tmp/gw2.mgjoin")
            copy_join(laptop.succeed("cat /tmp/gw2.mgjoin"), gw2, "/tmp/gw2.mgjoin")
            gw2.succeed("magrathea-join -yes -name gw2 /tmp/gw2.mgjoin")
            gw2.wait_until_succeeds("ip -4 addr show dev mg0 | grep -q 10.87", timeout=60)
            # The site is not reachable before the route.
            laptop.fail(f"curl -sf --max-time 3 http://{site_ip}/")

        with subtest("route with NAT: the laptop reaches the site through the gateway (high)"):
            login(step_up=True)
            out = alice("admin -yes route put -name office -cidr 192.168.2.0/24 -gateway gw")
            show("route put", out)
            assert "high" in out, out
            laptop.succeed("echo 'allow from device:laptop to route:office tcp/80' > /tmp/policy.mgpolicy")
            alice("admin -yes policy set /tmp/policy.mgpolicy")
            show("route list", alice("admin -yes route list"))
            # The gateway renews its certificate for the networks of the route, and sets forwarding and NAT.
            gw.wait_until_succeeds("journalctl -u magrathea-nebula | grep -q 'gateway: forwarding, NAT and the site block set'",
                                   timeout=60)
            gw.succeed("grep -q 192.168.2.0/24 /var/lib/magrathea/current/routing.json")
            laptop.wait_until_succeeds(f"curl -sf --max-time 3 http://{site_ip}/ | grep -q site", timeout=90)
            show("gw routing", gw.succeed("nft list table inet magrathea; sysctl net.ipv4.ip_forward"))
            # NAT: the site sees the gateway.
            access = site.succeed("journalctl -u nginx --no-pager; cat /var/log/nginx/access.log 2>/dev/null || true")
            show("site access log", access)
            assert gw_site_ip in access, access
            # Only the port of the rule.
            laptop.fail(f"ping -c 2 -W 2 {site_ip}")

        with subtest("new connections from the site are blocked; -site-connections permits them"):
            # The laptop admits the gateway; the site routes the overlay through the gateway.
            laptop.succeed("printf 'allow from device:laptop to route:office tcp/80\\nallow from device:gw to device:laptop icmp\\n' "
                           "> /tmp/policy.mgpolicy")
            alice("admin -yes policy set /tmp/policy.mgpolicy")
            laptop_ip = addr(laptop, "mg0", r"10\.87\.\S+")
            gw.wait_until_succeeds(f"ping -c 1 -W 2 {laptop_ip}", timeout=60)
            site.succeed(f"ip route add 10.87.0.0/16 via {gw_site_ip}")
            site.fail(f"ping -c 3 -W 2 {laptop_ip}")
            login(step_up=True)
            alice("admin -yes route put -name office -cidr 192.168.2.0/24 -gateway gw -site-connections")
            site.wait_until_succeeds(f"ping -c 1 -W 2 {laptop_ip}", timeout=60)
            show("gw routing with site connections", gw.succeed("nft list table inet magrathea"))

        with subtest("route removed: forwarding off, the table is gone"):
            alice("admin -yes policy set /dev/null")
            login(step_up=True)
            alice("admin -yes route remove office")
            gw.wait_until_succeeds("! nft list table inet magrathea", timeout=60)
            gw.succeed("test $(sysctl -n net.ipv4.ip_forward) = 0")
            laptop.fail(f"curl -sf --max-time 3 http://{site_ip}/")
        web_get = "curl -sf --max-time 3 http://203.0.113.80/ | grep -q web"

        with subtest("exit node, mode default-on: the laptop reaches the internet through it, not its private networks"):
            laptop.fail(web_get)
            login(step_up=True)
            alice("admin -yes group create remote")
            alice("admin -yes device groups laptop remote")
            alice("admin -yes exit put -name eu-1 -device exitn")
            alice("admin -yes exit offer -group remote -mode default-on -exits eu-1")
            laptop.succeed("echo 'allow from group:remote to exit:eu-1 any' > /tmp/policy.mgpolicy")
            alice("admin -yes policy set /tmp/policy.mgpolicy")
            show("exit list", alice("admin -yes exit list"))
            laptop.wait_until_succeeds(web_get, timeout=120)
            show("laptop exit", alice("exit"))
            assert "Exit node:   eu-1" in alice("exit")
            access = web.succeed("cat /var/log/nginx/access.log")
            show("web access log", access)
            assert "198.51.100.1 " in access, access
            show("exitn routing", exitn.succeed("nft list table inet magrathea"))
            # The private network of the exit node (ADR-0027): blocked.
            laptop.fail("curl -sf --max-time 3 http://192.168.50.10/")
            # F27: also the other networks of its routes (here the network on its uplink, public addresses), and the
            # services on its own addresses (not its overlay address).
            laptop.fail("curl -sf --max-time 3 http://198.51.100.10/")
            exitn.succeed("(setsid python3 -m http.server 8080 --bind 0.0.0.0 > /dev/null 2>&1 &)")
            exitn.wait_until_succeeds("curl -sf --max-time 3 http://198.51.100.1:8080/ > /dev/null", timeout=30)
            laptop.fail("curl -sf --max-time 3 http://198.51.100.1:8080/")
            # The overlay and the API of the server node still operate (the dead-man check keeps the generation).
            alice("admin -yes route list")
            laptop.succeed("ip rule | grep -q 5209")

        with subtest("magrathea exit use off and use eu-1"):
            alice("exit use off")
            laptop.wait_until_fails("ip rule | grep -q 5209", timeout=30)
            laptop.fail(web_get)
            alice("exit use eu-1")
            laptop.wait_until_succeeds(web_get, timeout=60)

        with subtest("mode required: the user can not turn it off; the kill switch keeps the traffic in the tunnel"):
            alice("admin -yes exit offer -group remote -mode required -exits eu-1")
            laptop.wait_until_succeeds("nft list chain inet magrathea output", timeout=60)
            laptop.fail(as_alice("magrathea exit use off"))
            exitn.succeed("systemctl stop magrathea-nebula.path magrathea-nebula")
            laptop.wait_until_fails(web_get, timeout=60)
            laptop.sleep(40)
            laptop.succeed("ip rule | grep -q 5209")  # no fallback with the kill switch
            exitn.succeed("systemctl start magrathea-nebula.path")
            laptop.wait_until_succeeds(web_get, timeout=120)

        with subtest("mode default-on without the kill switch: the full tunnel goes when the exit node is down"):
            alice("admin -yes exit offer -group remote -mode default-on -exits eu-1")
            laptop.wait_until_fails("nft list chain inet magrathea output", timeout=60)
            exitn.succeed("systemctl stop magrathea-nebula.path magrathea-nebula")
            laptop.wait_until_fails("ip rule | grep -q 5209", timeout=120)
            exitn.succeed("systemctl start magrathea-nebula.path")
            laptop.wait_until_succeeds("ip rule | grep -q 5209", timeout=120)
            laptop.wait_until_succeeds(web_get, timeout=60)
        with subtest("two gateways: the reachability matrix agrees with the policy; the flows move when gw stops"):
            login(step_up=True)
            alice("admin -yes route put -name office -cidr 192.168.2.0/24 -gateway gw,gw2")
            laptop.succeed("printf 'allow from device:laptop to route:office tcp/80\\nallow from group:remote to exit:eu-1 any\\n' "
                           "> /tmp/policy.mgpolicy")
            show("review", alice("admin -yes policy set /tmp/policy.mgpolicy"))
            site_get = f"curl -sf --max-time 3 http://{site_ip}/ | grep -q site"
            # Nebula gives some flows to gw2 at once; gw2 drops them until it renewed its certificate with the
            # network of the route (some seconds, plans/24): wait for 5 good requests in a row.
            laptop.wait_until_succeeds(f"for i in 1 2 3 4 5; do {site_get} || exit 1; done", timeout=90)
            gw2.wait_until_succeeds("nft list table inet magrathea", timeout=60)
            # The matrix: (source, target, allowed). exitn has no rule to the site; gw2 is not in group remote.
            matrix = [(laptop, site_get, True), (laptop, web_get, True),
                      (exitn, site_get, False), (gw2, web_get, False), (gw, web_get, False)]
            for m, cmd, allowed in matrix:
                if allowed:
                    m.succeed(cmd)
                else:
                    m.fail(cmd)
            # gw stops: the flows of the laptop move to gw2.
            gw.succeed("systemctl stop magrathea-nebula.path magrathea-nebula")
            laptop.wait_until_succeeds(f"for i in 1 2 3 4 5; do {site_get} || exit 1; done", timeout=60)
            show("gw2 counters", gw2.succeed("nft list table inet magrathea"))
            gw.succeed("systemctl start magrathea-nebula.path")
    except Exception:
        diagnose()
        raise
  '';
}
