# Release 0.7 (plans/24): subnet gateways. A server node, the laptop of the owner, a gateway gw (a device of a
# profile) between the overlay and a site network (VLAN 2) with the web server site. Step 0.7a: the route with NAT,
# the policy rule on the gateway (local_cidr), the block of new connections from the site, and the permission of
# them (-site-connections). 0.7b and 0.7d add more gateways, an exit node and the reachability matrix.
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
        users.users.alice.isNormalUser = true;
        environment.systemPackages = [ pkgs.oath-toolkit ];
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
    for m in (server, laptop, gw, site):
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
        for m in (server, laptop, gw):
            for unit in ("magrathea-nebula", "magrathea-agent", "magrathea-server"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 25")
                show(f"{m.name} {unit}", out)
        _, out = gw.execute("cat /var/lib/magrathea/current/routing.json; nft list table inet magrathea; "
                            "sysctl net.ipv4.ip_forward; ip route")
        show("gw routing", out)
        _, out = laptop.execute("ip route; grep -A8 unsafe_routes /var/lib/magrathea/current/nebula.yml")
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
    gw_site_ip = addr(gw, "eth2")

    try:
        with subtest("network, the laptop of the owner, credentials, the gateway"):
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
            alice("admin -yes profile put -name gateways")
            alice("admin -yes token create -profile gateways -out /tmp/gw.mgjoin")
            copy_join(laptop.succeed("cat /tmp/gw.mgjoin"), gw, "/tmp/gw.mgjoin")
            gw.succeed("magrathea-join -yes -name gw /tmp/gw.mgjoin")
            gw.wait_until_succeeds("ip -4 addr show dev mg0 | grep -q 10.87", timeout=60)
            # The site is not reachable before the route.
            laptop.fail(f"curl -sf --max-time 3 http://{site_ip}/")

        with subtest("route with NAT: the laptop reaches the site through the gateway (high)"):
            login(step_up=True)
            out = alice("admin -yes route put -name office -cidr 192.168.2.0/24 -gateway gw")
            show("route put", out)
            assert "high" in out, out
            laptop.succeed("echo 'allow from device:laptop to route:office tcp/80' > /tmp/policy.mgpolicy")
            alice("admin -yes policy set /tmp/policy.mgpolicy")
            show("route list", alice("admin route list"))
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
    except Exception:
        diagnose()
        raise
  '';
}
