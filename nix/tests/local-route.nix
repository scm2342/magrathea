# Release 0.15 (plan 31, question 169): a route network that is also the network of a local interface. The laptop is
# in the home network (VLAN 2) and has the route homelan (192.168.2.0/24) through the gateway gwx. Step 1 shows the
# behavior: does the laptop reach the NAS directly (its own link) or through the overlay?
{ magratheaModule, magrathea }:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
in
{
  name = "local-route";

  nodes = {
    server = {
      imports = [ common ];
      services.magrathea.server.enable = true;
    };
    laptop =
      { pkgs, ... }:
      {
        imports = [ common ];
        virtualisation.vlans = [
          1
          2
        ];
        services.magrathea.agent.enable = true;
        services.magrathea.agent.users = [ "alice" ];
        users.users.alice.isNormalUser = true;
        environment.systemPackages = [ pkgs.oath-toolkit ];
      };
    gwx = {
      imports = [ common ];
      virtualisation.vlans = [
        1
        2
      ];
      services.magrathea.agent.enable = true;
    };
    nas = {
      virtualisation.vlans = [ 2 ];
      networking.interfaces.eth1.ipv4.addresses = [
        {
          address = "192.168.2.10";
          prefixLength = 24;
        }
      ];
      services.nginx.enable = true;
      services.nginx.virtualHosts.default = {
        default = true;
        locations."/".return = "200 'nas'";
      };
      networking.firewall.allowedTCPPorts = [ 80 ];
    };
  };

  testScript = ''
    import re
    import shlex

    start_all()
    for m in (server, laptop, gwx, nas):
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
    laptop_lan = addr(laptop, "eth2")
    gwx_lan = addr(gwx, "eth2")
    nas_get = "curl -sf --max-time 3 http://192.168.2.10/ | grep -q nas"

    def routes():
        out = laptop.succeed("ip route; ip route get 192.168.2.10; journalctl -u magrathea-nebula --no-pager | "
                             "grep -i route | tail -n 10 || true")
        show("laptop routes", out)
        return out

    def last_client():
        log = nas.succeed("tail -n 1 /var/log/nginx/access.log")
        show("nas access", log)
        return log.split()[0]

    try:
        with subtest("network, the owner in the home network, the gateway gwx"):
            server.succeed(f"magrathea-server-init -network home -owner alice -node-name n1 -endpoint {server_ip} "
                           "-cidr4 10.87.0.0/16 -no-offline-root")
            server.wait_for_open_port(4242)
            copy_join(server.succeed("cat /var/lib/magrathea-server/owner.mgjoin"), laptop, "/tmp/owner.mgjoin")
            for m in (laptop, gwx):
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
            alice("admin -yes token create -profile gateways -out /tmp/gwx.mgjoin")
            copy_join(laptop.succeed("cat /tmp/gwx.mgjoin"), gwx, "/tmp/gwx.mgjoin")
            gwx.succeed("magrathea-join -yes -name gwx /tmp/gwx.mgjoin")
            gwx.wait_until_succeeds("ip -4 addr show dev mg0 | grep -q 10.87", timeout=60)
            # Directly, before the route.
            laptop.wait_until_succeeds(nas_get, timeout=60)
            assert last_client() == laptop_lan
            routes()

        with subtest("the route homelan on the laptop: the NAS stays on the local link"):
            login(step_up=True)
            alice("admin -yes route put -name homelan -cidr 192.168.2.0/24 -gateway gwx")
            laptop.succeed("echo 'allow from device:laptop to route:homelan tcp/80' > /tmp/policy.mgpolicy")
            alice("admin -yes policy set /tmp/policy.mgpolicy")
            laptop.wait_until_succeeds("grep -q 192.168.2.0/24 /var/lib/magrathea/current/nebula.yml", timeout=90)
            gwx.wait_until_succeeds("journalctl -u magrathea-nebula | grep -q 'gateway: forwarding'", timeout=90)
            laptop.sleep(5)
            out = routes()
            # The route of the local network stays (before release 0.15, Nebula replaced it: the NAS saw gwx).
            assert "192.168.2.0/24 dev eth2" in out, out
            assert "metric 30000" in out, out
            laptop.succeed(nas_get)
            client = last_client()
            show("result", f"the NAS saw {client} (laptop LAN {laptop_lan}, gwx LAN {gwx_lan})")
            assert client == laptop_lan, f"through the overlay: {client}"
            status = laptop.succeed("magrathea status")
            show("status", status)
            assert "192.168.2.0/24 on the local network of eth2" in status, status

        with subtest("routes.forced homelan: the NAS through the overlay (the gateway)"):
            login()
            alice("admin -yes setting set -device laptop routes.forced homelan")
            laptop.wait_until_succeeds("ip route get 192.168.2.10 | grep -q mg0", timeout=90)
            routes()
            laptop.succeed(nas_get)
            client = last_client()
            assert client == gwx_lan, f"not through the gateway: {client}"
            assert "forced" in laptop.succeed("magrathea status")
    except Exception:
        _, out = laptop.execute("ip route; ip rule; journalctl -u magrathea-nebula --no-pager | tail -n 30")
        show("laptop", out)
        raise
  '';
}
