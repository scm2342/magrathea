# Release 0.15 (plan 31, ADR-0051, question 166): relays on the server nodes that the admin selects. Two clients
# behind NAT routers that do not let them punch a hole (each router passes UDP only to n1, as a strict carrier NAT):
# without a relay, client a can not reach client b; with `admin node relay n1 on`, it reaches b through n1. The
# client setting relay.use off turns the use off on b.
{ magratheaModule, magrathea }:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
  router = lan: {
    virtualisation.vlans = [
      1
      lan
    ];
    networking.nat = {
      enable = true;
      externalInterface = "eth1";
      internalInterfaces = [ "eth2" ];
    };
    networking.firewall.enable = false;
  };
in
{
  name = "relay";

  nodes = {
    n1 = {
      imports = [ common ];
      services.magrathea.server.enable = true;
    };
    routera = router 2;
    routerb = router 3;
    clienta =
      { pkgs, ... }:
      {
        imports = [ common ];
        virtualisation.vlans = [ 2 ];
        services.magrathea.agent.enable = true;
        services.magrathea.agent.users = [ "alice" ];
        services.magrathea.agent.settingsUsers = [ "alice" ];
        users.users.alice.isNormalUser = true;
        environment.systemPackages = [ pkgs.oath-toolkit ];
      };
    clientb =
      { pkgs, ... }:
      {
        imports = [ common ];
        virtualisation.vlans = [ 3 ];
        services.magrathea.agent.enable = true;
        environment.systemPackages = [ pkgs.nebula ];
      };
  };

  testScript = ''
    import re
    import shlex

    start_all()
    for m in (n1, routera, routerb, clienta, clientb):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def diagnose():
        for m in (n1, clienta, clientb):
            for unit in ("magrathea-agent", "magrathea-nebula", "magrathea-server", "magrathea-server-nebula"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 40")
                show(f"{m.name} {unit}", out)
        for m in (routera, routerb):
            _, out = m.execute("iptables -L FORWARD -v -n")
            show(f"{m.name} forward", out)

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    def copy(src, path, dst, dpath, mode="0644"):
        data = src.succeed(f"base64 -w0 {path}").strip()
        dst.succeed(f"echo {data} | base64 -d > {dpath} && chmod {mode} {dpath}")

    def ip_of(m, dev="eth1"):
        found = re.search(r"inet (\S+)/", m.succeed(f"ip -4 -o addr show dev {dev}"))
        assert found is not None
        return found.group(1)

    n1_ip = ip_of(n1)
    used_codes = []

    try:
        with subtest("the networks: two clients behind NAT; the routers pass UDP only to n1"):
            for client, rtr in ((clienta, routera), (clientb, routerb)):
                client.succeed(f"ip route replace default via {ip_of(rtr, 'eth2')} dev eth1")
                rtr.succeed("sysctl -w net.ipv4.ip_forward=1")
                rtr.succeed(f"iptables -I FORWARD -i eth2 -p udp ! -d {n1_ip} -j DROP")
                client.succeed(f"ping -c 1 -W 5 {n1_ip}")

        with subtest("setup: n1, the owner on client a, client b"):
            n1.succeed("magrathea-server-init -network home -owner alice -node-name n1 "
                       f"-endpoint {n1_ip} -cidr4 10.87.0.0/16 -no-offline-root")
            n1.wait_for_unit("magrathea-server.service")
            n1.wait_for_open_port(4242)
            copy(n1, "/var/lib/magrathea-server/owner.mgjoin", clienta, "/tmp/owner.mgjoin")
            clienta.succeed("magrathea-join -yes -name clienta /tmp/owner.mgjoin")
            clienta.wait_for_file("/run/magrathea-agent/agent.sock")
            clienta.succeed("echo 'correct horse battery staple' > /tmp/pass && chmod 0644 /tmp/pass")
            secret = "/home/alice/totp.secret"
            clienta.succeed(
                "mkfifo /tmp/code && chmod 0666 /tmp/code && "
                "(" + as_alice("magrathea credential -password-file /tmp/pass -totp-secret-out " + secret + " setup")
                + " 0<>/tmp/code > /tmp/setup.out 2>&1; echo $? > /tmp/setup.rc) & "
                "for i in $(seq 600); do test -s " + secret + " && break; sleep 0.1; done; "
                "oathtool --totp -b $(cat " + secret + ") > /tmp/code; "
                "for i in $(seq 600); do test -s /tmp/setup.rc && break; sleep 0.1; done"
            )
            assert clienta.succeed("cat /tmp/setup.rc").strip() == "0", clienta.succeed("cat /tmp/setup.out")
            used_codes.append(clienta.succeed(f"oathtool --totp -b $(cat {secret})").strip())  # the setup used it

            def login(step_up=False):
                code = clienta.succeed(f"oathtool --totp -b $(cat {secret})").strip()
                while code in used_codes:
                    clienta.sleep(5)
                    code = clienta.succeed(f"oathtool --totp -b $(cat {secret})").strip()
                used_codes.append(code)
                flag = "-step-up " if step_up else ""
                clienta.succeed(f"echo {code} | " + as_alice(f"magrathea login {flag}-password-file /tmp/pass"))

            login()
            clienta.succeed(as_alice("magrathea admin -yes profile put -name devices"))
            clienta.succeed(as_alice("magrathea admin -yes token create -profile devices -mode auto -out /tmp/b.mgjoin"))
            copy(clienta, "/tmp/b.mgjoin", clientb, "/tmp/join.mgjoin")
            clientb.succeed("magrathea-join -yes -name clientb /tmp/join.mgjoin")
            clientb.wait_for_file("/var/lib/magrathea/current/operational.crt")
            out = clientb.succeed("nebula-cert print -json -path /var/lib/magrathea/current/operational.crt")
            found = re.search(r'"(10\.87\.[0-9.]+)/16"', out)
            assert found is not None, out
            b_ip = found.group(1)
            clienta.succeed("echo 'allow from user:alice to device:clientb icmp' > /tmp/policy.mgpolicy")
            clienta.succeed(as_alice("magrathea admin -yes policy set /tmp/policy.mgpolicy"))
            # Both reach the API of n1 through the overlay.
            for m in (clienta, clientb):
                m.wait_until_succeeds("curl -skf -o /dev/null https://10.87.0.1:4242/healthz", timeout=120)

        with subtest("without a relay: no direct tunnel through the two NATs"):
            clienta.fail(f"ping -c 5 -W 5 {b_ip}")
            show("client a nebula", clienta.succeed("journalctl -u magrathea-nebula --no-pager | tail -n 15"))

        with subtest("admin node relay n1 on (high): a reaches b through the relay"):
            login(step_up=True)
            show("relay on", clienta.succeed(as_alice("magrathea admin -yes node relay n1 on")))
            show("node list", clienta.succeed(as_alice("magrathea admin -yes node list")))
            n1.wait_until_succeeds("grep -q 'am_relay: true' /var/lib/magrathea-server/nebula/current/nebula.yml", timeout=60)
            for m in (clienta, clientb):
                m.wait_until_succeeds("grep -q 'use_relays: true' /var/lib/magrathea/current/nebula.yml", timeout=120)
            clienta.wait_until_succeeds(f"ping -c 1 -W 2 {b_ip}", timeout=180)
            # Still no direct path: the routers dropped the hole punching.
            for rtr in (routera, routerb):
                show(f"{rtr.name} forward", rtr.succeed("iptables -L FORWARD -v -n"))
            # Release 0.25 (plan 34): magrathea status shows the path of each tunnel: client b through the relay n1.
            out = clienta.succeed("magrathea status -peers")
            show("status -peers", out)
            assert "through a relay" in out and "via n1" in out, out
            # Level 2: the intended topology and the path between the two clients.
            topo = clienta.succeed(as_alice("magrathea admin -yes topology"))
            show("admin topology", topo)
            assert "relay" in topo and "n1" in topo, topo
            path = clienta.succeed(as_alice("magrathea admin -yes path clienta clientb"))
            show("admin path", path)
            assert "clienta clientb: permitted" in path, path
            # Level 3: the live paths. n1 reports the pair that it relays (each minute); the reports of the devices are
            # off by default, then on (high).
            clienta.wait_until_succeeds(as_alice("magrathea admin -yes paths") + " | grep -q 'clienta -> clientb: via n1 (server node n1'",
                                        timeout=180)
            show("admin paths", clienta.succeed(as_alice("magrathea admin -yes paths")))
            # Level 4 (release 0.27): the graph for Graphviz, and the filter by host.
            dot = clienta.succeed(as_alice("magrathea admin -yes paths -dot"))
            show("admin paths -dot", dot)
            assert dot.startswith("graph live_paths {") and '"clienta" -- "n1" -- "clientb" [style=dashed' in dot, dot
            assert '"n1" [shape=box' in dot, dot
            out = clienta.succeed(as_alice("magrathea admin -yes paths -host clientb"))
            show("admin paths -host clientb", out)
            assert "clienta -> clientb" in out, out
            assert all("clientb" in l for l in out.splitlines()[1:]), out
            out = clienta.succeed(as_alice("magrathea admin -yes paths -host nobody"))
            assert "->" not in out, out
            login(step_up=True)
            clienta.succeed(as_alice("magrathea admin -yes paths reports on"))
            clienta.wait_until_succeeds(as_alice("magrathea admin -yes paths") + " | grep -q 'report of the device'", timeout=300)
            show("admin paths with the reports", clienta.succeed(as_alice("magrathea admin -yes paths")))

        with subtest("relay.use off on client b: its configuration does not use the relays"):
            login()
            clienta.succeed(as_alice("magrathea admin -yes setting set -device clientb relay.use off"))
            clientb.wait_until_succeeds("grep -q 'use_relays: false' /var/lib/magrathea/current/nebula.yml", timeout=120)
            relay = clientb.succeed("awk '/^relay:/{on=1; print; next} /^[a-z]/{on=0} on' /var/lib/magrathea/current/nebula.yml")
            show("relay section of b", relay)
            assert "10.87.0.1" not in relay, relay
    except Exception:
        diagnose()
        raise
  '';
}
