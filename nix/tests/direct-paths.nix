# Release 0.28 (plan 36, ADR-0060): direct paths first. Two clients in one LAN, each behind the default NixOS firewall
# (stateful: it drops a handshake that comes without an earlier packet out), with a random Nebula port, and the relay
# n1. Before release 0.28 the tunnel between them went through the relay (the bug report of the owner, 2026-12-01).
# With hole punching on, the tunnel between them is direct. The fallback through the relay is in the VM test relay.
{ magratheaModule, magrathea }:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
in
{
  name = "direct-paths";

  nodes = {
    n1 = {
      imports = [ common ];
      services.magrathea.server.enable = true;
    };
    clienta =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.agent.enable = true;
        services.magrathea.agent.users = [ "alice" ];
        users.users.alice.isNormalUser = true;
        environment.systemPackages = [ pkgs.oath-toolkit ];
        networking.firewall.enable = true; # the default of NixOS, explicit: the point of the test
        # The NixOS options of release 0.28: a fixed port, open for the LAN. Client b stays closed (random port), so
        # the handshake from a to b still needs the punch of b.
        services.magrathea.agent.nebulaPort = 4243;
        services.magrathea.agent.openFirewall = [ "192.168.1.0/24" ];
      };
    clientb =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.agent.enable = true;
        networking.firewall.enable = true;
        environment.systemPackages = [ pkgs.nebula ];
      };
  };

  testScript = ''
    import re
    import shlex

    start_all()
    for m in (n1, clienta, clientb):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def diagnose():
        for m in (n1, clienta, clientb):
            for unit in ("magrathea-agent", "magrathea-nebula", "magrathea-server", "magrathea-server-nebula"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 40")
                show(f"{m.name} {unit}", out)
        for m in (clienta, clientb):
            _, out = m.execute("grep -A4 '^punchy' /var/lib/magrathea/current/nebula.yml; grep -A3 '^listen' /var/lib/magrathea/current/nebula.yml")
            show(f"{m.name} punchy and listen", out)

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    def copy(src, path, dst, dpath):
        data = src.succeed(f"base64 -w0 {path}").strip()
        dst.succeed(f"echo {data} | base64 -d > {dpath} && chmod 0644 {dpath}")

    found = re.search(r"inet (\S+)/", n1.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    n1_ip = found.group(1)
    used_codes = []

    try:
        with subtest("setup: n1 as the relay, client a (the owner), client b; both behind their firewall"):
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
            login(step_up=True)
            clienta.succeed(as_alice("magrathea admin -yes node relay n1 on"))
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
            for m in (clienta, clientb):
                m.wait_until_succeeds("grep -q 'use_relays: true' /var/lib/magrathea/current/nebula.yml", timeout=120)
                m.wait_until_succeeds("curl -skf -o /dev/null https://10.87.0.1:4242/healthz", timeout=120)

        with subtest("the NixOS options: client a listens on the fixed port 4243, open for the LAN"):
            clienta.wait_until_succeeds("grep -q 'port: 4243' /var/lib/magrathea/current/nebula.yml", timeout=60)
            rules = clienta.succeed("iptables -S nixos-fw 2>/dev/null || nft list ruleset")
            show("client a firewall", rules)
            assert "4243" in rules and "192.168.1.0/24" in rules, rules

        with subtest("the tunnel between the two clients is direct, not through the relay"):
            clienta.wait_until_succeeds(f"ping -c 1 -W 2 {b_ip}", timeout=180)
            out = clienta.succeed("magrathea status -peers")
            show("status -peers", out)
            line = next((l for l in out.split("New tunnels")[0].splitlines() if "clientb" in l), "")
            assert "direct" in line and "via n1" not in line, out
            # Plan 65 §2: the new tunnels of this device (the measurement from the log of Nebula).
            assert "New tunnels" in out, out

        with subtest("magrathea tunnel close: a relayed tunnel becomes direct when the direct path opens"):
            def ip_of(m):
                found = re.search(r"inet (\S+)/", m.succeed("ip -4 -o addr show dev eth1"))
                assert found is not None
                return found.group(1)

            # The table of the tunnels only (status -peers also lists the new tunnels, plan 65 §2).
            table = "magrathea status -peers | sed '/^New tunnels/,$d'"

            def peer_line():
                out = clienta.succeed("magrathea status -peers")
                return next((l for l in out.split("New tunnels")[0].splitlines() if "clientb" in l), "")

            def newest_connect():
                out = clienta.succeed("magrathea status -peers")
                part = out.split("New tunnels", 1)[1] if "New tunnels" in out else ""
                return next((l for l in part.splitlines() if "clientb" in l), "")

            def ip6_of(m):
                found = re.search(r"inet6 (\S+)/", m.succeed("ip -6 -o addr show dev eth1 scope global"))
                assert found is not None
                return found.group(1)

            def block(m, peer4, peer6, op):
                m.succeed(f"iptables {op} INPUT -s {peer4} -p udp -j DROP && iptables {op} OUTPUT -d {peer4} -p udp -j DROP && "
                          f"ip6tables {op} INPUT -s {peer6} -p udp -j DROP && ip6tables {op} OUTPUT -d {peer6} -p udp -j DROP")

            a_ip, b_ip_under, a_ip6, b_ip6 = ip_of(clienta), ip_of(clientb), ip6_of(clienta), ip6_of(clientb)
            # Block the direct path in both directions (IPv4 and IPv6): the next tunnel goes through the relay n1.
            block(clienta, b_ip_under, b_ip6, "-I")
            block(clientb, a_ip, a_ip6, "-I")
            out = clienta.succeed("magrathea tunnel close clientb")
            show("tunnel close (blocked)", out)
            assert "Closed: clientb.home.internal" in out and "built again at the next packet" in out, out
            clienta.wait_until_succeeds(f"ping -c 1 -W 2 {b_ip}", timeout=120)
            clienta.wait_until_succeeds(f"{table} | grep clientb | grep -q 'via n1'", timeout=60)
            show("relayed", peer_line())
            # The new tunnel through the relay, with its time and tries (plan 65 §2); the file of magrathea nebula is
            # written each 5 seconds.
            clienta.wait_until_succeeds("magrathea status -peers | sed -n '/^New tunnels/,$p' | grep clientb | "
                                        "head -n 1 | grep -q 'through a relay'", timeout=30)
            line = newest_connect()
            show("new tunnel (relay)", line)
            # At least 1 try: 0 tries means a Nebula without the patch 0002 (v0.53.0 had the old vendor directory).
            assert re.search(r"\d+(\.\d+)? s  through a relay  [1-9]\d* tr(y|ies)", line), line
            # Open the direct path again: the relayed tunnel stays relayed until it is closed.
            block(clienta, b_ip_under, b_ip6, "-D")
            block(clientb, a_ip, a_ip6, "-D")
            clienta.succeed("magrathea tunnel close clientb")
            clienta.wait_until_succeeds(f"ping -c 1 -W 2 {b_ip}", timeout=120)
            clienta.wait_until_succeeds(f"{table} | grep clientb | grep -q direct", timeout=60)
            show("direct again", peer_line())
            clienta.wait_until_succeeds("magrathea status -peers | sed -n '/^New tunnels/,$p' | grep clientb | "
                                        "head -n 1 | grep -q '  direct  '", timeout=30)
            show("new tunnel (direct)", newest_connect())
            # -all keeps the tunnel to the server node n1.
            out = clienta.succeed("magrathea tunnel close -all")
            show("tunnel close -all", out)
            assert "n1" not in out, out
    except Exception:
        diagnose()
        raise
  '';
}
