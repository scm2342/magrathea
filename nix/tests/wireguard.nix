# Release 0.50 (plan 58, ADR-0090): the WireGuard bridge. The device gw (a service device of a profile) is the bridge
# home; the clients have only wg-quick. The peer phone (a key pair of the CLI) reaches the NAS of the policy through
# the bridge, not the laptop, not the bridge host, not another peer, and not a port that the policy gives only to the
# bridge host. The DNS of the bridge has the names that the peer reaches. The bridge reports the handshakes. New keys
# of the bridge make the configuration outdated; the configuration again (the key of the client stays on the client)
# works. A revocation stops the peer. Then the server node n1 as a bridge (the node routing on).
{ magratheaModule, magrathea }:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
  client =
    { pkgs, ... }:
    {
      environment.systemPackages = [
        pkgs.wireguard-tools
        pkgs.dnsutils
        pkgs.curl
      ];
    };
in
{
  name = "wireguard";

  nodes = {
    server = {
      imports = [ common ];
      services.magrathea.server.enable = true;
      networking.firewall.allowedUDPPorts = [ 51821 ]; # the bridge of the server node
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
        services.magrathea.agent.enable = true;
        networking.firewall.allowedUDPPorts = [ 51820 ];
        environment.systemPackages = [
          pkgs.curl
          pkgs.wireguard-tools
          pkgs.iproute2
        ];
      };
    nas = {
      imports = [ common ];
      services.magrathea.agent.enable = true;
      services.nginx.enable = true;
      services.nginx.virtualHosts.nas = {
        default = true;
        listen = [
          {
            addr = "0.0.0.0";
            port = 80;
          }
          {
            addr = "0.0.0.0";
            port = 8080;
          }
        ];
        locations."/".return = "200 'nas'";
      };
      networking.firewall.allowedTCPPorts = [
        80
        8080
      ];
    };
    phone = client;
    tablet = client;
  };

  testScript = ''
    import re
    import shlex

    start_all()
    for m in (server, laptop, gw, nas, phone, tablet):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    def copy_text(text, machine, path):
        text = text.strip()
        assert "'" not in text
        machine.succeed(f"printf '%s\\n' '{text}' > {path}")

    def addr(m, dev):
        found = re.search(r"inet (\S+)/", m.succeed(f"ip -4 -o addr show dev {dev}"))
        assert found is not None, dev
        return found.group(1)

    def diagnose():
        for m in (server, laptop, gw, nas):
            for unit in ("magrathea-nebula", "magrathea-agent", "magrathea-server", "magrathea-wgbridge",
                         "magrathea-server-wgbridge"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 40")
                show(f"{m.name} {unit}", out)
        _, out = gw.execute("ls -la /var/lib/magrathea/current/; ip netns list; cat /run/magrathea/firewall.json")
        show("gw files", out)
        for m in (phone, tablet):
            _, out = m.execute("wg show; ip addr; ip route; ip -6 route")
            show(f"{m.name} wg", out)
        _, out = laptop.execute(as_alice("magrathea wireguard list") + " 2>&1; "
                                + as_alice("magrathea admin -yes wireguard list") + " 2>&1")
        show("wireguard list", out)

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
    gw_ip = addr(gw, "eth1")

    def peer_ip(name):
        for line in alice("wireguard list").splitlines():
            f = line.split()
            if f and f[0] == name:
                return f[2]
        raise Exception(f"no peer {name}")

    def up(m, conf, private):
        # The client key replaces the comment line; DNS needs resolvconf in wg-quick: the test asks the DNS directly.
        conf = conf[conf.index("[Interface]"):]
        copy_text(conf, m, "/tmp/wg0.in")
        m.succeed("mkdir -p /etc/wireguard; umask 077; sed -e 's|^# PrivateKey = .*|PrivateKey = '$(cat " + private + ")'|' "
                  "-e '/^DNS = /d' /tmp/wg0.in > /etc/wireguard/wg0.conf")
        m.execute("wg-quick down wg0")
        m.succeed("wg-quick up wg0")
        show(f"{m.name} wg0", m.succeed("grep -v PrivateKey /etc/wireguard/wg0.conf; wg show"))

    try:
        with subtest("the network, the owner, the bridge host and the NAS"):
            server.succeed(f"magrathea-server-init -network home -owner alice -node-name n1 -endpoint {server_ip} "
                           "-cidr4 10.87.0.0/16 -no-offline-root")
            server.wait_for_open_port(4242)
            copy_text(server.succeed("cat /var/lib/magrathea-server/owner.mgjoin"), laptop, "/tmp/owner.mgjoin")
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
            alice("admin -yes profile put -name bridges")
            alice("admin -yes profile put -name servers")
            for name, profile, m in (("gw", "bridges", gw), ("nas", "servers", nas)):
                alice(f"admin -yes token create -profile {profile} -out /tmp/{name}.mgjoin")
                copy_text(laptop.succeed(f"cat /tmp/{name}.mgjoin"), m, f"/tmp/{name}.mgjoin")
                m.succeed(f"magrathea-join -yes -name {name} /tmp/{name}.mgjoin")
                m.wait_until_succeeds("ip -4 addr show dev mg0 | grep -q 10.87", timeout=90)

        nas_ip = addr(nas, "mg0")
        gw_overlay = addr(gw, "mg0")
        laptop_ip = addr(laptop, "mg0")

        with subtest("the ranges, the gate, the bridge home on gw and the policy"):
            login(step_up=True)
            rc, out = laptop.execute(as_alice("magrathea wireguard create -name early -bridge home") + " 2>&1")
            assert rc != 0, out
            alice("admin -yes wireguard range 10.99.0.0/16 fd99::/48")
            out = alice("admin -yes wireguard gate 30d")
            show("gate", out)
            alice(f"admin -yes wireguard bridge put -name home -device gw -endpoint {gw_ip}:51820")
            laptop.succeed("printf 'allow from wireguard:home to device:nas tcp/80\\n"
                           "allow from device:gw to device:nas tcp/8080\\n"
                           "allow from device:laptop to device:nas tcp/80\\n' > /tmp/policy.mgpolicy")
            alice("admin -yes policy set /tmp/policy.mgpolicy")
            gw.wait_until_succeeds("ls /var/lib/magrathea/current/ | grep -q '^wgb_.*\\.pb$'", timeout=120)
            gw.wait_for_unit("magrathea-wgbridge.service")
            gw.wait_until_succeeds("ss -uln | grep -q ':51820 '", timeout=120)
            show("admin wireguard list", alice("admin -yes wireguard list"))

        with subtest("the peer phone: the CLI makes the key pair; the file has the private key"):
            login(step_up=True)
            alice("wireguard create -name phone -bridge home -out /tmp/phone.conf")
            conf = laptop.succeed("cat /tmp/phone.conf")
            assert "PrivateKey = " in conf and "# PrivateKey" not in conf, "no private key"
            assert laptop.succeed("stat -c %a /tmp/phone.conf").strip() == "600"
            phone.succeed("touch /tmp/none")
            up(phone, conf, "/tmp/none")
            ip = peer_ip("phone")
            show("phone", f"peer address {ip}")

        with subtest("the phone reaches the NAS, and only the NAS on the port of the policy"):
            phone.wait_until_succeeds(f"curl -sf --max-time 3 http://{nas_ip}/ | grep -q nas", timeout=120)
            gw.succeed(f"curl -sf --max-time 3 http://{nas_ip}:8080/ | grep -q nas")
            phone.fail(f"curl -sf --max-time 3 http://{nas_ip}:8080/")
            phone.fail(f"ping -c 1 -W 2 {laptop_ip}")
            phone.fail(f"ping -c 1 -W 2 {gw_overlay}")
            # The other direction: the laptop has no rule to the peer.
            laptop.fail(f"ping -c 1 -W 2 {peer_ip('phone')}")

        with subtest("the DNS of the bridge: the names that the peer reaches"):
            dns = re.search(r"^DNS = ([0-9.]+)", conf, re.M)
            assert dns is not None, conf
            out = phone.succeed(f"dig +short @{dns.group(1)} nas.home.internal")
            show("dig nas", out)
            assert nas_ip in out, out
            out = phone.succeed(f"dig +short @{dns.group(1)} laptop.alice.home.internal")
            assert out.strip() == "", out
            out = phone.succeed(f"dig @{dns.group(1)} example.org")
            assert "REFUSED" in out, out

        with subtest("the peer tablet: the key stays on the client; a peer does not reach another peer"):
            tablet.succeed("umask 077; wg genkey > /tmp/private")
            public = tablet.succeed("wg pubkey < /tmp/private").strip()
            login(step_up=True)
            alice(f"wireguard create -name tablet -bridge home -public-key {public} -out /tmp/tablet.conf")
            tconf = laptop.succeed("cat /tmp/tablet.conf")
            assert "# PrivateKey = " in tconf, tconf
            up(tablet, tconf, "/tmp/private")
            tablet.wait_until_succeeds(f"curl -sf --max-time 3 http://{nas_ip}/ | grep -q nas", timeout=120)
            tablet.fail(f"ping -c 1 -W 2 {peer_ip('phone')}")
            phone.fail(f"ping -c 1 -W 2 {peer_ip('tablet')}")

        with subtest("the bridge reports the handshakes"):
            laptop.wait_until_succeeds(as_alice("magrathea wireguard list") + " | grep '^phone' | grep -q 'last handshake'",
                                       timeout=240)
            show("wireguard list", alice("wireguard list"))

        with subtest("new keys of the bridge: the configuration is outdated; the configuration again works"):
            login(step_up=True)
            alice("admin -yes wireguard bridge rekey home")
            laptop.wait_until_succeeds(as_alice("magrathea wireguard list") + " | grep '^tablet' | grep -q outdated",
                                       timeout=180)
            tablet.wait_until_fails(f"curl -sf --max-time 3 http://{nas_ip}/", timeout=120)
            tconf = alice("wireguard config tablet")
            assert "# PrivateKey = " in tconf, tconf
            up(tablet, tconf, "/tmp/private")
            tablet.wait_until_succeeds(f"curl -sf --max-time 3 http://{nas_ip}/ | grep -q nas", timeout=120)

        with subtest("a revocation stops the peer"):
            alice("wireguard revoke tablet")
            tablet.wait_until_fails(f"curl -sf --max-time 3 http://{nas_ip}/", timeout=120)
            assert "ended" in alice("wireguard list"), alice("wireguard list")

        with subtest("the server node n1 as a bridge (the node routing on)"):
            login(step_up=True)
            alice("admin -yes node routing on")
            alice(f"admin -yes wireguard bridge put -name nodebr -device n1 -endpoint {server_ip}:51821")
            laptop.succeed("printf 'allow from wireguard:home to device:nas tcp/80\\n"
                           "allow from wireguard:nodebr to device:nas tcp/80\\n"
                           "allow from device:gw to device:nas tcp/8080\\n"
                           "allow from device:laptop to device:nas tcp/80\\n' > /tmp/policy.mgpolicy")
            alice("admin -yes policy set /tmp/policy.mgpolicy")
            # The path unit starts the service after the generation with the bridge (wait_for_unit fails at once
            # on an inactive unit without a job).
            server.wait_until_succeeds("ls /var/lib/magrathea-server/nebula/current/ | grep -q '^wgb_.*\\.pb$'",
                                       timeout=120)
            server.wait_for_unit("magrathea-server-wgbridge.service")
            server.wait_until_succeeds("ss -uln | grep -q ':51821 '", timeout=120)
            # ADR-0100: the keys of the bridge of the node are encrypted with nebula-key (the bridge unit loads it).
            keys = server.succeed("ls /var/lib/magrathea-server/keys")
            show("n1 keys", keys)
            assert re.search(r"^wgb_\S+\.wireguard\.key\.enc$", keys, re.M), keys
            assert re.search(r"^wgb_\S+\.nebula\.key\.enc$", keys, re.M), keys
            assert not re.search(r"\.key$", keys, re.M), keys
            tablet.succeed("umask 077; wg genkey > /tmp/private2")
            public = tablet.succeed("wg pubkey < /tmp/private2").strip()
            login(step_up=True)
            nconf = alice(f"wireguard create -name tablet2 -bridge nodebr -public-key {public}")
            up(tablet, nconf, "/tmp/private2")
            tablet.wait_until_succeeds(f"curl -sf --max-time 3 http://{nas_ip}/ | grep -q nas", timeout=120)
            tablet.fail(f"curl -sf --max-time 3 http://{nas_ip}:8080/")

        # Plan 68 (ADR-0099, questions 596, 604): a confirmation limit of 1 hour on a group of alice. The peers end with
        # the network access of their owner; "Renew all my peers" starts a new one with one step-up. A VM test can not
        # wait one hour: the removal at the end is a unit test (internal/wgbridge, internal/statemodel).
        def access_ends():
            ends = {}
            for line in alice("wireguard list").splitlines():
                m = re.search(r"network access until ([0-9:\- ]*[0-9])", line)
                if m and line.split():
                    ends[line.split()[0]] = m.group(1)
            return ends

        with subtest("plan 68: a group with -confirm 1h; the peers end with the network access; renew -all"):
            alice("admin -yes group create staff")
            alice("admin -yes group members staff alice")
            out = laptop.succeed(as_alice("magrathea admin -yes group idle staff -confirm 1h") + " 2>&1")
            show("group idle staff -confirm 1h", out)
            assert "2 WireGuard peers of 1 user end with the network access" in out, out
            show("wireguard list", alice("wireguard list"))
            before = access_ends()
            assert set(before) == {"phone", "tablet2"}, before
            laptop.sleep(65)
            login(step_up=True)
            out = alice("wireguard renew -all")
            show("wireguard renew -all", out)
            show("wireguard list after the renewal", alice("wireguard list"))
            after = access_ends()
            assert set(after) == {"phone", "tablet2"} and all(after[p] != before[p] for p in after), (before, after)
            # The bridge home has new keys since an earlier subtest: the phone gets its configuration again.
            phone.succeed("umask 077; sed -n 's/^PrivateKey = //p' /etc/wireguard/wg0.conf > /tmp/phone.key")
            up(phone, alice("wireguard config phone"), "/tmp/phone.key")
            phone.wait_until_succeeds(f"curl -sf --max-time 3 http://{nas_ip}/ | grep -q nas", timeout=120)
            tablet.wait_until_succeeds(f"curl -sf --max-time 3 http://{nas_ip}/ | grep -q nas", timeout=120)
    except Exception:
        diagnose()
        raise
  '';
}
