# Level B of OpenBSD and FreeBSD, the device (plan 57 §7 and step k, ADR-0087): a server node and the laptop of the
# owner (NixOS), and a node "host" that boots the test image of the BSD in QEMU (nested KVM, as nix/tests/lib/
# foreign.nix). The BSD VM runs `magrathea install -hooks`, joins as a gateway, and gets the zone of the overlay in
# unbound. The site of its route is the user network of its QEMU (10.77.0.0/24): the host answers on 10.77.0.2 (its
# loopback). The laptop reaches the web server of the host only through the BSD: the route, the forwarding that the
# admin sets, and the pf rules of `magrathea gateway rules -format pf` that a local hook loads into an anchor (the
# firewall mode off, question 442). SSH never uses an agent of the host.
{
  magratheaModule,
  magrathea,
  # The binary for the BSD (amd64) and the test image (nix/bsd/<os>-image.nix).
  bsdMagrathea,
  image,
  os,
}:
let
  guest = import ./guest.nix { inherit os image; };
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
  openbsd = os == "openbsd";
  # pf of the test: the rules of the system, the base rules of doc/admin/routing.md that fail closed (S-362), and the
  # anchor of the hook. FreeBSD has no pf.conf and no pf at the boot.
  pfBase = "block on magrathea\\npass in on magrathea to (magrathea)\\npass out on magrathea from (magrathea)\\n";
  pfConf =
    if openbsd then
      "set skip on lo\\nblock return\\npass\\n${pfBase}anchor \\\"magrathea\\\"\\n"
    else
      "set skip on lo0\\nnat-anchor \\\"magrathea\\\"\\npass all\\n${pfBase}anchor \\\"magrathea\\\"\\n";
  pfLoad = if openbsd then "pfctl -f /etc/pf.conf" else "kldload -n pf && pfctl -e -f /etc/pf.conf || pfctl -f /etc/pf.conf";
in
{
  name = "bsd-level-b-${os}";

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
        environment.systemPackages = [
          pkgs.oath-toolkit
          pkgs.curl
        ];
      };
    host = guest.hostModule;
  };

  testScript = ''
    import re
    import shlex

    start_all()
    for m in (server, laptop, host):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    def addr(m, dev):
        found = re.search(r"inet (\S+)/", m.succeed(f"ip -4 -o addr show dev {dev}"))
        assert found is not None, dev
        return found.group(1)

    ${guest.python}
    def diagnose():
        for unit in ("magrathea-server", "magrathea-nebula", "magrathea-agent"):
            for m in (server, laptop):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 20")
                show(f"{m.name} {unit}", out)
        if host.execute("test -e /root/vm.qcow2")[0] == 0:
            show("the BSD", bsd("tail -n 60 /var/log/magrathea.log; ifconfig; netstat -rn -f inet; "
                                "pfctl -a magrathea -sr; cat /var/db/magrathea/current/routing.json; "
                                f"{BSD_UNBOUND_CONTROL} list_forwards; /usr/local/sbin/magrathea status; "
                                "ls -l /var/db/magrathea",
                                check=False))
            _, out = host.execute("tail -n 40 /root/console.log")
            show("the console of the BSD", out)

    used_codes = []

    def login():
        code = laptop.succeed("oathtool --totp -b $(cat /home/alice/totp)").strip()
        while code in used_codes:
            laptop.sleep(5)
            code = laptop.succeed("oathtool --totp -b $(cat /home/alice/totp)").strip()
        used_codes.append(code)
        laptop.succeed(f"echo {code} | " + as_alice("magrathea login -password-file /tmp/pass"))

    alice = lambda cmd: laptop.succeed(as_alice("magrathea " + cmd))
    server_ip = addr(server, "eth1")

    try:
        with subtest("the network, the laptop of the owner, the token of the gateway"):
            server.succeed(f"magrathea-server-init -network home -owner alice -node-name n1 -endpoint {server_ip} "
                           "-cidr4 10.87.0.0/16 -no-offline-root")
            server.wait_for_open_port(4242)
            laptop.wait_until_succeeds(f"ping -c 1 -W 1 {server_ip}", timeout=120)
            laptop.succeed("echo '" + server.succeed("cat /var/lib/magrathea-server/owner.mgjoin").strip() +
                           "' > /tmp/owner.mgjoin")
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
            alice("admin -yes token create -profile gateways -out /tmp/bsd.mgjoin")
            token = laptop.succeed("cat /tmp/bsd.mgjoin").strip()
            assert "'" not in token
            host.succeed(f"echo '{token}' > /root/bsd.mgjoin")

        with subtest("the BSD boots in the host, and SSH answers"):
            boot_bsd(host, forwards=[("udp", 4243)])
            show("the BSD", bsd("uname -srm; ifconfig"))
            bsd_copy("${bsdMagrathea}/bin/*/magrathea", "/root/magrathea")
            bsd_copy("/root/bsd.mgjoin", "/root/bsd.mgjoin")

        with subtest("install with the hooks, the join, the overlay and the DNS through unbound"):
            show("install", bsd("chmod 0755 /root/magrathea && /root/magrathea install -hooks"))
            bsd("mkdir -p /etc/magrathea/hooks.d && printf '%s\\n' '#!/bin/sh' "
                "'case \"$1\" in start|connected|routes-changed|addresses-changed)' "
                "'  rules=$(/usr/local/sbin/magrathea gateway rules -format pf) || exit 1' "
                "'  printf \"%s\\n\" \"$rules\" | pfctl -a magrathea -f - ;;' 'esac' "
                "> /etc/magrathea/hooks.d/10-pf && chmod 0755 /etc/magrathea/hooks.d/10-pf")
            bsd("printf '${pfConf}' > /etc/pf.conf && ${pfLoad}")
            show("unbound", bsd(f"{BSD_UNBOUND_START}; {BSD_UNBOUND_CONTROL} status"))
            for i in range(60):
                if bsd_ok("test -S /var/run/magrathea-agent/agent.sock"):
                    break
                host.sleep(2)
            show("join", bsd("/usr/local/sbin/magrathea join -yes -name bsd /root/bsd.mgjoin"))
            # The BSD is behind the NAT of QEMU: the port forward of the host (udp 4243) and its address for the
            # lighthouses, so that the laptop has a direct path to the gateway.
            host_ip = addr(host, "eth1")
            alice("admin -yes setting set -device bsd listen.port 4243")
            alice(f"admin -yes setting set -device bsd listen.advertise {host_ip}:4243")
            bsd_wait("nc -z -w 3 10.87.0.1 4242", timeout=180)
            show("status", bsd("/usr/local/sbin/magrathea status"))
            # The zone of the overlay in unbound (question 482), only while the agent holds the stub port (S-181).
            bsd_wait("host n1.home.internal 127.0.0.1 | grep -q 10.87.0.1", timeout=120)
            show("unbound", bsd(f"{BSD_UNBOUND_CONTROL} list_forwards; host n1.home.internal 127.0.0.1"))

        with subtest("the route through the BSD: the forwarding, the pf rules of the hook, the NAT"):
            host.succeed("mkdir -p /root/www && echo 'the site behind the BSD' > /root/www/hello && "
                         "systemd-run --unit web python3 -m http.server 8080 --bind 127.0.0.1 --directory /root/www")
            host.wait_for_open_port(8080)
            site = "curl -s --max-time 5 http://10.77.0.2:8080/hello"
            laptop.fail(site)
            bsd("sysctl net.inet.ip.forwarding=1")
            alice("admin -yes route put -name site -cidr 10.77.0.0/24 -gateway bsd")
            laptop.succeed("echo 'allow from device:laptop to route:site tcp/8080' > /tmp/policy.mgpolicy")
            alice("admin -yes policy set /tmp/policy.mgpolicy")
            bsd_wait("pfctl -a magrathea -sr | grep -q nat-to", timeout=180)
            show("the pf rules of the hook", bsd("pfctl -a magrathea -sr; pfctl -a magrathea -t magrathea_routes -T show"))
            out = laptop.wait_until_succeeds(site, timeout=180)
            assert "the site behind the BSD" in out, out
            # The traffic of the laptop went through the NAT rule of the hook (its packet counter).
            rules = bsd("pfctl -a magrathea -v -sr")
            show("the counters of the rules", rules)
            nat = re.search(r"nat-to.*\n\s*\[ Evaluations: \d+\s+Packets: (\d+)", rules)
            assert nat is not None and int(nat.group(1)) > 0, rules
            show("status", bsd("/usr/local/sbin/magrathea status"))
            # The hook loads the rules again (for example after a flush of the anchor).
            bsd("pfctl -a magrathea -F rules")
            assert "nat-to" not in bsd("pfctl -a magrathea -sr")
            # The base rules fail closed while the anchor is empty (S-362): no route through the BSD; the own traffic
            # of the BSD in the overlay passes.
            laptop.fail(site)
            bsd("nc -z -w 3 10.87.0.1 4242")
            bsd("/usr/local/sbin/magrathea hooks -run routes-changed")
            bsd_wait("pfctl -a magrathea -sr | grep -q nat-to", timeout=60)
            laptop.succeed(site)
    except Exception:
        diagnose()
        raise
  '';
}
