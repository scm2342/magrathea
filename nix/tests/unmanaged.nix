# Release 0.9 (plans/25, ADR-0036): unmanaged Nebula clients. A server node, the laptop of the owner (the admin)
# and two hosts with the plain Nebula of nixpkgs, without Magrathea: simon (way 1: it makes its key with
# nebula-cert, the admin gives the public key) and router (way 2: the CLI of the admin makes the key and a
# nebula.yml with the key inline). Both reach the laptop under the policy; the renewal gives the new firewall; a
# revocation blocks simon on the managed side.
{ magratheaModule, magrathea }:
let
  plain =
    { pkgs, ... }:
    {
      environment.systemPackages = [ pkgs.nebula ];
      networking.firewall.enable = false;
    };
in
{
  name = "unmanaged";

  nodes = {
    server = {
      imports = [ magratheaModule ];
      services.magrathea.package = magrathea;
      services.magrathea.server.enable = true;
    };
    laptop =
      { pkgs, ... }:
      {
        imports = [ magratheaModule ];
        services.magrathea.package = magrathea;
        services.magrathea.agent.enable = true;
        services.magrathea.agent.users = [ "alice" ];
        users.users.alice.isNormalUser = true;
        environment.systemPackages = [ pkgs.oath-toolkit ];
      };
    simon = plain;
    router = plain;
  };

  testScript = ''
    import re
    import shlex

    start_all()
    for m in (server, laptop, simon, router):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    def copy(src, src_path, dst, dst_path, mode="0600"):
        """Copy a file between the machines (base64, so that each character is safe)."""
        data = src.succeed(f"base64 -w0 {src_path}").strip()
        dst.succeed(f"mkdir -p $(dirname {dst_path}) && echo {data} | base64 -d > {dst_path} && chmod {mode} {dst_path}")

    def ip4(m, dev):
        found = re.search(r"inet (10\.87\.\S+)/", m.succeed(f"ip -4 -o addr show dev {dev}"))
        assert found is not None
        return found.group(1)

    def start_nebula(m):
        m.succeed("nebula -test -config /etc/nebula/nebula.yml")
        m.succeed("systemctl stop nebula-plain || true")
        m.succeed("systemctl reset-failed nebula-plain || true")
        m.succeed("systemd-run --unit nebula-plain nebula -config /etc/nebula/nebula.yml")
        m.wait_until_succeeds("ip -4 addr show dev tun0 | grep -q 10.87", timeout=60)

    def diagnose():
        for m in (server, laptop):
            for unit in ("magrathea-nebula", "magrathea-agent", "magrathea-server"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 30")
                show(f"{m.name} {unit}", out)
        for m in (simon, router):
            _, out = m.execute("journalctl -u nebula-plain --no-pager | tail -n 40; cat /etc/nebula/nebula.yml")
            show(f"{m.name} nebula", out)
        _, out = laptop.execute("ls /var/lib/magrathea/current; cat /var/lib/magrathea/current/*.yml")
        show("laptop configuration", out)

    alice = lambda cmd: laptop.succeed(as_alice("magrathea " + cmd))

    found = re.search(r"inet (\S+)/", server.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    server_ip = found.group(1)

    try:
        with subtest("network, the laptop of the owner, credentials"):
            server.succeed(f"magrathea-server-init -network home -owner alice -node-name n1 -endpoint {server_ip} "
                           "-cidr4 10.87.0.0/16 -no-offline-root")
            server.wait_for_open_port(4242)
            copy(server, "/var/lib/magrathea-server/owner.mgjoin", laptop, "/tmp/owner.mgjoin", mode="0644")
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
            setup_code = laptop.succeed("oathtool --totp -b $(cat /home/alice/totp)").strip()
            code = setup_code
            while code == setup_code:
                laptop.sleep(5)
                code = laptop.succeed("oathtool --totp -b $(cat /home/alice/totp)").strip()
            laptop.succeed(f"echo {code} | " + as_alice("magrathea login -password-file /tmp/pass"))
            laptop_ip = ip4(laptop, "mg0")

        with subtest("the gate: off by default, then 90 days (critical)"):
            simon.succeed("mkdir -p /etc/nebula && cd /etc/nebula && nebula-cert keygen -out-key host.key -out-pub host.pub")
            copy(simon, "/etc/nebula/host.pub", laptop, "/tmp/simon.pub", mode="0644")
            rc, out = laptop.execute(as_alice("magrathea admin -yes unmanaged create -name simon -user alice "
                                              "-pubkey /tmp/simon.pub") + " 2>&1")
            show("add without the gate", out)
            assert rc != 0 and "off in this network" in out, out
            alice("admin -yes unmanaged gate 90d")

        with subtest("way 1: simon makes its key; the plain Nebula reaches the laptop"):
            out = alice("admin -yes unmanaged create -name simon -user alice -pubkey /tmp/simon.pub -out /tmp/simon")
            show("unmanaged create simon", out)
            for want in ("BEGIN NEBULA CERTIFICATE", "Lighthouses", f"{server_ip}:4242", "firewall:"):
                assert want in out, want
            laptop.succeed("chmod -R a+r /tmp/simon")
            assert "BEGIN NEBULA X25519 PRIVATE KEY" not in laptop.succeed("cat /tmp/simon/nebula.yml")
            for f in ("ca.crt", "host.crt", "nebula.yml"):
                copy(laptop, f"/tmp/simon/{f}", simon, f"/etc/nebula/{f}")
            start_nebula(simon)
            simon_ip = ip4(simon, "tun0")
            # Without a policy rule, the laptop drops the traffic of simon.
            simon.fail(f"ping -c 2 -W 2 {laptop_ip}")

        with subtest("way 2: the CLI makes the key and a nebula.yml with the key inline"):
            alice("admin -yes profile put -name routers")
            out = alice("admin -yes unmanaged create -name router -profile routers -make-key -lifetime 10d -out /tmp/router")
            show("unmanaged create router", out)
            assert "Warning: the private key of router" in out, out
            assert laptop.succeed("stat -c %a /tmp/router/nebula.yml /tmp/router/router.key").split() == ["600", "600"]
            laptop.succeed("grep -q 'BEGIN NEBULA X25519 PRIVATE KEY' /tmp/router/nebula.yml")
            copy(laptop, "/tmp/router/nebula.yml", router, "/etc/nebula/nebula.yml")
            start_nebula(router)
            router_ip = ip4(router, "tun0")
            show("device list", alice("admin -yes device list"))
            for name in ("simon", "router"):
                line = [l for l in alice("admin -yes device list").splitlines() if l.startswith(name + " ")]
                assert line and "(unmanaged" in line[0], line

        with subtest("the policy: simon reaches the laptop; the laptop reaches router after the renewal"):
            laptop.succeed("printf 'allow from device:simon to device:laptop icmp\\n"
                           "allow from device:laptop to device:router icmp\\n' > /tmp/policy.mgpolicy")
            alice("admin -yes policy set /tmp/policy.mgpolicy")
            simon.wait_until_succeeds(f"ping -c 1 -W 2 {laptop_ip}", timeout=90)
            # The firewall of router is from its certificate time: no inbound rule for the laptop yet.
            laptop.fail(f"ping -c 2 -W 2 {router_ip}")
            out = alice("admin -yes unmanaged renew -lifetime 20d -key /tmp/router/router.key -out /tmp/router router")
            show("unmanaged renew router", out)
            copy(laptop, "/tmp/router/nebula.yml", router, "/etc/nebula/nebula.yml")
            start_nebula(router)
            laptop.wait_until_succeeds(f"ping -c 1 -W 2 {router_ip}", timeout=90)
            # The policy is enforced on the managed side: router can not reach the laptop.
            router.fail(f"ping -c 2 -W 2 {laptop_ip}")

        with subtest("a revocation blocks simon on the managed side"):
            alice("admin -yes device revoke simon")
            simon.wait_until_fails(f"ping -c 1 -W 2 {laptop_ip}", timeout=120)
            for _ in range(3):
                simon.fail(f"ping -c 2 -W 2 {laptop_ip}")
            laptop.succeed(f"ping -c 1 -W 2 {router_ip}")
    except Exception:
        diagnose()
        raise
  '';
}
