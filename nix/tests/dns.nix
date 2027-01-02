# Release 0.4 (plans/21): the overlay DNS with systemd-resolved. A server node, the laptop of the owner and a
# server db (a device of a profile). The laptop resolves the names of the zone through resolved, the polkit rule
# and the stub resolver of the agent; the view follows the policy; admin records; the names resolve also without
# the server node; a restart of Nebula sets the link DNS again. The selector node: (question 116) opens a port on
# the server node for one user; a group of the server node (plan 26) goes into its certificate; the host of the
# server node resolves its zone view.
{ magratheaModule, magrathea }:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
    services.resolved.enable = true;
  };
in
{
  name = "dns";

  nodes = {
    server = {
      imports = [ magratheaModule ];
      services.magrathea.package = magrathea;
      services.magrathea.server.enable = true;
      services.resolved.enable = true; # the overlay DNS on the node (plan 26)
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
          pkgs.dig
        ];
      };
    db = {
      imports = [ common ];
      services.magrathea.agent.enable = true;
    };
  };

  testScript = ''
    import re
    import shlex

    start_all()
    for m in (server, laptop, db):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    def copy_join(text, machine, path):
        text = text.strip()
        assert "'" not in text
        machine.succeed(f"echo '{text}' > {path}")

    def ip4(m):
        found = re.search(r"inet (10\.87\.\S+)/", m.succeed("ip -4 -o addr show dev mg0"))
        assert found is not None
        return found.group(1)

    def resolves(m, name, want, timeout=90):
        """resolved answers name with the address want (through the link DNS of mg0 and the stub resolver)."""
        m.wait_until_succeeds(f"resolvectl query --cache=no --legend=no {name} | grep -qw {want}", timeout=timeout)

    def unknown(m, name):
        rc, out = m.execute(f"resolvectl query --cache=no --legend=no {name} 2>&1")
        assert rc != 0, out
        return out

    def diagnose():
        for m in (server, laptop, db):
            for unit in ("magrathea-nebula", "magrathea-agent", "magrathea-server", "magrathea-server-nebula",
                         "systemd-resolved"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 25")
                show(f"{m.name} {unit}", out)
            _, out = m.execute("resolvectl status mg0; cat /var/lib/magrathea/current/dns.json")
            show(f"{m.name} resolved and dns.json", out)

    alice = lambda cmd: laptop.succeed(as_alice("magrathea " + cmd))

    found = re.search(r"inet (\S+)/", server.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    server_ip = found.group(1)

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
            setup_code = laptop.succeed("oathtool --totp -b $(cat /home/alice/totp)").strip()
            code = setup_code
            while code == setup_code:
                laptop.sleep(5)
                code = laptop.succeed("oathtool --totp -b $(cat /home/alice/totp)").strip()
            laptop.succeed(f"echo {code} | " + as_alice("magrathea login -password-file /tmp/pass"))

        with subtest("the laptop resolves its own name and the node through resolved"):
            resolves(laptop, "laptop.alice.home.internal", ip4(laptop))
            resolves(laptop, "n1.home.internal", "10.87.0.1")
            out = laptop.succeed("magrathea status")
            show("laptop status", out)
            assert "systemd-resolved sends home.internal to the stub resolver" in out, out
            # The stub answers only the zone; other names use the normal resolver.
            out = laptop.succeed(f"dig +short @{ip4(laptop)} example.org A || true")
            show("stub outside the zone", out)
            assert laptop.succeed(f"dig @{ip4(laptop)} example.org A | grep -c REFUSED").strip() == "1"

        with subtest("db (a device of a profile) joins; the laptop sees it only after a policy rule"):
            alice("admin -yes profile put -name servers")
            alice("admin -yes token create -profile servers -out /tmp/db.mgjoin")
            copy_join(laptop.succeed("cat /tmp/db.mgjoin"), db, "/tmp/db.mgjoin")
            db.succeed("magrathea-join -yes -name db /tmp/db.mgjoin")
            db.wait_until_succeeds("ip -4 addr show dev mg0 | grep -q 10.87", timeout=60)
            db_ip = ip4(db)
            resolves(db, "db.home.internal", db_ip)
            show("laptop: db before the rule", unknown(laptop, "db.home.internal"))
            laptop.succeed("echo 'allow from user:alice to device:db tcp/22' > /tmp/policy.mgpolicy")
            alice("admin -yes policy set /tmp/policy.mgpolicy")
            resolves(laptop, "db.home.internal", db_ip)
            # db can not reach the laptop: it does not see its name.
            show("db: the laptop", unknown(db, "laptop.alice.home.internal"))

        with subtest("admin records: A and CNAME, on all devices"):
            alice("admin -yes dns record add -name gitlab -type A -value 10.87.0.99")
            alice("admin -yes dns record add -name docs -type CNAME -value gitlab.home.internal")
            resolves(laptop, "gitlab.home.internal", "10.87.0.99")
            resolves(laptop, "docs.home.internal", "10.87.0.99")
            resolves(db, "gitlab.home.internal", "10.87.0.99")
            show("dns record list", alice("admin -yes dns record list"))

        with subtest("without the server node, the names still resolve"):
            # The path unit first: it starts the stopped service again.
            server.succeed("systemctl stop magrathea-server.path magrathea-server.service")
            resolves(laptop, "db.home.internal", db_ip, timeout=30)
            resolves(laptop, "gitlab.home.internal", "10.87.0.99", timeout=30)
            server.fail("systemctl is-active magrathea-server.service")
            server.succeed("systemctl start magrathea-server.path magrathea-server.service")

        with subtest("a restart of Nebula: the link DNS comes back"):
            laptop.succeed("systemctl restart magrathea-nebula")
            laptop.wait_until_succeeds("ip link show mg0", timeout=60)
            resolves(laptop, "db.home.internal", db_ip, timeout=60)
            show("laptop nebula log", laptop.succeed("journalctl -u magrathea-nebula --no-pager | grep -i resolved | tail -n 5"))

        with subtest("node: in the policy (question 116): the laptop reaches the server node, db does not"):
            laptop.fail("ping -c 2 -W 2 10.87.0.1")
            laptop.succeed("printf 'allow from user:alice to device:db tcp/22\\nallow from user:alice to node:n1 icmp\\n' "
                           "> /tmp/policy.mgpolicy")
            out = alice("admin -yes policy set /tmp/policy.mgpolicy")
            show("policy set with node:n1", out)
            assert "Review: risk high" in out and "server node n1 (a CA host)" in out, out
            laptop.wait_until_succeeds("ping -c 1 -W 2 10.87.0.1", timeout=60)
            db.fail("ping -c 2 -W 2 10.87.0.1")

        with subtest("groups of a server node (plan 26): its new certificate has them; db accepts the group"):
            server.fail(f"ping -c 2 -W 2 {db_ip}")
            alice("admin -yes group create services")
            out = alice("admin -yes node groups n1 services")
            show("node groups", out)
            laptop.succeed("printf 'allow from user:alice to device:db tcp/22\\nallow from user:alice to node:n1 icmp\\n"
                           "allow from group:services to device:db icmp\\n' > /tmp/policy.mgpolicy")
            alice("admin -yes policy set /tmp/policy.mgpolicy")
            server.wait_until_succeeds(f"ping -c 1 -W 2 {db_ip}", timeout=60)
            out = alice("admin -yes node list")
            show("node list", out)
            assert "groups services" in out, out
            out = alice("admin -yes group list")
            show("group list", out)
            assert re.search(r"^services\s.*\bn1\b", out, re.M), out

        with subtest("the overlay DNS on the server node (plan 26): its zone view through resolved"):
            # The view of the node: itself, db (it reaches db through group:services), not the laptop.
            resolves(server, "n1.home.internal", "10.87.0.1")
            resolves(server, "db.home.internal", db_ip)
            show("server: the laptop", unknown(server, "laptop.alice.home.internal"))
            out = server.succeed("resolvectl status mg-server")
            show("server resolvectl", out)
    except Exception:
        diagnose()
        raise
  '';
}
