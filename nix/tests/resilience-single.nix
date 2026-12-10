# Phase 1 step 9h: the resilience tests of plans/08 that apply to one node (plans/14). Four machines with the NixOS
# module: the server node (also the lighthouse), the owner's laptop, web (outage budget 2 min) and db (default
# outage budget). Each scenario prints its data into the log.
{ magratheaModule, magrathea }:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
  agent = {
    imports = [ common ];
    services.magrathea.agent.enable = true;
  };
in
{
  name = "resilience-single";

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
    web = agent;
    db = agent;
  };

  testScript = ''
    import re
    import shlex
    import time

    start_all()
    for m in (server, laptop, web, db):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def diagnose():
        for m in (server, laptop, web, db):
            for unit in ("magrathea-nebula", "magrathea-agent", "magrathea-server", "magrathea-server-nebula"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 25")
                show(f"{m.name} {unit}", out)

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    def copy_join(text, machine, path):
        text = text.strip()
        assert "'" not in text
        machine.succeed(f"echo '{text}' > {path}")

    def addr(machine, name):
        for line in laptop.succeed(as_alice("magrathea admin -yes device list")).splitlines():
            f = line.split()
            if f and f[0] == name:
                return f[2]
        raise AssertionError(f"no device {name}")

    def cert_of(machine, kind):
        return machine.succeed(f"sha256sum /var/lib/magrathea/current/{kind}.crt").split()[0]

    def host_is_operational(machine):
        return cert_of(machine, "host") == cert_of(machine, "operational")

    def metric(machine, name):
        m = machine.succeed("curl -sf http://127.0.0.1:9465/metrics")
        found = re.search("^" + re.escape(name) + r" (\S+)$", m, re.M)
        assert found is not None, f"no metric {name}"
        return float(found.group(1))

    found = re.search(r"inet (\S+)/", server.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    server_ip = found.group(1)

    try:
        with subtest("setup: node, owner, web and db"):
            server.succeed("magrathea-server-init -network home -owner alice -node-name n1 "
                           f"-endpoint {server_ip} -cidr4 10.87.0.0/16 -no-offline-root")
            server.wait_for_unit("magrathea-server.service")
            server.wait_for_open_port(4242)
            copy_join(server.succeed("cat /var/lib/magrathea-server/owner.mgjoin"), laptop, "/tmp/owner.mgjoin")
            laptop.succeed("magrathea-join -yes -name laptop /tmp/owner.mgjoin")
            laptop.wait_for_file("/run/magrathea-agent/agent.sock")
            laptop.succeed("echo 'correct horse battery staple' > /tmp/pass && chmod 0644 /tmp/pass")
            secret = "/home/alice/totp.secret"
            laptop.succeed(
                "mkfifo /tmp/code && chmod 0666 /tmp/code && "
                "(" + as_alice("magrathea credential -password-file /tmp/pass -totp-secret-out " + secret + " setup")
                + " 0<>/tmp/code > /tmp/setup.out 2>&1; echo $? > /tmp/setup.rc) & "
                "for i in $(seq 600); do test -s " + secret + " && break; sleep 0.1; done; "
                "oathtool --totp -b $(cat " + secret + ") > /tmp/code; "
                "for i in $(seq 600); do test -s /tmp/setup.rc && break; sleep 0.1; done"
            )
            assert laptop.succeed("cat /tmp/setup.rc").strip() == "0", laptop.succeed("cat /tmp/setup.out")
            laptop.succeed(f"oathtool --totp -b $(cat {secret}) | " + as_alice("magrathea login -password-file /tmp/pass"))
            used_codes = [laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip()]

            # A medium change needs a step-up within 10 minutes (plans/19); each TOTP code works once.
            def step_up():
                code = laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip()
                while code in used_codes:
                    laptop.sleep(5)
                    code = laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip()
                used_codes.append(code)
                laptop.succeed(f"echo {code} | " + as_alice("magrathea login -step-up -password-file /tmp/pass"))
            laptop.succeed(as_alice("magrathea admin -yes profile put -name short -outage-budget 2m"))
            laptop.succeed(as_alice("magrathea admin -yes profile put -name long"))
            for name, profile in (("web", "short"), ("db", "long")):
                laptop.succeed(as_alice(f"magrathea admin -yes token create -profile {profile} -mode auto -out /tmp/{name}.mgjoin"))
                m = web if name == "web" else db
                copy_join(laptop.succeed(f"cat /tmp/{name}.mgjoin"), m, "/tmp/join.mgjoin")
                show(f"{name} join", m.succeed(f"magrathea-join -yes -name {name} /tmp/join.mgjoin"))
            laptop.succeed("echo 'allow from user:alice to any icmp' > /tmp/policy.mgpolicy")
            laptop.succeed(as_alice("magrathea admin -yes policy set /tmp/policy.mgpolicy"))
            web_ip, db_ip = addr(laptop, "web"), addr(laptop, "db")
            for ip in (web_ip, db_ip):
                laptop.wait_until_succeeds(f"ping -c 1 -W 1 {ip}", timeout=120)
            show("devices", laptop.succeed(as_alice("magrathea admin -yes device list")))

        with subtest("kill -9 of the agent: Nebula continues, the agent starts again"):
            pid = db.succeed("systemctl show -p MainPID --value magrathea-nebula").strip()
            db.succeed("systemctl kill -s KILL magrathea-agent")
            laptop.succeed(f"ping -c 3 -W 1 {db_ip}")
            assert db.succeed("systemctl show -p MainPID --value magrathea-nebula").strip() == pid, "Nebula restarted"
            db.wait_until_succeeds("systemctl is-active magrathea-agent", timeout=30)
            db.wait_until_succeeds("curl -sf http://127.0.0.1:9465/readyz", timeout=60)
            # The new agent process works with the running Nebula: a new configuration is applied with a reload.
            laptop.succeed("echo 'allow from user:alice to any icmp, tcp/22' > /tmp/policy.mgpolicy")
            laptop.succeed(as_alice("magrathea admin -yes policy set /tmp/policy.mgpolicy"))
            db.wait_until_succeeds("grep -q 'port: .22.$' /var/lib/magrathea/current/nebula.yml", timeout=90)
            assert db.succeed("systemctl show -p MainPID --value magrathea-nebula").strip() == pid, "Nebula restarted"
            laptop.succeed(f"ping -c 1 -w 6 {db_ip}")

        with subtest("total outage for the outage budget (web: B = 2 min): no tunnel stops"):
            # The worst case: the outage starts just before the next renewal. Lifetime of web: 4/3 × (2 min + 2 min)
            # = 320 s; the earliest renewal is at 0.2 × 320 s = 64 s after the issue. Thus: 55 s after a renewal.
            before = cert_of(web, "operational")
            web.wait_until_succeeds(f"test $(sha256sum /var/lib/magrathea/current/operational.crt | cut -d' ' -f1) != {before}", timeout=180)
            before = cert_of(web, "operational")
            web.sleep(55)
            assert cert_of(web, "operational") == before, "web renewed earlier than 0.2 of the lifetime"
            show("web operational expiry (s)", str(metric(web, 'magrathea_agent_cert_expiry_seconds{kind="operational"}')))
            # The path units would start the services again.
            server.succeed("systemctl stop magrathea-server.path magrathea-server-nebula.path magrathea-server magrathea-server-nebula")
            server.fail("systemctl is-active magrathea-server")
            start = time.monotonic()
            budget = 120
            while time.monotonic() - start < budget - 5:
                laptop.succeed(f"ping -c 1 -w 6 {web_ip}")
                assert host_is_operational(web), "the operational certificate is not in use"
                laptop.sleep(10)
            show("web agent during the outage", web.succeed("journalctl -u magrathea-agent --no-pager | tail -n 15"))
            server.fail("systemctl is-active magrathea-server")
            server.succeed("systemctl start magrathea-server.path magrathea-server-nebula.path")
            server.wait_for_open_port(4242)
            web.wait_until_succeeds(f"test $(sha256sum /var/lib/magrathea/current/operational.crt | cut -d' ' -f1) != {before}", timeout=120)
            laptop.wait_until_succeeds(f"ping -c 1 -W 1 {web_ip}", timeout=60)

        with subtest("restart of a host that can not reach the node: Nebula starts from the last-known-good state"):
            server.succeed("systemctl stop magrathea-server.path magrathea-server")
            db.shutdown()
            db.start()
            db.wait_for_unit("magrathea-nebula.service")
            laptop.wait_until_succeeds(f"ping -c 1 -W 1 {db_ip}", timeout=60)
            show("db agent after the restart", db.succeed("journalctl -u magrathea-agent -b --no-pager | tail -n 10"))
            server.fail("systemctl is-active magrathea-server")
            server.succeed("systemctl start magrathea-server.path")
            server.wait_for_open_port(4242)

        with subtest("clock error of +30 min on db: the tunnels and the renewals continue, the agent warns"):
            db.succeed("systemctl stop systemd-timesyncd || true")
            db.succeed("date -s '+30 min'")
            laptop.succeed(f"ping -c 3 -w 10 {db_ip}")
            db.wait_until_succeeds("journalctl -u magrathea-agent | grep -q 'the clock differs from the server'", timeout=120)
            # A new configuration still reaches db: its signed requests have the time of the node.
            laptop.succeed("echo 'allow from user:alice to any icmp, tcp/22, tcp/80' > /tmp/policy.mgpolicy")
            step_up()
            laptop.succeed(as_alice("magrathea admin -yes policy set /tmp/policy.mgpolicy"))
            db.wait_until_succeeds("grep -q 'port: .80.$' /var/lib/magrathea/current/nebula.yml", timeout=120)
            laptop.succeed(f"ping -c 1 -w 6 {db_ip}")
            db.succeed("date -s '-30 min'")

        with subtest("web offline for longer than its lifetime: it comes back without user action"):
            web.block()
            show("web offline from", web.succeed("date"))
            # Lifetime of web: 4/3 × (2 min + 2 min) = 5 min 20 s. The operational certificate expires offline.
            web.wait_until_succeeds(
                "test $(curl -sf http://127.0.0.1:9465/metrics | sed -n 's/^magrathea_agent_cert_expiry_seconds{kind=\"operational\"} //p' | cut -d. -f1) -lt 0",
                timeout=420)
            assert not host_is_operational(web), "the expired operational certificate is still installed"
            web.unblock()
            # The agent renews through the bootstrap certificate and installs a new operational certificate.
            web.wait_until_succeeds("cmp -s /var/lib/magrathea/current/host.crt /var/lib/magrathea/current/operational.crt", timeout=180)
            assert metric(web, 'magrathea_agent_cert_expiry_seconds{kind="operational"}') > 0
            laptop.wait_until_succeeds(f"ping -c 1 -W 1 {web_ip}", timeout=60)
            show("web agent after the return", web.succeed("journalctl -u magrathea-agent --no-pager | tail -n 20"))
    except Exception:
        diagnose()
        raise
  '';
}
