# The installation without the NixOS module (README.md, questions 77 and 78): `magrathea install` writes the binary,
# the commands, the users and the units of contrib/ (embedded in the binary); `magrathea uninstall` removes them.
# -runtime puts the units into /run/systemd/system, because /etc/systemd/system is read-only on NixOS.
{ magrathea }:
let
  host =
    { pkgs, ... }:
    {
    environment.systemPackages = [ pkgs.curl ];
    networking.firewall.enable = false; # on other distributions: open TCP and UDP 4242 on the server node
    users.mutableUsers = true;
    # Other distributions have /usr/local/bin in PATH; NixOS does not.
    environment.extraInit = "export PATH=/usr/local/bin:$PATH";
    };
in
{
  name = "plain-systemd";

  nodes = {
    server = host;
    laptop =
      { pkgs, ... }:
      {
        imports = [ host ];
        users.users.alice.isNormalUser = true;
        environment.systemPackages = [ pkgs.oath-toolkit pkgs.curl ];
        # Question 312: a device needs the polkit daemon (disconnect, connect, the overlay DNS). The server node has
        # none: there, the install of a device refuses.
        security.polkit.enable = true;
      };
  };

  testScript = ''
    import re
    import shlex

    start_all()
    for m in (server, laptop):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def install(m, server):
        # The binary from the store: `magrathea install` copies itself to /usr/local/bin. -runtime: /run, because
        # /etc/systemd/system is read-only on NixOS.
        out = m.succeed("${magrathea}/bin/magrathea install -runtime" + (" -server" if server else ""))
        show(f"{m.name} install", out)
        show(f"{m.name} users", m.succeed("getent passwd magrathea magrathea-nebula; getent group magrathea-users magrathea"))

    def diagnose():
        for m in (server, laptop):
            for unit in ("magrathea-nebula", "magrathea-agent", "magrathea-server", "magrathea-server-nebula"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 25")
                show(f"{m.name} {unit}", out)

    found = re.search(r"inet (\S+)/", server.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    server_ip = found.group(1)

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    try:
        with subtest("server node: magrathea install -server"):
            install(server, True)
            # The root key in /root (the wrapper runs server init as magrathea; README step 1).
            server.succeed("echo 'correct horse battery staple' > /tmp/rootpass && chmod 0644 /tmp/rootpass")
            out = server.succeed(f"/usr/local/bin/magrathea-server-init -network home -owner alice -endpoint {server_ip} "
                                 "-cidr4 10.87.0.0/16 -root-on-node -root-key /root/magrathea-root.key -root-passphrase-file /tmp/rootpass")
            server.succeed("test \"$(stat -c '%U %a' /root/magrathea-root.key)\" = 'root 600'")
            show("server init", out)
            found = re.search(r"Network fingerprint: ([0-9a-f]{64})", out)
            assert found is not None, out
            fingerprint = found.group(1)
            server.wait_for_unit("magrathea-server.service")
            server.wait_for_unit("magrathea-server-nebula.service")
            server.wait_for_open_port(4242)

        with subtest("the edge on the server host: magrathea install -edge, uninstall -edge -purge"):
            show("install -edge", server.succeed("/usr/local/bin/magrathea install -runtime -edge"))
            server.succeed("getent passwd magrathea-edge")
            server.fail("systemctl is-active magrathea-edge.service")  # no configuration yet
            server.succeed("printf 'tls:\\n  mode: proxy\\nlisten: \"127.0.0.1:8080\"\\nhosts:\\n  - name: join.example.org\\n' "
                           "> /run/magrathea-etc/edge.yaml")  # -runtime: the configuration is in /run
            server.succeed("systemctl start magrathea-edge.service")
            server.wait_for_open_port(8080)
            server.succeed("curl -sf -H 'Host: join.example.org' http://127.0.0.1:8080/j | grep -qi magrathea")
            pid = server.succeed("systemctl show -p MainPID --value magrathea-edge").strip()
            status = server.succeed(f"grep -E '^(Uid|CapEff)' /proc/{pid}/status")
            show("magrathea-edge", status)
            assert status.split()[1] != "0", status
            capm = re.search(r"CapEff:\s+(\S+)", status)
            assert capm is not None and int(capm.group(1), 16) == 1 << 10, status
            show("uninstall -edge", server.succeed("/usr/local/bin/magrathea uninstall -edge -purge"))
            server.fail("getent passwd magrathea-edge")
            server.succeed("test -x /usr/local/bin/magrathea")  # the server node keeps the binary
            server.succeed("systemctl is-active magrathea-server.service")

        with subtest("device: install refuses without the polkit daemon, and writes nothing (question 312)"):
            out = server.fail("${magrathea}/bin/magrathea install -runtime 2>&1")
            show("install of a device without polkit", out)
            assert "no polkit daemon" in out and "-without-polkit" in out and "polkitd" in out, out
            server.fail("test -e /run/systemd/system/magrathea-agent.service")

        with subtest("device: magrathea install"):
            install(laptop, False)
            laptop.succeed("usermod -a -G magrathea-users alice")
            text = server.succeed("cat /var/lib/magrathea-server/owner.mgjoin").strip()
            laptop.succeed(f"echo '{text}' > /tmp/owner.mgjoin")
            # The join file where the admin has it (a bug of 0.16): in a home directory 0700, mode 0600 (the token is
            # a secret); the wrapper runs the join as the user magrathea and opens the file itself.
            laptop.succeed("install -m 0600 /tmp/owner.mgjoin /root/owner.mgjoin && chmod 0700 /root")
            show("join", laptop.succeed("/usr/local/bin/magrathea-join -yes -name laptop /root/owner.mgjoin"))
            laptop.wait_for_unit("magrathea-nebula.service")
            laptop.wait_for_unit("magrathea-agent.service")
            laptop.wait_until_succeeds("curl -skf -o /dev/null https://10.87.0.1:4242/healthz", timeout=60)
            out = laptop.succeed("/usr/local/bin/magrathea status")
            show("status (root)", out)
            assert "Nebula:      running" in out and "laptop" in out, out
            # The users of the CLI can not reach the Nebula control socket.
            laptop.fail("su - alice -c 'ls /run/magrathea'")
            show("directories", laptop.succeed("ls -ld /var/lib/magrathea /run/magrathea /run/magrathea-agent"))

        with subtest("the switch through polkit: disconnect, connect (question 312)"):
            show("disconnect", laptop.succeed("/usr/local/bin/magrathea disconnect"))
            laptop.wait_until_fails("systemctl is-active magrathea-nebula.service", timeout=30)
            show("connect", laptop.succeed("/usr/local/bin/magrathea connect"))
            laptop.wait_until_succeeds("systemctl is-active magrathea-nebula.service", timeout=60)
            laptop.wait_until_succeeds("curl -skf -o /dev/null https://10.87.0.1:4242/healthz", timeout=120)

        with subtest("magrathea up refuses while the units run"):
            out = laptop.fail("SUDO_USER=alice /usr/local/bin/magrathea up 2>&1")
            show("up", out)
            assert "systemd units" in out, out

        with subtest("no process runs as root; only Nebula has CAP_NET_ADMIN, the agent and the server only CAP_NET_BIND_SERVICE"):
            for m, units in ((server, ["magrathea-server", "magrathea-server-nebula", "magrathea-signer"]), (laptop, ["magrathea-agent", "magrathea-nebula"])):
                for unit in units:
                    pid = m.succeed(f"systemctl show -p MainPID --value {unit}").strip()
                    status = m.succeed(f"grep -E '^(Uid|CapEff)' /proc/{pid}/status")
                    show(f"{m.name} {unit}", status)
                    uid = status.split()[1]
                    assert uid != "0", f"{unit} runs as root"
                    capm = re.search(r"CapEff:\s+(\S+)", status)
                    assert capm is not None, status
                    cap = int(capm.group(1), 16)
                    # CAP_NET_ADMIN = 12 for Nebula; CAP_NET_BIND_SERVICE = 10 for the stub resolver of the agent (plans/21)
                    # and of the server node (plan 26).
                    want = {"magrathea-agent": 1 << 10, "magrathea-server": 1 << 10}.get(unit, 1 << 12 if unit.endswith("nebula") else 0)
                    assert cap == want, f"{unit}: CapEff {cap:#x}, want {want:#x}"
                    # The sandbox of the unit (F29): the root file system is read-only, the home directories hidden.
                    props = m.succeed(f"systemctl show -p ProtectSystem -p ProtectHome -p NoNewPrivileges {unit}")
                    assert "ProtectSystem=strict" in props and "ProtectHome=yes" in props, f"{unit}: {props}"
                    show(f"{m.name} {unit} security", m.succeed(f"systemd-analyze security {unit} | tail -n 1"))

        with subtest("the user alice: credentials, login and admin through the agent socket"):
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
            show("device list", laptop.succeed(as_alice("magrathea admin -yes device list")))
            laptop.succeed("echo 'allow from user:alice to any icmp' > /tmp/policy.mgpolicy")
            laptop.succeed(as_alice("magrathea admin -yes policy set /tmp/policy.mgpolicy"))
            # A token for the declarative join later (plan 31, question 171).
            laptop.succeed(as_alice("magrathea admin -yes profile put -name servers"))
            laptop.succeed(as_alice("magrathea admin -yes token create -profile servers -out /tmp/db.mgjoin"))
            laptop.succeed("cp /tmp/db.mgjoin /root/db.mgjoin")

        with subtest("restart of the host: the units start from the existing state"):
            # The units in /run/systemd/system do not survive a restart: install them again (on other distributions,
            # they are in /etc/systemd/system).
            laptop.shutdown()
            laptop.start()
            laptop.wait_for_unit("multi-user.target")
            install(laptop, False)
            laptop.wait_for_unit("magrathea-nebula.service")
            laptop.wait_until_succeeds("curl -skf -o /dev/null https://10.87.0.1:4242/healthz", timeout=60)

        with subtest("magrathea uninstall keeps the state; -purge removes it"):
            show("uninstall", laptop.succeed("/usr/local/bin/magrathea uninstall"))
            laptop.fail("systemctl is-active magrathea-nebula.service")
            laptop.fail("test -e /usr/local/bin/magrathea")
            laptop.succeed("test -s /var/lib/magrathea/agent.json")
            # A new installation continues with the same identity.
            install(laptop, False)
            laptop.wait_until_succeeds("curl -skf -o /dev/null https://10.87.0.1:4242/healthz", timeout=60)
            show("purge", laptop.succeed("/usr/local/bin/magrathea uninstall -purge"))
            laptop.fail("test -e /var/lib/magrathea")
            laptop.fail("getent passwd magrathea")

        with subtest("magrathea install -join-file: the declarative join (question 171)"):
            out = laptop.succeed("${magrathea}/bin/magrathea install -runtime -join-file /root/db.mgjoin "
                                 f"-fingerprint {fingerprint} -join-name db")
            show("install -join-file", out)
            laptop.succeed("test $(stat -c %a /run/magrathea-etc/join.mgjoin) = 600")
            laptop.wait_for_file("/var/lib/magrathea/agent.json")
            laptop.wait_until_succeeds("curl -skf -o /dev/null https://10.87.0.1:4242/healthz", timeout=90)
            assert '"device_name": "db"' in laptop.succeed("cat /var/lib/magrathea/agent.json")
            show("join unit", laptop.succeed("journalctl -u magrathea-agent-join --no-pager | tail -n 5"))
            show("purge", laptop.succeed("/usr/local/bin/magrathea uninstall -purge"))
            laptop.fail("test -e /run/magrathea-etc/join.mgjoin")
            # A server node asks for the name of the network.
            server.fail("echo wrong | /usr/local/bin/magrathea uninstall -server -purge")
            server.succeed("systemctl is-active magrathea-server.service")
            show("server purge", server.succeed("echo home | /usr/local/bin/magrathea uninstall -server -purge"))
            server.fail("test -e /var/lib/magrathea-server")
    except Exception:
        diagnose()
        raise
  '';
}
