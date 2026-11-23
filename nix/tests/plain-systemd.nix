# The installation without the NixOS module (contrib/, README.md): the binary in /usr/local/bin, the users from
# sysusers.d, the directories from tmpfiles.d and the units from contrib/systemd. The units go to /run/systemd/system,
# because /etc/systemd/system is read-only on NixOS; on other distributions, use /etc/systemd/system.
{ magrathea, contrib }:
let
  host = {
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

    def install(m, role, units):
        m.succeed(
            "mkdir -p /usr/local/bin /run/systemd/system && "
            "cp ${magrathea}/bin/magrathea /usr/local/bin/ && "
            "cp ${contrib}/bin/* /usr/local/bin/ && "
            "systemd-sysusers ${contrib}/sysusers.d/magrathea.conf && "
            f"systemd-tmpfiles --create ${contrib}/tmpfiles.d/magrathea-{role}.conf && "
            "cp ${contrib}/systemd/* /run/systemd/system/ && "
            "systemctl daemon-reload && "
            "systemctl enable --runtime --now " + " ".join(units)
        )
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
        with subtest("server node from the contrib files"):
            install(server, "server", ["magrathea-server.path", "magrathea-server-nebula.path"])
            out = server.succeed(f"/usr/local/bin/magrathea-server-init -network home -owner alice -endpoint {server_ip} -cidr4 10.87.0.0/16 -no-offline-root")
            show("server init", out)
            server.wait_for_unit("magrathea-server.service")
            server.wait_for_unit("magrathea-server-nebula.service")
            server.wait_for_open_port(4242)

        with subtest("device from the contrib files"):
            install(laptop, "agent", ["magrathea-agent.path", "magrathea-nebula.path"])
            laptop.succeed("usermod -a -G magrathea-users alice")
            text = server.succeed("cat /var/lib/magrathea-server/owner.mgjoin").strip()
            laptop.succeed(f"echo '{text}' > /tmp/owner.mgjoin")
            show("join", laptop.succeed("/usr/local/bin/magrathea-join -yes -name laptop /tmp/owner.mgjoin"))
            laptop.wait_for_unit("magrathea-nebula.service")
            laptop.wait_for_unit("magrathea-agent.service")
            laptop.wait_until_succeeds("curl -skf -o /dev/null https://10.87.0.1:4242/healthz", timeout=60)

        with subtest("no process runs as root; only Nebula has CAP_NET_ADMIN"):
            for m, units in ((server, ["magrathea-server", "magrathea-server-nebula"]), (laptop, ["magrathea-agent", "magrathea-nebula"])):
                for unit in units:
                    pid = m.succeed(f"systemctl show -p MainPID --value {unit}").strip()
                    status = m.succeed(f"grep -E '^(Uid|CapEff)' /proc/{pid}/status")
                    show(f"{m.name} {unit}", status)
                    uid = status.split()[1]
                    assert uid != "0", f"{unit} runs as root"
                    capm = re.search(r"CapEff:\s+(\S+)", status)
                    assert capm is not None, status
                    cap = int(capm.group(1), 16)
                    want = 1 << 12 if unit.endswith("nebula") else 0  # CAP_NET_ADMIN = 12
                    assert cap == want, f"{unit}: CapEff {cap:#x}, want {want:#x}"

        with subtest("the user alice: credentials, login and admin through the agent socket"):
            laptop.succeed("echo 'correct horse battery staple' > /tmp/pass && chmod 0644 /tmp/pass")
            secret = "/home/alice/totp.secret"
            laptop.succeed(
                "mkfifo /tmp/code && chmod 0666 /tmp/code && "
                "(" + as_alice("magrathea credential -password-file /tmp/pass -totp-secret-out " + secret + " setup")
                + " 0<>/tmp/code > /tmp/setup.out 2>&1; echo $? > /tmp/setup.rc) & "
                "for i in $(seq 100); do test -s " + secret + " && break; sleep 0.1; done; "
                "oathtool --totp -b $(cat " + secret + ") > /tmp/code; "
                "for i in $(seq 100); do test -s /tmp/setup.rc && break; sleep 0.1; done"
            )
            assert laptop.succeed("cat /tmp/setup.rc").strip() == "0", laptop.succeed("cat /tmp/setup.out")
            laptop.succeed(f"oathtool --totp -b $(cat {secret}) | " + as_alice("magrathea login -password-file /tmp/pass"))
            show("device list", laptop.succeed(as_alice("magrathea admin device list")))
            laptop.succeed("echo 'allow from user:alice to any icmp' > /tmp/policy.mgpolicy")
            laptop.succeed(as_alice("magrathea admin policy set /tmp/policy.mgpolicy"))

        with subtest("restart of the host: the units start from the existing state"):
            # The units in /run/systemd/system do not survive a restart: install them again (on other distributions,
            # they are in /etc/systemd/system).
            laptop.shutdown()
            laptop.start()
            laptop.wait_for_unit("multi-user.target")
            install(laptop, "agent", ["magrathea-agent.path", "magrathea-nebula.path"])
            laptop.wait_for_unit("magrathea-nebula.service")
            laptop.wait_until_succeeds("curl -skf -o /dev/null https://10.87.0.1:4242/healthz", timeout=60)
    except Exception:
        diagnose()
        raise
  '';
}
