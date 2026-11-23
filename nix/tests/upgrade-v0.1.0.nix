# The upgrade of a v0.1.0 installation (NixOS module) to the current module: the layout of step 10 (Nebula with the
# group magrathea, directories without setgid, units that make their runtime directories). The hosts start with the
# frozen module of v0.1.0 and switch to the current module (a specialisation, as `nixos-rebuild switch`). The binary
# is the current one: since v0.1.0, no data format changed (internal/store, proto/).
{ magratheaModule, oldModule, magrathea }:
let
  # The hosts start with the module of v0.1.0. The specialisation keeps all settings, but replaces the module
  # (the options are the same).
  upgrade = {
    specialisation.current.configuration = {
      disabledModules = [ oldModule ];
      imports = [ magratheaModule ];
    };
  };
in
{
  name = "upgrade-v0.1.0";

  nodes = {
    server = {
      imports = [
        oldModule
        upgrade
      ];
      services.magrathea.package = magrathea;
      services.magrathea.server.enable = true;
    };
    laptop =
      { pkgs, ... }:
      {
        imports = [
          oldModule
          upgrade
        ];
        services.magrathea.package = magrathea;
        services.magrathea.agent.enable = true;
        environment.systemPackages = [
          magrathea
          pkgs.oath-toolkit
        ];
      };
  };

  testScript = ''
    import re

    start_all()
    for m in (server, laptop):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    api = "curl -skf -o /dev/null https://10.87.0.1:4242/healthz"

    def switch(m):
        # As `nixos-rebuild switch` to the current module.
        out = m.succeed("/run/current-system/specialisation/current/bin/switch-to-configuration test 2>&1")
        show(f"{m.name} switch", out)

    def diagnose():
        for m in (server, laptop):
            for unit in ("magrathea-nebula", "magrathea-agent", "magrathea-server", "magrathea-server-nebula"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 20")
                show(f"{m.name} {unit}", out)

    found = re.search(r"inet (\S+)/", server.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    server_ip = found.group(1)

    try:
        with subtest("v0.1.0 layout: a network and a device"):
            server.succeed(f"magrathea-server-init -network home -owner alice -endpoint {server_ip} "
                           "-cidr4 10.87.0.0/16 -no-offline-root")
            server.wait_for_unit("magrathea-server.service")
            server.wait_for_open_port(4242)
            text = server.succeed("cat /var/lib/magrathea-server/owner.mgjoin").strip()
            laptop.succeed(f"echo '{text}' > /tmp/owner.mgjoin")
            laptop.succeed("magrathea-join -yes -name laptop /tmp/owner.mgjoin")
            laptop.wait_for_unit("magrathea-nebula.service")
            laptop.wait_until_succeeds(api, timeout=60)
            # The layout of v0.1.0: setgid directories with the group magrathea-nebula. The Nebula key has this group;
            # after the upgrade, Nebula (group magrathea) reads it through its supplementary group magrathea-nebula.
            show("laptop files (v0.1.0)", laptop.succeed("ls -ln /var/lib/magrathea /var/lib/magrathea/keys"))
            laptop.succeed("test \"$(stat -c %G /var/lib/magrathea/keys/nebula.key)\" = magrathea-nebula")

        with subtest("the device switches first: Nebula reads the files of v0.1.0"):
            switch(laptop)
            laptop.succeed("systemctl restart magrathea-nebula magrathea-agent")
            laptop.wait_for_unit("magrathea-nebula.service")
            laptop.wait_until_succeeds(api, timeout=60)
            show("laptop status", laptop.succeed("magrathea status"))
            laptop.succeed("systemctl is-active magrathea-agent")
            # The users of the CLI still can not reach the Nebula control socket (/run/magrathea: 0750).
            show("laptop runtime directories", laptop.succeed("ls -ld /run/magrathea /run/magrathea-agent"))

        with subtest("the server node switches; a new configuration reaches the device"):
            switch(server)
            server.succeed("systemctl restart magrathea-server magrathea-server-nebula")
            server.wait_for_open_port(4242)
            laptop.wait_until_succeeds(api, timeout=60)
            # A change: login of the owner (root uses the key in /var/lib/magrathea), then a policy.
            cli = "MAGRATHEA_SESSION_FILE=/root/session.pb magrathea "
            laptop.succeed("echo 'correct horse battery staple' > /root/pass")
            laptop.succeed(
                "mkfifo /tmp/code && "
                "(" + cli + "credential -password-file /root/pass -totp-secret-out /root/totp setup"
                " 0<>/tmp/code > /tmp/setup.out 2>&1; echo $? > /tmp/setup.rc) & "
                "for i in $(seq 100); do test -s /root/totp && break; sleep 0.1; done; "
                "oathtool --totp -b $(cat /root/totp) > /tmp/code; "
                "for i in $(seq 100); do test -s /tmp/setup.rc && break; sleep 0.1; done"
            )
            assert laptop.succeed("cat /tmp/setup.rc").strip() == "0", laptop.succeed("cat /tmp/setup.out")
            laptop.succeed("oathtool --totp -b $(cat /root/totp) | " + cli + "login -password-file /root/pass")
            gen = laptop.succeed("readlink /var/lib/magrathea/current").strip()
            reloads = int(laptop.succeed("journalctl -u magrathea-nebula | grep -c 'Config reload complete' || true").strip())
            laptop.succeed("echo 'allow from user:alice to any icmp' > /root/policy.mgpolicy")
            laptop.succeed(cli + "admin policy set /root/policy.mgpolicy")
            laptop.wait_until_succeeds(f"test \"$(readlink /var/lib/magrathea/current)\" != {gen}", timeout=120)
            laptop.wait_until_succeeds(api, timeout=60)
            # Nebula reloads the new generation (in the generations/ directory of v0.1.0, new files keep the group
            # magrathea-nebula: the supplementary group of Nebula).
            show("laptop files (current)", laptop.succeed("ls -lnL /var/lib/magrathea/current/"))
            laptop.wait_until_succeeds(f"test $(journalctl -u magrathea-nebula | grep -c 'Config reload complete') -gt {reloads}", timeout=30)
            out = laptop.succeed("magrathea status")
            show("laptop status after the upgrade", out)
            assert "Nebula:      running" in out, out
    except Exception:
        diagnose()
        raise
  '';
}
