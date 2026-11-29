# The upgrade of a v0.16.0 network to the current release (plans/14, plan 23). The hosts start with the binary and
# the NixOS module of the tag v0.16.0 (the flake input magrathea-v0_16_0) and switch to the current ones (a
# specialisation that replaces the module and the package, as `nixos-rebuild switch`). The order of plan 23: the
# server node first, then the devices. Between the steps, old agents and the old CLI operate with the new server
# node, and the new agent operates with the state of v0.16.0: the data formats (internal/store, proto/, the
# FSM) and the feature ratchet.
{
  magratheaModule,
  magrathea,
  oldModule,
  oldMagrathea,
}:
let
  common =
    { lib, ... }:
    {
    imports = [ oldModule ];
    services.magrathea.package = oldMagrathea;
    specialisation.current.configuration = {
      disabledModules = [ oldModule ];
      imports = [ magratheaModule ];
      services.magrathea.package = lib.mkForce magrathea;
    };
  };
in
{
  name = "upgrade-v0.16.0";

  nodes = {
    n1 = {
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
    web = {
      imports = [ common ];
      services.magrathea.agent.enable = true;
    };
  };

  testScript = ''
    import json
    import re
    import shlex

    start_all()
    for m in (n1, laptop, web):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def diagnose():
        for m in (n1, laptop, web):
            for unit in ("magrathea-agent", "magrathea-nebula", "magrathea-server", "magrathea-signer",
                         "magrathea-server-nebula"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 40")
                show(f"{m.name} {unit}", out)

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    def copy(src, path, dst, dpath):
        data = src.succeed(f"base64 -w0 {path}").strip()
        dst.succeed(f"echo -n {data} | base64 -d > {dpath} && chmod 0644 {dpath}")

    def ip_of(m):
        found = re.search(r"inet (\S+)/", m.succeed("ip -4 -o addr show dev eth1"))
        assert found is not None
        return found.group(1)

    def version(m):
        return m.succeed("magrathea version").strip()

    def switch(m, units):
        # As `nixos-rebuild switch` to the current release, then a restart of the services.
        out = m.succeed("/run/current-system/specialisation/current/bin/switch-to-configuration test 2>&1")
        show(f"{m.name} switch", out)
        m.succeed("systemctl restart " + " ".join(units))
        show(f"{m.name} version", version(m))

    def generation(m):
        return m.succeed("readlink /var/lib/magrathea/current").strip()

    def new_generation(m, before, timeout=240):
        m.wait_until_succeeds(f"test \"$(readlink /var/lib/magrathea/current)\" != {before}", timeout=timeout)

    n1_ip = ip_of(n1)
    used_codes = []
    secret = "/home/alice/totp.secret"

    def login():
        code = laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip()
        while code in used_codes:
            laptop.sleep(5)
            code = laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip()
        used_codes.append(code)
        laptop.succeed(f"echo {code} | " + as_alice("magrathea login -password-file /tmp/pass"))

    try:
        with subtest("v0.16.0: a network with the owner's laptop and web"):
            show("n1 version (old)", version(n1))
            n1.succeed("magrathea-server-init -network home -owner alice -node-name n1 "
                       f"-endpoint {n1_ip} -cidr4 10.87.0.0/16 -no-offline-root")
            n1.wait_for_unit("magrathea-server.service")
            n1.wait_for_open_port(4242)
            copy(n1, "/var/lib/magrathea-server/owner.mgjoin", laptop, "/tmp/owner.mgjoin")
            laptop.succeed("magrathea-join -yes -name laptop /tmp/owner.mgjoin")
            laptop.wait_for_file("/run/magrathea-agent/agent.sock")
            laptop.succeed("echo 'correct horse battery staple' > /tmp/pass && chmod 0644 /tmp/pass")
            laptop.succeed(
                "mkfifo /tmp/code && chmod 0666 /tmp/code && "
                "(" + as_alice("magrathea credential -password-file /tmp/pass -totp-secret-out " + secret + " setup")
                + " 0<>/tmp/code > /tmp/setup.out 2>&1; echo $? > /tmp/setup.rc) & "
                "for i in $(seq 600); do test -s " + secret + " && break; sleep 0.1; done; "
                "oathtool --totp -b $(cat " + secret + ") > /tmp/code; "
                "for i in $(seq 600); do test -s /tmp/setup.rc && break; sleep 0.1; done"
            )
            assert laptop.succeed("cat /tmp/setup.rc").strip() == "0", laptop.succeed("cat /tmp/setup.out")
            used_codes.append(laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip())
            login()
            # A short outage budget: web renews often, also between the steps of the upgrade.
            laptop.succeed(as_alice("magrathea admin profile put -name short -outage-budget 3m"))
            laptop.succeed(as_alice("magrathea admin token create -profile short -mode auto -out /tmp/web.mgjoin"))
            copy(laptop, "/tmp/web.mgjoin", web, "/tmp/web.mgjoin")
            web.succeed("magrathea-join -yes -name web /tmp/web.mgjoin")
            web.wait_for_file("/var/lib/magrathea/current/operational.crt")
            listing = laptop.succeed(as_alice("magrathea admin device list"))
            show("device list (old)", listing)
            web_ip = next(l for l in listing.splitlines() if l.startswith("web ")).split()[2]
            laptop.succeed(as_alice("echo 'allow from user:alice to device:web icmp' > policy.mgpolicy"))
            laptop.succeed(as_alice("magrathea admin policy set policy.mgpolicy"))
            laptop.wait_until_succeeds(f"ping -c 1 -W 2 {web_ip}", timeout=120)

        with subtest("the server node switches first: old agents and the old CLI operate with it"):
            switch(n1, ["magrathea-signer", "magrathea-server", "magrathea-server-nebula"])
            n1.wait_for_unit("magrathea-server.service")
            n1.wait_for_open_port(4242)
            # web (old agent) renews with the new server node.
            new_generation(web, generation(web))
            laptop.wait_until_succeeds(f"ping -c 1 -W 2 {web_ip}", timeout=120)
            # The old CLI: a change through the new server node reaches the devices.
            login()
            before = generation(web)
            laptop.succeed(as_alice("magrathea admin group create upgraded"))
            laptop.succeed(as_alice("magrathea admin device groups web upgraded"))
            new_generation(web, before)
            show("web status (old agent, new node)", web.succeed("magrathea status"))

        with subtest("the devices switch: the new agent continues with the state of v0.16.0"):
            switch(web, ["magrathea-nebula", "magrathea-agent"])
            switch(laptop, ["magrathea-nebula", "magrathea-agent"])
            for m in (web, laptop):
                m.wait_for_file("/run/magrathea-agent/agent.sock")
            new_generation(web, generation(web))
            laptop.wait_until_succeeds(f"ping -c 1 -W 2 {web_ip}", timeout=120)
            # The session of the old CLI stays valid; a policy change from the new CLI reaches web.
            login()
            before = generation(web)
            laptop.succeed(as_alice(
                "printf 'allow from user:alice to device:web icmp\\nallow from user:alice to group:upgraded tcp/22\\n'"
                " > policy.mgpolicy"))
            show("policy set (new)", laptop.succeed(as_alice("magrathea admin policy set policy.mgpolicy")))
            new_generation(web, before)
            out = web.succeed("magrathea status")
            show("web status (new)", out)
            assert "Nebula:      running" in out, out
            show("device list (new)", laptop.succeed(as_alice("magrathea admin device list")))
            state = json.loads(web.succeed("cat /var/lib/magrathea/agent.json"))
            show("web agent state", json.dumps(state, indent=2))
    except Exception:
        diagnose()
        raise
  '';
}
