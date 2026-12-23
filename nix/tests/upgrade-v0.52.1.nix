# The upgrade of a v0.52.1 network to the current release (plans/14, plan 23). The hosts start with the binary and
# the NixOS module of the tag v0.52.1 (the flake input magrathea-v0_52_1) and switch to the current ones (a
# specialisation that replaces the module and the package, as `nixos-rebuild switch`). The order of plan 23: the
# server node first, then the devices. Between the steps, old agents and the old CLI operate with the new server
# node, and the new agent operates with the state of v0.52.1: the data formats (internal/store, proto/, the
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
  name = "upgrade-v0.52.1";

  nodes = {
    n1 =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.server.enable = true;
        environment.systemPackages = [ pkgs.nebula ]; # nebula-cert print: the CA of the node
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
    import base64
    import json
    import re
    import shlex
    import time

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
        # As `nixos-rebuild switch` to the current release. Question 436: without a restart by hand, each service runs
        # the binary of the new package afterwards (the switch restarts it; a path unit must not start the old unit).
        out = m.succeed("/run/current-system/specialisation/current/bin/switch-to-configuration test 2>&1")
        show(f"{m.name} switch", out)
        for u in units:
            m.wait_until_succeeds(f"systemctl is-active {u}", timeout=60)
            exe = m.succeed(f"readlink /proc/$(systemctl show -p MainPID --value {u})/exe").strip()
            show(f"{m.name} {u} runs", exe)
            assert exe.startswith("${magrathea}/"), f"{u} on {m.name} runs {exe}, not the new package (question 436)"
        show(f"{m.name} version", version(m))

    def generation(m):
        return m.succeed("readlink /var/lib/magrathea/current").strip()

    def new_generation(m, before, timeout=240):
        m.wait_until_succeeds(f"test \"$(readlink /var/lib/magrathea/current)\" != {before}", timeout=timeout)

    n1_ip = ip_of(n1)
    used_codes = []
    secret = "/home/alice/totp.secret"

    def login(step_up=False):
        code = laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip()
        while code in used_codes:
            laptop.sleep(5)
            code = laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip()
        used_codes.append(code)
        flag = "-step-up " if step_up else ""
        laptop.succeed(f"echo {code} | " + as_alice(f"magrathea login {flag}-password-file /tmp/pass"))

    try:
        with subtest("v0.52.1: a network with the owner's laptop and web"):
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
            laptop.succeed(as_alice("magrathea admin -yes profile put -name short -outage-budget 3m"))
            laptop.succeed(as_alice("magrathea admin -yes token create -profile short -mode auto -out /tmp/web.mgjoin"))
            copy(laptop, "/tmp/web.mgjoin", web, "/tmp/web.mgjoin")
            web.succeed("magrathea-join -yes -name web /tmp/web.mgjoin")
            web.wait_for_file("/var/lib/magrathea/current/operational.crt")
            listing = laptop.succeed(as_alice("magrathea admin -yes device list"))
            show("device list (old)", listing)
            web_ip = next(l for l in listing.splitlines() if l.startswith("web ")).split()[2]
            laptop.succeed(as_alice("echo 'allow from user:alice to device:web icmp' > policy.mgpolicy"))
            laptop.succeed(as_alice("magrathea admin -yes policy set policy.mgpolicy"))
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
            laptop.succeed(as_alice("magrathea admin -yes group create upgraded"))
            laptop.succeed(as_alice("magrathea admin -yes device groups web upgraded"))
            new_generation(web, before)
            show("web status (old agent, new node)", web.succeed("magrathea status"))

        with subtest("the devices switch: the new agent continues with the state of v0.52.1"):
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
            show("policy set (new)", laptop.succeed(as_alice("magrathea admin -yes policy set policy.mgpolicy")))
            new_generation(web, before)
            out = web.succeed("magrathea status")
            show("web status (new)", out)
            assert "Nebula:      running" in out, out
            show("device list (new)", laptop.succeed(as_alice("magrathea admin -yes device list")))
            state = json.loads(web.succeed("cat /var/lib/magrathea/agent.json"))
            show("web agent state", json.dumps(state, indent=2))

        with subtest("after the upgrade: the credential nodes stay in the manifest (ADR-0058); the entitlements"):
            # The signer pinned the network fingerprint of node.json at its first start.
            pinned = n1.succeed("cat /var/lib/magrathea-signer/network-fingerprint").strip()
            node_fp = n1.succeed("grep -o '\"network_fingerprint\": *\"[0-9a-f]*' "
                                 "/var/lib/magrathea-server/node.json | grep -o '[0-9a-f]*$'").strip()
            assert pinned and pinned == node_fp, (pinned, node_fp)
            # A v0.52.1 network has the credential nodes in the manifest from its start (server/init.go).
            out = laptop.succeed(as_alice("magrathea admin -yes node list"))
            show("node list", out)
            assert "no credential nodes" not in out, out
            login(step_up=True)
            laptop.fail(as_alice("magrathea admin -yes node credential-roles"))  # the manifest has them already
            # web renews with the entitlement that the voter signed.
            before = generation(web)
            new_generation(web, before)
            laptop.wait_until_succeeds(f"ping -c 1 -W 2 {web_ip}", timeout=120)
            # The signer refuses a request of the server process without an entitlement.
            host = n1.succeed("nebula-cert print -json -path /var/lib/magrathea-server/nebula/current/host.crt")
            ca_fp = re.search(r'"issuer":\s*"([0-9a-f]{64})"', host)
            assert ca_fp is not None, host
            body = json.dumps({
                "caFingerprint": base64.b64encode(ca_fp.group(1).encode()).decode(),
                "name": "forged.home.internal", "networks": ["10.87.0.99/16"], "groups": ["mg:member"],
                "publicKey": base64.b64encode(bytes(32)).decode(), "lifetimeMs": "3600000",
                "nowMs": str(int(time.time() * 1000)), "kind": "operational", "subjectId": "dev_forged",
            })
            n1.succeed(f"echo {shlex.quote(body)} > /tmp/forged.json && chmod 0644 /tmp/forged.json")
            out = n1.succeed(
                "runuser -u magrathea -- curl -s -w '\\n%{http_code}' --unix-socket /run/magrathea-signer/signer.sock "
                "-H 'Content-Type: application/json' --data @/tmp/forged.json "
                "http://signer/magrathea.signer.v1.SignerService/Issue")
            show("forged request", out)
            assert out.rstrip().endswith("403") and "permission_denied" in out, out
            out = laptop.succeed(as_alice("magrathea admin -yes node list"))
            show("node list", out)
            # No anomaly of the numbered issue log (S-01a). A content anomaly of the group change above can be there
            # (question 99: a certificate during the change of the groups).
            assert "S-01a" not in out, out
    except Exception:
        diagnose()
        raise
  '';
}
