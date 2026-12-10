# Release 0.31 (ADR-0062, plan 38 §2.2): the keys of a Linux device encrypted with wrapping keys in systemd
# credentials. The laptop has a TPM2 (a software TPM): the seal tpm; the desktop has none: the seal host. The laptop
# joins with magrathea-join through the agent in the mode "not joined" (S-64: the keys are encrypted at once, no plain
# key file at any time); the desktop joins with its agent stopped (plain keys, which the agent then encrypts: the
# migration). No plain key stays on the disk; Nebula
# runs with the decrypted key in memory, also after a restart; the admin sees the weaker protection of the desktop.
{ magratheaModule, magrathea }:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
in
{
  name = "device-keys";

  nodes = {
    server = {
      imports = [ common ];
      services.magrathea.server.enable = true;
    };
    laptop =
      { pkgs, ... }:
      {
      imports = [ common ];
      environment.systemPackages = [
        pkgs.oath-toolkit
        pkgs.inotify-tools
      ];
      virtualisation.tpm.enable = true;
      services.magrathea.agent.enable = true;
      services.magrathea.agent.users = [ "alice" ];
      users.users.alice.isNormalUser = true;
      };
    desktop = {
      imports = [ common ];
      services.magrathea.agent.enable = true;
      users.users.dana.isNormalUser = true;
    };
  };

  testScript = ''
    import re
    import shlex

    start_all()
    for m in (server, laptop, desktop):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    def diagnose():
        for m in (laptop, desktop):
            for unit in ("magrathea-agent-key", "magrathea-agent", "magrathea-nebula"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 30")
                show(f"{m.name} {unit}", out)
            _, out = m.execute("ls -la /var/lib/magrathea /var/lib/magrathea/keys")
            show(f"{m.name} files", out)

    def no_plain_key(m):
        out = m.succeed("ls -la /var/lib/magrathea/keys")
        show(f"{m.name} keys", out)
        m.fail("test -e /var/lib/magrathea/keys/signing.key || test -e /var/lib/magrathea/keys/nebula.key")
        m.succeed("test -s /var/lib/magrathea/keys/signing.key.enc && test -s /var/lib/magrathea/keys/nebula.key.enc")
        assert m.succeed("stat -c %a /var/lib/magrathea/keys/nebula.key.enc").strip() == "640"
        # No private key in plain text below the data directory (the keys, the generations, the state).
        m.fail("grep -rl 'PRIVATE KEY' /var/lib/magrathea")

    found = re.search(r"inet (\S+)/", server.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    server_ip = found.group(1)

    try:
        with subtest("the wrapping keys exist before the join; the laptop joins (seal: tpm)"):
            for m in (laptop, desktop):
                m.wait_for_unit("magrathea-agent-key.service")
                m.succeed("test -s /var/lib/magrathea/agent-key.cred && test -s /var/lib/magrathea/nebula-key.cred")
            show("laptop has-tpm2", laptop.execute("systemd-creds has-tpm2")[1])
            assert laptop.succeed("cat /var/lib/magrathea/key-protection").strip() == "tpm"
            assert desktop.succeed("cat /var/lib/magrathea/key-protection").strip() == "host"
            server.succeed("magrathea-server-init -network home -owner alice -node-name n1 "
                           f"-endpoint {server_ip} -cidr4 10.87.0.0/16 -no-offline-root")
            server.wait_for_open_port(4242)
            data = server.succeed("base64 -w0 /var/lib/magrathea-server/owner.mgjoin").strip()
            laptop.succeed(f"echo {data} | base64 -d > /tmp/owner.mgjoin")
            # S-64: a watch of each new file in the data directory during the join.
            laptop.succeed("setsid inotifywait -m -r -e create,moved_to --format '%w%f' /var/lib/magrathea "
                           "> /tmp/created.log 2>/dev/null < /dev/null &")
            laptop.wait_until_succeeds("pgrep -x inotifywait", timeout=30)
            laptop.sleep(2)
            out = laptop.succeed("magrathea-join -yes -name laptop /tmp/owner.mgjoin 2>&1")
            show("join through the agent", out)
            laptop.wait_until_succeeds("curl -skf -o /dev/null https://10.87.0.1:4242/healthz", timeout=120)
            laptop.succeed("journalctl -u magrathea-agent --no-pager | grep -q 'guided onboarding: joined'")
            laptop.succeed("pkill -x inotifywait || true")
            created = laptop.succeed("cat /tmp/created.log")
            show("files made at the join", created)
            assert "keys/signing.key.enc" in created or "signing.key.enc" in created, created
            for plain in ("keys/signing.key\n", "keys/nebula.key\n"):
                assert plain not in created + "\n", f"a plain key file at the join: {plain}"
            no_plain_key(laptop)

        with subtest("up on a host with the installation that did not join: the agent before the join is no device"):
            # Plan 40: the agent unit runs before the join (the mode "not joined"); up does not count it as the
            # device of the installation (doc/user/join.md: up also operates there).
            desktop.succeed("systemctl is-active magrathea-agent")
            out = desktop.fail("SUDO_USER=dana magrathea up < /dev/null 2>&1")
            show("up", out)
            assert "not enrolled yet" in out and "systemd units" not in out, out

        with subtest("the desktop joins without a TPM (seal: host)"):
            # A token needs a login of alice: her credentials (password and TOTP), then the login.
            secret = "/home/alice/totp.secret"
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
            used = laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip()
            code = used
            while code == used:
                laptop.sleep(5)
                code = laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip()
            laptop.succeed(f"echo {code} | " + as_alice("magrathea login -password-file /tmp/pass"))
            laptop.succeed(as_alice("magrathea admin -yes token create -user alice -out /tmp/desktop.mgjoin"))
            data = laptop.succeed("base64 -w0 /tmp/desktop.mgjoin").strip()
            desktop.succeed(f"echo {data} | base64 -d > /tmp/desktop.mgjoin")
            # The migration of ADR-0062: the join without the agent writes plain keys; the agent encrypts them.
            desktop.succeed("systemctl stop magrathea-agent.service")
            desktop.succeed("magrathea-join -yes -name desktop /tmp/desktop.mgjoin")
            desktop.succeed("systemctl start magrathea-agent.service")
            desktop.wait_until_succeeds("curl -skf -o /dev/null https://10.87.0.1:4242/healthz", timeout=120)
            desktop.wait_until_succeeds("journalctl -u magrathea-agent --no-pager | grep -q 'encrypted with the wrapping keys'",
                                        timeout=60)
            no_plain_key(desktop)

        with subtest("Nebula and the agent start again with the encrypted keys"):
            laptop.succeed("systemctl restart magrathea-nebula magrathea-agent")
            laptop.wait_until_succeeds("curl -skf -o /dev/null https://10.87.0.1:4242/healthz", timeout=120)
            # The posture reports reach the node: the admin sees the weaker protection of the desktop.
            desktop.succeed("systemctl restart magrathea-agent")
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes device list") + " | grep desktop | grep -q 'keys: host key'",
                                       timeout=180)
            out = laptop.succeed(as_alice("magrathea admin -yes device list"))
            show("device list", out)
            assert not re.search(r"^laptop .*keys:", out, re.M), out
    except Exception:
        diagnose()
        raise
  '';
}
