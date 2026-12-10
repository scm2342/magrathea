# Release 0.11 (plans/29): `magrathea gui` in a real browser. Alice (owner) runs the GUI on her laptop; headless
# Chromium (Selenium, nix/tests/gui-driver.py) opens the link, logs in, and makes an "add device" token; the phone
# joins with the join text from the page and is active at once (mode auto). The tablet joins with a token in the
# mode approval; the browser approves it on the page Devices (the step-up if necessary), renames it, and adds a rule
# for it in the policy (the text area, the review). Passkeys (release 0.12): a virtual authenticator registers a
# passkey on the page Account; the login with the passkey alone; `magrathea login -webauthn`.
{ magratheaModule, magrathea }:
{
  name = "gui";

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
        virtualisation.memorySize = 2048;
        environment.systemPackages = [
          pkgs.oath-toolkit
          (pkgs.writeShellScriptBin "gui-driver" ''
            export CHROMIUM=${pkgs.chromium}/bin/chromium CHROMEDRIVER=${pkgs.chromedriver}/bin/chromedriver
            exec ${pkgs.python3.withPackages (p: [ p.selenium ])}/bin/python3 ${./gui-driver.py} "$@"
          '')
        ];
      };
    phone = {
      imports = [ magratheaModule ];
      services.magrathea.package = magrathea;
      services.magrathea.agent.enable = true;
    };
    tablet = {
      imports = [ magratheaModule ];
      services.magrathea.package = magrathea;
      services.magrathea.agent.enable = true;
    };
  };

  testScript = ''
    import re
    import shlex

    start_all()
    for m in (server, laptop, phone, tablet):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def as_user(user, cmd):
        return f"su - {user} -c " + shlex.quote(cmd)

    def copy_join(text, machine, path):
        text = text.strip()
        assert "'" not in text
        machine.succeed(f"echo '{text}' > {path}")

    used = []

    def totp():
        code = laptop.succeed("oathtool --totp -b $(cat /home/alice/totp.secret)").strip()
        while code in used:
            laptop.sleep(5)
            code = laptop.succeed("oathtool --totp -b $(cat /home/alice/totp.secret)").strip()
        used.append(code)
        return code

    found = re.search(r"inet (\S+)/", server.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    server_ip = found.group(1)

    def diagnose():
        for m in (server, laptop, phone, tablet):
            for unit in ("magrathea-agent", "magrathea-server"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 25")
                show(f"{m.name} {unit}", out)
        _, out = laptop.execute("cat /tmp/gui.out")
        show("magrathea gui", out)

    try:
        with subtest("network; Alice (owner) joins and sets her credentials"):
            server.succeed(f"magrathea-server-init -network home -owner alice -endpoint {server_ip} -cidr4 10.87.0.0/16 "
                           "-no-offline-root")
            server.wait_for_open_port(4242)
            copy_join(server.succeed("cat /var/lib/magrathea-server/owner.mgjoin"), laptop, "/tmp/owner.mgjoin")
            laptop.succeed("magrathea-join -yes -name laptop /tmp/owner.mgjoin")
            laptop.wait_for_file("/run/magrathea-agent/agent.sock")
            # The TOTP code depends on the new secret of the same command: a FIFO gives it the code later.
            secret = "/home/alice/totp.secret"
            laptop.succeed("echo 'a long password of alice' > /tmp/pass && chmod 0644 /tmp/pass")
            laptop.succeed(
                "mkfifo /tmp/code && chmod 0666 /tmp/code && "
                "(" + as_user("alice", "magrathea credential -password-file /tmp/pass -totp-secret-out " + secret + " setup")
                + " 0<>/tmp/code > /tmp/setup.out 2>&1; echo $? > /tmp/setup.rc) & "
                "for i in $(seq 600); do test -s " + secret + " && break; sleep 0.1; done; "
                "oathtool --totp -b $(cat " + secret + ") > /tmp/code; "
                "for i in $(seq 600); do test -s /tmp/setup.rc && break; sleep 0.1; done"
            )
            assert laptop.succeed("cat /tmp/setup.rc").strip() == "0", laptop.succeed("cat /tmp/setup.out")
            used.append(laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip())

        with subtest("the tablet joins with a token in the mode approval and waits"):
            laptop.succeed(f"echo {totp()} | " + as_user("alice", "magrathea login -password-file /tmp/pass"))
            laptop.succeed(as_user("alice", "magrathea admin -yes token create -user alice -mode approval -out /tmp/tablet.mgjoin"))
            copy_join(laptop.succeed("cat /tmp/tablet.mgjoin"), tablet, "/tmp/tablet.mgjoin")
            out = tablet.succeed("magrathea-join -yes -name tablet /tmp/tablet.mgjoin")
            show("tablet join", out)
            assert "pending" in out, out
            # Without a session: the GUI uses the login form.
            laptop.succeed(as_user("alice", "magrathea logout || true"))

        with subtest("magrathea gui prints the link (localhost, the secret in the fragment)"):
            laptop.succeed(as_user("alice", "setsid magrathea gui -no-browser -idle-stop 0 > /tmp/gui.out 2>&1 < /dev/null &"))
            laptop.wait_until_succeeds("grep -q 'Magrathea GUI: http://localhost:' /tmp/gui.out", timeout=60)
            out = laptop.succeed("cat /tmp/gui.out")
            show("magrathea gui", out)
            m = re.search(r"(http://localhost:(\d+)(/s/[A-Za-z0-9_-]+/)#\S+)", out)
            assert m is not None, out
            url, port, base = m.group(1), m.group(2), m.group(3)
            # Only on the loopback addresses.
            listen = laptop.succeed(f"ss -ltnH 'sport = :{port}'")
            show("listen", listen)
            assert all(("127.0.0.1:" in l or "[::1]:" in l) for l in listen.splitlines() if l.strip()), listen
            # Another host name (DNS rebinding) and a page without the cookie are refused.
            assert "421" in laptop.succeed(f"curl -s -o /dev/null -w '%{{http_code}}' -H 'Host: evil.example:{port}' http://127.0.0.1:{port}{base}device")
            assert "403" in laptop.succeed(f"curl -s -o /dev/null -w '%{{http_code}}' http://localhost:{port}{base}device")
            # F40: the pages are only below the random base.
            assert "404" in laptop.succeed(f"curl -s -o /dev/null -w '%{{http_code}}' http://localhost:{port}/device")

        with subtest("the browser: start, login, add a device, the updates, the admin pages, a used link"):
            out = laptop.succeed(f"gui-driver '{url}' 'a long password of alice' /home/alice/totp.secret {','.join(used)} "
                                 "/tmp/added.mgjoin 2>&1")
            show("gui-driver", out)
            assert "gui-driver: done" in out, out
            # F41: the second use of the link stopped the GUI, with an alert.
            laptop.wait_until_fails(f"ss -ltnH 'sport = :{port}' | grep -q .", timeout=30)
            assert "used twice" in laptop.succeed("cat /tmp/gui.out")

        with subtest("the phone joins with the token from the GUI and is active"):
            copy_join(laptop.succeed("cat /tmp/added.mgjoin"), phone, "/tmp/phone.mgjoin")
            out = phone.succeed("magrathea-join -yes -name phone /tmp/phone.mgjoin")
            show("phone join", out)
            assert "pending" not in out, out
            devices = laptop.succeed(as_user("alice", "magrathea admin -yes device list"))
            show("devices", devices)
            assert re.search(r"^phone\s+active", devices, re.M), devices
            assert re.search(r"^tablet2\s+active", devices, re.M), devices
            policy = laptop.succeed(as_user("alice", "magrathea admin -yes policy show"))
            assert "allow from user:alice to device:tablet2 icmp" in policy, policy
    except Exception:
        diagnose()
        raise
  '';
}
