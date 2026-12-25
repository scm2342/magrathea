# Release 0.3 (plans/20): the TUI in tmux. Alice (owner) and Bob (no role) each run `magrathea tui`. Bob logs in
# in the TUI and makes an "add device" token (question 85: mode approval); a third machine joins with it and waits.
# Alice sees the badge, approves the device in the TUI, and edits the policy in $EDITOR (a script). Plan 55 §4:
# Alice runs a change (in the terminal) and a read (in the TUI) through the command palette.
{ magratheaModule, magrathea }:
let
  device = user: {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
    services.magrathea.agent.enable = true;
    services.magrathea.agent.users = [ user ];
    users.users.${user}.isNormalUser = true;
  };
  frontend =
    user:
    { pkgs, ... }:
    {
      imports = [ (device user) ];
      environment.systemPackages = [
        pkgs.oath-toolkit
        pkgs.tmux
      ];
      # The "editor" of the policy edit: it adds one rule to the file.
      environment.etc."edit-policy".source = pkgs.writeShellScript "edit-policy" ''
        echo 'allow from user:alice to device:phone icmp' >> "$1"
      '';
    };
in
{
  name = "tui";

  nodes = {
    server = {
      imports = [ magratheaModule ];
      services.magrathea.package = magrathea;
      services.magrathea.server.enable = true;
    };
    laptop = frontend "alice";
    desktop = {
      imports = [ (frontend "bob") ];
      users.users.eve.isNormalUser = true; # plan 40: not in magrathea-users: no right to join
    };
    phone = {
      imports = [ magratheaModule ];
      services.magrathea.package = magrathea;
      services.magrathea.agent.enable = true;
    };
  };

  testScript = ''
    import re
    import shlex

    start_all()
    for m in (server, laptop, desktop, phone):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def as_user(user, cmd):
        return f"su - {user} -c " + shlex.quote(cmd)

    def copy_join(text, machine, path):
        text = text.strip()
        assert "'" not in text
        machine.succeed(f"echo '{text}' > {path}")

    used_codes = {}

    def totp(m, user):
        """A TOTP code that this user did not use yet (the node refuses a replay)."""
        secret = f"/home/{user}/totp.secret"
        code = m.succeed(f"oathtool --totp -b $(cat {secret})").strip()
        while code in used_codes.setdefault(user, []):
            m.sleep(5)
            code = m.succeed(f"oathtool --totp -b $(cat {secret})").strip()
        used_codes[user].append(code)
        return code

    def credentials(m, user):
        # The TOTP code depends on the new secret of the same command: a FIFO gives it the code later.
        secret = f"/home/{user}/totp.secret"
        m.succeed(f"echo 'a long password of {user}' > /tmp/pass && chmod 0644 /tmp/pass")
        m.succeed(
            "mkfifo /tmp/code && chmod 0666 /tmp/code && "
            "(" + as_user(user, "magrathea credential -password-file /tmp/pass -totp-secret-out " + secret + " setup")
            + " 0<>/tmp/code > /tmp/setup.out 2>&1; echo $? > /tmp/setup.rc) & "
            "for i in $(seq 600); do test -s " + secret + " && break; sleep 0.1; done; "
            "oathtool --totp -b $(cat " + secret + ") > /tmp/code; "
            "for i in $(seq 600); do test -s /tmp/setup.rc && break; sleep 0.1; done"
        )
        assert m.succeed("cat /tmp/setup.rc").strip() == "0", m.succeed("cat /tmp/setup.out")
        used_codes[user] = [m.succeed(f"oathtool --totp -b $(cat {secret})").strip()]

    # The TUI in tmux: keys with send-keys, the screen with capture-pane.
    def tui_start(m, user, cols, rows, env=""):
        m.succeed(as_user(user, f"tmux new-session -d -s tui -x {cols} -y {rows} '{env} magrathea tui'"))

    def screen(m, user):
        return m.succeed(as_user(user, "tmux capture-pane -p -t tui"))

    def wait_screen(m, user, *texts, timeout=90):
        cond = " && ".join(f"grep -qF {shlex.quote(t)} /tmp/screen" for t in texts)
        try:
            m.wait_until_succeeds(as_user(user, "tmux capture-pane -p -t tui > /tmp/screen") + " && " + cond,
                                  timeout=timeout)
        except Exception:
            show(f"{user}: screen without {texts}", screen(m, user))
            raise
        out = screen(m, user)
        show(f"{user}: {texts[0]}", out)
        return out

    def keys(m, user, *k):
        m.succeed(as_user(user, "tmux send-keys -t tui " + " ".join(shlex.quote(x) for x in k)))

    def type_text(m, user, text):
        m.succeed(as_user(user, "tmux send-keys -t tui -l " + shlex.quote(text)))

    def tui_login(m, user, title):
        """Fill the login or step-up form of the TUI (password, then TOTP code)."""
        wait_screen(m, user, title)
        type_text(m, user, f"a long password of {user}")
        keys(m, user, "Enter")
        type_text(m, user, totp(m, user))
        keys(m, user, "Enter")

    alice = lambda cmd: laptop.succeed(as_user("alice", "magrathea " + cmd))

    found = re.search(r"inet (\S+)/", server.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    server_ip = found.group(1)

    def diagnose():
        for m, u in ((laptop, "alice"), (desktop, "bob")):
            _, out = m.execute(as_user(u, "tmux capture-pane -p -t tui"))
            show(f"{m.name} the screen of the TUI", out)
        for m in (server, laptop, desktop, phone):
            for unit in ("magrathea-agent", "magrathea-server"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 25")
                show(f"{m.name} {unit}", out)

    try:
        with subtest("network; Alice (owner) joins and logs in in the TUI"):
            server.succeed(f"magrathea-server-init -network home -owner alice -endpoint {server_ip} -cidr4 10.87.0.0/16 "
                           "-no-offline-root")
            server.wait_for_open_port(4242)
            copy_join(server.succeed("cat /var/lib/magrathea-server/owner.mgjoin"), laptop, "/tmp/owner.mgjoin")
            laptop.succeed("magrathea-join -yes -name laptop /tmp/owner.mgjoin")
            laptop.wait_for_file("/run/magrathea-agent/agent.sock")
            credentials(laptop, "alice")
            tui_start(laptop, "alice", 120, 40, "EDITOR=/etc/edit-policy")
            tui_login(laptop, "alice", "Log in as alice")
            wait_screen(laptop, "alice", "alice (owner)", "session", "nothing waits", "8 Chan")  # 120 columns: short names

        with subtest("Bob (no role) joins in the TUI (plan 40: the guided onboarding); his TUI shows only This device"):
            # Bob is a user without a role: a medium change (the login of Alice is new: step-up valid).
            alice("admin -yes user create -login bob -name Bob")
            alice("admin -yes token create -user bob -out /tmp/bob.mgjoin")
            copy_join(laptop.succeed("cat /tmp/bob.mgjoin"), desktop, "/tmp/bob.mgjoin")
            desktop.succeed("chown bob /tmp/bob.mgjoin && chmod 0600 /tmp/bob.mgjoin")
            # The agent runs before the join (the mode "not joined"); Eve is not in magrathea-users: no access.
            desktop.wait_for_file("/run/magrathea-agent/agent.sock")
            out = desktop.fail(as_user("eve", "magrathea status 2>&1"))
            show("eve", out)
            assert "permission denied" in out, out
            tui_start(desktop, "bob", 100, 50)
            wait_screen(desktop, "bob", "Join a network", "Scan the QR code, or enter the invitation")
            type_text(desktop, "bob", "/tmp/bob.mgjoin")
            keys(desktop, "bob", "Enter")
            wait_screen(desktop, "bob", "The name of this device")
            type_text(desktop, "bob", "desktop")
            keys(desktop, "bob", "Enter")
            wait_screen(desktop, "bob", "Join this network?", "Fingerprint:", "from your invitation", "▸ Cancel")
            keys(desktop, "bob", "Up")
            keys(desktop, "bob", "Enter")
            wait_screen(desktop, "bob", "joined the network", "Done.")
            keys(desktop, "bob", "Enter")
            # After the join the TUI continues with the joined agent; the test starts it again after the credentials.
            wait_screen(desktop, "bob", "1 This device")
            desktop.succeed(as_user("bob", "tmux kill-session -t tui"))
            credentials(desktop, "bob")
            tui_start(desktop, "bob", 100, 50)
            out = wait_screen(desktop, "bob", "bob (no role)", "1 This device", "desktop (dev_", "network home",
                              "running,")
            assert "2 Devices" not in out, out

        with subtest("Bob: add device in the TUI (login, review, QR code, join file)"):
            keys(desktop, "bob", "a")
            tui_login(desktop, "bob", "Log in as bob")
            wait_screen(desktop, "bob", "session")
            keys(desktop, "bob", "a")
            wait_screen(desktop, "bob", "Add a device: a token for one new device of bob", "Review: risk low",
                        "mode approval")
            keys(desktop, "bob", "y")
            out = wait_screen(desktop, "bob", "scan the code with the new device", "MGJ1:",
                              "waits until an admin approves it")
            assert "█" in out, out
            keys(desktop, "bob", "w")
            out = wait_screen(desktop, "bob", "Join file: /home/bob/add-device-")
            found = re.search(r"Join file: (\S+)", out)
            assert found is not None, out
            path = found.group(1)
            assert desktop.succeed(f"stat -c %a {path}").strip() == "600"
            keys(desktop, "bob", "Escape")
            wait_screen(desktop, "bob", "Token created.")

        with subtest("the phone joins with Bob's token and waits"):
            copy_join(desktop.succeed(f"cat {path}"), phone, "/tmp/phone.mgjoin")
            out = phone.succeed("magrathea-join -yes -name phone /tmp/phone.mgjoin")
            show("phone join", out)
            assert "pending" in out, out

        with subtest("Alice sees the badge and approves the phone in the TUI"):
            keys(laptop, "alice", "r")
            wait_screen(laptop, "alice", "1 waiting device")
            keys(laptop, "alice", "2")
            wait_screen(laptop, "alice", "› phone", "pending")
            keys(laptop, "alice", "a")
            wait_screen(laptop, "alice", "Approve device phone", "verification code", "Apply this change?")
            keys(laptop, "alice", "y")
            # The step-up of the login can be older than 10 minutes on a slow host: then the TUI asks for it.
            out = laptop.wait_until_succeeds(as_user("alice", "tmux capture-pane -p -t tui | grep -E 'applied, revision|Step-up for alice'"), timeout=60)
            if "Step-up" in out:
                tui_login(laptop, "alice", "Step-up for alice")
            wait_screen(laptop, "alice", "Approve device phone: applied, revision")
            assert re.search(r"^phone\s+active", alice("admin -yes device list"), re.M), alice("admin -yes device list")

        with subtest("Alice edits the policy in $EDITOR"):
            keys(laptop, "alice", "5")
            wait_screen(laptop, "alice", "e edit in $EDITOR", "# revision")
            keys(laptop, "alice", "e")
            wait_screen(laptop, "alice", "Set the policy", "Review: risk", "Apply this change?")
            keys(laptop, "alice", "y")
            out = laptop.wait_until_succeeds(as_user("alice", "tmux capture-pane -p -t tui | grep -E 'applied, revision|Step-up for alice'"), timeout=60)
            if "Step-up" in out:
                tui_login(laptop, "alice", "Step-up for alice")
            wait_screen(laptop, "alice", "Set the policy: applied, revision")
            assert "allow from user:alice to device:phone icmp" in alice("admin -yes policy show")
            assert laptop.succeed("ls /home/alice/.cache/magrathea/ | grep -c mgpolicy || true").strip() == "0"

        with subtest("Alice uses the command palette: a change in the terminal, a read in the TUI (plan 55 §4)"):
            keys(laptop, "alice", "1")
            wait_screen(laptop, "alice", "THIS DEVICE")
            type_text(laptop, "alice", ":")
            wait_screen(laptop, "alice", "Commands", "admin access")
            type_text(laptop, "alice", "group create")
            keys(laptop, "alice", "Enter")
            wait_screen(laptop, "alice", "magrathea admin group create", "Arguments:")
            type_text(laptop, "alice", "ops")
            keys(laptop, "alice", "Enter")
            # The CLI in the terminal: its review and confirmation (and a step-up when the old one ended).
            wait_screen(laptop, "alice", "Apply this change? [y/N]")
            type_text(laptop, "alice", "y")
            keys(laptop, "alice", "Enter")
            out = laptop.wait_until_succeeds(as_user("alice", "tmux capture-pane -p -t tui | grep -E 'Press Enter to go back|Password'"), timeout=60)
            if "Press Enter" not in out:  # the step-up of the CLI: the password, then the TOTP code
                type_text(laptop, "alice", "a long password of alice")
                keys(laptop, "alice", "Enter")
                wait_screen(laptop, "alice", "TOTP code")
                type_text(laptop, "alice", totp(laptop, "alice"))
                keys(laptop, "alice", "Enter")
            out = wait_screen(laptop, "alice", "(exit code 0) Press Enter to go back to the TUI.")
            show("palette: group create", out)
            keys(laptop, "alice", "Enter")
            wait_screen(laptop, "alice", "Done: magrathea admin", "group create ops")
            assert re.search(r"^ops\b", alice("admin -yes group list"), re.M), alice("admin -yes group list")
            keys(laptop, "alice", ":")
            type_text(laptop, "alice", "group list")
            wait_screen(laptop, "alice", "a read: the TUI shows its output")
            keys(laptop, "alice", "Enter")
            wait_screen(laptop, "alice", "magrathea admin group list", "Arguments:")
            keys(laptop, "alice", "Enter")
            out = wait_screen(laptop, "alice", "magrathea admin", "group list", "ops")
            show("palette: group list", out)
            keys(laptop, "alice", "Escape")
            # Bubble Tea v2 waits a short time after a lone ESC: a key in that time makes alt+<key>. Thus the test
            # waits until the Escape acted before the next key.
            laptop.wait_until_fails(as_user("alice", "tmux capture-pane -p -t tui | grep -q 'magrathea admin group list'"), timeout=30)

        with subtest("q stops the TUI"):
            keys(laptop, "alice", "q")
            laptop.wait_until_fails(as_user("alice", "tmux has-session -t tui"), timeout=30)
    except Exception:
        diagnose()
        raise
  '';
}
