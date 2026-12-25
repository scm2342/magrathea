# Release 0.2 (plans/19): governance in the CLI with two admins. Alice (owner) makes Bob an admin and invites him;
# a high change of Alice waits until Bob approves it; Bob rejects the next one; Alice uses break-glass with the
# offline root (ADR-0035). The audit log records all of it.
{ magratheaModule, magrathea }:
let
  device = user: {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
    services.magrathea.agent.enable = true;
    services.magrathea.agent.users = [ user ];
    users.users.${user}.isNormalUser = true;
  };
in
{
  name = "governance";

  nodes = {
    server = {
      imports = [ magratheaModule ];
      services.magrathea.package = magrathea;
      services.magrathea.server.enable = true;
    };
    laptop =
      { pkgs, ... }:
      {
        imports = [ (device "alice") ];
        environment.systemPackages = [ pkgs.oath-toolkit ];
      };
    desktop =
      { pkgs, ... }:
      {
        imports = [ (device "bob") ];
        environment.systemPackages = [ pkgs.oath-toolkit ];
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

    def as_user(user, cmd):
        return f"su - {user} -c " + shlex.quote(cmd)

    def diagnose():
        for m in (server, laptop, desktop):
            for unit in ("magrathea-agent", "magrathea-server"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 25")
                show(f"{m.name} {unit}", out)

    def copy_join(text, machine, path):
        text = text.strip()
        assert "'" not in text
        machine.succeed(f"echo '{text}' > {path}")

    used_codes = {}

    def credentials_and_login(m, user):
        # The TOTP code depends on the new secret of the same command: a FIFO gives it the code later.
        secret = f"/home/{user}/totp.secret"
        m.succeed(f"echo 'a long password of {user}' > /tmp/pass && chmod 0644 /tmp/pass")
        m.succeed(
            "mkfifo /tmp/code && chmod 0666 /tmp/code && "
            "(" + as_user(user, "magrathea credential -password-file /tmp/pass -totp-secret-out " + secret + " setup")
            + " 0<>/tmp/code > /tmp/setup.out 2>&1; echo $? > /tmp/setup.rc) & "
            # Up to 60 s each: argon2id (64 MiB) on a loaded build machine (the check failed with 10 s).
            "for i in $(seq 600); do test -s " + secret + " && break; sleep 0.1; done; "
            "oathtool --totp -b $(cat " + secret + ") > /tmp/code; "
            "for i in $(seq 600); do test -s /tmp/setup.rc && break; sleep 0.1; done"
        )
        assert m.succeed("cat /tmp/setup.rc").strip() == "0", m.succeed("cat /tmp/setup.out")
        code = m.succeed(f"oathtool --totp -b $(cat {secret})").strip()
        used_codes[user] = [code]
        m.succeed(f"echo {code} | " + as_user(user, "magrathea login -password-file /tmp/pass"))

    def step_up(m, user):
        secret = f"/home/{user}/totp.secret"
        code = m.succeed(f"oathtool --totp -b $(cat {secret})").strip()
        while code in used_codes[user]:
            m.sleep(5)
            code = m.succeed(f"oathtool --totp -b $(cat {secret})").strip()
        used_codes[user].append(code)
        m.succeed(f"echo {code} | " + as_user(user, "magrathea login -step-up -password-file /tmp/pass"))

    def proposed_id(out):
        found = re.search(r"Proposed: change set (chg_[0-9A-Z]+)", out)
        assert found is not None, out
        return found.group(1)

    alice = lambda cmd: laptop.succeed(as_user("alice", "magrathea " + cmd))

    def proposing(m, user, cmd, code=3):
        # Release 0.41 (question 431): a change set that waits for approvals ends with the exit code 3; a change set
        # that only break-glass applies (a guard) ends with 4 (plan 67 B24, the table of the exit codes).
        rc, out = m.execute(as_user(user, "magrathea " + cmd))
        assert rc == code, f"exit code {rc}, not {code} (proposed): {out}"
        return out

    alice_proposes = lambda cmd: proposing(laptop, "alice", cmd)
    bob = lambda cmd: desktop.succeed(as_user("bob", "magrathea " + cmd))

    found = re.search(r"inet (\S+)/", server.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    server_ip = found.group(1)

    try:
        with subtest("network with an offline root; Alice (owner) joins and logs in"):
            # The root key on the node (-root-on-node, the way for a lab), the passphrase typed twice into a terminal
            # (script makes one). The passphrase must not appear on the terminal; the key belongs to root, mode 0600.
            init = (f"magrathea-server-init -network home -owner alice -endpoint {server_ip} -cidr4 10.87.0.0/16 "
                    "-root-on-node -root-key /root/magrathea-root.key")
            # Type each line after its prompt, as a person does: input before the prompt comes while the terminal
            # still echoes (a race under load, found in check).
            wait = lambda text: f"until grep -q '{text}' /tmp/init.typescript 2>/dev/null; do sleep 0.2; done; sleep 1; "
            rc, _ = server.execute("(" + wait("Passphrase for the offline root key") +
                                   "printf 'correct horse battery staple\\n'; " + wait("The same passphrase again") +
                                   "printf 'correct horse battery staple\\n'; sleep 30) | "
                                   f"script -qfec {shlex.quote(init)} /tmp/init.typescript > /dev/null")
            typed = server.succeed("cat -v /tmp/init.typescript")
            show("server init (terminal)", typed)
            assert rc == 0, f"server init: exit code {rc}"
            assert "correct horse battery staple" not in typed, "the passphrase is visible on the terminal"
            assert "Network home made" in typed, typed
            server.succeed("test \"$(stat -c '%U %a' /root/magrathea-root.key)\" = 'root 600'")
            server.succeed("cp /root/magrathea-root.key /tmp/root.key && chmod 0644 /tmp/root.key")
            server.wait_for_open_port(4242)
            copy_join(server.succeed("cat /var/lib/magrathea-server/owner.mgjoin"), laptop, "/tmp/owner.mgjoin")
            laptop.succeed("magrathea-join -yes -name laptop /tmp/owner.mgjoin")
            laptop.wait_for_file("/run/magrathea-agent/agent.sock")
            credentials_and_login(laptop, "alice")

        with subtest("Alice makes Bob an admin (critical; one admin: alone) and invites him"):
            out = alice("admin -yes user create -login bob -name Bob -roles admin")
            show("user create", out)
            assert "Review: risk critical" in out and "Applied" in out, out
            alice("admin -yes token create -user bob -out /tmp/bob.mgjoin")
            copy_join(laptop.succeed("cat /tmp/bob.mgjoin"), desktop, "/tmp/bob.mgjoin")
            desktop.succeed("magrathea-join -yes -name desktop /tmp/bob.mgjoin")
            desktop.wait_for_file("/run/magrathea-agent/agent.sock")
            credentials_and_login(desktop, "bob")
            show("users", alice("admin -yes user list"))

        with subtest("a high change of Alice waits until Bob approves it"):
            alice("admin -yes user create -login carol -name Carol")
            out = alice_proposes("admin -yes user disable carol")
            show("disable carol", out)
            assert "Review: risk high" in out, out
            chg = proposed_id(out)
            listing = bob("change list -proposed")
            show("proposals for Bob", listing)
            assert chg in listing and "risk high" in listing, listing
            show("change show", bob(f"change show {chg}"))
            out = bob(f"change -yes approve {chg}")
            show("Bob approves", out)
            assert "Applied: revision" in out, out
            assert re.search(r"^carol\s+disabled", alice("admin -yes user list"), re.M), alice("admin -yes user list")

        with subtest("Bob rejects the next one"):
            step_up(laptop, "alice")
            chg = proposed_id(alice_proposes("admin -yes user roles bob viewer"))
            out = bob(f"change reject {chg}")
            assert "Rejected." in out, out
            desktop.fail(as_user("bob", f"magrathea change -yes approve {chg}"))
            assert re.search(r"^bob\s+\S+\s+admin\b", alice("admin -yes user list"), re.M), alice("admin -yes user list")

        with subtest("approval requirements: a stronger table at once, a lowering waits, Bob cancels it alone"):
            step_up(laptop, "alice")
            step_up(desktop, "bob")
            # Medium needs a second person (critical; the table of before: Bob approves).
            chg = proposed_id(alice_proposes("admin -yes approval set medium -approvers 1"))
            out = bob(f"change -yes approve {chg}")
            show("Bob approves the stronger table", out)
            assert "Applied: revision" in out, out
            out = alice("admin -yes approval show")
            show("approvals", out)
            assert re.search(r"^\s+medium\s+step-up login\s+approvers 1", out, re.M), out
            # The way down: approved by both, but it waits; Bob alone cancels it (medium, no second person).
            step_up(laptop, "alice")
            step_up(desktop, "bob")
            out = alice_proposes("admin -yes approval set medium -approvers 0")
            show("the lowering", out)
            chg = proposed_id(out)
            out = bob(f"change show {chg}")
            show("the review of the lowering", out)
            assert "weaker: medium: the approvers 1 → 0" in out, out
            out = bob(f"change -yes approve {chg}")
            assert "Applied: revision" in out and "The new requirements are weaker: they wait until" in out, out
            out = alice("admin -yes approval show")
            show("approvals with a lowering", out)
            assert "A LOWERING WAITS" in out and re.search(r"^\s+medium\s+step-up login\s+approvers 1", out, re.M), out
            out = bob("admin -yes approval cancel")
            show("Bob cancels", out)
            assert "Applied: revision" in out, out
            out = alice("admin -yes approval show")
            assert "LOWERING" not in out, out

        with subtest("break-glass: Alice alone with the offline root"):
            step_up(laptop, "alice")
            chg = proposed_id(proposing(laptop, "alice", "admin -yes user roles bob viewer", code=4))
            # The root key is offline; here it comes from the server host, where the test made it.
            key = server.succeed("base64 -w0 /tmp/root.key").strip()
            laptop.succeed(f"echo {key} | base64 -d > /tmp/root.key && chmod 0644 /tmp/root.key")
            laptop.succeed("echo 'correct horse battery staple' > /tmp/rootpass && chmod 0644 /tmp/rootpass")
            out = alice(f"change -yes approve -root-key /tmp/root.key -root-passphrase-file /tmp/rootpass {chg}")
            show("break-glass", out)
            assert "Applied: revision" in out, out
            assert re.search(r"^bob\s+\S+\s+viewer\b", alice("admin -yes user list"), re.M), alice("admin -yes user list")
            server.succeed("journalctl -u magrathea-server | grep -q 'alert: break-glass'")

        with subtest("plan 47 §7.1: a new role is pending until its holder attests it"):
            step_up(laptop, "alice")
            laptop.succeed("echo 'Review each change before you approve it.' > /tmp/duties.txt && chmod 0644 /tmp/duties.txt")
            out = alice("admin -yes document put -type role -target role:admin -title 'The duties of an admin' "
                        "-text-file /tmp/duties.txt -required")
            show("the attestation of the role admin", out)
            found = re.search(r"document (doc_[0-9A-Z]+)", out)
            assert found is not None and "Applied" in out, out
            doc = found.group(1)
            step_up(laptop, "alice")
            out = alice("admin -yes user roles bob admin")
            show("bob admin again", out)
            assert "Applied" in out, out
            out = alice("admin -yes user list")
            show("users", out)
            assert re.search(r"^bob\s+\S+\s+admin\(pending\)", out, re.M), out
            step_up(desktop, "bob")
            rc, out = desktop.execute(as_user("bob", "magrathea admin -yes user create -login erin -name Erin") + " 2>&1")
            show("bob acts with a pending role", out)
            assert rc != 0 and "needs one of the roles" in out, out
            out = desktop.succeed("echo yes | " + as_user("bob", f"magrathea consent accept {doc}") + " 2>&1")
            show("bob attests", out)
            # The class medium needs a second approver here (the subtest of the approval requirements): a proposal.
            _, out = desktop.execute(as_user("bob", "magrathea admin -yes user create -login erin -name Erin") + " 2>&1")
            show("bob acts after the attestation", out)
            assert "needs one of the roles" not in out and ("Applied" in out or "is proposed" in out), out

        with subtest("plan 47 §7.3: break-glass with the reason of the owner"):
            step_up(laptop, "alice")
            laptop.succeed("echo 'I use break-glass only when no second admin is reachable.' > /tmp/bg.txt && chmod 0644 /tmp/bg.txt")
            out = alice_proposes("admin -yes document put -type break-glass -title 'Break-glass' -text-file /tmp/bg.txt -required")
            show("the attestation break-glass", out)
            chg = proposed_id(out)
            step_up(desktop, "bob")
            assert "Applied" in bob(f"change -yes approve {chg}")
            # A new proposal after the attestation (bob's proposal before it is in conflict now).
            step_up(desktop, "bob")
            _, out = desktop.execute(as_user("bob", "magrathea admin -yes user create -login frank -name Frank") + " 2>&1")
            found = re.search(r"(chg_[0-9A-Z]+)", out)
            assert found is not None, out
            chg_erin = found.group(1)
            rc, out = laptop.execute(as_user("alice", f"magrathea change -yes approve -root-key /tmp/root.key "
                                             f"-root-passphrase-file /tmp/rootpass {chg_erin}") + " 2>&1")
            show("break-glass without the reason", out)
            assert rc != 0 and "-reason" in out, out
            out = alice(f"change -yes approve -root-key /tmp/root.key -root-passphrase-file /tmp/rootpass "
                        f"-reason 'the second admin is on a plane' {chg_erin}")
            show("break-glass with the reason", out)
            assert "Applied: revision" in out and "no second admin is reachable" in out, out
            laptop.wait_until_succeeds(as_user("alice", "magrathea admin -yes audit list -since 2h") +
                                       " | grep alert.break_glass | grep -q 'on a plane'", timeout=60)

        with subtest("the audit log has the story"):
            # grep reads all the output: with pipefail, grep -q can stop the CLI with SIGPIPE on a long list.
            for action in ["change_set.proposed", "change_set.approved", "change_set.rejected_by", "alert.break_glass"]:
                laptop.wait_until_succeeds(as_user("alice", "magrathea admin -yes audit list -since 2h") + f" | grep ' {action} ' >/dev/null",
                                           timeout=60)
            show("audit log", alice("admin -yes audit list -since 2h"))
    except Exception:
        diagnose()
        raise
  '';
}
