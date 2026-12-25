# Release 0.40 (plan 43 §11): the network configuration as a document, a proposer of a CI job, managed scopes. A
# server node with an offline root; the laptop of Alice (owner) and the desktop of Bob (admin); a host `ci` without an
# agent, with a git repository. Alice exports and commits; she makes a proposer (critical: Bob approves), and its
# token goes to `ci`. `ci` changes the policy and adds a DNS record, plans and proposes; nothing changes until Alice
# approves with the step-up. A change of Alice in the CLI shows as drift on `ci`. policy and dns become managed: a
# direct change waits, and break-glass with the root key applies it. `ci` deletes all DNS records: high, four-eyes.
# Two proposals on one revision: one applies, the other is in conflict, and `ci` proposes again. Revoke: `ci` is
# refused, and its open proposal ends. The log has the plans, the reviews and the audit events.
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
  name = "config";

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
    # The CI: only the binary and git, no agent and no Nebula.
    ci =
      { pkgs, ... }:
      {
        environment.systemPackages = [
          magrathea
          pkgs.git
        ];
      };
  };

  testScript = ''
    import re
    import shlex

    start_all()
    for m in (server, laptop, desktop, ci):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def as_user(user, cmd):
        return f"su - {user} -c " + shlex.quote(cmd)

    def diagnose():
        for m in (server, laptop, desktop):
            for unit in ("magrathea-agent", "magrathea-server"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 30")
                show(f"{m.name} {unit}", out)

    def copy_text(text, machine, path):
        text = text.strip()
        assert "'" not in text
        machine.succeed(f"echo '{text}' > {path}")

    used_codes = {}

    def credentials_and_login(m, user):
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
        code = m.succeed(f"oathtool --totp -b $(cat {secret})").strip()
        used_codes[user] = [code]
        m.succeed(f"echo {code} | " + as_user(user, "magrathea login -password-file /tmp/pass"))

    def fresh_code(m, user):
        secret = f"/home/{user}/totp.secret"
        code = m.succeed(f"oathtool --totp -b $(cat {secret})").strip()
        while code in used_codes[user]:
            m.sleep(5)
            code = m.succeed(f"oathtool --totp -b $(cat {secret})").strip()
        used_codes[user].append(code)
        return code

    def step_up(m, user):
        m.succeed(f"echo {fresh_code(m, user)} | " + as_user(user, "magrathea login -step-up -password-file /tmp/pass"))

    # The approval of a proposal with an origin (each proposal of a proposer): the step-up for this change set.
    def approve(m, user, chg):
        out = m.succeed(f"echo {fresh_code(m, user)} | " +
                        as_user(user, f"magrathea change -yes approve -password-file /tmp/pass {chg}") + " 2>&1")
        show(f"{user} approves {chg}", out)
        return out

    def records():
        out = alice("admin -yes dns record list")
        return {line.split()[0] for line in out.splitlines()[2:] if line.strip()}  # after the zone and the header

    def b64_copy(src, src_path, dst, dst_path):
        data = src.succeed(f"base64 -w0 {src_path}").strip()
        dst.succeed(f"echo {data} | base64 -d > {dst_path}")

    def proposed_id(out):
        found = re.search(r"Proposed: (?:change set )?(chg_[0-9A-Z]+)", out)
        assert found is not None, out
        return found.group(1)

    alice = lambda cmd: laptop.succeed(as_user("alice", "magrathea " + cmd))

    def proposing(m, user, cmd):
        # Release 0.41 (question 431): a change set that waits for approvals ends with the exit code 3.
        rc, out = m.execute(as_user(user, "magrathea " + cmd))
        assert rc == 3, f"exit code {rc}, not 3 (proposed): {out}"
        return out

    alice_proposes = lambda cmd: proposing(laptop, "alice", cmd)
    bob = lambda cmd: desktop.succeed(as_user("bob", "magrathea " + cmd))
    # The CI job: the token from a file, the repository in /repo.
    ci_env = "cd /repo && MAGRATHEA_PROPOSER_TOKEN_FILE=/run/ci.token "
    def ci_run(cmd):
        return ci.execute(ci_env + "magrathea " + cmd + " 2>&1")

    found = re.search(r"inet (\S+)/", server.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    server_ip = found.group(1)

    try:
        with subtest("a network with an offline root; Alice (owner) and Bob (admin)"):
            init = (f"magrathea-server-init -network home -owner alice -endpoint {server_ip} -cidr4 10.87.0.0/16 "
                    "-root-on-node -root-key /root/magrathea-root.key")
            wait = lambda text: f"until grep -q '{text}' /tmp/init.typescript 2>/dev/null; do sleep 0.2; done; sleep 1; "
            rc, _ = server.execute("(" + wait("Passphrase for the offline root key") +
                                   "printf 'correct horse battery staple\\n'; " + wait("The same passphrase again") +
                                   "printf 'correct horse battery staple\\n'; sleep 30) | "
                                   f"script -qfec {shlex.quote(init)} /tmp/init.typescript > /dev/null")
            assert rc == 0, server.succeed("cat -v /tmp/init.typescript")
            server.wait_for_open_port(4242)
            copy_text(server.succeed("cat /var/lib/magrathea-server/owner.mgjoin"), laptop, "/tmp/owner.mgjoin")
            laptop.succeed("magrathea-join -yes -name laptop /tmp/owner.mgjoin")
            laptop.wait_for_file("/run/magrathea-agent/agent.sock")
            credentials_and_login(laptop, "alice")
            alice("admin -yes user create -login bob -name Bob -roles admin")
            alice("admin -yes token create -user bob -out /tmp/bob.mgjoin")
            copy_text(laptop.succeed("cat /tmp/bob.mgjoin"), desktop, "/tmp/bob.mgjoin")
            desktop.succeed("magrathea-join -yes -name desktop /tmp/bob.mgjoin")
            desktop.wait_for_file("/run/magrathea-agent/agent.sock")
            credentials_and_login(desktop, "bob")

        with subtest("Alice exports policy and dns, and commits the document"):
            alice("config export -types policy,dns -out /tmp/network.yaml")
            doc = laptop.succeed("cat /tmp/network.yaml")
            show("the export", doc)
            assert "version: 1" in doc and "policy:" in doc, doc
            ci.succeed("mkdir /repo && cd /repo && git init -q && git config user.email ci@example.org && git config user.name ci")
            b64_copy(laptop, "/tmp/network.yaml", ci, "/repo/network.yaml")
            ci.succeed("cd /repo && git add network.yaml && git commit -qm export")
            show("the repository", ci.succeed("cat /repo/network.yaml"))

        with subtest("Alice makes the proposer ci (critical: Bob approves); the token goes to ci"):
            step_up(laptop, "alice")
            out = alice_proposes("admin -yes proposer create -name ci -types policy,dns -out /tmp/ci.token")
            show("proposer create", out)
            chg = proposed_id(out)
            step_up(desktop, "bob")
            out = bob(f"change -yes approve {chg}")
            assert "Applied: revision" in out, out
            show("proposers", alice("admin -yes proposer list"))
            b64_copy(laptop, "/tmp/ci.token", ci, "/run/ci.token")
            ci.succeed("chmod 0600 /run/ci.token")

        with subtest("ci changes the policy and adds a DNS record: plan, propose; nothing changes"):
            ci.succeed("cd /repo && sed -i 's#^policy: .*#policy: |\\n  allow from user:alice to user:bob tcp/8080#' network.yaml")
            ci.succeed("cd /repo && sed -i '/^dns:/,$d' network.yaml && printf 'dns:\\n  records:\\n"
                       "    - {name: wiki, type: A, value: 10.87.0.9, ttl: 300}\\n' >> network.yaml")
            ci.succeed("cd /repo && git commit -qam 'wiki and port 8080'")
            show("the document of ci", ci.succeed("cat /repo/network.yaml"))
            rc, out = ci_run("config plan -detailed-exitcode network.yaml")
            show("plan on ci", out)
            assert rc == 2 and "wiki" in out, f"rc={rc}: {out}"
            rc, out = ci_run("config propose network.yaml")
            show("propose on ci", out)
            assert rc == 3, out
            chg_ci = proposed_id(out)
            assert "wiki" not in records()
            # ci can not approve, and has no other function than the config commands.
            rc, out = ci_run(f"change -yes approve {chg_ci}")
            show("ci approves", out)
            assert rc != 0, out
            rc, out = ci_run("config status")
            assert rc != 0, out

        with subtest("the review names the proposer and the document; Alice approves with the step-up"):
            out = alice(f"change show {chg_ci}")
            show("the review", out)
            assert "the proposer ci (" in out and "made by alice" in out and "object types policy, dns" in out, out
            assert "not verified" in out, out
            # The session alone does not approve a proposal of a proposer (F31).
            rc, out = laptop.execute(as_user("alice", f"magrathea change -yes approve {chg_ci} < /dev/null") + " 2>&1")
            assert rc != 0, out
            out = approve(laptop, "alice", chg_ci)
            assert "Applied: revision" in out, out
            assert "wiki" in records(), records()
            assert "tcp/8080" in alice("admin -yes policy show")

        with subtest("a change of Alice in the CLI is drift on ci"):
            step_up(laptop, "alice")
            alice("admin -yes dns record add -name extra -type A -value 10.87.0.10")
            rc, out = ci_run("config plan -detailed-exitcode network.yaml")
            show("plan with drift", out)
            assert rc == 2 and "extra" in out, f"rc={rc}: {out}"
            out = alice("config status")
            show("config status", out)
            assert "extra" in out, out

        with subtest("policy and dns become managed (critical: Bob approves); a direct change waits"):
            step_up(laptop, "alice")
            chg = proposed_id(alice_proposes("config manage -yes policy,dns"))
            step_up(desktop, "bob")
            assert "Applied: revision" in bob(f"change -yes approve {chg}")
            out = alice("config status")
            show("managed", out)
            assert "dns: managed by a file" in out and "policy: managed by a file" in out, out
            step_up(laptop, "alice")
            # Plan 67 B24 (question 577): a change set that only break-glass applies (a guard) ends with 4.
            rc, out = laptop.execute(as_user("alice", "magrathea admin -yes dns record add -name direct -type A -value 10.87.0.11"))
            assert rc == 4, f"exit code {rc}, not 4 (the guard): {out}"
            show("a direct change in a managed scope", out)
            assert "managed by a file" in out, out
            chg_direct = proposed_id(out)
            step_up(desktop, "bob")
            rc, out = desktop.execute(as_user("bob", f"magrathea change -yes approve {chg_direct}") + " 2>&1")
            show("Bob approves the direct change", out)
            assert rc == 4 and "does not apply" in out and "Only break-glass" in out, (rc, out)
            assert "direct" not in records()

        with subtest("break-glass with the root key applies the direct change, with an alert"):
            key = server.succeed("base64 -w0 /root/magrathea-root.key").strip()
            laptop.succeed(f"echo {key} | base64 -d > /tmp/root.key && chmod 0644 /tmp/root.key")
            laptop.succeed("echo 'correct horse battery staple' > /tmp/rootpass && chmod 0644 /tmp/rootpass")
            out = alice(f"change -yes approve -root-key /tmp/root.key -root-passphrase-file /tmp/rootpass {chg_direct}")
            show("break-glass", out)
            assert "Applied: revision" in out, out
            assert "direct" in records()
            server.succeed("journalctl -u magrathea-server | grep -q 'alert: break-glass'")

        with subtest("ci deletes all DNS records: high, four-eyes"):
            ci.succeed("cd /repo && sed -i '/^dns:/,$d' network.yaml && printf 'dns:\\n  records: []\\n' >> network.yaml")
            ci.succeed("cd /repo && git commit -qam 'no records'")
            rc, out = ci_run("config propose network.yaml")
            show("propose the deletion", out)
            assert rc == 3, out
            chg_del = proposed_id(out)
            review = alice(f"change show {chg_del}")
            show("the review of the deletion", review)
            assert "risk high" in review.lower(), review
            out = approve(laptop, "alice", chg_del)
            assert "Applied" not in out, out
            out = approve(desktop, "bob", chg_del)
            assert "Applied: revision" in out, out
            assert records() == set(), records()

        with subtest("two proposals on one revision: one applies, the other is in conflict; ci proposes again"):
            ci.succeed("cd /repo && sed -i '/^dns:/,$d' network.yaml && printf 'dns:\\n  records:\\n"
                       "    - {name: one, type: A, value: 10.87.0.21, ttl: 300}\\n' >> network.yaml")
            rc, out = ci_run("config propose -commit one network.yaml")
            assert rc == 3, out
            chg_one = proposed_id(out)
            ci.succeed("cd /repo && sed -i 's/name: one, type: A, value: 10.87.0.21/name: two, type: A, value: 10.87.0.22/' network.yaml")
            rc, out = ci_run("config propose -commit two network.yaml")
            assert rc == 3, out
            chg_two = proposed_id(out)
            assert "Applied: revision" in approve(laptop, "alice", chg_one)
            rc, out = laptop.execute(f"echo {fresh_code(laptop, 'alice')} | " +
                                     as_user("alice", f"magrathea change -yes approve -password-file /tmp/pass {chg_two}") + " 2>&1")
            show("approve the second", out)
            assert rc != 0, out
            out = alice("change list -proposed")
            show("proposals", out)
            rc, out = ci_run("config propose -replace network.yaml")
            show("ci proposes again", out)
            assert rc == 3, out
            chg_again = proposed_id(out)
            assert "Applied: revision" in approve(laptop, "alice", chg_again)
            assert records() == {"two"}, records()

        with subtest("revoke: ci is refused, its open proposal ends"):
            ci.succeed("cd /repo && sed -i 's/name: two, type: A, value: 10.87.0.22/name: three, type: A, value: 10.87.0.23/' network.yaml")
            rc, out = ci_run("config propose network.yaml")
            assert rc == 3, out
            chg_open = proposed_id(out)
            step_up(laptop, "alice")
            out = alice("admin -yes proposer revoke ci")
            show("revoke", out)
            assert "Applied: revision" in out, out
            rc, out = ci_run("config plan network.yaml")
            show("ci after the revocation", out)
            assert rc != 0, out
            rc, out = laptop.execute(f"echo {fresh_code(laptop, 'alice')} | " +
                                     as_user("alice", f"magrathea change -yes approve -password-file /tmp/pass {chg_open}") + " 2>&1")
            show("approve the proposal of the revoked proposer", out)
            assert rc != 0, out
            show("proposers", alice("admin -yes proposer list"))

        with subtest("the audit log"):
            show("audit log", alice("admin -yes audit list -since 2h"))
    except Exception:
        diagnose()
        raise
  '';
}
