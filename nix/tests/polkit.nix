# Release 0.33 (ADR-0069, ADR-0070; plan 41 §2.7): polkit decides the agent socket calls of the users that are not in
# the groups. bob (no group) is logged in on tty1, the active local session: he may use the agent. carol (no group)
# has no active session (su): polkit asks for the password of an admin, so she is refused. alice is a member of
# magrathea-users: the agent lets her in without polkit. The socket has the mode 0666; without polkit it is 0660.
# The proof of the device ID (S-690): bob joins the host through the socket. polkit asks him for his own password (the
# action prove, the text agent of polkit on tty1); alice did not join, so she needs the password of an admin (the action
# prove-other), also after the consent of bob. No gatekeeper: after the right, the proof ends with "0 of 1 voters".
{ magratheaModule, magrathea }:
let
  # A call of the socket (GetStatus: the action use) with curl: the HTTP status of the answer.
  call = "curl -s -o /dev/null -w '%{http_code}' --unix-socket /run/magrathea-agent/agent.sock "
    + "-H 'Content-Type: application/json' -d '{}' http://agent/magrathea.local.v1.LocalAgentService/GetStatus";
in
{
  name = "polkit";

  nodes.server = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
    services.magrathea.server.enable = true;
  };

  nodes.host =
    { pkgs, ... }:
    {
      imports = [ magratheaModule ];
      environment.systemPackages = [
        pkgs.curl
        # The proof for the audience $1 with the text agent of polkit for this process, as on a terminal without a desktop.
        (pkgs.writeShellScriptBin "prove-asks" ''
          pkttyagent --process $$ &
          sleep 2
          exec magrathea device prove "$@"
        '')
        (pkgs.writeShellScriptBin "agent-call" call)
        (pkgs.writeShellScriptBin "agent-call-body" (builtins.replaceStrings [ "-o /dev/null -w '%{http_code}' " ] [ "" ] call))
      ];
      services.magrathea.package = magrathea;
      services.magrathea.agent.enable = true;
      services.magrathea.agent.users = [ "alice" ];
      users.users.alice.isNormalUser = true;
      users.users.bob = {
        isNormalUser = true;
        password = "bob-password";
      };
      users.users.carol.isNormalUser = true;
      services.getty.autologinUser = "bob";
    };

  testScript = ''
    import re
    import shlex

    DATA = "-data " + "3f" * 32 + " -nonce " + "9c" * 16

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def as_alice(cmd):
        code, out = host.execute("su - alice -c " + shlex.quote(cmd + " 2>&1") + " < /dev/null")
        show(f"alice: {cmd} ({code})", out)
        return code, out

    def as_bob(name, cmd, password=False, timeout=120):
        # A command of bob on tty1, his active session; password: polkit asks for it on the terminal.
        host.send_chars(f"clear; {cmd} > /tmp/{name}.out 2>&1; echo $? > /tmp/{name}.rc\n")
        if password:
            host.wait_until_tty_matches("1", "Password:", timeout=60)
            text = host.get_tty_text("1")
            show(f"bob: {name}: the question", text)
            assert "AUTHENTICATING FOR org.magrathea.agent.prove ==" in text, text
            host.fail(f"test -s /tmp/{name}.rc")
            host.send_chars("bob-password\n")
        host.wait_until_succeeds(f"test -s /tmp/{name}.rc", timeout=timeout)
        host.succeed("pkill pkttyagent || true")
        out = host.succeed(f"cat /tmp/{name}.out")
        code = int(host.succeed(f"cat /tmp/{name}.rc"))
        show(f"bob: {name} ({code})", out)
        return code, out

    def refused(action):
        return f"journalctl -u magrathea-agent --no-pager | grep 'was refused' | grep 'org.magrathea.agent.{action}\"'"

    start_all()
    host.wait_for_unit("magrathea-agent.service")
    host.wait_until_succeeds("test -S /run/magrathea-agent/agent.sock", timeout=60)

    with subtest("the socket is open to all local users; polkit knows the actions"):
        mode = host.succeed("stat -c %a /run/magrathea-agent/agent.sock").strip()
        assert mode == "666", mode
        host.succeed("pkaction --action-id org.magrathea.agent.use")
        host.fail("journalctl -u magrathea-agent --no-pager | grep -q 'polkit does not answer'")

    with subtest("bob in the active local session: polkit says yes"):
        host.wait_until_succeeds("loginctl list-sessions --no-legend | grep -q bob", timeout=120)
        show("sessions", host.succeed("loginctl list-sessions; loginctl show-user bob -p State"))
        host.wait_until_succeeds("pgrep -u bob -x bash", timeout=60)
        host.send_chars("agent-call > /tmp/bob.code\n")
        host.wait_until_succeeds("test -s /tmp/bob.code", timeout=60)
        code = host.succeed("cat /tmp/bob.code").strip()
        show("bob", code)
        if code != "200":
            host.send_chars("agent-call-body > /tmp/bob.body 2>&1\n")
            host.wait_until_succeeds("test -e /tmp/bob.body", timeout=30)
            host.sleep(2)
            show("bob: the answer", host.succeed("cat /tmp/bob.body"))
            show("agent", host.succeed("journalctl -u magrathea-agent --no-pager | tail -n 30"))
            show("polkit", host.succeed("journalctl -u polkit --no-pager | tail -n 30"))
        assert code == "200", code

    with subtest("carol without an active session: polkit refuses (the password of an admin)"):
        code = host.succeed("su - carol -c agent-call").strip()
        show("carol", code)
        assert code == "403", code

    with subtest("alice is a member of magrathea-users: without polkit"):
        code = host.succeed("su - alice -c agent-call").strip()
        show("alice", code)
        assert code == "200", code

    with subtest("bob joins the host through the socket of the agent"):
        found = re.search(r"inet (\S+)/", server.succeed("ip -4 -o addr show dev eth1"))
        assert found is not None
        server.wait_for_unit("multi-user.target")
        server.succeed("magrathea-server-init -network home -owner bob -node-name n1 "
                       f"-endpoint {found.group(1)} -cidr4 10.87.0.0/16 -no-offline-root")
        server.wait_for_open_port(4242)
        data = server.succeed("base64 -w0 /var/lib/magrathea-server/owner.mgjoin").strip()
        host.succeed(f"echo {data} | base64 -d > /tmp/owner.mgjoin && chown bob /tmp/owner.mgjoin && "
                     "chmod 0600 /tmp/owner.mgjoin")
        code, _ = as_bob("join", "magrathea join -yes -name host -agent-socket /run/magrathea-agent/agent.sock "
                         "/tmp/owner.mgjoin")
        assert code == 0, code
        host.wait_until_succeeds("curl -skf -o /dev/null https://10.87.0.1:4242/healthz", timeout=120)
        uid = host.succeed("id -u bob").strip()
        host.succeed(f"grep -E '\"joined_by\": *\"{uid}\"' /var/lib/magrathea/agent.json")

    with subtest("alice is in magrathea-users, but did not join: no consent without the password of an admin"):
        code, out = as_alice(f"magrathea device prove -yes -audience mdm {DATA}")
        assert code != 0 and "prove-other needs a password" in out, out
        host.succeed(refused("prove-other"))
        host.fail("grep -q proof_audiences /var/lib/magrathea/agent.json")

    with subtest("bob joined: polkit asks for his own password, and the agent records the consent"):
        code, out = as_bob("prove", f"prove-asks -yes -audience mdm {DATA}", password=True)
        assert code != 0 and "statements of 0 of 1 voters" in out, out
        host.succeed("grep -A2 proof_audiences /var/lib/magrathea/agent.json | grep -q mdm")

    with subtest("the next proof of bob for this audience: no question"):
        code, out = as_bob("again", f"magrathea device prove -audience mdm {DATA}")
        assert code != 0 and "statements of 0 of 1 voters" in out, out

    with subtest("the consent of bob is not for alice: each of her proofs needs the password of an admin"):
        for cmd in (f"-audience mdm {DATA}", "-forget mdm"):
            code, out = as_alice("magrathea device prove " + cmd)
            assert code != 0 and "prove-other needs a password" in out, out
        host.succeed("grep -A2 proof_audiences /var/lib/magrathea/agent.json | grep -q mdm")

    with subtest("bob withdraws the consent with his password"):
        code, out = as_bob("forget", "prove-asks -forget mdm", password=True)
        assert code == 0 and "is withdrawn" in out, out

    with subtest("the agent logs no error of polkit"):
        show("agent", host.succeed("journalctl -u magrathea-agent --no-pager | tail -n 20"))
  '';
}
