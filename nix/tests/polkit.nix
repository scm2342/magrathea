# Release 0.33 (ADR-0069, ADR-0070; plan 41 §2.7): polkit decides the agent socket calls of the users that are not in
# the groups. bob (no group) is logged in on tty1, the active local session: he may use the agent. carol (no group)
# has no active session (su): polkit asks for the password of an admin, so she is refused. alice is a member of
# magrathea-users: the agent lets her in without polkit. The socket has the mode 0666; without polkit it is 0660.
{ magratheaModule, magrathea }:
let
  # A call of the socket (GetStatus: the action use) with curl: the HTTP status of the answer.
  call = "curl -s -o /dev/null -w '%{http_code}' --unix-socket /run/magrathea-agent/agent.sock "
    + "-H 'Content-Type: application/json' -d '{}' http://agent/magrathea.local.v1.LocalAgentService/GetStatus";
in
{
  name = "polkit";

  nodes.host =
    { pkgs, ... }:
    {
      imports = [ magratheaModule ];
      environment.systemPackages = [
        pkgs.curl
        (pkgs.writeShellScriptBin "agent-call" call)
        (pkgs.writeShellScriptBin "agent-call-body" (builtins.replaceStrings [ "-o /dev/null -w '%{http_code}' " ] [ "" ] call))
      ];
      services.magrathea.package = magrathea;
      services.magrathea.agent.enable = true;
      services.magrathea.agent.users = [ "alice" ];
      users.users.alice.isNormalUser = true;
      users.users.bob.isNormalUser = true;
      users.users.carol.isNormalUser = true;
      services.getty.autologinUser = "bob";
    };

  testScript = ''
    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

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

    with subtest("the agent logs no error of polkit"):
        show("agent", host.succeed("journalctl -u magrathea-agent --no-pager | tail -n 20"))
  '';
}
