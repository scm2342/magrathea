# Release 0.5 (plans/22): the MCP server through stdio. A small MCP client (Python, JSON-RPC lines on stdio) runs
# `magrathea mcp` as Alice: it reads the devices, explains the reachability, and proposes a policy and a join
# token. The proposals wait until Alice approves them in the CLI; the value of the token never comes in an MCP
# answer. `magrathea mcp -local` works without a login. Plan 55: a new user and a group through MCP; a role and the
# rollback of a role (a guard rail of MCP) are refused.
{ magratheaModule, magrathea }:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
in
{
  name = "mcp";

  nodes = {
    server = {
      imports = [ magratheaModule ];
      services.magrathea.package = magrathea;
      services.magrathea.server.enable = true;
    };
    laptop =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.agent.enable = true;
        services.magrathea.agent.users = [ "alice" ];
        users.users.alice.isNormalUser = true;
        environment.systemPackages = [
          pkgs.oath-toolkit
          pkgs.python3
        ];
        # An MCP client: argv[1] are the flags of `magrathea mcp`, argv[2] a JSON list of calls
        # (["list"] or [tool, arguments]). It prints the answers as one JSON list.
        environment.etc."mcp-client.py".text = ''
          import json, subprocess, sys
          flags, calls = sys.argv[1].split(), json.loads(sys.argv[2])
          p = subprocess.Popen(["magrathea", "mcp"] + flags, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
          def send(m):
              p.stdin.write(json.dumps(m) + "\n")
              p.stdin.flush()
          def recv(i):
              while True:
                  line = p.stdout.readline()
                  if not line:
                      raise SystemExit("the MCP server closed stdout")
                  m = json.loads(line)
                  if m.get("id") == i:
                      return m
          send({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-06-18",
                "capabilities": {}, "clientInfo": {"name": "magrathea-vm-test", "version": "1"}}})
          recv(0)
          send({"jsonrpc": "2.0", "method": "notifications/initialized"})
          out = []
          for i, c in enumerate(calls, 1):
              if c[0] == "list":
                  send({"jsonrpc": "2.0", "id": i, "method": "tools/list"})
              else:
                  send({"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": c[0], "arguments": c[1]}})
              out.append(recv(i))
          p.stdin.close()
          p.wait(timeout=10)
          print(json.dumps(out))
        '';
      };
    db = {
      imports = [ common ];
      services.magrathea.agent.enable = true;
    };
  };

  testScript = ''
    import json
    import re
    import shlex

    start_all()
    for m in (server, laptop, db):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    alice = lambda cmd: laptop.succeed(as_alice("magrathea " + cmd))

    def mcp(calls, flags=""):
        """The answers of `magrathea mcp <flags>` to the calls, through stdio."""
        out = laptop.succeed(as_alice(f"python3 /etc/mcp-client.py {shlex.quote(flags)} {shlex.quote(json.dumps(calls))}"))
        return json.loads(out.strip().splitlines()[-1])

    def result(answer):
        """The text of a tools/call answer, and whether it is an error."""
        r = answer["result"]
        return "\n".join(c.get("text", "") for c in r.get("content", [])), r.get("isError", False)

    def copy_join(text, machine, path):
        text = text.strip()
        assert "'" not in text
        machine.succeed(f"echo '{text}' > {path}")

    found = re.search(r"inet (\S+)/", server.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    server_ip = found.group(1)

    used_codes = set()

    def fresh_code():
        # The node refuses a TOTP code that was used before.
        while True:
            c = laptop.succeed("oathtool --totp -b $(cat /home/alice/totp)").strip()
            if c not in used_codes:
                used_codes.add(c)
                return c
            laptop.sleep(3)

    def approve_human(chg):
        # F31: the approval of an MCP proposal needs the password and a TOTP code for this change set.
        return laptop.execute(f"echo {fresh_code()} | " + as_alice(f"magrathea change -yes approve -password-file /tmp/pass {chg} 2>&1"))

    def diagnose():
        for m in (server, laptop, db):
            for unit in ("magrathea-agent", "magrathea-server"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 25")
                show(f"{m.name} {unit}", out)

    try:
        with subtest("network, Alice with a login, db"):
            server.succeed(f"magrathea-server-init -network home -owner alice -node-name n1 -endpoint {server_ip} "
                           "-cidr4 10.87.0.0/16 -no-offline-root")
            server.wait_for_open_port(4242)
            copy_join(server.succeed("cat /var/lib/magrathea-server/owner.mgjoin"), laptop, "/tmp/owner.mgjoin")
            laptop.succeed("magrathea-join -yes -name laptop /tmp/owner.mgjoin")
            laptop.wait_for_file("/run/magrathea-agent/agent.sock")
            laptop.succeed("echo 'a long password of alice' > /tmp/pass && chmod 0644 /tmp/pass")
            laptop.succeed(
                "mkfifo /tmp/code && chmod 0666 /tmp/code && "
                "(" + as_alice("magrathea credential -password-file /tmp/pass -totp-secret-out /home/alice/totp setup")
                + " 0<>/tmp/code > /tmp/setup.out 2>&1; echo $? > /tmp/setup.rc) & "
                "for i in $(seq 600); do test -s /home/alice/totp && break; sleep 0.1; done; "
                "oathtool --totp -b $(cat /home/alice/totp) > /tmp/code; "
                "for i in $(seq 600); do test -s /tmp/setup.rc && break; sleep 0.1; done"
            )
            assert laptop.succeed("cat /tmp/setup.rc").strip() == "0", laptop.succeed("cat /tmp/setup.out")
            setup_code = laptop.succeed("oathtool --totp -b $(cat /home/alice/totp)").strip()
            code = setup_code
            while code == setup_code:
                laptop.sleep(5)
                code = laptop.succeed("oathtool --totp -b $(cat /home/alice/totp)").strip()
            laptop.succeed(f"echo {code} | " + as_alice("magrathea login -password-file /tmp/pass"))
            used_codes.update({setup_code, code})
            alice("admin -yes profile put -name servers")
            alice("admin -yes token create -profile servers -out /tmp/db.mgjoin")
            copy_join(laptop.succeed("cat /tmp/db.mgjoin"), db, "/tmp/db.mgjoin")
            db.succeed("magrathea-join -yes -name db /tmp/db.mgjoin")

        with subtest("read and analyze tools"):
            answers = mcp([["list"], ["list_devices", {}],
                           ["explain_reachability", {"from": "laptop", "to": "db", "proto": "tcp", "port": 22}]])
            names = sorted(t["name"] for t in answers[0]["result"]["tools"])
            show("tools", names)
            assert "propose_join_token" in names and "explain_reachability" in names, names
            # Release 0.36 (question 348): the read tools of the parity with the other frontends.
            for n in ["list_profiles", "get_rollout", "list_idps", "list_edges", "list_access_requests", "get_webhook",
                      "get_revision", "list_own_documents", "list_own_credentials"]:
                assert n in names, (n, names)
            text, err = result(answers[1])
            assert not err and '"name":"db"' in text, text
            # The agents report their version (the posture report); the CLI shows it too.
            assert '"agent_version":' in text, text
            text, err = result(answers[2])
            show("explain before", text)
            assert not err and '"allowed":false' in text, text
            # The user documentation of the binary (plans/22).
            text, err = result(mcp([["read_documentation", {"page": "admin/policy"}]])[0])
            assert not err and "allow from" in text, text[:300]
            answers = mcp([["list_profiles", {}], ["get_webhook", {}], ["list_own_credentials", {}]])
            for a in answers:
                text, err = result(a)
                show("parity", text)
                assert not err, text
            assert '"profiles":' in result(answers[0])[0], answers[0]
            assert '"set":false' in result(answers[1])[0], answers[1]

        with subtest("proposals: nothing changes until Alice approves"):
            answers = mcp([["propose_policy", {"text": "allow from user:alice to device:db tcp/22\n"}],
                           ["propose_join_token", {}]])
            policy_text, err = result(answers[0])
            assert not err, policy_text
            token_text, err = result(answers[1])
            assert not err, token_text
            show("proposals", policy_text + "\n" + token_text)
            assert "MGJ1" not in policy_text + token_text, "a token value in an MCP answer"
            chg_policy = json.loads(policy_text)["change_set_id"]
            chg_token = json.loads(token_text)["change_set_id"]
            token_id = json.loads(token_text)["token_id"]
            assert "allow from user:alice" not in alice("admin -yes policy show")
            listing = alice("change list -proposed")
            show("change list -proposed", listing)
            assert chg_policy in listing and 'from "mcp: magrathea-vm-test" (not verified)' in listing, listing
            # The token value is only in a file of Alice (mode 0600).
            assert laptop.succeed(f"stat -c %a /home/alice/.cache/magrathea/tokens/{token_id}").strip() == "600"

        with subtest("Alice approves; the policy applies; a rebase; the join text appears only in the CLI"):
            # F31: the session alone (a process of Alice, for example the agent with a shell) does not approve it.
            rc, out = laptop.execute(as_alice(f"magrathea change -yes approve {chg_policy} < /dev/null 2>&1"))
            show("approve without the factors", out)
            assert rc != 0 and "password and TOTP code" in out, out
            rc, out = approve_human(chg_policy)
            assert rc == 0 and "Applied: revision" in out, out
            text, err = result(mcp([["explain_reachability", {"from": "laptop", "to": "db", "proto": "tcp", "port": 22}]])[0])
            show("explain after", text)
            assert not err and '"allowed":true' in text and "allow from user:alice to device:db tcp/22" in text, text
            # The policy made a new revision: the second proposal is a conflict; Alice proposes it again.
            rc, out = approve_human(chg_token)
            show("approve the second proposal", out)
            assert rc != 0 and f"magrathea change rebase {chg_token}" in out, out
            assert f"magrathea change rebase {chg_token}" in alice("change list -proposed")
            out = alice(f"change -yes rebase {chg_token}")
            show("rebase", out)
            found = re.search(r"Proposed again as (chg_\S+)\.", out)
            assert found is not None, out
            rc, out = approve_human(found.group(1))
            show("approve token", out)
            assert rc == 0, out
            assert "Join text of token" in out and "MGJ1:" in out, out
            assert alice(f"admin -yes token show {token_id}").startswith("MGJ1:")

        with subtest("plan 55: more proposals; a role and a rollback of a guard rail are refused"):
            # One proposal at a time: a proposal is on the revision of its base, and an approval makes the others old.
            answers = mcp([["propose_user_create", {"login": "dave"}],
                           ["propose_user_create", {"login": "eve", "roles": ["owner"]}]])
            text, err = result(answers[0])
            assert not err, text
            rc, out = approve_human(json.loads(text)["change_set_id"])
            assert rc == 0 and "Applied: revision" in out, out
            text, err = result(answers[1]) if "result" in answers[1] else (json.dumps(answers[1]), True)
            show("a user with a role", text)
            assert err, text  # the input has no roles: the schema refuses it
            text, err = result(mcp([["propose_group_create", {"name": "ops"}]])[0])
            assert not err, text
            rc, out = approve_human(json.loads(text)["change_set_id"])
            assert rc == 0, out
            assert re.search(r"^ops\b", alice("admin -yes group list"), re.M), alice("admin -yes group list")
            # Alice gives dave a role in the CLI; MCP does not propose its rollback (plan 55 §3).
            out = alice("admin -yes user roles dave viewer")
            found = re.search(r"revision (\d+)", out)
            assert found is not None, out
            text, err = result(mcp([["propose_change_rollback", {"revision": int(found.group(1))}]])[0])
            show("rollback of a role", text)
            assert err and "guard rail" in text, text

        with subtest("mcp -local without a login"):
            alice("logout")
            text, err = result(mcp([["device_status", {}]], "-local")[0])
            assert not err and '"device":"laptop"' in text, text
            text, err = result(mcp([["list_devices", {}]])[0])
            assert err and "magrathea login" in text, text
    except Exception:
        diagnose()
        raise
  '';
}
