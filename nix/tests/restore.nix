# Release 0.14 (ADR-0046, ADR-0050): the restore of a lost network from an encrypted backup. One server node with an
# offline root, the owner's laptop and web. The owner sets the age recipients and makes a backup; the node and its
# signer are destroyed; `server recover -from-backup` makes a new node with new keys at the same endpoint. The
# devices find the new node (the manifest chain without the TLS pin, verified by the root) and renew with its CA.
{ magratheaModule, magrathea }:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
in
{
  name = "restore";

  nodes = {
    n1 =
      { pkgs, ... }:
      {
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
        environment.systemPackages = [
          pkgs.oath-toolkit
          pkgs.age
        ];
      };
    web =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.agent.enable = true;
        environment.systemPackages = [ pkgs.nebula ];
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
            for unit in ("magrathea-agent", "magrathea-server", "magrathea-signer", "magrathea-server-nebula"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 40")
                show(f"{m.name} {unit}", out)

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    def copy(src, path, dst, dpath, mode="0644"):
        # base64 on the source: the backup is binary.
        data = src.succeed(f"base64 -w0 {path}").strip()
        dst.succeed(f"rm -f {dpath}.b64")
        for i in range(0, len(data), 65536):
            dst.succeed(f"echo -n {data[i:i + 65536]} >> {dpath}.b64")
        dst.succeed(f"base64 -d {dpath}.b64 > {dpath} && rm {dpath}.b64 && chmod {mode} {dpath}")

    def ip_of(m):
        found = re.search(r"inet (\S+)/", m.succeed("ip -4 -o addr show dev eth1"))
        assert found is not None
        return found.group(1)

    def agent_state(m):
        return json.loads(m.succeed("cat /var/lib/magrathea/agent.json"))

    def issuer(m):
        out = m.succeed("nebula-cert print -json -path /var/lib/magrathea/current/operational.crt")
        found = re.search(r'"issuer":\s*"([0-9a-f]{64})"', out)
        assert found is not None, out
        return found.group(1)

    def stop_node():
        n1.succeed("systemctl stop magrathea-server.path magrathea-server-nebula.path magrathea-signer.path "
                   "magrathea-server magrathea-server-nebula magrathea-signer magrathea-signer-key magrathea-server-key")

    n1_ip = ip_of(n1)
    used_codes = []

    try:
        with subtest("setup: n1 with an offline root, the owner, web"):
            n1.succeed("echo 'root passphrase' > /tmp/pass && chmod 0644 /tmp/pass")
            n1.succeed("magrathea-server-init -network home -owner alice -node-name n1 "
                       f"-endpoint {n1_ip} -cidr4 10.87.0.0/16 -root-on-node -root-key /tmp/root.key -root-passphrase-file /tmp/pass")
            n1.wait_for_unit("magrathea-server.service")
            n1.wait_for_open_port(4242)
            copy(n1, "/var/lib/magrathea-server/owner.mgjoin", laptop, "/tmp/owner.mgjoin")
            laptop.succeed("magrathea-join -yes -name laptop /tmp/owner.mgjoin")
            laptop.wait_for_file("/run/magrathea-agent/agent.sock")
            laptop.succeed("echo 'correct horse battery staple' > /tmp/pass && chmod 0644 /tmp/pass")
            secret = "/home/alice/totp.secret"
            laptop.succeed(
                "mkfifo /tmp/code && chmod 0666 /tmp/code && "
                "(" + as_alice("magrathea credential -password-file /tmp/pass -totp-secret-out " + secret + " setup")
                + " 0<>/tmp/code > /tmp/setup.out 2>&1; echo $? > /tmp/setup.rc) & "
                "for i in $(seq 600); do test -s " + secret + " && break; sleep 0.1; done; "
                "oathtool --totp -b $(cat " + secret + ") > /tmp/code; "
                "for i in $(seq 600); do test -s /tmp/setup.rc && break; sleep 0.1; done"
            )
            assert laptop.succeed("cat /tmp/setup.rc").strip() == "0", laptop.succeed("cat /tmp/setup.out")
            used_codes.append(laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip())  # the setup used it

            def login(step_up=False):
                code = laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip()
                while code in used_codes:
                    laptop.sleep(5)
                    code = laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip()
                used_codes.append(code)
                flag = "-step-up " if step_up else ""
                laptop.succeed(f"echo {code} | " + as_alice(f"magrathea login {flag}-password-file /tmp/pass"))

            login()
            laptop.succeed(as_alice("magrathea admin -yes profile put -name short -outage-budget 3m"))
            laptop.succeed(as_alice("magrathea admin -yes token create -profile short -mode auto -out /tmp/web.mgjoin"))
            copy(laptop, "/tmp/web.mgjoin", web, "/tmp/join.mgjoin")
            web.succeed("magrathea-join -yes -name web /tmp/join.mgjoin")
            web.wait_for_file("/var/lib/magrathea/current/operational.crt")
            laptop.succeed(as_alice("magrathea admin -yes group create before-backup"))

        with subtest("backup: the age recipient (critical) and the backup of an owner with a step-up"):
            laptop.succeed("age-keygen -pq -o /tmp/backup-key.txt 2>/dev/null && chmod 0644 /tmp/backup-key.txt")
            recipient = laptop.succeed("age-keygen -y /tmp/backup-key.txt").strip()
            login(step_up=True)
            show("recipients", laptop.succeed(as_alice(f"magrathea admin -yes backup recipients {recipient}")))
            login(step_up=True)
            show("backup", laptop.succeed(as_alice("magrathea admin -yes backup -out /tmp/state.age")))
            # Plan 44 §3.7: the file of format 2 (a signed header, then the age data); the state is encrypted.
            laptop.succeed("test -s /tmp/state.age && head -c 10 /tmp/state.age | grep -q MGBACKUP2")
            laptop.succeed("grep -q age-encryption.org /tmp/state.age")
            laptop.fail("grep -q before-backup /tmp/state.age")
            # The check without the age key, and with it; a changed byte fails.
            found = re.search(r"Network fingerprint ([0-9a-f]{64})", laptop.succeed(as_alice("magrathea admin -yes node list")))
            assert found is not None
            fp = found.group(1)
            show("verify", laptop.succeed(f"magrathea backup verify -fingerprint {fp} /tmp/state.age"))
            show("verify with the key", laptop.succeed(
                f"magrathea backup verify -fingerprint {fp} -identity /tmp/backup-key.txt /tmp/state.age"))
            laptop.succeed("cp /tmp/state.age /tmp/changed.age && printf 'X' | dd of=/tmp/changed.age bs=1 "
                           "seek=$(( $(stat -c %s /tmp/changed.age) - 5 )) conv=notrunc 2>/dev/null")
            out = laptop.fail(f"magrathea backup verify -fingerprint {fp} /tmp/changed.age 2>&1")
            assert "differ from the header" in out, out
            web_before = agent_state(web)["manifest_version"]
            issuer_before = issuer(web)
            show("web before", f"manifest {web_before}, issuer {issuer_before}")

        with subtest("the loss of the node and its signer"):
            stop_node()
            n1.succeed("rm -rf /var/lib/magrathea-server/* /var/lib/magrathea-signer")
            n1.succeed("install -d -o magrathea -g magrathea -m 0750 /var/lib/magrathea-server")

        with subtest("restore at the same endpoint (the root signs; new keys, new CA)"):
            copy(laptop, "/tmp/state.age", n1, "/tmp/state.age")
            copy(laptop, "/tmp/backup-key.txt", n1, "/tmp/backup-key.txt")
            # Only for the lab: the root key on the node (-root-on-node), readable by the node user.
            n1.succeed("install -m 0644 /tmp/root.key /tmp/root-lab.key")
            out = n1.succeed("runuser -u magrathea -- magrathea server recover -dir /var/lib/magrathea-server "
                             "-from-backup /tmp/state.age -identity /tmp/backup-key.txt -name n1 "
                             f"-endpoint {n1_ip} -nebula-socket-group magrathea "
                             "-root-on-node -root-key /tmp/root-lab.key -root-passphrase-file /tmp/pass -yes")
            show("recover", out)
            assert "The invitation of the owner" in out, out
            assert "revision" in out and "made 20" in out, out  # the summary of the backup before the question
            n1.succeed("systemctl start magrathea-signer.path magrathea-server.path magrathea-server-nebula.path")
            n1.wait_for_unit("magrathea-server.service")
            n1.wait_for_open_port(4242)
            n1.wait_until_succeeds("! test -e /var/lib/magrathea-server/recover-restore.pb", timeout=60)
            n1.succeed("test -s /var/lib/magrathea-signer/wrapping-key.cred")
            # ADR-0100: the new host makes the wrapping keys of the server process; the restore wrote plain key
            # files, and the first start encrypts them.
            n1.succeed("test -s /var/lib/magrathea-server/server-key.cred")
            n1.wait_until_succeeds("test -s /var/lib/magrathea-server/keys/nebula.key.enc "
                                   "&& ! test -e /var/lib/magrathea-server/keys/nebula.key", timeout=120)
            show("n1 keys after the restore", n1.succeed("ls -la /var/lib/magrathea-server/keys"))
            n1.fail("ls /var/lib/magrathea-server/keys | grep -E '^(credential|credential-share|nebula)\\.key$'")

        with subtest("the devices find the new node and renew with its CA"):
            for m in (web, laptop):
                for attempt in range(60):
                    if agent_state(m)["manifest_version"] > web_before:
                        break
                    m.sleep(10)
                assert agent_state(m)["manifest_version"] > web_before, f"{m.name} has no new manifest"
            show("web after", json.dumps(agent_state(web), indent=2))
            for attempt in range(60):
                if issuer(web) != issuer_before:
                    break
                web.sleep(10)
            assert issuer(web) != issuer_before, "web did not renew with the new CA"
            web.wait_until_succeeds("journalctl -u magrathea-agent --no-pager | grep -q 'new manifest from a node with a new key'",
                                    timeout=30)
    except Exception:
        diagnose()
        raise
  '';
}
