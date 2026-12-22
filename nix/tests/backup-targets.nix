# Release 0.37 (plan 44, ADR-0074): the automatic encrypted backups to targets. A server node with an offline root,
# the owners alice (laptop) and bob (desktop). The desktop is also the storage: versitygw (S3 with versioning and
# object lock, the POSIX backend) and a WebDAV server, both with TLS from a test CA (the CA certificate of the targets).
# The steps: the recipients; with two owners, a target waits for a second owner; a new remote target waits for the
# waiting time and an owner cancels it; break-glass (the offline root) applies it at once; the spool, S3 and WebDAV
# targets; admin backup run; the uploads, the records and the audit; backup verify on the laptop without the age key;
# a DELETE with the credentials of the node leaves the version in the bucket; the S3 server stops: the record failed,
# the metric. The activation by the waiting time (72 hours) is a test of the state machine (TestBackupWaiting).
{ magratheaModule, magrathea }:
let
  device = user: {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
    services.magrathea.agent.enable = true;
    services.magrathea.agent.users = [ user ];
    users.users.${user}.isNormalUser = true;
  };
  # The certificate of the storage from a test CA: the targets give the CA (-ca-file), the host does not trust it.
  storageTLS =
    pkgs:
    pkgs.runCommand "storage-tls" { nativeBuildInputs = [ pkgs.openssl ]; } ''
      mkdir $out
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj /CN=test-ca \
        -keyout ca.key -out $out/ca.pem
      openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=storage -keyout $out/key.pem -out req.csr
      printf 'subjectAltName=DNS:storage\n' > ext
      openssl x509 -req -in req.csr -CA $out/ca.pem -CAkey ca.key -CAcreateserial -days 3650 -extfile ext -out $out/cert.pem
      chmod 0644 $out/*.pem
    '';
  s3Access = "magrathea-node";
  s3Secret = "the secret access key of the nodes";
in
{
  name = "backup-targets";

  nodes = {
    server =
      { nodes, ... }:
      {
        imports = [ magratheaModule ];
        services.magrathea.package = magrathea;
        services.magrathea.server.enable = true;
        networking.hosts.${nodes.desktop.networking.primaryIPAddress} = [ "storage" ];
      };
    laptop =
      { pkgs, ... }:
      {
        imports = [ (device "alice") ];
        environment.systemPackages = [
          pkgs.oath-toolkit
          pkgs.age
        ];
      };
    desktop =
      { pkgs, ... }:
      {
        imports = [ (device "bob") ];
        environment.systemPackages = [ pkgs.oath-toolkit ];
        environment.etc."storage-tls".source = storageTLS pkgs;
        networking.hosts."127.0.0.1" = [ "storage" ];
        networking.firewall.allowedTCPPorts = [
          7070
          8443
        ];
        systemd.services.versitygw = {
          wantedBy = [ "multi-user.target" ];
          serviceConfig = {
            StateDirectory = "vgw";
            ExecStartPre = "${pkgs.coreutils}/bin/mkdir -p /var/lib/vgw/data /var/lib/vgw/versions";
            ExecStart = "${pkgs.versitygw}/bin/versitygw --access ${s3Access} --secret '${s3Secret}' --region eu-central-1 "
              + "--cert /etc/storage-tls/cert.pem --key /etc/storage-tls/key.pem --port :7070 "
              + "posix --versioning-dir /var/lib/vgw/versions /var/lib/vgw/data";
          };
        };
        services.webdav = {
          enable = true;
          settings = {
            address = "0.0.0.0";
            port = 8443;
            tls = true;
            cert = "/etc/storage-tls/cert.pem";
            key = "/etc/storage-tls/key.pem";
            directory = "/var/lib/webdav";
            permissions = "CRUD";
            users = [
              {
                username = "magrathea";
                password = "the password of the nodes";
              }
            ];
          };
        };
        systemd.tmpfiles.rules = [ "d /var/lib/webdav/backups 0750 webdav webdav -" ];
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
        return "su - " + user + " -c " + shlex.quote(cmd)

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

    def copy_join(text, machine, path):
        text = text.strip()
        assert "'" not in text
        machine.succeed(f"echo '{text}' > {path}")

    alice = lambda cmd: laptop.succeed(as_user("alice", "magrathea " + cmd))

    def proposing(m, user, cmd):
        # Release 0.41 (question 431): a change set that waits for approvals ends with the exit code 3.
        rc, out = m.execute(as_user(user, "magrathea " + cmd))
        assert rc == 3, f"exit code {rc}, not 3 (proposed): {out}"
        return out

    alice_proposes = lambda cmd: proposing(laptop, "alice", cmd)
    bob = lambda cmd: desktop.succeed(as_user("bob", "magrathea " + cmd))
    sigv4 = ("curl -sS --cacert /etc/storage-tls/ca.pem --aws-sigv4 aws:amz:eu-central-1:s3 "
             "--user '${s3Access}:${s3Secret}'")

    def status():
        out = alice("admin -yes backup show")
        show("backup show", out)
        return out

    def diagnose():
        _, out = laptop.execute(as_user("alice", "magrathea admin -yes backup show"))
        show("backup show at the end", out)
        _, out = server.execute("journalctl -u magrathea-server --no-pager | grep -i backup | tail -n 40")
        show("server backup log", out)
        _, out = desktop.execute("journalctl -u versitygw -u webdav --no-pager | tail -n 30")
        show("storage", out)

    found = re.search(r"inet (\S+)/", server.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    server_ip = found.group(1)

    try:
        with subtest("a network with an offline root; alice and bob are owners"):
            server.succeed("echo 'correct horse battery staple' > /tmp/rootpass && chmod 0644 /tmp/rootpass")
            server.succeed(f"magrathea-server-init -network home -owner alice -node-name n1 -endpoint {server_ip} "
                           "-cidr4 10.87.0.0/16 -root-on-node -root-key /tmp/root.key -root-passphrase-file /tmp/rootpass")
            server.wait_for_open_port(4242)
            copy_join(server.succeed("cat /var/lib/magrathea-server/owner.mgjoin"), laptop, "/tmp/owner.mgjoin")
            laptop.succeed("magrathea-join -yes -name laptop /tmp/owner.mgjoin")
            laptop.wait_for_file("/run/magrathea-agent/agent.sock")
            credentials_and_login(laptop, "alice")
            alice("admin -yes user create -login bob -name Bob -roles owner")
            alice("admin -yes token create -user bob -out /tmp/bob.mgjoin")
            copy_join(laptop.succeed("cat /tmp/bob.mgjoin"), desktop, "/tmp/bob.mgjoin")
            desktop.succeed("magrathea-join -yes -name desktop /tmp/bob.mgjoin")
            desktop.wait_for_file("/run/magrathea-agent/agent.sock")
            credentials_and_login(desktop, "bob")
            key = server.succeed("base64 -w0 /tmp/root.key").strip()
            laptop.succeed(f"echo {key} | base64 -d > /tmp/root.key && chmod 0644 /tmp/root.key")
            laptop.succeed("echo 'correct horse battery staple' > /tmp/rootpass && chmod 0644 /tmp/rootpass")
            laptop.succeed("cp /etc/hosts /tmp/hosts")
            desktop.wait_for_open_port(7070)
            desktop.wait_for_open_port(8443)

        with subtest("the recipients and the policy wait for the second owner (the owner rule)"):
            laptop.succeed("age-keygen -pq -o /tmp/backup-key.txt 2>/dev/null && chmod 0644 /tmp/backup-key.txt")
            recipient = laptop.succeed("age-keygen -y /tmp/backup-key.txt").strip()
            step_up(laptop, "alice")
            out = alice_proposes(f"admin -yes backup recipients {recipient}")
            show("recipients", out)
            assert "a second owner" in out, out
            chg = proposed_id(out)
            # Break-glass: the recipients apply at once and do not wait for the remote uploads (44-A, 44-C).
            out = alice(f"change -yes approve -root-key /tmp/root.key -root-passphrase-file /tmp/rootpass {chg}")
            assert "Applied" in out, out
            assert "new recipients" not in status()
            step_up(laptop, "alice")
            chg = proposed_id(alice_proposes("admin -yes backup policy -enabled on -interval 1h -max-age 2h -waiting 24h"))
            step_up(desktop, "bob")
            assert "Applied" in bob(f"change -yes approve {chg}")

        with subtest("the spool target applies at once; a remote target waits, bob cancels it"):
            step_up(laptop, "alice")
            chg = proposed_id(alice_proposes("admin -yes backup target set spool -kind spool"))
            step_up(desktop, "bob")
            bob(f"change -yes approve {chg}")
            laptop.succeed("echo '${s3Secret}' > /tmp/s3.secret && chmod 0644 /tmp/s3.secret")
            ca = desktop.succeed("base64 -w0 /etc/storage-tls/ca.pem").strip()
            laptop.succeed(f"echo {ca} | base64 -d > /tmp/storage-ca.pem")
            desktop.succeed(f"{sigv4} --fail -X PUT -H 'x-amz-bucket-object-lock-enabled: true' --data "
                            "'<CreateBucketConfiguration><LocationConstraint>eu-central-1</LocationConstraint>"
                            "</CreateBucketConfiguration>' https://storage:7070/backups")
            step_up(laptop, "alice")
            s3 = ("admin -yes backup target set offsite -kind s3 -endpoint https://storage:7070 -region eu-central-1 "
                  "-bucket backups -prefix home/ -access-key ${s3Access} -secret-file /tmp/s3.secret "
                  "-ca-file /tmp/storage-ca.pem -object-lock")
            chg = proposed_id(alice_proposes(s3))
            step_up(desktop, "bob")
            bob(f"change -yes approve {chg}")
            out = status()
            assert "Target spool" in out and "Target offsite" in out and "NOTICE: a change waits until" in out, out
            assert "${s3Secret}" not in out, out
            step_up(desktop, "bob")
            out = bob("admin -yes backup target cancel offsite")
            show("cancel", out)
            assert "Target offsite" not in status()

        with subtest("break-glass applies the S3 and the WebDAV targets at once"):
            step_up(laptop, "alice")
            chg = proposed_id(alice_proposes(s3))
            out = alice(f"change -yes approve -root-key /tmp/root.key -root-passphrase-file /tmp/rootpass {chg}")
            assert "Applied" in out, out
            laptop.succeed("echo 'the password of the nodes' > /tmp/dav.secret && chmod 0644 /tmp/dav.secret")
            step_up(laptop, "alice")
            out = alice_proposes("admin -yes backup target set nas -kind webdav -endpoint https://storage:8443/backups/ "
                        "-user magrathea -secret-file /tmp/dav.secret -ca-file /tmp/storage-ca.pem")
            assert "can delete and change the backups" in out, out
            chg = proposed_id(out)
            assert "Applied" in alice(f"change -yes approve -root-key /tmp/root.key -root-passphrase-file /tmp/rootpass {chg}")
            out = status()
            assert "NOTICE: a change waits" not in out and "Target offsite" in out and "Target nas" in out, out

        with subtest("the leader sends the backups; S3 stops: the reason connect, the metric; S3 again: the retry"):
            desktop.succeed("systemctl stop versitygw")
            step_up(laptop, "alice")
            alice("admin -yes backup run")
            laptop.wait_until_succeeds(as_user("alice", "magrathea admin -yes backup show") +
                                       " | grep -q 'the last upload failed .*: connect'", timeout=180)
            metrics = server.succeed("curl -s http://127.0.0.1:9464/metrics | grep magrathea_backup_")
            show("metrics", metrics)
            assert 'magrathea_backup_uploads_total{result="failed",target="offsite"}' in metrics, metrics
            assert 'magrathea_backup_targets{state="active"} 3' in metrics, metrics
            # S-150: a second request within 10 minutes is refused.
            step_up(laptop, "alice")
            laptop.fail(as_user("alice", "magrathea admin -yes backup run"))
            desktop.succeed("systemctl start versitygw")
            desktop.wait_for_open_port(7070)
            # The leader tries again after the backoff (the target has no good backup: it is due).
            laptop.wait_until_succeeds(as_user("alice", "magrathea admin -yes backup show") +
                                       " | grep -c 'newest good backup' | grep -qx 3", timeout=300)
            out = status()
            server.succeed("ls /var/lib/magrathea-backup | grep -q '^home-.*\\.mgbackup$'")
            server.succeed("test \"$(stat -c '%a %G' /var/lib/magrathea-backup/home-*.mgbackup | head -n 1)\" = '640 magrathea-backup'")
            listing = desktop.succeed(f"{sigv4} 'https://storage:7070/backups?list-type=2&prefix=home/'")
            show("bucket", listing)
            obj = re.search(r"<Key>(home/home-[^<]+[.]mgbackup)</Key>", listing)
            assert obj is not None, listing
            desktop.succeed("ls /var/lib/webdav/backups | grep -q '^home-.*\\.mgbackup$'")
            laptop.wait_until_succeeds(as_user("alice", "magrathea admin -yes audit list") + " | grep backup.uploaded >/dev/null",
                                       timeout=120)

        with subtest("backup verify on the laptop without the age key; a changed byte fails"):
            desktop.succeed(f"{sigv4} -o /tmp/s3.mgbackup https://storage:7070/backups/{obj.group(1)}")
            # A failure of 2026-12-08 ("the age data differ from the header") did not repeat: the size and the hash
            # at each step show where a file changes (the listing, the download, the copy to the laptop).
            size = re.search(r"<Size>(\d+)</Size>", listing)  # the listing has one object (KeyCount 1)
            show("the size in the listing", size.group(1) if size else "(none)")
            on_desktop = desktop.succeed("stat -c %s /tmp/s3.mgbackup; sha256sum /tmp/s3.mgbackup")
            show("downloaded", on_desktop)
            # Through the shared directory of the driver: the copy in base64 parts over the shell lost 26 kB on
            # 2026-12-22 (1278309 bytes on the desktop, 1251813 on the laptop).
            desktop.copy_from_machine("/tmp/s3.mgbackup", "s3-copy")
            laptop.copy_from_host(str(desktop.out_dir / "s3-copy" / "s3.mgbackup"), "/tmp/s3.mgbackup")
            on_laptop = laptop.succeed("stat -c %s /tmp/s3.mgbackup; sha256sum /tmp/s3.mgbackup")
            show("on the laptop", on_laptop)
            assert on_laptop.split()[1] == on_desktop.split()[1], "the copy to the laptop changed the file"
            fpm = re.search(r"Network fingerprint ([0-9a-f]{64})", alice("admin -yes node list"))
            assert fpm is not None
            fp = fpm.group(1)
            show("verify", laptop.succeed(f"magrathea backup verify -fingerprint {fp} /tmp/s3.mgbackup"))
            laptop.succeed(f"magrathea backup verify -fingerprint {fp} -identity /tmp/backup-key.txt /tmp/s3.mgbackup")
            laptop.succeed("printf 'X' | dd of=/tmp/s3.mgbackup bs=1 seek=100 conv=notrunc 2>/dev/null")
            laptop.fail(f"magrathea backup verify -fingerprint {fp} /tmp/s3.mgbackup")

        with subtest("a DELETE with the credentials of the nodes leaves the version in the bucket"):
            desktop.succeed(f"{sigv4} -X DELETE https://storage:7070/backups/{obj.group(1)}")
            versions = desktop.succeed(f"{sigv4} 'https://storage:7070/backups?versions&prefix=home/'")
            show("versions", versions)
            assert obj.group(1) in versions and "<Version>" in versions, versions

    except Exception:
        diagnose()
        raise
  '';
}
