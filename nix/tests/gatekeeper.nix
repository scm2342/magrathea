# Release 0.60 (plan 79 §6, ADR-0105): an external gatekeeper restricts a device. The network has no document (until the
# last step). olga is the only owner (the device owner), alice has the device laptop; both are in the group managed, the
# scope of the gatekeeper wonko. mdm is the host of the other system: magrathea gatekeeper, the webhook receiver, and the
# twelve devices fleet1 to fleet12 (only their enrollment: no agent runs for them). The nine criteria of plan 79 §6:
#  1. restrict closes the tunnel from laptop to peer (the time goes to the log), the status shows the reason, the renewal
#     goes on, ok opens the tunnel again without a join;
#  2. a repeated batch, an old time, a false signature, a device outside the scope, a server node: no change;
#  3. a required document restricts laptop: ok of the gatekeeper does not end it;
#  4. the brake holds the fourth restrict, the webhook gets the alert, decide -drop ends it;
#  5. the mode required with its shortest times: the notice, the restriction, the pause, a new join;
#  6. the proof of the device ID;
#  7. the destination for the repair;
#  8. the owner exempts its own restricted device through the API, with a second person;
#  9. the key rotation.
# The hourly step takes the time of the voters. The test sets the clock of all hosts forward (jump): there is no option
# for shorter times. Each jump is at most 12 hours, so that the certificates (32 hours) renew between the jumps.
{
  magratheaModule,
  magrathea,
  gatekeeperRaw,
}:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
    services.timesyncd.enable = false;
  };
  # The device of a user with the CLI.
  userDevice =
    user:
    { pkgs, ... }:
    {
      imports = [ common ];
      services.magrathea.agent.enable = true;
      services.magrathea.agent.users = [ user ];
      users.users.${user}.isNormalUser = true;
      environment.systemPackages = [
        pkgs.oath-toolkit
        pkgs.nebula
        pkgs.socat
      ];
    };
  # A host with a web server on a port, and a stream (one line each second) on port 8081.
  webHost =
    port:
    { pkgs, ... }:
    {
      imports = [ common ];
      services.magrathea.agent.enable = true;
      systemd.services.web = {
        wantedBy = [ "multi-user.target" ];
        serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 -m http.server ${toString port} --directory ${pkgs.writeTextDir "index.html" "hello"}";
      };
      systemd.services.stream = {
        wantedBy = [ "multi-user.target" ];
        path = [ pkgs.coreutils ];
        serviceConfig.ExecStart = "${pkgs.socat}/bin/socat TCP-LISTEN:8081,fork,reuseaddr EXEC:${
          pkgs.writeShellScript "ticks" "while date +%s; do sleep 1; done"
        }";
      };
    };
  # The certificate of the receiver from a test CA (the server trusts the CA: the web PKI of the host).
  receiverTLS =
    pkgs:
    pkgs.runCommand "receiver-tls" { nativeBuildInputs = [ pkgs.openssl ]; } ''
      mkdir $out
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj /CN=test-ca \
        -keyout ca.key -out $out/ca.pem
      openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=receiver -keyout $out/key.pem -out req.csr
      printf 'subjectAltName=DNS:receiver\n' > ext
      openssl x509 -req -in req.csr -CA $out/ca.pem -CAkey ca.key -CAcreateserial -days 3650 -extfile ext -out $out/cert.pem
    '';
  # The receiver: each POST into /var/lib/receiver/<n>.json (the body) and <n>.sig (the header), answer 204.
  receiverScript = ''
    import http.server, os, ssl, itertools
    counter = itertools.count()
    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            n = next(counter)
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            with open(f"/var/lib/receiver/{n}.json", "wb") as f:
                f.write(body)
            with open(f"/var/lib/receiver/{n}.sig", "w") as f:
                f.write(self.headers.get("Magrathea-Signature", ""))
            self.send_response(204)
            self.end_headers()
    os.makedirs("/var/lib/receiver", exist_ok=True)
    s = http.server.HTTPServer(("0.0.0.0", 8443), H)
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.load_cert_chain("/etc/receiver-tls/cert.pem", "/etc/receiver-tls/key.pem")
    s.socket = c.wrap_socket(s.socket, server_side=True)
    s.serve_forever()
  '';
in
{
  name = "gatekeeper";

  nodes = {
    n1 =
      { pkgs, nodes, ... }:
      {
        imports = [ common ];
        services.magrathea.server.enable = true;
        environment.systemPackages = [ pkgs.sqlite ]; # the time of the hourly step (read only)
        security.pki.certificateFiles = [ "${receiverTLS pkgs}/ca.pem" ];
        networking.hosts.${nodes.mdm.networking.primaryIPAddress} = [ "receiver" ];
      };
    owner = userDevice "olga";
    spare = userDevice "olga"; # criteria 5 and 8: a new device of olga in the required scope
    laptop = userDevice "alice";
    peer = webHost 8080;
    repair = webHost 9000;
    mdm =
      { pkgs, ... }:
      {
        services.timesyncd.enable = false;
        environment.etc."receiver-tls".source = receiverTLS pkgs;
        environment.etc."receiver.py".text = receiverScript;
        environment.systemPackages = [
          magrathea
          gatekeeperRaw
        ];
        networking.firewall.allowedTCPPorts = [ 8443 ];
        systemd.services.receiver = {
          wantedBy = [ "multi-user.target" ];
          serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 /etc/receiver.py";
        };
      };
  };

  testScript = ''
    import hashlib
    import json
    import re
    import shlex
    import time
    from typing import Any

    start_all()
    everyone = (n1, owner, spare, laptop, peer, repair, mdm)
    for m in everyone:
        m.wait_for_unit("multi-user.target")

    def show(title: str, text: str) -> None:
        print(f"===== {title} =====\n{text}\n=====")

    def as_user(user: str, cmd: str) -> str:
        return f"su - {user} -c " + shlex.quote(cmd)

    def copy(src: Any, path: str, dst: Any, dpath: str, mode: str = "0644") -> None:
        data = src.succeed(f"base64 -w0 {path}").strip()
        dst.succeed(f"echo {data} | base64 -d > {dpath} && chmod {mode} {dpath}")

    def status(m: Any) -> str:
        # magrathea status ends with 1 here: the VM has no systemd-resolved (the overlay DNS)
        _, out = m.execute("magrathea status 2>&1")
        return out

    def diagnose() -> None:
        _, out = mdm.execute("for t in /root/*.token; do echo $t; for c in show scope verdicts; do "
                             "magrathea gatekeeper -token-file $t $c 2>&1; done; done; tail -n +1 /var/lib/receiver/*.json")
        show("mdm: the gatekeepers and the webhooks", out)
        _, out = owner.execute(as_user("olga", "magrathea admin -yes gatekeeper list 2>&1; "
                                       "magrathea admin -yes gatekeeper show wonko 2>&1; "
                                       "magrathea admin -yes device list 2>&1; magrathea change list -n 10 2>&1"))
        show("the admin view", out)
        for m in (owner, spare, laptop, peer, repair):
            _, out = m.execute("date; magrathea status 2>&1; nebula-cert print -path "
                               "/var/lib/magrathea/current/operational.crt 2>&1 | head -40; "
                               "sed -n '/^firewall/,$p;/blocklist/,/^[^ ]/p' /var/lib/magrathea/current/nebula.yml")
            show(f"{m.name}", out)
        for m in (n1, owner, spare, laptop, peer, repair):
            for unit in ("magrathea-server", "magrathea-agent", "magrathea-nebula"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager -o cat | tail -n 30")
                show(f"{m.name} {unit}", out)

    # The users: their device, their TOTP codes (each code is valid one time) and the time of the last login.
    used_codes: dict[str, set[str]] = {"olga": set(), "alice": set()}
    last_login: dict[str, int] = {}

    def setup_credentials(m: Any, user: str) -> None:
        secret = f"/home/{user}/totp.secret"
        m.succeed(f"echo 'a long password of {user}' > /tmp/pass && chmod 0644 /tmp/pass")
        m.succeed(
            "mkfifo /tmp/code && chmod 0666 /tmp/code && "
            "(" + as_user(user, "magrathea credential -password-file /tmp/pass -totp-secret-out " + secret + " setup")
            + " 0<>/tmp/code > /tmp/setup.out 2>&1; echo $? > /tmp/setup.rc) & "
            "for i in $(seq 600); do test -s " + secret + " && break; sleep 0.1; done; "
            "oathtool --totp -b $(cat " + secret + ") | tee /tmp/used > /tmp/code; "
            "for i in $(seq 600); do test -s /tmp/setup.rc && break; sleep 0.1; done"
        )
        assert m.succeed("cat /tmp/setup.rc").strip() == "0", m.succeed("cat /tmp/setup.out")
        used_codes[user].add(m.succeed("cat /tmp/used").strip())

    def login(m: Any, user: str) -> None:
        # A new session (with a new step-up) when the last one on this device is older than 7 minutes.
        now = int(m.succeed("date +%s"))
        key = f"{m.name}/{user}"
        if now - last_login.get(key, 0) < 420:
            return
        read = f"oathtool --totp -b $(cat /home/{user}/totp.secret)"
        code = m.succeed(read).strip()
        while code in used_codes[user]:
            time.sleep(2)
            code = m.succeed(read).strip()
        used_codes[user].add(code)
        m.succeed(f"echo {code} | " + as_user(user, "magrathea login -password-file /tmp/pass"))
        last_login[key] = now

    def olga(cmd: str, m: Any = owner) -> str:
        # A command of the owner. A change set that waits (the exit code 3) gets the approval of alice (an admin from
        # criterion 8 on).
        login(m, "olga")
        rc, out = m.execute(as_user("olga", "magrathea admin -yes " + cmd) + " 2>&1")
        if rc == 3:
            found = re.search(r"change set (chg_[0-9A-Z]+)", out)
            assert found is not None, out
            login(laptop, "alice")
            out += laptop.succeed(as_user("alice", f"magrathea change -yes approve {found.group(1)}") + " 2>&1")
        else:
            assert rc == 0, f"{cmd}: {rc}: {out}"
        return out

    def gk(cmd: str, token: str = "wonko") -> str:
        return mdm.succeed(f"magrathea gatekeeper -token-file /root/{token}.token {cmd} 2>&1")

    def verdict(device: str, args: str, token: str = "wonko") -> str:
        out = gk(f"verdict -device {device} {args}", token)
        found = re.search(re.escape(device) + r"\s+(\S+)", out)
        assert found is not None, out
        return found.group(1)

    def scope(token: str = "wonko") -> dict[str, tuple[str, bool]]:
        # name: (device ID, restricted)
        out = {}
        for line in gk("scope", token).splitlines():
            f = line.split()
            if f and f[0].startswith("dev_"):
                out[f[1]] = (f[0], f[-1] == "yes")
        return out

    def raw(args: str) -> list[str]:
        out = mdm.succeed(f"gatekeeper-raw -token-file /root/wonko.token {args} 2>&1")
        show(f"gatekeeper-raw {args}", out)
        return out.strip().splitlines()

    def wait_groups(m: Any, restricted: bool) -> None:
        crt = "nebula-cert print -path /var/lib/magrathea/current/operational.crt"
        want = "grep -q mg:restricted" if restricted else "grep -q managed"
        m.wait_until_succeeds(f"{crt} | {want}", timeout=180)
        out = m.succeed(crt)
        assert ("managed" in out) != ("mg:restricted" in out), out

    def reaches(m: Any, url: str) -> None:
        m.wait_until_succeeds(f"curl -sf --max-time 3 {url} | grep -q hello", timeout=120)

    def blocked(m: Any, url: str) -> None:
        m.wait_until_fails(f"curl -sf --max-time 3 {url}", timeout=120)

    def fingerprint(m: Any) -> str:
        out = m.succeed("nebula-cert print -json -path /var/lib/magrathea/current/operational.crt")
        found = re.search(r'"fingerprint":\s*"([0-9a-f]{64})"', out)
        assert found is not None, out
        return found.group(1)

    def jump(hours: float) -> None:
        # The clock of all hosts forward; the voters then make a new freshness statement (each minute they compare the
        # hour), and the leader submits the hourly step with it.
        target = int(n1.succeed("date +%s")) + int(hours * 3600)
        begin = time.time()
        for m in everyone:
            m.succeed(f"date -s @{target + int(time.time() - begin)}")
        step = target // 3600 * 3600 * 1000
        db = n1.succeed("find /var/lib/magrathea-server -name state.db | head -n 1").strip()
        n1.wait_until_succeeds(f"test $(sqlite3 'file:{db}?mode=ro' "
                               f"'SELECT consent_step_ms FROM networks') -ge {step}", timeout=240)
        show(f"the clock went {hours} hours forward", n1.succeed("date"))

    def webhook(kind: str) -> dict[str, Any]:
        mdm.wait_until_succeeds(f"grep -l '\"kind\":\"{kind}\"' /var/lib/receiver/*.json", timeout=90)
        out = mdm.succeed(f"cat $(grep -l '\"kind\":\"{kind}\"' /var/lib/receiver/*.json | tail -n 1)")
        show(f"the webhook {kind}", out)
        return json.loads(out)

    found = re.search(r"inet (\S+)/", n1.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    n1_ip = found.group(1)
    SHOWN = "Message of wonko, not verified: The agent of Wonko is missing."

    try:
        with subtest("setup: the network, olga (the only owner), alice, the devices, the policy, the webhook"):
            n1.succeed("magrathea-server-init -network home -owner olga -node-name n1 "
                       f"-endpoint {n1_ip} -cidr4 10.87.0.0/16 -no-offline-root")
            n1.wait_for_unit("magrathea-server.service")
            n1.wait_for_open_port(4242)
            copy(n1, "/var/lib/magrathea-server/owner.mgjoin", owner, "/tmp/owner.mgjoin")
            owner.succeed("magrathea-join -yes -name owner /tmp/owner.mgjoin")
            owner.wait_for_file("/run/magrathea-agent/agent.sock")
            setup_credentials(owner, "olga")
            olga("user create -login alice -name Alice")
            olga("group create managed")
            olga("group create fleet")
            olga("group members managed olga alice")
            olga("profile put -name servers")
            olga("profile put -name fleet -groups fleet,managed")
            for m, who in ((laptop, "-user alice"), (peer, "-profile servers"), (repair, "-profile servers")):
                olga(f"token create {who} -out /tmp/{m.name}.mgjoin")
                copy(owner, f"/tmp/{m.name}.mgjoin", m, "/tmp/me.mgjoin")
                m.succeed(f"magrathea-join -yes -name {m.name} /tmp/me.mgjoin")
                m.wait_for_file("/var/lib/magrathea/current/operational.crt")
            olga("token create -profile fleet -uses 12 -out /tmp/fleet.mgjoin")
            copy(owner, "/tmp/fleet.mgjoin", mdm, "/root/fleet.mgjoin")
            for i in range(1, 13):
                mdm.succeed(f"magrathea join -dir /var/lib/fleet/{i} -yes -name fleet{i} /root/fleet.mgjoin 2>&1")
            owner.succeed("printf 'allow from group:managed to device:peer tcp/8080\\n"
                          "allow from group:managed to device:peer tcp/8081\\n' > /tmp/policy.mgpolicy")
            olga("policy set /tmp/policy.mgpolicy")
            owner.succeed("echo 'the secret of the receiver 1234' > /tmp/webhook.secret && chmod 0644 /tmp/webhook.secret")
            olga("webhook put -url https://receiver:8443/hook -secret-file /tmp/webhook.secret")
            setup_credentials(laptop, "alice")
            devices = json.loads(olga("device list -json"))["result"]["devices"]
            ids = {d["name"]: d["id"] for d in devices}
            ip = {d["name"]: d["ip4"] for d in devices if d.get("ip4")}
            show("the devices", json.dumps(ids, indent=1))
            found = re.search(r"nod_[0-9A-Z]{26}", olga("node list -json"))
            assert found is not None
            node_id = found.group(0)
            peer_url, repair_url = f"http://{ip['peer']}:8080/", f"http://{ip['repair']}:9000/"
            reaches(laptop, peer_url)

        with subtest("the gatekeeper wonko: the scope managed, a destination for the repair, the token"):
            out = olga("gatekeeper create -name wonko -group managed -help-text 'Ask IT, room 42' "
                       "-destination repair:tcp/9000 -out /tmp/wonko.token")
            show("gatekeeper create", out)
            copy(owner, "/tmp/wonko.token", mdm, "/root/wonko.token", mode="0600")
            show("gatekeeper show", gk("show"))
            members = scope()
            show("gatekeeper scope", gk("scope"))
            assert set(members) == {"owner", "laptop"} | {f"fleet{i}" for i in range(1, 13)}, members
            assert not any(r for _, r in members.values()), members
            # The policy gives laptop no access to repair.
            laptop.fail(f"curl -sf --max-time 3 {repair_url}")

        with subtest("criterion 1: restrict closes the tunnel, the status has the reason, the renewal goes on"):
            old = fingerprint(laptop)
            laptop.succeed(f"systemd-run --unit ticks socat -u TCP:{ip['peer']}:8081 OPEN:/tmp/ticks,creat,append")
            laptop.wait_until_succeeds("test -s /tmp/ticks", timeout=30)
            begin = time.time()
            assert verdict(ids["laptop"], "-restrict -reason no-agent -text 'The agent of Wonko is missing.'") == "applied"
            answered = time.time() - begin
            refused_after = stream_after = 0.0
            size, grown = "", begin
            while time.time() - begin < 120 and (not refused_after or not stream_after):
                if not refused_after and laptop.execute(f"curl -sf --max-time 2 {peer_url}")[0] != 0:
                    refused_after = time.time() - begin
                now_size = laptop.succeed("stat -c %s /tmp/ticks").strip()
                if now_size != size:
                    size, grown = now_size, time.time()
                elif time.time() - grown > 6:
                    stream_after = grown - begin
                time.sleep(0.3)
            print(f"MEASURED: from the start of the verdict command: the answer {answered:.1f} s, the first refused "
                  f"connection {refused_after:.1f} s, the last data of the open connection {stream_after:.1f} s")
            assert 0 < refused_after < 60, "a new connection still works after 60 seconds"
            assert 0 < stream_after < 60, "the open connection still works after 60 seconds"
            wait_groups(laptop, restricted=True)
            blocked(laptop, peer_url)
            peer.wait_until_succeeds(f"grep -q {old} /var/lib/magrathea/current/nebula.yml", timeout=60)
            laptop.wait_until_succeeds("(magrathea status || true) | grep -q 'restricted by wonko since'", timeout=60)
            st = status(laptop)
            show("laptop: magrathea status", st)
            assert re.search(r"restricted by wonko since \d{4}-\d\d-\d\d \d\d:\d\d \(reason: no-agent\)", st), st
            assert SHOWN in st and "Help: Ask IT, room 42" in st, st
            # The API of the server node over the overlay, and one more renewal (the certificate is due after the jump
            # of criterion 5; here the certificate with only mg:restricted is the renewal).
            laptop.wait_until_succeeds("curl -sk --max-time 5 -o /dev/null https://10.87.0.1:4242/healthz", timeout=60)
            assert webhook("gatekeeper.restricted")["count"] >= 1

        with subtest("criterion 7: the restricted laptop reaches the port for the repair, and not peer"):
            reaches(laptop, repair_url)
            laptop.fail(f"curl -sf --max-time 3 http://{ip['repair']}:8081/")
            laptop.fail(f"curl -sf --max-time 3 {peer_url}")

        with subtest("criterion 1: ok opens the tunnel again without a join"):
            begin = time.time()
            assert verdict(ids["laptop"], "-ok") == "applied"
            reaches(laptop, peer_url)
            print(f"MEASURED: from the verdict ok to the first connection: {time.time() - begin:.1f} s")
            wait_groups(laptop, restricted=False)
            assert scope()["laptop"] == (ids["laptop"], False)
            assert "restricted by" not in status(laptop)
            blocked(laptop, repair_url)

        with subtest("criterion 2: a repeated batch, an old time, a false signature, other devices: no change"):
            before = gk("verdicts")
            # The same batch two times: the first one applies (ok: no change of the device), the second one is refused.
            lines = raw(f"-device {ids['laptop']} -state ok -sends 2")
            assert lines[0] == f"{ids['laptop']}=unchanged" and lines[1].startswith("refused failed_precondition"), lines
            assert "is not after the time of the last batch" in lines[1] and "state time 1" in lines[1], lines
            after = gk("verdicts")
            for args, want in (("-age 5m", "is not after the time of the last batch"),
                               ("-age 1h", "is not after the time of the last batch"),
                               ("-age -1h", "is not within 10 minutes of the time of the state"),
                               ("-false-signature", "signature")):
                lines = raw(f"-device {ids['laptop']} -state restrict {args}")
                assert len(lines) == 1 and lines[0].startswith("refused ") and want in lines[0], lines
            assert gk("verdicts") == after, "a refused batch changed the verdicts"
            show("the verdicts before and after", before + after)
            assert verdict(ids["peer"], "-restrict -reason no-agent") == "outside-scope"
            assert verdict(node_id, "-restrict -reason no-agent") == "unknown-device"
            # The last free device of the only owner: recorded, no restriction.
            assert verdict(ids["owner"], "-restrict -reason no-agent") == "last-owner"
            assert verdict(ids["owner"], "-ok") in ("applied", "unchanged")
            assert not any(r for _, r in scope().values())
            reaches(laptop, peer_url)
            wait_groups(owner, restricted=False)

        with subtest("criterion 9: rotate: the old token is refused, the restriction stays, the new token sends ok"):
            assert verdict(ids["laptop"], "-restrict -reason no-agent") == "applied"
            wait_groups(laptop, restricted=True)
            olga("gatekeeper rotate -out /tmp/wonko2.token wonko")
            out = mdm.fail(f"magrathea gatekeeper -token-file /root/wonko.token verdict -device {ids['laptop']} -ok 2>&1")
            show("the old token", out)
            copy(owner, "/tmp/wonko2.token", mdm, "/root/wonko.token", mode="0600")
            assert scope()["laptop"] == (ids["laptop"], True)
            wait_groups(laptop, restricted=True)
            assert verdict(ids["laptop"], "-ok") == "applied"
            wait_groups(laptop, restricted=False)
            reaches(laptop, peer_url)

        with subtest("criterion 6: the proof of the device ID"):
            data = hashlib.sha256(b"the session of the other system").hexdigest()
            other = hashlib.sha256(b"another session").hexdigest()
            nonce = hashlib.sha256(b"a nonce").hexdigest()
            # The voters sign the key of the device in their round of each minute.
            prove = f"magrathea device prove -yes -audience mdm -data {data} -nonce {nonce}"
            laptop.wait_until_succeeds(prove, timeout=180)
            proof = laptop.succeed(prove).strip()
            assert proof.startswith("MGD1:"), proof

            def verify(audience: str, d: str) -> dict[str, Any]:
                _, out = mdm.execute("magrathea gatekeeper -token-file /root/wonko.token verify-proof -json -audience "
                                     f"{audience} -data {d} -nonce-file /root/nonces '{proof}'")
                show(f"verify-proof -audience {audience} -data {d[:8]}", out)
                return json.loads(out)
            assert verify("zaphod", data)["result"].get("reason") == "wrong-audience"
            assert verify("mdm", other)["result"].get("reason") == "wrong-data"
            good = verify("mdm", data)
            assert good["exit_code"] == 0 and good["result"]["device_id"] == ids["laptop"], good
            again = verify("mdm", data)
            assert again["exit_code"] == 1 and again["result"].get("reason") == "replay", again

        with subtest("criterion 4: the brake holds the fourth restrict, the webhook has the alert, -drop ends it"):
            olga("gatekeeper create -name zaphod -group fleet -brake-count 3 -brake-percent 0 -out /tmp/zaphod.token")
            copy(owner, "/tmp/zaphod.token", mdm, "/root/zaphod.token", mode="0600")
            assert len(scope("zaphod")) == 12
            batch = json.dumps([{"device": ids[f"fleet{i}"], "state": "restrict", "reason": "no-agent"}
                                for i in range(1, 5)])
            mdm.succeed(f"echo {shlex.quote(batch)} > /root/batch.json")
            out = gk("sync -file /root/batch.json", "zaphod")
            show("sync", out)
            assert len(re.findall(r"\sapplied$", out, re.M)) == 3 and len(re.findall(r"\sheld$", out, re.M)) == 1, out
            alert = webhook("alert.gatekeeper_brake")
            assert any(o["type"] == "gatekeeper" and o["name"] == "zaphod" for o in alert["objects"]), alert
            held = olga("gatekeeper held")
            show("gatekeeper held", held)
            assert "fleet4" in held and "braked" in held, held
            olga("gatekeeper decide -drop zaphod")
            assert "No held causes" in olga("gatekeeper held")
            assert "braked" not in olga("gatekeeper show zaphod").split("Scope:")[0]
            fleet = scope("zaphod")
            assert [fleet[f"fleet{i}"][1] for i in range(1, 5)] == [True, True, True, False], fleet
            olga("gatekeeper revoke zaphod")
            assert not any(r for _, r in scope().values()), "the revocation ends the restrictions"
            mdm.succeed("rm /root/zaphod.token")

        with subtest("criterion 5: the mode required: the notice, then the restriction after the deadline"):
            olga("gatekeeper set -mode required -fresh 1h -grace 1d wonko")
            assert not any(r for _, r in scope().values()), "the switch to the mode required restricts no device at once"
            jump(2)
            laptop.wait_until_succeeds("(magrathea status || true) | grep -q 'wonko has no current report of this device: "
                                       "after'", timeout=120)
            show("laptop: the notice", status(laptop))
            reaches(laptop, peer_url)
            renewed = fingerprint(laptop)
            jump(12)
            # The other system sends a fresh ok for each device but laptop.
            batch = json.dumps([{"device": d, "state": "ok"} for name, (d, _) in scope().items() if name != "laptop"])
            mdm.succeed(f"echo {shlex.quote(batch)} > /root/batch.json")
            gk("sync -file /root/batch.json")
            laptop.wait_until_succeeds("test \"$(nebula-cert print -json -path /var/lib/magrathea/current/operational.crt "
                                       f"| grep -c {renewed})\" = 0", timeout=180)
            jump(12)
            wait_groups(laptop, restricted=True)
            blocked(laptop, peer_url)
            reaches(laptop, repair_url)
            laptop.wait_until_succeeds("(magrathea status || true) | grep -q 'restricted by wonko since'", timeout=60)
            st = status(laptop)
            show("laptop: after the deadline", st)
            assert "wonko has no current report of this device" in st, st
            assert [n for n, (_, r) in scope().items() if r] == ["laptop"], scope()

        with subtest("criterion 5: the pause stops a new restriction; ok ends the restriction also in the pause"):
            olga("gatekeeper pause wonko")
            assert verdict(ids["fleet1"], "-restrict -reason no-agent") == "recorded"
            assert [n for n, (_, r) in scope().items() if r] == ["laptop"], scope()
            assert verdict(ids["fleet1"], "-ok") in ("applied", "unchanged")
            assert verdict(ids["laptop"], "-ok") == "applied"
            wait_groups(laptop, restricted=False)
            reaches(laptop, peer_url)
            olga("gatekeeper resume wonko")
            assert not any(r for _, r in scope().values()), scope()

        with subtest("criterion 8: a new device of the owner is restricted; from it, the owner gets an exemption"):
            olga("user roles alice admin")
            olga("token create -user olga -out /tmp/spare.mgjoin")
            copy(owner, "/tmp/spare.mgjoin", spare, "/tmp/me.mgjoin")
            spare.succeed("magrathea-join -yes -name spare /tmp/me.mgjoin")
            wait_groups(spare, restricted=True)
            blocked(spare, peer_url)
            spare.wait_until_succeeds("(magrathea status || true) | grep -q 'wonko has no report of this device yet'",
                                      timeout=60)
            show("spare: a new device in the required scope", status(spare))
            copy(owner, "/home/olga/totp.secret", spare, "/home/olga/totp.secret")
            copy(owner, "/tmp/pass", spare, "/tmp/pass")
            # The own device needs a second person: olga proposes it from the restricted device, alice approves it.
            out = olga("device exempt -for 24h -reason 'the other system is down' spare", spare)
            show("the exemption of the own device", out)
            assert "Proposed: change set" in out, out
            wait_groups(spare, restricted=False)
            reaches(spare, peer_url)
            spare.wait_until_succeeds("(magrathea status || true) | grep -q 'an admin exempted this device'", timeout=60)

        with subtest("criterion 5: the new device is restricted until its first ok"):
            olga("device unexempt spare", spare)
            wait_groups(spare, restricted=True)
            assert verdict(scope()["spare"][0], "-ok") in ("applied", "unchanged")
            wait_groups(spare, restricted=False)
            reaches(spare, peer_url)

        with subtest("criterion 3: a required document restricts laptop; ok of the gatekeeper does not end it"):
            olga("feature enable device/consent")
            owner.succeed("echo 'Use the network for work.' > /tmp/terms.txt && chmod 0644 /tmp/terms.txt")
            # The first statement of the document comes with its version: put, then enforce at once.
            out = olga("document put -title 'Terms of use' -text-file /tmp/terms.txt -required -grace 24h")
            found = re.search(r"doc_[0-9A-Z]{26}", out + olga("consent list"))
            assert found is not None, out
            doc = found.group(0)
            olga(f"document enforce {doc}")
            wait_groups(laptop, restricted=True)
            assert verdict(ids["laptop"], "-restrict -reason no-agent") == "applied"
            laptop.wait_until_succeeds("(magrathea status || true) | grep -q 'restricted by wonko since'", timeout=60)
            # With the cause of a document, the device reaches no destination for the repair.
            blocked(laptop, repair_url)
            assert verdict(ids["laptop"], "-ok") == "applied"
            laptop.wait_until_fails("(magrathea status || true) | grep -q 'restricted by wonko'", timeout=60)
            time.sleep(10)
            wait_groups(laptop, restricted=True)
            laptop.fail(f"curl -sf --max-time 3 {peer_url}")
            show("laptop: the restriction of the document stays", status(laptop))
            assert "this device is restricted" in status(laptop)
            login(laptop, "alice")
            text = laptop.succeed(as_user("alice", f"magrathea consent show -no-pager {doc}"))
            found = re.search(r"hash ([0-9a-f]{64})", text)
            assert found is not None, text
            laptop.succeed(as_user("alice", f"magrathea consent accept -hash {found.group(1)} {doc}"))
            wait_groups(laptop, restricted=False)
            reaches(laptop, peer_url)

        show("the audit log of the gatekeepers", owner.execute(as_user("olga", "magrathea admin -yes audit list 2>&1 | "
                                                                       "grep -i gatekeeper"))[1])
    except Exception:
        diagnose()
        raise
  '';
}
