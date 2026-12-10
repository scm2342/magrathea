# Release 0.22 (plan 32 §12, step e): the edge with the NixOS module and the TLS mode acme (Pebble as the ACME CA).
# The owner turns on the access requests and attaches the network to the edge (with the pin of its TLS key); the
# credential node publishes the bundle. A phone joins with the discovery by domain and an access request (the guided
# onboarding of plan 40: `magrathea join` without an argument in a terminal); the owner compares the verification code
# and approves it for a new user; then the join of the phone ends with an active device.
{ magratheaModule, magrathea }:
let
  # The TLS certificate of the ACME API of Pebble (the host pebble), from a test CA.
  pebbleTLS =
    pkgs:
    pkgs.runCommand "pebble-tls" { nativeBuildInputs = [ pkgs.openssl ]; } ''
      mkdir $out
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj /CN=test-ca \
        -keyout ca.key -out $out/ca.pem
      openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=pebble -keyout $out/key.pem -out req.csr
      printf 'subjectAltName=DNS:pebble\n' > ext
      openssl x509 -req -in req.csr -CA $out/ca.pem -CAkey ca.key -CAcreateserial -days 3650 -extfile ext -out $out/cert.pem
    '';
  # corp.test is the domain of the organization: the edge serves it.
  corpHost =
    { nodes, ... }:
    {
      networking.hosts.${nodes.edge.networking.primaryIPAddress} = [ "corp.test" ];
    };
in
{
  name = "edge";

  nodes = {
    pebble =
      { pkgs, ... }:
      {
        imports = [ corpHost ];
        networking.firewall.allowedTCPPorts = [
          14000
          15000
        ];
        systemd.services.pebble = {
          wantedBy = [ "multi-user.target" ];
          environment.PEBBLE_VA_NOSLEEP = "1";
          serviceConfig.ExecStart =
            let
              tls = pebbleTLS pkgs;
              conf = pkgs.writeText "pebble.json" (
                builtins.toJSON {
                  pebble = {
                    listenAddress = "0.0.0.0:14000";
                    managementListenAddress = "0.0.0.0:15000";
                    certificate = "${tls}/cert.pem";
                    privateKey = "${tls}/key.pem";
                    httpPort = 80;
                    tlsPort = 443;
                    ocspResponderURL = "";
                    externalAccountBindingRequired = false;
                  };
                }
              );
            in
            "${pkgs.pebble}/bin/pebble -config ${conf}";
        };
      };
    edge =
      { pkgs, ... }:
      {
        imports = [ magratheaModule ];
        services.magrathea.package = magrathea;
        services.magrathea.edge = {
          enable = true;
          openFirewall = true;
          # The fingerprint of the network comes after the server init: the test writes the file.
          configFile = "/run/edge.yaml";
        };
        systemd.services.magrathea-edge.wantedBy = pkgs.lib.mkForce [ ];
        security.pki.certificateFiles = [ "${pebbleTLS pkgs}/ca.pem" ];
      };
    server = {
      imports = [
        magratheaModule
        corpHost
      ];
      services.magrathea.package = magrathea;
      services.magrathea.server.enable = true;
    };
    owner =
      { pkgs, ... }:
      {
        imports = [ corpHost ];
        networking.firewall.trustedInterfaces = [ "mg0" ];
        users.users.alice.isNormalUser = true;
        environment.systemPackages = [
          magrathea
          pkgs.oath-toolkit
          pkgs.openssl
        ];
      };
    phone =
      { pkgs, ... }:
      {
        imports = [ corpHost ];
        environment.systemPackages = [
          magrathea
          pkgs.curl
        ];
      };
  };

  testScript = ''
    import json
    import re
    import shlex

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def as_user(user, cmd):
        return "su - " + user + " -c " + shlex.quote(cmd)

    def diagnose():
        _, out = owner.execute("tail -n 40 /tmp/up.log")
        show("owner up", out)
        _, out = phone.execute("cat /tmp/join.log")
        show("phone join", out)
        _, out = edge.execute("journalctl -u magrathea-edge --no-pager | tail -n 60")
        show("edge", out)
        _, out = pebble.execute("journalctl -u pebble --no-pager | tail -n 40")
        show("pebble", out)
        _, out = server.execute("journalctl -u magrathea-server --no-pager | tail -n 60")
        show("server", out)

    start_all()
    for m in (pebble, edge, server, owner, phone):
        m.wait_for_unit("multi-user.target")
    found = re.search(r"inet (\S+)/", server.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    server_ip = found.group(1)

    try:
        with subtest("the server node and the owner"):
            out = server.succeed(f"magrathea-server-init -network home -owner alice -endpoint {server_ip} "
                                 "-cidr4 10.87.0.0/16 -no-offline-root")
            found = re.search(r"Network fingerprint: ([0-9a-f]{64})", out)
            assert found is not None, out
            fingerprint = found.group(1)
            server.wait_for_open_port(4242)
            text = server.succeed("cat /var/lib/magrathea-server/owner.mgjoin").strip()
            owner.succeed(f"echo '{text}' > /root/owner.mgjoin && chmod 0600 /root/owner.mgjoin")
            owner.succeed("SUDO_USER=alice setsid magrathea up -yes -name owner-pc /root/owner.mgjoin >> /tmp/up.log 2>&1 &")
            owner.wait_until_succeeds("test -s /home/alice/.local/state/magrathea/run/agent.pid", timeout=60)
            owner.succeed("echo 'correct horse battery staple' > /tmp/pass && chmod 0644 /tmp/pass")
            secret = "/home/alice/totp.secret"
            owner.succeed(
                "mkfifo /tmp/code && chmod 0666 /tmp/code && "
                "(" + as_user("alice", "magrathea credential -password-file /tmp/pass -totp-secret-out " + secret + " setup")
                + " 0<>/tmp/code > /tmp/setup.out 2>&1; echo $? > /tmp/setup.rc) & "
                "for i in $(seq 600); do test -s " + secret + " && break; sleep 0.1; done; "
                "oathtool --totp -b $(cat " + secret + ") > /tmp/code; "
                "for i in $(seq 600); do test -s /tmp/setup.rc && break; sleep 0.1; done"
            )
            assert owner.succeed("cat /tmp/setup.rc").strip() == "0", owner.succeed("cat /tmp/setup.out")
            owner.succeed(f"oathtool --totp -b $(cat {secret}) | " + as_user("alice", "magrathea login -password-file /tmp/pass"))

        with subtest("the edge gets its certificate from the ACME CA"):
            pebble.wait_for_open_port(14000)
            edge.succeed("cat > /run/edge.yaml <<'EOF'\n"
                         "tls:\n  mode: acme\n  acme:\n    directory: https://pebble:14000/dir\n    accept_terms: true\n"
                         "    email: admin@corp.test\n    state_dir: /var/lib/magrathea-edge/acme\n"
                         "hosts:\n  - name: corp.test\n"
                         f"networks:\n  - host: corp.test\n    network: home\n    fingerprint: {fingerprint}\n    listed: true\n"
                         "EOF\nchmod 0644 /run/edge.yaml")
            # Pebble does not backdate a certificate (Let's Encrypt does, by one hour): the clock of the edge goes a
            # few seconds ahead of Pebble, else autocert refuses the certificate as "not valid yet".
            now = int(pebble.succeed("date +%s").strip())
            edge.succeed(f"date -s @{now + 5}")
            edge.succeed("systemctl start magrathea-edge")
            edge.wait_for_open_port(443)
            phone.succeed("curl -sfk https://pebble:15000/roots/0 > /tmp/root.pem")
            phone.succeed("cat /etc/ssl/certs/ca-certificates.crt /tmp/root.pem > /tmp/bundle.pem")
            # The first handshake starts the order; the challenge (TLS-ALPN-01 or HTTP-01) takes some seconds.
            # curl without -f: any HTTP status; it fails only without a valid certificate of the ACME CA.
            phone.wait_until_succeeds("curl -s --cacert /tmp/root.pem -o /dev/null https://corp.test/j", timeout=120)
            show("the certificate", phone.succeed("curl -sv --cacert /tmp/root.pem -o /dev/null https://corp.test/j 2>&1 "
                                                  "| grep -E 'subject|issuer|SSL certificate verify'"))
            out = phone.succeed("curl -s -o /dev/null -w '%{http_code} %{redirect_url}' http://corp.test/j")
            show("HTTP", out)
            assert out.startswith("30") and "https://corp.test/j" in out, out
            _, out = edge.execute("ls -l /var/lib/magrathea-edge/acme")
            show("the ACME state", out)

        with subtest("access requests on, the attachment with the pin of the edge"):
            owner.succeed(as_user("alice", "magrathea admin -yes access on"))
            spki = owner.succeed("openssl s_client -connect corp.test:443 -servername corp.test < /dev/null 2>/dev/null | "
                                 "openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | sha256sum").split()[0]
            owner.succeed(as_user("alice", f"magrathea admin -yes edge attach -spki {spki} https://corp.test/n/home"))
            show("edges", owner.succeed(as_user("alice", "magrathea admin -yes edge list")))
            phone.wait_until_succeeds("curl -sf --cacert /tmp/root.pem https://corp.test/.well-known/magrathea "
                                      "| grep -q request", timeout=120)
            show("discovery", phone.succeed("curl -sf --cacert /tmp/root.pem https://corp.test/.well-known/magrathea"))
            # Plan 40 step c: the invitation without a token (the link of the edge) and the QR code of the landing page.
            invite = owner.succeed(as_user("alice", "magrathea admin -yes invite -qr"))
            show("invite", invite)
            assert "https://corp.test/n/home/j" in invite and "█" in invite, invite
            page = phone.succeed("curl -sf --cacert /tmp/root.pem https://corp.test/n/home/j")
            assert '<svg class="qr"' in page and "https://corp.test/n/home/j" in page and "<script" not in page, page

        with subtest("the phone asks for access through the domain; the owner approves"):
            # Plan 40 (step a): the guided onboarding of `magrathea join` without an argument in a terminal (script
            # gives the terminal): the domain, the name, the claimed name and e-mail address, the confirmation. The
            # network offers only access requests: no question of the method.
            answers = "corp.test\\nphone\\nDana Smith\\ndana@example.com\\ny\\n"
            # The answers come through a FIFO that stays open (the writer in the background: the shell does not wait for it).
            phone.succeed("mkfifo /tmp/answers")
            phone.succeed("SSL_CERT_FILE=/tmp/bundle.pem setsid sh -c " + shlex.quote(
                f"(printf '{answers}'; sleep 600) > /tmp/answers & "
                "script -qfec 'magrathea join' /tmp/join.jlog < /tmp/answers > /dev/null 2>&1; echo $? > /tmp/join.rc")
                + " < /dev/null > /dev/null 2>&1 &")
            phone.wait_until_succeeds("grep -q 'Code:' /tmp/join.jlog", timeout=60)
            jlog = phone.succeed("cat /tmp/join.jlog")
            show("join", jlog)
            assert "Verified:     no" in jlog and "Domain:       corp.test" in jlog, jlog
            found = re.search(r"Code: (\S+)", jlog)
            assert found is not None, jlog
            code = found.group(1)
            # Plan 40 §3.4 (question 276): the join stops while it waits; the request continues at the next join (S-52:
            # after the question "Continue it?"; the default answer).
            phone.succeed("pkill -INT -f 'magrathea join' || true")
            phone.wait_until_succeeds("test -s /tmp/join.rc", timeout=30)
            phone.succeed("test -s /var/lib/magrathea/access-request.json")
            requests = owner.succeed(as_user("alice", "magrathea admin -yes access list"))
            show("access requests", requests)
            assert re.search(r"^open .* phone .*code " + re.escape(code) + r".*Dana Smith", requests, re.M), requests
            owner.succeed(as_user("alice", "magrathea admin -yes access approve -new-user dana -display-name 'Dana Smith' phone"))
            phone.succeed("rm /tmp/join.rc && mkfifo /tmp/answers2")
            phone.succeed("SSL_CERT_FILE=/tmp/bundle.pem setsid sh -c " + shlex.quote(
                "(printf '\\n'; sleep 600) > /tmp/answers2 & "
                "script -qfec 'magrathea join' /tmp/join.jlog < /tmp/answers2 > /dev/null 2>&1; echo $? > /tmp/join.rc")
                + " < /dev/null > /dev/null 2>&1 &")
            phone.wait_until_succeeds("test -s /tmp/join.rc", timeout=90)
            jlog = phone.succeed("cat /tmp/join.jlog")
            show("join (resumed)", jlog)
            assert phone.succeed("cat /tmp/join.rc").strip() == "0", jlog
            assert "still waits. Continue it?" in jlog and "Network:      home" in jlog and code in jlog, jlog
            phone.fail("test -e /var/lib/magrathea/access-request.json")
            assert "The device phone joined the network." in jlog, jlog
            devices = owner.succeed(as_user("alice", "magrathea admin -yes device list"))
            show("devices", devices)
            assert re.search(r"phone\s+active", devices), devices
            assert "approved" in owner.succeed(as_user("alice", "magrathea admin -yes access list"))

        with subtest("SCIM through the edge (release 0.23): a token, a user, a group, a deactivation"):
            owner.succeed(as_user("alice", "magrathea admin -yes idp put -name corp -issuer https://idp.corp.test "
                                           "-key-claim oid -browser-client mg"))
            out = owner.succeed(as_user("alice", "magrathea admin -yes idp scim-token corp"))
            show("scim-token", out)
            found = re.search(r"(mgscim_[A-Za-z0-9_-]+)", out)
            assert found is not None and "https://corp.test/n/home/scim/v2" in out, out
            phone.succeed(f"echo 'Authorization: Bearer {found.group(1)}' > /tmp/scim.h")
            owner.succeed(as_user("alice", "magrathea admin -yes group create eng"))
            owner.succeed(as_user("alice", "magrathea admin -yes group idp eng corp Engineering"))
            base = "https://corp.test/n/home/scim/v2"
            scim = "curl -s --cacert /tmp/root.pem -H @/tmp/scim.h -H 'Content-Type: application/scim+json' "
            # The edge knows the token after the next publish of the bundle (each minute).
            phone.wait_until_succeeds(scim + f"-o /dev/null -w '%{{http_code}}' {base}/ServiceProviderConfig | grep -q 200",
                                      timeout=120)
            out = phone.succeed("curl -s --cacert /tmp/root.pem -o /dev/null -w '%{http_code}' "
                                "-H 'Authorization: Bearer mgscim_wrong' " + base + "/Users")
            assert out == "401", out
            user = json.loads(phone.succeed(scim + "-X POST -d " + shlex.quote(json.dumps({
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "externalId": "oid-erin",
                "userName": "erin.example@corp.test", "displayName": "Erin Example", "active": True,
                "emails": [{"value": "erin@corp.test", "primary": True}]})) + f" {base}/Users"))
            show("SCIM user", json.dumps(user))
            uid = user["id"]
            group = json.loads(phone.succeed(scim + "-X POST -d " + shlex.quote(json.dumps({
                "displayName": "Engineering", "members": [{"value": uid}]})) + f" {base}/Groups"))
            show("SCIM group", json.dumps(group))
            users = owner.succeed(as_user("alice", "magrathea admin -yes user list"))
            show("users", users)
            assert re.search(r"^erin-example\s+active.*IdP corp", users, re.M), users
            groups = owner.succeed(as_user("alice", "magrathea admin -yes group list"))
            show("groups", groups)
            assert re.search(r"eng.*erin-example", groups), groups
            phone.succeed(scim + "-X PATCH -d " + shlex.quote(json.dumps({
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": [{"op": "Replace", "value": {"active": "False"}}]})) + f" {base}/Users/{uid}")
            got = json.loads(phone.succeed(scim + f"{base}/Users/{uid}"))
            assert got["active"] is False, got
            show("scim-held", owner.succeed(as_user("alice", "magrathea admin -yes idp scim-held corp")))
    except Exception:
        diagnose()
        raise
  '';
}
