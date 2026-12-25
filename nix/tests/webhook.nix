# Release 0.33 (plan 41 §2.3, ADR-0068, ADR-0070 P-05, P-06, P-10): the webhook of the network. The owner sets it (the
# secret sealed to the credential key); a device joins in the mode holding: the server node (the credential node)
# posts the event device.pending to an HTTPS receiver on another host (a test CA in the trust store of the server),
# with the HMAC of the secret; the receiver checks it. `admin webhook show` shows the delivery and never the secret.
{ magratheaModule, magrathea }:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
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
  name = "webhook";

  nodes = {
    server =
      { pkgs, nodes, ... }:
      {
        imports = [ common ];
        services.magrathea.server.enable = true;
        security.pki.certificateFiles = [ "${receiverTLS pkgs}/ca.pem" ];
        networking.hosts.${nodes.receiver.networking.primaryIPAddress} = [ "receiver" ];
      };
    laptop =
      { pkgs, ... }:
      {
        imports = [ common ];
        environment.systemPackages = [ pkgs.oath-toolkit ];
        services.magrathea.agent.enable = true;
        services.magrathea.agent.users = [ "alice" ];
        users.users.alice.isNormalUser = true;
      };
    db = {
      imports = [ common ];
      services.magrathea.agent.enable = true;
    };
    receiver =
      { pkgs, ... }:
      {
        environment.etc."receiver-tls".source = receiverTLS pkgs;
        environment.etc."receiver.py".text = receiverScript;
        environment.systemPackages = [ pkgs.python3 ];
        networking.firewall.allowedTCPPorts = [ 8443 ];
        systemd.services.receiver = {
          wantedBy = [ "multi-user.target" ];
          serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 /etc/receiver.py";
        };
      };
  };

  testScript = ''
    import json
    import re
    import shlex

    start_all()
    for m in (server, laptop, db, receiver):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    def diagnose():
        _, out = server.execute("journalctl -u magrathea-server --no-pager | grep -i webhook | tail -n 40")
        show("server webhook log", out)
        _, out = receiver.execute("journalctl -u receiver --no-pager | tail -n 20; ls -la /var/lib/receiver")
        show("receiver", out)

    found = re.search(r"inet (\S+)/", server.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    server_ip = found.group(1)
    try:
        with subtest("the network, the laptop of the owner, the login"):
            server.succeed("magrathea-server-init -network home -owner alice -node-name n1 "
                           f"-endpoint {server_ip} -cidr4 10.87.0.0/16 -no-offline-root")
            server.wait_for_open_port(4242)
            data = server.succeed("base64 -w0 /var/lib/magrathea-server/owner.mgjoin").strip()
            laptop.succeed(f"echo {data} | base64 -d > /tmp/owner.mgjoin")
            laptop.succeed("magrathea-join -yes -name laptop /tmp/owner.mgjoin")
            laptop.wait_until_succeeds("curl -skf -o /dev/null https://10.87.0.1:4242/healthz", timeout=120)
            secret = "/home/alice/totp.secret"
            laptop.succeed("echo 'correct horse battery staple' > /tmp/pass && chmod 0644 /tmp/pass")
            laptop.succeed(
                "mkfifo /tmp/code && chmod 0666 /tmp/code && "
                "(" + as_alice("magrathea credential -password-file /tmp/pass -totp-secret-out " + secret + " setup")
                + " 0<>/tmp/code > /tmp/setup.out 2>&1; echo $? > /tmp/setup.rc) & "
                "for i in $(seq 600); do test -s " + secret + " && break; sleep 0.1; done; "
                "oathtool --totp -b $(cat " + secret + ") > /tmp/code; "
                "for i in $(seq 600); do test -s /tmp/setup.rc && break; sleep 0.1; done"
            )
            assert laptop.succeed("cat /tmp/setup.rc").strip() == "0", laptop.succeed("cat /tmp/setup.out")
            used = laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip()
            code = used
            while code == used:
                laptop.sleep(5)
                code = laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip()
            laptop.succeed(f"echo {code} | " + as_alice("magrathea login -password-file /tmp/pass"))
            receiver.wait_for_open_port(8443)

        with subtest("the owner sets the webhook; show has no secret"):
            laptop.succeed("echo 'the secret of the receiver 1234' > /tmp/webhook.secret && chmod 0644 /tmp/webhook.secret")
            out = laptop.succeed(as_alice("magrathea admin -yes webhook put -url https://receiver:8443/hook "
                                          "-secret-file /tmp/webhook.secret -events device.pending"))
            show("webhook put", out)
            out = laptop.succeed(as_alice("magrathea admin -yes webhook show"))
            show("webhook show", out)
            # S-72: show has the origin only (the full URL is sealed with the secret).
            assert "https://receiver:8443" in out and "/hook" not in out and "device.pending" in out, out
            assert "secret of the" not in out, out

        with subtest("a device in the mode holding: the event reaches the receiver with a valid HMAC"):
            laptop.succeed(as_alice("magrathea admin -yes token create -user alice -mode holding -out /tmp/db.mgjoin"))
            data = laptop.succeed("base64 -w0 /tmp/db.mgjoin").strip()
            db.succeed(f"echo {data} | base64 -d > /tmp/db.mgjoin")
            out = db.succeed("magrathea-join -yes -name db /tmp/db.mgjoin")
            assert "State: quarantined" in out, out
            receiver.wait_for_file("/var/lib/receiver/0.json", timeout=90)
            body = receiver.succeed("cat /var/lib/receiver/0.json")
            show("the post", body)
            b = json.loads(body)
            assert b["kind"] == "device.pending" and b["count"] == 1 and b["network"] == "home", b
            assert b["text"] == "Magrathea home: 1 device waits for an approval", b
            assert any(o["type"] == "device" and o["name"] == "db" and not o["verified"] for o in b["objects"]), b
            receiver.succeed(
                "python3 -c 'import hashlib, hmac, sys; "
                "body = open(\"/var/lib/receiver/0.json\", \"rb\").read(); "
                "sig = open(\"/var/lib/receiver/0.sig\").read(); "
                "want = \"sha256=\" + hmac.new(b\"the secret of the receiver 1234\", body, hashlib.sha256).hexdigest(); "
                "sys.exit(0 if hmac.compare_digest(want, sig) else 1)'"
            )
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes webhook show") + " | grep -q 'Waiting:   0'", timeout=60)
            show("webhook show", laptop.succeed(as_alice("magrathea admin -yes webhook show")))

        with subtest("remove: no more posts"):
            laptop.succeed(as_alice("magrathea admin -yes webhook remove"))
            assert "No webhook" in laptop.succeed(as_alice("magrathea admin -yes webhook show"))
    except Exception:
        diagnose()
        raise
  '';
}
