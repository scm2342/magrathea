# Release 0.35 (plan 47 steps a, b; ADR-0077): the documents. The owner publishes required terms of use and enforces
# them: both devices of the owner are restricted (only mg:restricted: the API of the server node, not the service of
# the laptop). The owner accepts on the laptop: the other device gets its groups back too. The view of the admins and
# the export have the signed record. Plan 60: an announcement with a CA certificate; the agent checks it, the user saves
# it, and curl with the file accepts a server of the zone and refuses a server outside it.
{ magratheaModule, magrathea }:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
in
{
  name = "consent";

  nodes = {
    n1 = {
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
          pkgs.python3
          pkgs.nebula
          pkgs.openssl
        ];
      };
    desk =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.agent.enable = true;
        environment.systemPackages = [ pkgs.nebula ];
      };
  };

  testScript = ''
    import re
    import shlex

    start_all()
    for m in (n1, laptop, desk):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def diagnose():
        for m in (laptop, desk):
            _, out = m.execute("magrathea status 2>&1; ls -la /var/lib/magrathea/current/")
            show(f"{m.name} status", out)
        _, out = laptop.execute(as_alice("magrathea admin -yes consent list 2>&1; magrathea consent list 2>&1"))
        show("consent", out)
        for m in (n1, laptop, desk):
            for unit in ("magrathea-agent", "magrathea-server"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 40")
                show(f"{m.name} {unit}", out)

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    def copy(src, path, dst, dpath):
        data = src.succeed(f"base64 -w0 {path}").strip()
        dst.succeed(f"echo -n {data} | base64 -d > {dpath} && chmod 0644 {dpath}")

    def status(m):
        # magrathea status ends with 1 here: the VM has no systemd-resolved (the overlay DNS)
        _, out = m.execute("magrathea status 2>&1")
        return out

    def groups(m):
        return m.succeed("nebula-cert print -path /var/lib/magrathea/current/operational.crt")

    found = re.search(r"inet (\S+)/", n1.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    n1_ip = found.group(1)
    secret = "/home/alice/totp.secret"

    try:
        with subtest("setup: n1, the owner on the laptop with a login, a service on the laptop, a second device"):
            n1.succeed("magrathea-server-init -network home -owner alice -node-name n1 "
                       f"-endpoint {n1_ip} -cidr4 10.87.0.0/16 -no-offline-root")
            n1.wait_for_unit("magrathea-server.service")
            n1.wait_for_open_port(4242)
            copy(n1, "/var/lib/magrathea-server/owner.mgjoin", laptop, "/tmp/owner.mgjoin")
            laptop.succeed("magrathea-join -yes -name laptop /tmp/owner.mgjoin")
            laptop.wait_for_file("/run/magrathea-agent/agent.sock")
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
            first = laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip()
            laptop.wait_until_succeeds(f"test \"$(oathtool --totp -b $(cat {secret}))\" != {first}", timeout=40)
            laptop.succeed(f"oathtool --totp -b $(cat {secret}) | " + as_alice("magrathea login -password-file /tmp/pass"))
            laptop.succeed("mkdir -p /tmp/www && echo hello from the laptop > /tmp/www/index.html")
            laptop.succeed("systemd-run --unit web python3 -m http.server 8080 --directory /tmp/www")
            laptop.wait_for_open_port(8080)
            laptop.succeed(as_alice("echo 'allow from any to device:laptop tcp/8080' > policy.mgpolicy"))
            laptop.succeed(as_alice("magrathea admin -yes policy set policy.mgpolicy"))
            laptop.succeed(as_alice("magrathea admin -yes token create -user alice -out /tmp/desk.mgjoin"))
            copy(laptop, "/tmp/desk.mgjoin", desk, "/tmp/desk.mgjoin")
            desk.succeed("magrathea-join -yes -name desk /tmp/desk.mgjoin")
            desk.wait_for_file("/var/lib/magrathea/current/operational.crt")
            listing = laptop.succeed(as_alice("magrathea admin -yes device list"))
            show("device list", listing)
            laptop_ip = next(l for l in listing.splitlines() if l.startswith("laptop ")).split()[2]
            desk.wait_until_succeeds(f"curl -sf --max-time 5 http://{laptop_ip}:8080/ | grep -q 'hello from the laptop'",
                                     timeout=120)

        with subtest("a required document needs the device feature; publish; the notice"):
            laptop.succeed("printf 'Use the network for work.\\nNo scans.\\n' > /tmp/terms.txt && chmod 0644 /tmp/terms.txt")
            out = laptop.fail(as_alice("magrathea admin -yes document put -title 'Terms of use' -text-file /tmp/terms.txt "
                                       "-required -grace 24h 2>&1"))
            show("required without the feature", out)
            assert "device/consent" in out, out
            laptop.succeed(as_alice("magrathea admin -yes features enable device/consent"))
            out = laptop.succeed(as_alice("magrathea admin -yes document put -title 'Terms of use' -text-file /tmp/terms.txt "
                                          "-required -grace 24h"))
            show("put", out)
            m = re.search(r"document (doc_\S+)", out)
            assert m is not None, out
            doc = m.group(1)
            desk.wait_until_succeeds("(magrathea status || true) | grep -q 'Documents:   1 document to accept before'",
                                     timeout=120)
            show("desk status", status(desk))
            out = laptop.succeed(as_alice("magrathea consent list"))
            show("consent list", out)
            assert doc in out and "accept before" in out, out

        with subtest("enforce now: both devices of the owner are restricted: the API, not the service"):
            laptop.succeed(as_alice(f"magrathea admin -yes document enforce {doc}"))
            desk.wait_until_succeeds("nebula-cert print -path /var/lib/magrathea/current/operational.crt | "
                                     "grep -q mg:restricted", timeout=180)
            g = groups(desk)
            show("desk certificate", g)
            assert "mg:member" not in g, g
            desk.wait_until_succeeds("curl -sk --max-time 5 -o /dev/null https://10.87.0.1:4242/healthz", timeout=90)
            desk.wait_until_fails(f"curl -sf --max-time 5 http://{laptop_ip}:8080/", timeout=120)
            st = status(desk)
            show("desk status", st)
            assert "this device is restricted" in st, st
            out = laptop.succeed(as_alice("magrathea admin -yes consent list"))
            show("admin consent list", out)
            assert "1 waiting, 1 restricted" in out, out

        with subtest("the owner accepts on the laptop: the desk gets its groups and the service back"):
            text = laptop.succeed(as_alice(f"magrathea consent show -no-pager {doc}"))
            show("consent show", text)
            assert "No scans." in text, text
            m = re.search(r"hash ([0-9a-f]{64})", text)
            assert m is not None, text
            h = m.group(1)
            laptop.succeed(as_alice(f"magrathea consent accept -hash {h} {doc}"))
            desk.wait_until_succeeds("nebula-cert print -path /var/lib/magrathea/current/operational.crt | grep -q mg:member",
                                     timeout=180)
            desk.wait_until_succeeds(f"curl -sf --max-time 5 http://{laptop_ip}:8080/ | grep -q 'hello from the laptop'",
                                     timeout=180)
            assert "accepted" in laptop.succeed(as_alice("magrathea consent list"))

        with subtest("the view of the admins and the export"):
            out = laptop.succeed(as_alice(f"magrathea admin -yes consent show {doc}"))
            show("admin consent show", out)
            assert "accept" in out and "alice" in out, out
            csv = laptop.succeed(as_alice(f"magrathea admin -yes consent export -format csv {doc}"))
            show("export", csv)
            assert csv.count("\n") == 2 and ",accept," in csv, csv

        with subtest("an announcement with a CA certificate: the check of the agent, save, curl accepts only the zone"):
            # Plan 60: a root with the limits of the network (the zone home.internal, the overlay 10.87.0.0/16).
            def make_ca(name, dns):
                laptop.succeed(
                    f"cd /tmp && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout {name}.key "
                    f"-out {name}.pem -days 30 -subj '/CN={name}' "
                    "-addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' "
                    "-addext 'extendedKeyUsage=serverAuth' "
                    f"-addext 'nameConstraints=critical,permitted;DNS:{dns},permitted;IP:10.87.0.0/255.255.0.0' "
                    f"&& chmod 0644 {name}.pem")
            make_ca("root", "home.internal")
            make_ca("other", "example.com")
            for host, port in (("web.home.internal", 8443), ("evil.example.com", 8444)):
                laptop.succeed(
                    f"cd /tmp && printf 'subjectAltName=DNS:{host}\\nextendedKeyUsage=serverAuth\\n' > {host}.ext && "
                    f"openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout {host}.key -out {host}.csr "
                    f"-subj '/O=Home' && openssl x509 -req -in {host}.csr -CA root.pem -CAkey root.key -days 7 "
                    f"-extfile {host}.ext -out {host}.pem")
                laptop.succeed(f"systemd-run --unit tls-{port} openssl s_server -quiet -www -accept {port} "
                               f"-cert /tmp/{host}.pem -key /tmp/{host}.key")
                laptop.wait_for_open_port(port)
            laptop.succeed("printf 'Save the file and add it to the trust store.\\n' > /tmp/ca.txt && chmod 0644 /tmp/ca.txt")
            out = laptop.fail(as_alice("magrathea admin -yes document put -type announcement -title 'Other CA' "
                                       "-text-file /tmp/ca.txt -attach ca-certificate=/tmp/other.pem 2>&1"))
            show("a CA outside the zone", out)
            assert "not the zone" in out, out
            out = laptop.succeed(as_alice("magrathea admin -yes document put -type announcement -title 'The CA of our web "
                                          "sites' -text-file /tmp/ca.txt -attach ca-certificate=/tmp/root.pem "
                                          "-attach-label 'Root of home.internal'"))
            show("put with an attachment", out)
            m = re.search(r"document (doc_\S+)", out)
            assert m is not None, out
            cadoc = m.group(1)
            # The voters sign the statement of the new set in their next round (each minute).
            try:
                laptop.wait_until_succeeds(as_alice(f"magrathea consent show -no-pager {cadoc} | grep -q 'SHA-256:'"),
                                           timeout=180)
            except Exception:
                show("consent show without a check", laptop.execute(as_alice(f"magrathea consent show -no-pager {cadoc} 2>&1"))[1])
                raise
            text = laptop.succeed(as_alice(f"magrathea consent show -no-pager {cadoc}"))
            show("consent show with an attachment", text)
            assert "Web sites:   home.internal" in text and "Magrathea does not install it" in text, text
            out = laptop.succeed(as_alice(f"cd ~ && magrathea consent save {cadoc}"))
            show("consent save", out)
            m = re.search(r"Saved (home-ca-[0-9a-f]{8}\.crt)", out)
            assert m is not None, out
            saved = "/home/alice/" + m.group(1)
            out = laptop.fail(as_alice(f"cd ~ && magrathea consent save {cadoc} 2>&1"))
            assert "exists" in out, out
            assert laptop.succeed(f"openssl x509 -in {saved} -noout -fingerprint -sha256").strip() == \
                laptop.succeed("openssl x509 -in /tmp/root.pem -noout -fingerprint -sha256").strip()
            laptop.succeed(f"curl -sf --max-time 5 --cacert {saved} --resolve web.home.internal:8443:127.0.0.1 "
                           "https://web.home.internal:8443/")
            # The name constraints of the root: a server outside the zone is refused, also with a valid chain.
            laptop.fail(f"curl -sf --max-time 5 --cacert {saved} --resolve evil.example.com:8444:127.0.0.1 "
                        "https://evil.example.com:8444/")
    except Exception:
        diagnose()
        raise
  '';
}
