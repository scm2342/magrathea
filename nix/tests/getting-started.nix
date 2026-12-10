# The tutorial doc/getting-started.md, step by step: one server node, two clients (laptop and nas) with the
# systemd installation (`magrathea install`), and a policy that lets the laptop reach a web service on nas. Keep the
# commands equal to the tutorial. Differences: -runtime (the units in /run, because /etc/systemd/system is
# read-only on NixOS), -yes instead of the comparison of the fingerprint, the files for the passphrases, a FIFO for the
# path of the signature file of the root, and the
# overlay address instead of the name nas.home.internal (the overlay DNS of the systemd installation is not tested).
{ magrathea }:
let
  host =
    { pkgs, ... }:
    {
      networking.firewall.enable = false; # the tutorial opens TCP and UDP 4242 on the server node, tcp/8080 on nas
      users.mutableUsers = true;
      # Other distributions have /usr/local/bin in PATH; NixOS does not.
      environment.extraInit = "export PATH=/usr/local/bin:$PATH";
      environment.systemPackages = [ pkgs.curl ];
    };
in
{
  name = "getting-started";

  nodes = {
    server = host;
    laptop =
      { pkgs, ... }:
      {
        imports = [ host ];
        users.users.alice.isNormalUser = true;
        environment.systemPackages = [ pkgs.oath-toolkit ];
        security.polkit.enable = true; # a device needs the polkit daemon (question 312)
      };
    nas =
      { pkgs, ... }:
      {
        imports = [ host ];
        environment.systemPackages = [ pkgs.python3 ];
        security.polkit.enable = true;
      };
  };

  testScript = ''
    import re
    import shlex

    start_all()
    for m in (server, laptop, nas):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    def copy(src, path, dst, dst_path):
        text = src.succeed(f"cat {path}").strip()
        assert "'" not in text
        dst.succeed(f"echo '{text}' > {dst_path}")

    def diagnose():
        for m in (server, laptop, nas):
            for unit in ("magrathea-nebula", "magrathea-agent", "magrathea-server", "magrathea-server-nebula"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 25")
                show(f"{m.name} {unit}", out)

    found = re.search(r"inet (\S+)/", server.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    server_ip = found.group(1)

    try:
        with subtest("step 1: the offline root on the laptop, the server node"):
            # The root key on the machine of the admin, never on the node (ADR-0044).
            laptop.succeed("echo 'correct horse battery staple' > /tmp/rootpass && chmod 0644 /tmp/rootpass")
            out = laptop.succeed(as_alice("${magrathea}/bin/magrathea root init -out magrathea-root.key "
                                          "-passphrase-file /tmp/rootpass"))
            show("root init", out)
            pub = out.strip().splitlines()[-1]
            assert pub.startswith("MGK1:"), out
            show("install", server.succeed("${magrathea}/bin/magrathea install -runtime -server"))
            # The init waits for the path of the signature file (here through a FIFO, in a terminal it asks).
            server.succeed("mkfifo /tmp/sigpath")
            server.succeed(
                f"(magrathea-server-init -network home -owner alice -endpoint {server_ip} -root-pub {pub} "
                "0<>/tmp/sigpath > /tmp/init.out 2>&1; echo $? > /tmp/init.rc) < /dev/null > /dev/null 2>&1 &")
            server.wait_until_succeeds("find /tmp -maxdepth 2 -name root-request-1.mgroot | grep -q .", timeout=60)
            req = server.succeed("find /tmp -maxdepth 2 -name root-request-1.mgroot").strip()
            show("init waits", server.succeed("cat /tmp/init.out"))
            copy(server, req, laptop, "/home/alice/root-request-1.mgroot")
            out = laptop.succeed(as_alice("${magrathea}/bin/magrathea root sign -yes -root-key magrathea-root.key "
                                          "-root-passphrase-file /tmp/rootpass root-request-1.mgroot"))
            show("root sign", out)
            assert "Cluster manifest version 1" in out and "node-cert" in out, out
            copy(laptop, "/home/alice/root-request-1.mgroot.sig", server, req + ".sig")
            server.succeed(f"echo {req}.sig > /tmp/sigpath")
            server.wait_until_succeeds("test -s /tmp/init.rc", timeout=120)
            out = server.succeed("cat /tmp/init.out")
            show("server init", out)
            assert server.succeed("cat /tmp/init.rc").strip() == "0" and "MGJ1:" in out, out
            server.wait_for_unit("magrathea-server.service")
            server.wait_for_unit("magrathea-server-nebula.service")
            server.wait_until_succeeds("curl -sk https://127.0.0.1:4242/healthz", timeout=60)

        with subtest("step 2: the laptop of the owner"):
            show("install", laptop.succeed("${magrathea}/bin/magrathea install -runtime"))
            laptop.succeed("usermod -a -G magrathea-users alice")
            copy(server, "/var/lib/magrathea-server/owner.mgjoin", laptop, "/tmp/owner.mgjoin")
            out = laptop.succeed("magrathea-join -yes -name laptop /tmp/owner.mgjoin")
            show("join", out)
            assert "State: active" in out
            laptop.wait_for_unit("magrathea-agent.service")
            for _ in range(30):
                _, out = laptop.execute("magrathea status 2>&1")
                if "Nebula:      running" in out and "laptop" in out:
                    break
                laptop.sleep(2)
            show("status", out)
            assert "Nebula:      running" in out and "laptop" in out, out

        with subtest("step 3: the credentials of alice"):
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
            # A new 30 s step: each TOTP code works once.
            first = laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip()
            laptop.wait_until_succeeds(f"test \"$(oathtool --totp -b $(cat {secret}))\" != {first}", timeout=40)
            laptop.succeed(f"oathtool --totp -b $(cat {secret}) | " + as_alice("magrathea login -password-file /tmp/pass"))
            show("whoami", laptop.succeed(as_alice("magrathea whoami")))

        with subtest("step 4: invite nas"):
            show("profile", laptop.succeed(as_alice("magrathea admin -yes profile put -name servers -outage-budget 72h")))
            show("token", laptop.succeed(as_alice("magrathea admin -yes token create -profile servers -mode holding -out nas.mgjoin")))
            copy(laptop, "/home/alice/nas.mgjoin", nas, "/tmp/nas.mgjoin")

        with subtest("step 5: nas joins and waits for the approval"):
            show("install", nas.succeed("${magrathea}/bin/magrathea install -runtime"))
            out = nas.succeed("magrathea-join -yes -name nas /tmp/nas.mgjoin")
            show("join", out)
            assert "State: quarantined" in out
            code = re.search(r"Verification code: (\S+)", out)
            assert code is not None, "no verification code"
            listing = laptop.succeed(as_alice("magrathea admin -yes device list"))
            show("device list", listing)
            line = next(l for l in listing.splitlines() if l.startswith("nas "))
            assert "quarantined" in line and code.group(1) in line
            nas_ip = line.split()[2]
            laptop.succeed(as_alice("magrathea admin -yes device approve nas"))
            nas.wait_until_succeeds("test -s /var/lib/magrathea/current/operational.crt", timeout=90)

        with subtest("step 6: a service on nas; the policy denies it"):
            nas.succeed("mkdir -p /tmp/www && echo hello from nas > /tmp/www/index.html")
            nas.succeed("systemd-run --unit web python3 -m http.server 8080 --directory /tmp/www")
            nas.wait_for_open_port(8080)
            laptop.fail(f"curl -sf --max-time 5 http://{nas_ip}:8080/")

        with subtest("step 7: the policy allows the laptop to reach the service"):
            laptop.succeed(as_alice("echo 'allow from device:laptop to device:nas tcp/8080' > home.mgpolicy"))
            show("policy set", laptop.succeed(as_alice("magrathea admin -yes policy set home.mgpolicy")))
            laptop.wait_until_succeeds(f"curl -sf --max-time 5 http://{nas_ip}:8080/ | grep -q 'hello from nas'", timeout=120)
            show("curl", laptop.succeed(f"curl -sf http://{nas_ip}:8080/"))
            # The rule has one direction: nas does not reach the laptop.
            laptop_ip = laptop.succeed(as_alice("magrathea admin -yes device list")).split("\n")
            laptop_ip = next(l for l in laptop_ip if l.startswith("laptop ")).split()[2]
            nas.fail(f"ping -c 2 -W 2 {laptop_ip}")
    except Exception:
        diagnose()
        raise
  '';
}
