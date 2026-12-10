# Release 0.17 (plans/29, questions 136, 145): the mode auto-restricted. A kiosk joins with a token of the mode: it
# is active, but its certificate has only mg:new-device. It reaches the API of the server node, and not the service
# of the laptop that the policy gives to any. After the promotion (device approve), it has the groups of its
# profile and reaches the service.
{ magratheaModule, magrathea }:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
in
{
  name = "auto-restricted";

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
        ];
      };
    kiosk =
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
    for m in (n1, laptop, kiosk):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def diagnose():
        _, out = kiosk.execute("ls -la /var/lib/magrathea/generations; diff -r /var/lib/magrathea/generations/1 "
                               "/var/lib/magrathea/generations/2 | grep -v '^Binary' | head -80")
        show("kiosk generations 1 to 2", out)
        for m in (n1, laptop, kiosk):
            for unit in ("magrathea-agent", "magrathea-server"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 40")
                show(f"{m.name} {unit}", out)

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    def copy(src, path, dst, dpath):
        data = src.succeed(f"base64 -w0 {path}").strip()
        dst.succeed(f"echo -n {data} | base64 -d > {dpath} && chmod 0644 {dpath}")

    def groups(m):
        return m.succeed("nebula-cert print -path /var/lib/magrathea/current/operational.crt")

    found = re.search(r"inet (\S+)/", n1.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    n1_ip = found.group(1)
    secret = "/home/alice/totp.secret"

    try:
        with subtest("setup: n1, the owner, a service on the laptop for any"):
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

        with subtest("the kiosk joins auto-restricted: only mg:new-device; the API, not the service"):
            laptop.succeed(as_alice("magrathea admin -yes group create kiosks"))
            laptop.succeed(as_alice("magrathea admin -yes profile put -name kiosk -groups kiosks"))
            laptop.succeed(as_alice("magrathea admin -yes token create -profile kiosk -mode auto-restricted -out /tmp/kiosk.mgjoin"))
            copy(laptop, "/tmp/kiosk.mgjoin", kiosk, "/tmp/kiosk.mgjoin")
            out = kiosk.succeed("magrathea-join -yes -name kiosk /tmp/kiosk.mgjoin")
            show("join", out)
            kiosk.wait_for_file("/var/lib/magrathea/current/operational.crt")
            g = groups(kiosk)
            show("kiosk certificate", g)
            assert "mg:new-device" in g and "mg:member" not in g and "kiosks" not in g, g
            listing = laptop.succeed(as_alice("magrathea admin -yes device list"))
            show("device list", listing)
            assert "restricted until" in listing, listing
            laptop_ip = next(l for l in listing.splitlines() if l.startswith("laptop ")).split()[2]
            kiosk.wait_until_succeeds("curl -sk --max-time 5 -o /dev/null https://10.87.0.1:4242/healthz", timeout=90)
            kiosk.fail(f"curl -sf --max-time 5 http://{laptop_ip}:8080/")

        with subtest("the promotion: the groups of the profile; the service"):
            laptop.succeed(as_alice("magrathea admin -yes device approve kiosk"))
            kiosk.wait_until_succeeds("nebula-cert print -path /var/lib/magrathea/current/operational.crt | grep -q kiosks",
                                      timeout=120)
            g = groups(kiosk)
            assert "mg:member" in g and "mg:new-device" not in g, g
            kiosk.wait_until_succeeds(f"curl -sf --max-time 5 http://{laptop_ip}:8080/ | grep -q 'hello from the laptop'",
                                      timeout=120)
            assert "restricted" not in laptop.succeed(as_alice("magrathea admin -yes device list"))

        with subtest("release 0.28 (plan 35): the limits start with the gate; a login confirms the laptop; a profile limit; confirm-idle"):
            out = laptop.succeed(as_alice("magrathea admin -yes device idle-defaults"))
            show("idle-defaults", out)
            assert "user devices: idle 30 days, confirmation 180 days" in out and "; started" in out, out
            # The laptop is confirmed: by the login of its owner (setup; the audit record device.confirmed), or, when the
            # gate of release 0.30 opened before that login, by its approval (S-25: confirmed_ms = state_since_ms; a
            # login within confirmEvery adds no confirmation). Which one comes first is a race of the gates, so the test
            # checks the result (no "Confirm:" in the status, below); the unit tests of idle.go cover the login.
            show("audit", laptop.succeed(as_alice("magrathea admin -yes audit list")))
            laptop.succeed(as_alice("magrathea admin -yes profile idle kiosk -idle 14d"))  # shorter than off: low
            out = laptop.succeed(as_alice("magrathea admin -yes device idle kiosk"))
            show("device idle kiosk", out)
            assert "effective: idle 14 days (profile)" in out, out
            laptop.succeed(as_alice("magrathea admin -yes device confirm-idle kiosk"))
            laptop.fail(as_alice("magrathea admin -yes device confirm-idle laptop"))  # a user device: a login confirms it
            # The kiosk renews as before; the status of the laptop has no warning (the confirmation is in 180 days).
            kiosk.succeed("magrathea status")
            assert "Confirm:" not in laptop.succeed("magrathea status")
    except Exception:
        diagnose()
        raise
  '';
}
