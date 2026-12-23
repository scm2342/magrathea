# Release 0.53 (plan 65, ADR-0096): the reporting grant. The owner publishes a required reporting grant and enforces
# it: the desk is restricted. The desk accepts: it gets its groups back and sends reports. The owner reads the
# identified values (a read ticket, an audit event); the owner sees the read with the persons who can read now, and the
# desk shows the read without the name of the reader. The withdrawal restricts the desk at once.
{ magratheaModule, magrathea }:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
in
{
  name = "reports";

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
          pkgs.nebula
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

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    def alice(cmd):
        return laptop.succeed(as_alice("magrathea " + cmd))

    def status(m):
        # magrathea status ends with 1 here: the VM has no systemd-resolved (the overlay DNS)
        _, out = m.execute("magrathea status 2>&1")
        return out

    def groups(m):
        return m.succeed("nebula-cert print -path /var/lib/magrathea/current/operational.crt")

    def diagnose():
        for m in (laptop, desk):
            show(f"{m.name} status", status(m))
            show(f"{m.name} reports", m.execute("magrathea reports 2>&1; magrathea reports sent 2>&1")[1])
        show("audit", laptop.execute(as_alice("magrathea admin -yes audit list -since 2h 2>&1"))[1])
        for m in (n1, laptop, desk):
            for unit in ("magrathea-agent", "magrathea-server"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 40")
                show(f"{m.name} {unit}", out)

    def copy(src, path, dst, dpath):
        data = src.succeed(f"base64 -w0 {path}").strip()
        dst.succeed(f"echo -n {data} | base64 -d > {dpath} && chmod 0644 {dpath}")

    found = re.search(r"inet (\S+)/", n1.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    n1_ip = found.group(1)
    secret = "/home/alice/totp.secret"

    try:
        with subtest("setup: n1, the owner on the laptop with a login, a second device of the owner"):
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
            alice("admin -yes token create -user alice -out /tmp/desk.mgjoin")
            copy(laptop, "/tmp/desk.mgjoin", desk, "/tmp/desk.mgjoin")
            desk.succeed("magrathea-join -yes -name desk /tmp/desk.mgjoin")
            desk.wait_for_file("/var/lib/magrathea/current/operational.crt")

        with subtest("publish a required reporting grant and enforce it: the desk is restricted"):
            out = alice("admin -yes document put -type reporting -title 'Diagnosis data' "
                        "-class health,services -report-interval 5m")
            show("put", out)
            m = re.search(r"document (doc_\S+)", out)
            assert m is not None, out
            doc = m.group(1)
            alice("admin -yes features enable device/reporting")
            alice(f"admin -yes document require -grace 1d {doc} on")
            # The grant goes only to an agent that knows it: the posture of the new desk (with its device features)
            # comes to the state after some seconds.
            desk.wait_until_succeeds("magrathea reports grant show -no-pager | grep -q 'Diagnosis data'", timeout=180)
            text = desk.succeed("magrathea reports grant show -no-pager")
            show("the grant on the desk", text)
            assert "Diagnosis data" in text and "health" in text, text
            alice(f"admin -yes document enforce {doc}")
            desk.wait_until_succeeds("nebula-cert print -path /var/lib/magrathea/current/operational.crt | "
                                     "grep -q mg:restricted", timeout=180)
            assert "this device is restricted" in status(desk)

        with subtest("the desk accepts: its groups come back, and it sends reports"):
            out = desk.succeed("echo yes | magrathea reports grant accept")
            show("accept", out)
            desk.wait_until_succeeds("nebula-cert print -path /var/lib/magrathea/current/operational.crt | "
                                     "grep -q mg:member", timeout=180)
            desk.wait_until_succeeds("magrathea reports sent | grep -q 'health'", timeout=600)
            show("sent", desk.succeed("magrathea reports sent"))

        with subtest("the owner reads the identified values: an audit event, the read and the persons"):
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes reports device -since 1h desk") +
                                       " | grep -q 'desk health'", timeout=180)
            out = alice("admin -yes reports device -since 1h desk")
            show("the values of the desk", out)
            assert "not verified" in out and "access ok" in out, out
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes audit list -since 2h") +
                                       " | grep -q 'reports.read'", timeout=90)
            out = alice("reports reads")
            show("the reads of the own devices", out)
            assert "alice read health" in out and "desk" in out, out
            assert "alice: health, services, peers" in out, out

        with subtest("the desk shows the read, without the name of the reader"):
            desk.succeed("magrathea reports")  # the list of the grants: the reads of the last 24 hours
            st = status(desk)
            show("the status of the desk", st)
            line = next((l for l in st.splitlines() if l.startswith("Reports:")), "")
            assert "a person read the identified values of this device" in line and "health" in line, st
            assert "alice" not in line, line

        with subtest("the withdrawal restricts the desk at once"):
            out = desk.succeed("echo yes | magrathea reports grant withdraw")
            show("withdraw", out)
            desk.wait_until_succeeds("magrathea status 2>&1 | grep 'this device is restricted'", timeout=120)
    except Exception:
        diagnose()
        raise
  '';
}
