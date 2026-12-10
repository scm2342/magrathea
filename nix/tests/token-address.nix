# Release 0.16 (question 175, a bug of release 0.15): the fixed address of a token in the IP pool lease of a server
# node. The network is a /24, as many plain Nebula networks; the node leases the highest addresses (at most 1/8 of
# the free addresses), and the gateway of the old network had .254. The owner makes a token for 10.23.42.254; the
# node releases the address from its lease, and the gateway joins with it.
{ magratheaModule, magrathea }:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
in
{
  name = "token-address";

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
        environment.systemPackages = [ pkgs.oath-toolkit ];
      };
    gw = {
      imports = [ common ];
      services.magrathea.agent.enable = true;
    };
  };

  testScript = ''
    import re
    import shlex

    start_all()
    for m in (n1, laptop, gw):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def diagnose():
        for m in (n1, laptop, gw):
            for unit in ("magrathea-agent", "magrathea-server"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 40")
                show(f"{m.name} {unit}", out)

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    def copy(src, path, dst, dpath):
        data = src.succeed(f"base64 -w0 {path}").strip()
        dst.succeed(f"echo -n {data} | base64 -d > {dpath} && chmod 0644 {dpath}")

    found = re.search(r"inet (\S+)/", n1.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    n1_ip = found.group(1)
    secret = "/home/alice/totp.secret"

    def lease_is(n):
        # Into a file first: grep -q ends at the first match, and curl then fails with a write error (exit 23).
        return f"curl -sf -o /tmp/metrics http://127.0.0.1:9464/metrics && grep -q '^magrathea_ip_lease_free {n}$' /tmp/metrics"

    try:
        with subtest("a /24 network; the lease of the node is at most 1/8 of the free addresses"):
            n1.succeed("magrathea-server-init -network neuwerk -owner alice -node-name n1 "
                       f"-endpoint {n1_ip} -cidr4 10.23.42.0/24 -no-offline-root")
            n1.wait_for_unit("magrathea-server.service")
            n1.wait_for_open_port(4242)
            copy(n1, "/var/lib/magrathea-server/owner.mgjoin", laptop, "/tmp/owner.mgjoin")
            laptop.succeed("magrathea-join -yes -name laptop /tmp/owner.mgjoin")
            laptop.wait_for_file("/run/magrathea-agent/agent.sock")
            # The lease loop runs each 10 s: 239 device addresses, without the laptop 238, 1/8: 29.
            n1.wait_until_succeeds(lease_is(29), timeout=60)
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

        with subtest("a token for 10.23.42.254 (in the lease): the node releases it; the gateway joins with it"):
            laptop.succeed(as_alice("magrathea admin -yes profile put -name servers -outage-budget 72h"))
            out = laptop.succeed(as_alice("magrathea admin -yes token create -profile servers -mode auto "
                                          "-ip4 10.23.42.254 -out /tmp/gw.mgjoin"))
            show("token create", out)
            copy(laptop, "/tmp/gw.mgjoin", gw, "/tmp/gw.mgjoin")
            n1.wait_until_succeeds("journalctl -u magrathea-server | grep -q 'leased addresses for tokens'", timeout=60)
            # The join file in a home directory 0700 with mode 0600 (a bug of 0.16: the wrapper of NixOS runs the join
            # as the user magrathea; it opens the file itself).
            gw.succeed("install -m 0600 /tmp/gw.mgjoin /root/gw.mgjoin && chmod 0700 /root")
            gw.succeed("magrathea-join -yes -name gw /root/gw.mgjoin")
            gw.wait_until_succeeds("ip -4 addr show dev mg0 | grep -q 'inet 10.23.42.254/24'", timeout=60)
            show("gw", gw.succeed("magrathea status"))
            # The lease has one address less: the lease loop tops it up only below the half.
            n1.succeed(lease_is(28))
    except Exception:
        diagnose()
        raise
  '';
}
