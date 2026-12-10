# Release 0.33 (ADR-0066, ADR-0070; plan 41 §2.1): the switch "connected / disconnected" of the user. alice (a member
# of magrathea-users) disconnects the laptop: Nebula stops, the agent sends one last report and then does not contact
# the server node (no packet to its API); the admin sees "disconnected by the user"; after a reboot the laptop stays
# disconnected (the unit of Nebula does not start, its path unit does not fail); connect: the renewal, then Nebula,
# the overlay works again. The admin locks connection.user_disconnect to deny: the agent refuses the disconnect.
{ magratheaModule, magrathea }:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
in
{
  name = "switch";

  nodes = {
    server = {
      imports = [ common ];
      services.magrathea.server.enable = true;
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
  };

  testScript = ''
    import re
    import shlex

    start_all()
    for m in (server, laptop):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    def diagnose():
        for unit in ("magrathea-agent", "magrathea-nebula"):
            _, out = laptop.execute(f"journalctl -u {unit} --no-pager | tail -n 40")
            show(f"laptop {unit}", out)
        _, out = laptop.execute("systemctl status magrathea-nebula.path magrathea-nebula --no-pager")
        show("laptop units", out)

    found = re.search(r"inet (\S+)/", server.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    server_ip = found.group(1)
    found = re.search(r"inet (\S+)/", laptop.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    laptop_ip = found.group(1)

    def api_packets():
        # The new TCP connections (SYN) of the laptop to the API of the node: a contact of the agent. The end of the
        # connections that were open at the disconnect (FIN, ACK) is not a contact.
        out = server.succeed("iptables -nvxL MGCOUNT")
        return int(out.splitlines()[2].split()[0])

    try:
        with subtest("the network, the join, the login of the owner"):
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
            server.succeed("iptables -N MGCOUNT && iptables -A MGCOUNT -j RETURN && "
                           f"iptables -I INPUT -s {laptop_ip} -p tcp --dport 4242 --syn -j MGCOUNT")

        with subtest("disconnect: Nebula stops, the last report, then the agent is silent"):
            out = laptop.succeed(as_alice("magrathea disconnect"))
            show("disconnect", out)
            laptop.wait_until_fails("systemctl is-active magrathea-nebula", timeout=30)
            laptop.succeed("test -s /var/lib/magrathea/disconnected")
            out = laptop.succeed(as_alice("magrathea status"))
            show("status", out)
            assert "disconnected by alice" in out, out
            server.sleep(3)
            server.succeed("iptables -Z MGCOUNT")
            server.sleep(30)
            n = api_packets()
            assert n == 0, f"{n} new connections of the disconnected laptop to the API"

        with subtest("after a reboot the laptop stays disconnected; the path unit does not fail (P-13)"):
            laptop.shutdown()
            laptop.start()
            laptop.wait_for_unit("magrathea-agent.service")
            laptop.sleep(10)
            laptop.fail("systemctl is-active magrathea-nebula")
            # The path unit does not start (its condition), and does not fail (no loop of the triggers).
            state = laptop.succeed("systemctl show -p ActiveState --value magrathea-nebula.path").strip()
            assert state == "inactive", state
            server.succeed("iptables -Z MGCOUNT")
            server.sleep(20)
            assert api_packets() == 0

        with subtest("the admin sees the disconnect (the last report)"):
            # The owner is on the disconnected laptop: the API through the underlay still works for its admin commands.
            out = laptop.succeed(as_alice("magrathea admin -yes device list"))
            show("device list", out)
            assert re.search(r"^laptop .*disconnected by the user", out, re.M), out

        with subtest("connect: the renewal, then Nebula; the overlay works again"):
            out = laptop.succeed(as_alice("magrathea connect"))
            show("connect", out)
            laptop.wait_until_succeeds("systemctl is-active magrathea-nebula", timeout=90)
            laptop.succeed("systemctl is-active magrathea-nebula.path")
            laptop.wait_until_succeeds("curl -skf -o /dev/null https://10.87.0.1:4242/healthz", timeout=120)
            laptop.fail("test -e /var/lib/magrathea/disconnected")
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes device list") + " | grep '^laptop ' | "
                                       "grep -vq 'disconnected by the user'", timeout=60)

        with subtest("always on: the admin locks connection.user_disconnect to deny"):
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes setting set -network -rule locked "
                                                "connection.user_disconnect deny"), timeout=180)
            # The agent has the lock in its configuration (it knows the setting from its last configuration).
            laptop.wait_until_succeeds(as_alice("magrathea settings") + " | grep 'connection.user_disconnect' | grep -q deny",
                                       timeout=180)
            show("settings", laptop.succeed(as_alice("magrathea settings")))
            out = laptop.fail(as_alice("magrathea disconnect 2>&1"))
            show("disconnect with the lock", out)
            assert "always on" in out, out
            laptop.succeed("systemctl is-active magrathea-nebula")
            laptop.fail("test -e /var/lib/magrathea/disconnected")
    except Exception:
        diagnose()
        raise
  '';
}
