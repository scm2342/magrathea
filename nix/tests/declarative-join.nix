# Release 0.15 (plan 31, question 171): the declarative join on NixOS. The device has
# services.magrathea.agent.joinFile (a root-only file, as a sops secret) and networkFingerprint; the unit
# magrathea-agent-join joins once when the device has no state. A wrong fingerprint is refused; the right one joins;
# after the join, the unit does not run again.
{ magratheaModule, magrathea }:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
in
{
  name = "declarative-join";

  nodes = {
    server = {
      imports = [ common ];
      services.magrathea.server.enable = true;
    };
    device = {
      imports = [ common ];
      services.magrathea.agent = {
        enable = true;
        joinFile = "/run/keys/magrathea-join";
        joinName = "db";
        # The test does not know the fingerprint before the server init: a wrong one first, then a drop-in.
        networkFingerprint = "00";
      };
    };
  };

  testScript = ''
    import re

    start_all()
    for m in (server, device):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def addr(m, dev):
        found = re.search(r"inet (\S+)/", m.succeed(f"ip -4 -o addr show dev {dev}"))
        assert found is not None, dev
        return found.group(1)

    server_ip = addr(server, "eth1")
    try:
        with subtest("without the join file: the unit does not run"):
            device.succeed("systemctl show -p ActiveState magrathea-agent-join | grep -q inactive")
            device.fail("test -e /var/lib/magrathea/agent.json")

        with subtest("the server, a profile token as a root-only file on the device"):
            out = server.succeed("magrathea-server-init -network home -owner alice -node-name n1 "
                                 f"-endpoint {server_ip} -cidr4 10.87.0.0/16 -no-offline-root")
            found = re.search(r"Network fingerprint: ([0-9a-f]{64})", out)
            assert found is not None, out
            fingerprint = found.group(1)
            server.wait_for_open_port(4242)
            # The owner invitation is enough as a join file here (a single-use token).
            join = server.succeed("cat /var/lib/magrathea-server/owner.mgjoin").strip()
            device.succeed(f"mkdir -p /run/keys && umask 077 && echo '{join}' > /run/keys/magrathea-join")
            device.succeed("test $(stat -c %U:%a /run/keys/magrathea-join) = root:600")

        with subtest("a wrong fingerprint: the join refuses the network"):
            device.succeed("systemctl start magrathea-agent-join || true")
            device.wait_until_succeeds("journalctl -u magrathea-agent-join | grep -q 'another fingerprint'", timeout=60)
            device.fail("test -e /var/lib/magrathea/agent.json")

        with subtest("the right fingerprint: the device joins once"):
            device.succeed("mkdir -p /run/systemd/system/magrathea-agent-join.service.d && printf '[Service]\\n"
                           f"Environment=MAGRATHEA_JOIN_FINGERPRINT={fingerprint}\\n' "
                           "> /run/systemd/system/magrathea-agent-join.service.d/fingerprint.conf")
            device.succeed("systemctl daemon-reload && systemctl restart magrathea-agent-join")
            device.wait_for_file("/var/lib/magrathea/agent.json")
            device.wait_until_succeeds("ip -4 addr show dev mg0 | grep -q 10.87", timeout=60)
            show("join", device.succeed("journalctl -u magrathea-agent-join --no-pager | tail -n 5"))
            assert '"device_name": "db"' in device.succeed("cat /var/lib/magrathea/agent.json")

        with subtest("after the join: the unit does not run again"):
            device.succeed("systemctl restart magrathea-agent-join")
            device.succeed("journalctl -u magrathea-agent-join | grep -q 'ConditionPathExists=!/var/lib/magrathea/agent.json'")
    except Exception:
        _, out = device.execute("journalctl -u magrathea-agent-join -u magrathea-agent --no-pager | tail -n 40")
        show("device", out)
        raise
  '';
}
