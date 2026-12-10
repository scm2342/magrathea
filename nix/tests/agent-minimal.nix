# Release 0.33 (plan 41 §2.5, ADR-0067, ADR-0070 P-14): the minimal build magrathea-agent on a device. The device has
# services.magrathea.package = magrathea-agent (the server node the full build): it joins, gets its operational
# certificate (the renewal of the agent after the join), reaches the server node through the overlay, and runs the
# switch (disconnect, connect). `magrathea version` names the build; the admin commands do not exist in it.
{ magratheaModule, magrathea, magratheaAgent }:
{
  name = "agent-minimal";

  nodes = {
    server = {
      imports = [ magratheaModule ];
      services.magrathea.package = magrathea;
      services.magrathea.server.enable = true;
    };
    device = {
      imports = [ magratheaModule ];
      services.magrathea.package = magratheaAgent;
      services.magrathea.agent.enable = true;
    };
  };

  testScript = ''
    import re

    start_all()
    for m in (server, device):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    found = re.search(r"inet (\S+)/", server.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    server_ip = found.group(1)
    api = "curl -skf -o /dev/null https://10.87.0.1:4242/healthz"
    try:
        with subtest("the minimal build: version, no admin commands"):
            out = device.succeed("magrathea version")
            show("version", out)
            assert "minimal build magrathea-agent" in out, out
            out = device.fail("magrathea admin -yes device list 2>&1")
            assert "unknown command" in out, out
            out = device.fail("magrathea install -server 2>&1")
            assert "no server" in out, out

        with subtest("the join, the operational certificate, the overlay"):
            server.succeed("magrathea-server-init -network home -owner alice -node-name n1 "
                           f"-endpoint {server_ip} -cidr4 10.87.0.0/16 -no-offline-root")
            server.wait_for_open_port(4242)
            data = server.succeed("base64 -w0 /var/lib/magrathea-server/owner.mgjoin").strip()
            device.succeed(f"echo {data} | base64 -d > /tmp/owner.mgjoin")
            show("join", device.succeed("magrathea-join -yes -name laptop /tmp/owner.mgjoin"))
            device.wait_until_succeeds(api, timeout=120)
            device.sleep(5)
            out = device.execute("magrathea status 2>&1")[1]
            show("status", out)
            device.wait_until_succeeds("magrathea status > /tmp/status 2>&1; grep -q 'In use:      the operational certificate' /tmp/status", timeout=120)

        with subtest("the switch: disconnect, connect"):
            show("disconnect", device.succeed("magrathea disconnect"))
            device.wait_until_fails("systemctl is-active magrathea-nebula", timeout=30)
            device.succeed("magrathea status > /tmp/status 2>&1; grep -q 'disconnected by' /tmp/status")
            show("connect", device.succeed("magrathea connect"))
            device.wait_until_succeeds("systemctl is-active magrathea-nebula", timeout=60)
            device.wait_until_succeeds(api, timeout=120)
    except Exception:
        _, out = device.execute("journalctl -u magrathea-agent -u magrathea-nebula --no-pager | tail -n 60")
        show("device journal", out)
        raise
  '';
}
