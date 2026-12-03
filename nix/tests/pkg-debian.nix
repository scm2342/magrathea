# Phase 8a (plan 42 §2.5, ADR-0071): the packages on Debian 13. Step a: the pinned cloud image of Debian 13 boots in
# a node of the test (nested QEMU), the test drives it through SSH, and the guest reaches the server node of the test.
{
  magratheaModule,
  magrathea,
  foreign,
}:
{
  name = "pkg-debian";

  nodes = {
    server = {
      imports = [ magratheaModule ];
      services.magrathea.package = magrathea;
      services.magrathea.server.enable = true;
    };
    host = foreign.hostModule;
  };

  testScript = ''
    import re
    ${foreign.python}

    start_all()
    server.wait_for_unit("multi-user.target")
    host.wait_for_unit("multi-user.target")
    found = re.search(r"inet (\S+)/", server.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    server_ip = found.group(1)
    server.succeed("magrathea-server-init -network home -owner alice -node-name n1 "
                   f"-endpoint {server_ip} -cidr4 10.87.0.0/16 -no-offline-root")
    server.wait_for_open_port(4242)

    try:
        with subtest("the image of Debian 13 boots, and SSH answers"):
            boot_guest(host, "${foreign.images.debian13}")
            out = guest_succeed(host, "cat /etc/os-release; systemctl --version | head -n 1")
            print(out)
            assert 'VERSION_ID="13"' in out, out

        with subtest("the guest reaches the server node of the test"):
            out = guest_succeed(host, f"curl -sk -o /dev/null -w '%{{http_code}}' https://{server_ip}:4242/healthz")
            assert out.strip() == "200", out
    except Exception:
        guest_diagnose(host)
        raise
  '';
}
