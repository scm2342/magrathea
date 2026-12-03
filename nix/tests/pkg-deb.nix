# Phase 8a (plan 42 §2.5, ADR-0071): the deb packages on the image of a distribution (Debian 13, Ubuntu 24.04). The
# image boots in a node of the test (nested QEMU, nix/tests/lib/foreign.nix); the test installs the package, joins
# the network of the server node, disconnects and connects, updates to a second build, removes and purges, installs
# the minimal package, and checks that a host with `magrathea install` refuses the package.
{
  magratheaModule,
  magrathea,
  foreign,
  # The name of the test and the image of the distribution.
  name,
  image,
  # The packages: deb.magrathea, deb.agent (the first build) and deb.update (the full package of a second build).
  deb,
}:
{
  inherit name;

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
    overlay = "curl -sk --max-time 5 -o /dev/null https://10.87.0.1:4242/healthz"

    def copy(src, dst):
        host.succeed(f"scp -P 2222 -i /root/guest_key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
                     f"-o LogLevel=ERROR {src} test@127.0.0.1:{dst}")

    def apt(args):
        return guest_execute(host, "DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends " + args + " 2>&1")

    try:
        with subtest("the image boots, and SSH answers"):
            boot_guest(host, "${image}")
            print(guest_succeed(host, "cat /etc/os-release; systemctl --version | head -n 1"))
            for f, dst in (("${deb.magrathea}", "/tmp/magrathea.deb"), ("${deb.agent}", "/tmp/magrathea-agent.deb"),
                           ("${deb.update}", "/tmp/magrathea-update.deb")):
                copy(f, dst)
            data = server.succeed("base64 -w0 /var/lib/magrathea-server/owner.mgjoin").strip()
            guest_succeed(host, f"echo {data} | base64 -d > /tmp/owner.mgjoin")

        with subtest("the package installs, and the agent starts in the mode not joined"):
            rc, out = apt("install /tmp/magrathea.deb")
            print(out)
            assert rc == 0, out
            guest_succeed(host, "cp /usr/bin/magrathea /root/magrathea") # for the last subtest
            print(guest_succeed(host, "magrathea version; ls -l /usr/lib/systemd/system/magrathea-*"))
            guest_succeed(host, "systemctl is-enabled magrathea-agent.path magrathea-nebula.path")
            guest_succeed(host, "systemctl is-active magrathea-agent.service")
            guest_succeed(host, "getent group magrathea-users && test -d /var/lib/magrathea")

        with subtest("the join, the tunnel to the server node"):
            print(guest_succeed(host, "magrathea-join -yes -name guest /tmp/owner.mgjoin"))
            host.wait_until_succeeds(GUEST_SSH + " " + overlay, timeout=120)
            print(guest_succeed(host, "magrathea status"))
            out = guest_succeed(host, "ls -l /var/lib/magrathea; ls -l /var/lib/magrathea/keys")
            print(out)
            # The key protection (ADR-0062, systemd 250 or later): the wrapping keys in systemd credentials, the device
            # keys encrypted; no plain key file.
            guest_succeed(host, "test -f /var/lib/magrathea/agent-key.cred && test -f /var/lib/magrathea/nebula-key.cred")
            guest_succeed(host, "test ! -e /var/lib/magrathea/keys/nebula.key && test ! -e /var/lib/magrathea/keys/signing.key")

        with subtest("disconnect and connect"):
            guest_succeed(host, "magrathea disconnect")
            host.wait_until_fails(GUEST_SSH + " " + overlay, timeout=60)
            guest_succeed(host, "magrathea connect")
            host.wait_until_succeeds(GUEST_SSH + " " + overlay, timeout=120)

        with subtest("an update restarts the agent with the new build"):
            before = guest_succeed(host, "systemctl show -p MainPID --value magrathea-agent").strip()
            rc, out = apt("install /tmp/magrathea-update.deb")
            print(out)
            assert rc == 0, out
            after = guest_succeed(host, "systemctl show -p MainPID --value magrathea-agent").strip()
            assert before != after and after != "0", (before, after)
            print(guest_succeed(host, "dpkg -s magrathea | grep Version"))
            host.wait_until_succeeds(GUEST_SSH + " " + overlay, timeout=120)

        with subtest("remove keeps the state; purge deletes it"):
            rc, out = apt("remove magrathea")
            print(out)
            assert rc == 0, out
            assert "magrathea forget" in out, out
            guest_succeed(host, "! systemctl is-active magrathea-agent.service")
            guest_succeed(host, "! systemctl is-active magrathea-nebula.service")
            guest_succeed(host, "test -f /var/lib/magrathea/agent.json")
            rc, out = apt("purge magrathea")
            assert rc == 0, out
            guest_succeed(host, "test ! -e /var/lib/magrathea")

        with subtest("the minimal package"):
            rc, out = apt("install /tmp/magrathea-agent.deb")
            assert rc == 0, out
            out = guest_succeed(host, "magrathea version")
            print(out)
            assert "minimal" in out, out
            guest_succeed(host, "systemctl is-active magrathea-agent.service")
            rc, out = apt("purge magrathea-agent")
            assert rc == 0, out

        with subtest("a host with magrathea install refuses the package"):
            guest_succeed(host, "/root/magrathea install")
            rc, out = apt("install /tmp/magrathea.deb")
            print(out)
            assert rc != 0 and "magrathea uninstall" in out, out
    except Exception:
        guest_diagnose(host)
        raise
  '';
}
