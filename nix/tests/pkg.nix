# Phase 8a (plan 42 §2.5, ADR-0071): the packages on the image of a distribution (deb: Debian 13, Ubuntu 24.04; rpm:
# Fedora 43 with SELinux enforcing). The image boots in a node of the test (nested QEMU, nix/tests/lib/foreign.nix);
# the test installs the package, joins the network of the server node, disconnects and connects, updates to a second
# build, removes (and purges: deb), installs the minimal package, and checks that a host with `magrathea install`
# refuses the package. Plan 66 step (h): the packages of the C library libmagrathea-serviceid (the runtime and the
# development package) install, ldconfig finds the library, the Python test of the library passes with it, and the
# removal removes it; the installation from the tarball with the commands of doc/admin/service-identity-library.md.
{
  magratheaModule,
  magrathea,
  foreign,
  # The name of the test and the image of the distribution.
  name,
  image,
  # The format (deb or rpm) and the directories of the packages: pkg.magrathea, pkg.agent (the first build) and
  # pkg.update (the full package of a second build).
  format,
  pkg,
  # The packages of the C library (deb and rpm), the binary magrathea-serviceid (testheader) and the Python test of the
  # library (cmd/libmagrathea-serviceid/testdata/abi_test.py).
  serviceidPackages,
  serviceidTarball,
  serviceid,
  abiTest,
  # Fedora: SELinux enforcing, and no AVC denial.
  selinux ? false,
  # Packages of the distribution that the image does not have (foreign.extraPackages): installed first.
  deps ? [ ],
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

    def pm(op, arg):
        # The package manager without repositories (the test has no internet).
        cmd = {
            "deb": {"install": "DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends install ",
                    "remove": "DEBIAN_FRONTEND=noninteractive apt-get -y -q remove ",
                    "purge": "DEBIAN_FRONTEND=noninteractive apt-get -y -q purge ",
                    "version": "dpkg-query -W "},
            "rpm": {"install": "rpm -Uvh ", "remove": "rpm -e ", "version": "rpm -q "},
        }["${format}"][op]
        return guest_execute(host, cmd + arg + " 2>&1")

    try:
        with subtest("the image boots, and SSH answers"):
            boot_guest(host, "${image}")
            print(guest_succeed(host, "cat /etc/os-release; systemctl --version | head -n 1"))
            for d, dst in (("${pkg.magrathea}", "/tmp/magrathea.${format}"), ("${pkg.agent}", "/tmp/magrathea-agent.${format}"),
                           ("${pkg.update}", "/tmp/magrathea-update.${format}")):
                copy(f"{d}/*.${format}", dst)
            if ${if selinux then "True" else "False"}:
                out = guest_succeed(host, "getenforce")
                assert out.strip() == "Enforcing", out
            deps = "${toString deps}".split()
            for i, d in enumerate(deps):
                copy(d, f"/tmp/dep{i}.${format}")
            if deps:
                print(guest_succeed(host, "rpm -Uvh /tmp/dep*.${format}" if "${format}" == "rpm" else
                                          "dpkg -i /tmp/dep*.${format}"))
            data = server.succeed("base64 -w0 /var/lib/magrathea-server/owner.mgjoin").strip()
            guest_succeed(host, f"echo {data} | base64 -d > /tmp/owner.mgjoin")

        with subtest("the package installs, and the agent starts in the mode not joined"):
            rc, out = pm("install", "/tmp/magrathea.${format}")
            print(out)
            assert rc == 0, out
            guest_succeed(host, "cp /usr/bin/magrathea /root/magrathea") # for the last subtest
            print(guest_succeed(host, "magrathea version; ls -l /usr/lib/systemd/system/magrathea-*"))
            guest_succeed(host, "systemctl is-enabled magrathea-agent.path magrathea-nebula.path")
            guest_succeed(host, "systemctl is-active magrathea-agent.service")
            guest_succeed(host, "getent group magrathea-users && test -d /var/lib/magrathea")
            # The licenses of the other software: the file of the package is the text of magrathea licenses.
            guest_succeed(host, "magrathea licenses | cmp - /usr/share/doc/magrathea/THIRD_PARTY_NOTICES")
            # S-143 (SR-2026-12-05): the NetworkManager plugin: its files, the link (the name of the program selects
            # nm-plugin), and the D-Bus policy (only root owns the name: another user ends at once with an error).
            guest_succeed(host, "test -f /usr/lib/NetworkManager/VPN/nm-magrathea-service.name && "
                                "grep -q '^program=/usr/lib/magrathea/nm-magrathea-service$' "
                                "/usr/lib/NetworkManager/VPN/nm-magrathea-service.name && "
                                "test -f /usr/share/dbus-1/system.d/nm-magrathea-service.conf && "
                                "grep -q '^match-device=interface-name:mg0$' /usr/lib/NetworkManager/conf.d/90-magrathea.conf && "
                                "test \"$(readlink /usr/lib/magrathea/nm-magrathea-service)\" = /usr/bin/magrathea")
            guest_succeed(host, "/usr/lib/magrathea/nm-magrathea-service -h 2>&1 | grep -q 'NetworkManager VPN plugin'")
            rc, out = guest_execute(host, "timeout 20 runuser -u nobody -- /usr/lib/magrathea/nm-magrathea-service 2>&1")
            print(out)
            assert rc not in (0, 124), f"another user owns the name of the plugin: {rc} {out}"
            # S-106: `magrathea install` refuses a host with the package.
            rc, out = guest_execute(host, "/usr/bin/magrathea install 2>&1")
            print(out)
            assert rc != 0 and "the package" in out, out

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
            rc, out = pm("install", "/tmp/magrathea-update.${format}")
            print(out)
            assert rc == 0, out
            after = guest_succeed(host, "systemctl show -p MainPID --value magrathea-agent").strip()
            assert before != after and after != "0", (before, after)
            rc, out = pm("version", "magrathea")
            print(out)
            assert "dev2" in out, out
            host.wait_until_succeeds(GUEST_SSH + " " + overlay, timeout=120)

        with subtest("remove keeps the state (deb: purge deletes it)"):
            rc, out = pm("remove", "magrathea")
            print(out)
            assert rc == 0, out
            assert "magrathea forget" in out, out
            guest_succeed(host, "! systemctl is-active magrathea-agent.service")
            guest_succeed(host, "! systemctl is-active magrathea-nebula.service")
            guest_succeed(host, "test -f /var/lib/magrathea/agent.json")
            # S-105: an installation after the removal (deb: the same version again) enables the units again.
            rc, out = pm("install", "/tmp/magrathea.${format}")
            assert rc == 0, out
            guest_succeed(host, "systemctl is-enabled magrathea-agent.path magrathea-nebula.path")
            host.wait_until_succeeds(GUEST_SSH + " " + overlay, timeout=120)
            rc, out = pm("remove", "magrathea")
            assert rc == 0, out
            if "${format}" == "deb":
                # S-102: purge keeps the files of other parts in /etc/magrathea (the edge).
                guest_succeed(host, "mkdir -p /etc/magrathea && echo edge > /etc/magrathea/edge.yaml")
                rc, out = pm("purge", "magrathea")
                assert rc == 0, out
                guest_succeed(host, "test ! -e /var/lib/magrathea && test ! -e /var/lib/magrathea-identity")
                guest_succeed(host, "test -f /etc/magrathea/edge.yaml && rm -rf /etc/magrathea")
            else:
                guest_succeed(host, "rm -rf /var/lib/magrathea /var/lib/magrathea-identity")

        with subtest("the minimal package"):
            rc, out = pm("install", "/tmp/magrathea-agent.${format}")
            assert rc == 0, out
            out = guest_succeed(host, "magrathea version")
            print(out)
            assert "minimal" in out, out
            guest_succeed(host, "systemctl is-active magrathea-agent.service")
            # S-102, S-105: the change to the other package keeps its units running; a purge of the old package
            # keeps the state that the new package uses.
            if "${format}" == "deb":
                rc, out = pm("install", "/tmp/magrathea.deb")
                print(out)
                assert rc == 0, out
                rc, out = pm("purge", "magrathea-agent")
                print(out)
                assert rc == 0, out
                guest_succeed(host, "test -d /var/lib/magrathea")
                guest_succeed(host, "systemctl is-active magrathea-agent.service")
                rc, out = pm("purge", "magrathea")
            else:
                rc, out = guest_execute(host, "dnf -y -q --disablerepo='*' swap magrathea-agent /tmp/magrathea.rpm 2>&1")
                print(out)
                assert rc == 0, out
                guest_succeed(host, "systemctl is-enabled magrathea-agent.path magrathea-nebula.path")
                guest_succeed(host, "systemctl is-active magrathea-agent.service")
                rc, out = pm("remove", "magrathea")
            assert rc == 0, out
            guest_succeed(host, "rm -rf /var/lib/magrathea")

        with subtest("the packages of the C library libmagrathea-serviceid"):
            copy("${serviceidPackages}/libmagrathea-serviceid*.${format}", "/tmp/")
            copy("${serviceid}/bin/magrathea-serviceid", "/tmp/magrathea-serviceid")
            copy("${abiTest}", "/tmp/abi_test.py")
            libdir = "/usr/lib/x86_64-linux-gnu" if "${format}" == "deb" else "/usr/lib64"
            if "${format}" == "deb":
                rc, out = pm("install", "/tmp/libmagrathea-serviceid0_*.deb /tmp/libmagrathea-serviceid-dev_*.deb")
            else:
                rc, out = pm("install", "/tmp/libmagrathea-serviceid-*.rpm")
            print(out)
            assert rc == 0, out
            out = guest_succeed(host, "ldconfig -p | grep libmagrathea-serviceid; "
                                      f"ls -l {libdir}/libmagrathea-serviceid* /usr/include/magrathea_serviceid.h; "
                                      f"cat {libdir}/pkgconfig/libmagrathea-serviceid.pc")
            print(out)
            assert "libmagrathea-serviceid.so.0 (libc6,x86-64)" in out, out
            assert f"libdir={libdir}\n" in out and "Libs: -L''${libdir} -lmagrathea-serviceid" in out, out
            # The library by its soname (ldconfig), then the Python test with the headers of testheader.
            out = guest_succeed(host, "python3 -I -c 'import ctypes; "
                                      "print(ctypes.CDLL(\"libmagrathea-serviceid.so.0\").magrathea_serviceid_abi_version())'")
            assert out.strip() == "0", out
            out = guest_succeed(host, "chmod 0755 /tmp/magrathea-serviceid && /tmp/magrathea-serviceid testheader "
                                      f"-out /tmp/th > /dev/null && python3 -I /tmp/abi_test.py "
                                      f"{libdir}/libmagrathea-serviceid.so.0 /tmp/th 2>&1")
            print(out)
            if "${format}" == "deb":
                rc, out = pm("purge", "libmagrathea-serviceid-dev libmagrathea-serviceid0")
            else:
                rc, out = pm("remove", "libmagrathea-serviceid-devel libmagrathea-serviceid")
            print(out)
            assert rc == 0, out
            guest_succeed(host, f"! ldconfig -p | grep -q libmagrathea-serviceid && test ! -e {libdir}/libmagrathea-serviceid.so.0")

        with subtest("the C library from the tarball, with the commands of the page"):
            copy("${serviceidTarball}/*.tar.gz", "/tmp/")
            n = "${serviceidTarball.name}"
            guest_succeed(host, f"cd /tmp && tar -xzf {n}.tar.gz --strip-components=1 -C /usr/local {n}/lib {n}/include "
                                "&& ldconfig")
            if "${format}" == "rpm":
                # Fedora: /usr/local/lib is not in the path of the dynamic linker; the page gives the file for it.
                guest_succeed(host, "! ldconfig -p | grep -q libmagrathea-serviceid")
                guest_succeed(host, "echo /usr/local/lib | tee /etc/ld.so.conf.d/usr-local.conf && ldconfig")
            out = guest_succeed(host, "ldconfig -p | grep libmagrathea-serviceid; ls -l /usr/local/lib /usr/local/include; "
                                      "cat /usr/local/lib/pkgconfig/libmagrathea-serviceid.pc")
            print(out)
            assert "/usr/local/lib/libmagrathea-serviceid.so.0" in out, out
            out = guest_succeed(host, "python3 -I -c 'import ctypes; "
                                      "print(ctypes.CDLL(\"libmagrathea-serviceid.so.0\").magrathea_serviceid_abi_version())'")
            assert out.strip() == "0", out
            guest_succeed(host, "rm -rf /usr/local/lib/libmagrathea-serviceid* /usr/local/lib/pkgconfig/libmagrathea-serviceid.pc "
                                "/usr/local/include/magrathea_serviceid.h /etc/ld.so.conf.d/usr-local.conf && ldconfig")

        with subtest("a host with magrathea install refuses the package"):
            guest_succeed(host, "/root/magrathea install")
            rc, out = pm("install", "/tmp/magrathea.${format}")
            print(out)
            assert rc != 0 and "magrathea uninstall" in out, out
            if ${if selinux then "True" else "False"}:
                rc, out = guest_execute(host, "journalctl -k --no-pager | grep -i 'avc:.*denied' || true")
                print(f"===== AVC =====\n{out}\n=====")
                assert "denied" not in out, out
    except Exception:
        guest_diagnose(host)
        raise
  '';
}
