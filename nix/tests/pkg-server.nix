# Release 0.37 (plan 42 step h, questions 360, 367 to 370): the package magrathea-server on the image of a distribution
# (deb: Debian 13, Ubuntu 24.04; rpm: Fedora 43 with SELinux enforcing). The guest (nested QEMU in the node host) is a
# server node: its port 4242 (TCP and UDP) is the port 4242 of the node host. The test installs the packages magrathea
# and magrathea-server (the agent of a device stays off), makes a network with magrathea-server-init, joins the laptop
# (a NixOS device) through the node host, updates both packages to a second build (the processes of the server
# restart), checks the refusal of `magrathea install -server`, removes the package (the state stays) and purges it
# (deb: the state goes), and moves a node of `magrathea install -server` to the packages (the node starts with its
# state).
{
  magratheaModule,
  magrathea,
  foreign,
  name,
  image,
  format,
  # The directories of the packages: magrathea, server (the first build), update and serverUpdate (a second build).
  pkg,
  selinux ? false,
  deps ? [ ],
}:
{
  inherit name;

  nodes = {
    host =
      { lib, ... }:
      {
        imports = [ foreign.hostModule ];
        # The port of the server node in the guest (forwarded by QEMU).
        networking.firewall.allowedTCPPorts = [ 4242 ];
        networking.firewall.allowedUDPPorts = [ 4242 ];
      };
    laptop = {
      imports = [ magratheaModule ];
      services.magrathea.package = magrathea;
      services.magrathea.agent.enable = true;
    };
  };

  testScript = ''
    import re
    ${foreign.python}

    start_all()
    host.wait_for_unit("multi-user.target")
    laptop.wait_for_unit("multi-user.target")
    found = re.search(r"inet (\S+)/", host.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    host_ip = found.group(1)
    overlay = "curl -sk --max-time 5 -o /dev/null https://10.87.0.1:4242/healthz"

    def copy(src, dst):
        host.succeed(f"scp -P 2222 -i /root/guest_key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
                     f"-o LogLevel=ERROR {src} test@127.0.0.1:{dst}")

    def pm(op, arg):
        cmd = {
            "deb": {"install": "DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends install ",
                    "remove": "DEBIAN_FRONTEND=noninteractive apt-get -y -q remove ",
                    "purge": "DEBIAN_FRONTEND=noninteractive apt-get -y -q purge "},
            "rpm": {"install": "rpm -Uvh ", "remove": "rpm -e ", "purge": "rpm -e "},
        }["${format}"][op]
        return guest_execute(host, cmd + arg + " 2>&1")

    def pids():
        return {u: guest_succeed(host, f"systemctl show -p MainPID --value {u}").strip()
                for u in ("magrathea-signer", "magrathea-server", "magrathea-server-nebula")}

    def server_active():
        guest_succeed(host, "for i in $(seq 120); do systemctl is-active --quiet magrathea-server && "
                            "curl -sk --max-time 5 -o /dev/null https://127.0.0.1:4242/healthz && exit 0; sleep 1; done; "
                            "exit 1")

    try:
        with subtest("the image boots, and SSH answers"):
            boot_guest(host, "${image}", memory=2048, ports=(4242,))
            print(guest_succeed(host, "cat /etc/os-release; systemctl --version | head -n 1"))
            for d, dst in (("${pkg.magrathea}", "/tmp/magrathea.${format}"), ("${pkg.server}", "/tmp/server.${format}"),
                           ("${pkg.update}", "/tmp/magrathea-update.${format}"),
                           ("${pkg.serverUpdate}", "/tmp/server-update.${format}")):
                copy(f"{d}/*.${format}", dst)
            if ${if selinux then "True" else "False"}:
                assert guest_succeed(host, "getenforce").strip() == "Enforcing"
            deps = "${toString deps}".split()
            for i, d in enumerate(deps):
                copy(d, f"/tmp/dep{i}.${format}")
            if deps:
                print(guest_succeed(host, "rpm -Uvh /tmp/dep*.${format}" if "${format}" == "rpm" else
                                          "dpkg -i /tmp/dep*.${format}"))

        with subtest("the packages install; the agent of a device stays off; the server waits for its state"):
            rc, out = pm("install", "/tmp/magrathea.${format} /tmp/server.${format}")
            print(out)
            assert rc == 0, out
            guest_succeed(host, "systemctl is-enabled magrathea-server.path magrathea-signer.path "
                                "magrathea-server-nebula.path")
            guest_succeed(host, "! systemctl is-active --quiet magrathea-server")
            guest_succeed(host, "! systemctl is-active --quiet magrathea-agent")
            guest_succeed(host, "! systemctl is-enabled --quiet magrathea-agent.path")
            guest_succeed(host, "test -d /var/lib/magrathea-server && getent passwd magrathea-signer")
            # Plan 44 §3.6: the spool folder of the automatic backups.
            assert guest_succeed(host, "stat -c '%a %U %G' /var/lib/magrathea-backup").strip() == "2750 magrathea magrathea-backup"
            # The packages of the role: `magrathea install -server` refuses the host.
            rc, out = guest_execute(host, "/usr/bin/magrathea install -server 2>&1")
            print(out)
            assert rc != 0 and "the package" in out, out

        with subtest("magrathea-server-init makes the network; the signer keeps its keys encrypted"):
            print(guest_succeed(host, "magrathea-server-init -network home -owner alice -node-name n1 "
                                      f"-endpoint {host_ip} -cidr4 10.87.0.0/16 -no-offline-root"))
            server_active()
            guest_succeed(host, "systemctl is-active magrathea-signer magrathea-server-nebula")
            guest_succeed(host, "test -f /var/lib/magrathea-signer/wrapping-key.cred")
            if ${if selinux then "True" else "False"}:
                # Without a terminal, ausearch reads the log from stdin and waits: </dev/null and --input-logs. An empty
                # output is not a pass: ausearch says "<no matches>" when there is no denial.
                rc, out = guest_execute(host, "timeout 60 ausearch --input-logs -m AVC -ts boot </dev/null 2>&1 || true")
                print(out)
                assert "denied" not in out and out.strip() != "", out

        with subtest("a device joins through the node host"):
            data = guest_succeed(host, "base64 -w0 /var/lib/magrathea-server/owner.mgjoin").strip()
            laptop.succeed(f"echo {data} | base64 -d > /tmp/owner.mgjoin")
            laptop.succeed("magrathea-join -yes -name laptop /tmp/owner.mgjoin")
            laptop.wait_until_succeeds(overlay, timeout=180)

        with subtest("an update of both packages restarts the processes of the server"):
            before = pids()
            rc, out = pm("install", "/tmp/magrathea-update.${format} /tmp/server-update.${format}")
            print(out)
            assert rc == 0, out
            server_active()
            after = pids()
            print(f"the processes before {before}, after {after}")
            for u in before:
                assert before[u] != after[u], f"{u} did not restart: {before} {after}"
            laptop.wait_until_succeeds(overlay, timeout=180)
            guest_succeed(host, "! systemctl is-active --quiet magrathea-agent")

        with subtest("the removal keeps the state; the next installation starts the node with it"):
            rc, out = pm("remove", "magrathea-server")
            print(out)
            assert rc == 0 and "magrathea admin node remove" in out, out
            guest_succeed(host, "! systemctl is-active --quiet magrathea-server")
            guest_succeed(host, "test -f /var/lib/magrathea-server/node.json")
            rc, out = pm("install", "/tmp/server-update.${format}")
            assert rc == 0, out
            server_active()
            laptop.wait_until_succeeds(overlay, timeout=180)

        with subtest("purge (deb) deletes the state of the node; rpm keeps it (no purge)"):
            rc, out = pm("purge", "magrathea-server")
            print(out)
            assert rc == 0, out
            if "${format}" == "deb":
                guest_succeed(host, "test ! -e /var/lib/magrathea-server && test ! -e /var/lib/magrathea-signer")
            else:
                guest_succeed(host, "test -f /var/lib/magrathea-server/node.json")
                guest_succeed(host, "rm -rf /var/lib/magrathea-server /var/lib/magrathea-signer")

        with subtest("a node of magrathea install -server moves to the packages and keeps its state"):
            if "${format}" == "deb":
                # S-155: a removed package (state rc) whose purge comes later, under a node of install -server.
                rc, out = pm("install", "/tmp/server-update.${format}")
                assert rc == 0, out
                rc, out = pm("remove", "magrathea-server")
                assert rc == 0, out
                guest_succeed(host, "rm -rf /var/lib/magrathea-server/* /var/lib/magrathea-signer")
            rc, out = pm("remove", "magrathea")
            print(out)
            assert rc == 0, out
            copy("${magrathea}/bin/magrathea", "/tmp/magrathea-bin")
            guest_succeed(host, "install -m 0755 /tmp/magrathea-bin /root/magrathea && /root/magrathea install -server")
            print(guest_succeed(host, "magrathea-server-init -network home -owner alice -node-name n1 "
                                      f"-endpoint {host_ip} -cidr4 10.87.0.0/16 -no-offline-root"))
            server_active()
            if "${format}" == "deb":
                # S-155: the purge of the removed package keeps the state that install -server uses.
                print(guest_succeed(host, "dpkg --purge magrathea-server 2>&1"))
                guest_succeed(host, "test -f /var/lib/magrathea-server/node.json")
                server_active()
            # The packages refuse the host of `magrathea install -server`; uninstall -server keeps the state.
            rc, out = pm("install", "/tmp/magrathea-update.${format} /tmp/server-update.${format}")
            print(out)
            assert rc != 0 and "uninstall" in out, out
            guest_succeed(host, "/usr/local/bin/magrathea uninstall -server")
            rc, out = pm("install", "/tmp/magrathea-update.${format} /tmp/server-update.${format}")
            print(out)
            assert rc == 0, out
            server_active()
            guest_succeed(host, "test -f /var/lib/magrathea-server/node.json")
    except Exception:
        guest_diagnose(host)
        raise
  '';
}
