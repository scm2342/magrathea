# Phase 8a (plan 42 §2.4, §2.5, question 310): the apk package magrathea-agent on Alpine (OpenRC, no systemd). The
# OpenRC service runs `magrathea service`: root supervises the agent (the user magrathea) and Nebula (the user
# magrathea-nebula). The test installs the package, joins, checks the users of the processes and the plain key files
# (no systemd credentials; question 302), disconnects and connects, kills the agent (Nebula continues), updates,
# restarts the service, and removes the package (the state stays).
{
  magratheaModule,
  magrathea,
  foreign,
  # The directories of the apk packages: the first build and a second build (an update).
  pkg,
}:
{
  name = "pkg-alpine";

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
    overlay = "wget -q -T 5 --no-check-certificate -O /dev/null https://10.87.0.1:4242/healthz"

    # The patterns have a bracket ("magrathea [n]ebula"): else pgrep finds the shell of the command itself.
    def user_of(pattern):
        return guest_succeed(host, f"stat -c %U /proc/$(pgrep -f '{pattern}' | head -n 1)").strip()

    try:
        with subtest("the image of Alpine boots, SSH answers, doas operates"):
            boot_guest(host, "${foreign.images.alpine323}", doas=True)
            print(guest_succeed(host, "cat /etc/os-release; rc-status --runlevel; id"))
            guest_copy(host, "${pkg.agent}/*.apk", "/tmp/magrathea-agent.apk")
            guest_copy(host, "${pkg.update}/*.apk", "/tmp/magrathea-agent-update.apk")
            data = server.succeed("base64 -w0 /var/lib/magrathea-server/owner.mgjoin").strip()
            guest_succeed(host, f"echo {data} | base64 -d > /tmp/owner.mgjoin")

        with subtest("the package installs; the service starts the agent in the mode not joined"):
            print(guest_succeed(host, "apk add --allow-untrusted /tmp/magrathea-agent.apk"))
            print(guest_succeed(host, "magrathea version; rc-update show default | grep magrathea"))
            guest_succeed(host, "rc-service magrathea status")
            host.wait_until_succeeds(GUEST_SSH + " test -S /run/magrathea-agent/agent.sock", timeout=30)
            assert user_of("magrathea [a]gent") == "magrathea"

        with subtest("the join, the tunnel, the users of the processes, the plain key files"):
            print(guest_succeed(host, "magrathea-join -yes -name guest /tmp/owner.mgjoin"))
            host.wait_until_succeeds(GUEST_SSH + " " + overlay, timeout=120)
            print(guest_succeed(host, "magrathea status"))
            assert user_of("magrathea [n]ebula") == "magrathea-nebula"
            assert user_of("magrathea [a]gent") == "magrathea"
            assert user_of("magrathea [s]ervice") == "root"
            out = guest_succeed(host, "ls -l /var/lib/magrathea /var/lib/magrathea/keys")
            print(out)
            guest_succeed(host, "test -f /var/lib/magrathea/keys/nebula.key && test -f /var/lib/magrathea/keys/signing.key")
            guest_succeed(host, "test $(stat -c %a /var/lib/magrathea/keys/signing.key) = 600")

        with subtest("disconnect and connect"):
            guest_succeed(host, "magrathea disconnect")
            host.wait_until_fails(GUEST_SSH + " " + overlay, timeout=60)
            guest_succeed(host, "! pgrep -f 'magrathea [n]ebula'")
            guest_succeed(host, "magrathea connect")
            host.wait_until_succeeds(GUEST_SSH + " " + overlay, timeout=120)

        with subtest("a crash of the agent: Nebula continues, the agent starts again"):
            nebula = guest_succeed(host, "pgrep -f 'magrathea [n]ebula'").strip()
            guest_succeed(host, "kill -9 $(pgrep -f 'magrathea [a]gent')")
            host.wait_until_succeeds(GUEST_SSH + " " + shlex.quote("pgrep -f 'magrathea [a]gent'"), timeout=30)
            assert guest_succeed(host, "pgrep -f 'magrathea [n]ebula'").strip() == nebula
            guest_succeed(host, overlay)

        with subtest("an update restarts the service with the new build"):
            before = guest_succeed(host, "pgrep -f 'magrathea [s]ervice'").strip()
            print(guest_succeed(host, "apk add --allow-untrusted /tmp/magrathea-agent-update.apk"))
            host.wait_until_succeeds(GUEST_SSH + " " + shlex.quote("pgrep -f 'magrathea [s]ervice'"), timeout=30)
            after = guest_succeed(host, "pgrep -f 'magrathea [s]ervice'").strip()
            assert before != after, (before, after)
            print(guest_succeed(host, "apk info -v magrathea-agent"))
            host.wait_until_succeeds(GUEST_SSH + " " + overlay, timeout=120)

        with subtest("remove keeps the state"):
            out = guest_succeed(host, "apk del magrathea-agent")
            print(out)
            assert "magrathea forget" in out, out
            guest_succeed(host, "! pgrep -f 'usr/bin/[m]agrathea'")
            guest_succeed(host, "test -f /var/lib/magrathea/agent.json")
    except Exception:
        guest_diagnose(host)
        raise
  '';
}
