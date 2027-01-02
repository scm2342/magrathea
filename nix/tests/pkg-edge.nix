# Release 0.37 (plan 42 step i, questions 361, 368, 369): the package magrathea-edge on the image of Fedora 43 (SELinux
# enforcing). The test installs the packages magrathea and magrathea-edge (the agent of a device stays off; the unit of
# the edge waits for its configuration), writes a configuration (the mode proxy on the port 8080), starts the edge
# (it answers /readyz: 200, a single replica without peers), updates both packages (the edge restarts), checks the
# refusal of `magrathea install -edge`, and removes the package (the configuration stays).
{
  magratheaModule,
  magrathea,
  foreign,
  image,
  format,
  # The directories of the packages: magrathea, edge (the first build), update and edgeUpdate (a second build).
  pkg,
  deps ? [ ],
}:
{
  name = "pkg-edge";

  nodes.host = foreign.hostModule;

  testScript = ''
    ${foreign.python}

    start_all()
    host.wait_for_unit("multi-user.target")

    def copy(src, dst):
        host.succeed(f"scp -P 2222 -i /root/guest_key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
                     f"-o LogLevel=ERROR {src} test@127.0.0.1:{dst}")

    def install(*files):
        return guest_execute(host, "rpm -Uvh " + " ".join(files) + " 2>&1")

    ready = "curl -s --max-time 3 -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/readyz"
    config = (
        "tls:\n  mode: proxy\nlisten: \":8080\"\nhosts:\n  - name: join.example.org\nnetworks:\n"
        "  - host: join.example.org\n    network: home\n    fingerprint: " + "ab" * 32 + "\n"
        "proxy:\n  trusted: [127.0.0.1/32]\n"
    )

    try:
        with subtest("the image boots, and SSH answers"):
            boot_guest(host, "${image}", memory=2048)
            for d, dst in (("${pkg.magrathea}", "/tmp/magrathea.${format}"), ("${pkg.edge}", "/tmp/edge.${format}"),
                           ("${pkg.update}", "/tmp/magrathea-update.${format}"),
                           ("${pkg.edgeUpdate}", "/tmp/edge-update.${format}")):
                copy(f"{d}/*.${format}", dst)
            assert guest_succeed(host, "getenforce").strip() == "Enforcing"
            deps = "${toString deps}".split()
            for i, d in enumerate(deps):
                copy(d, f"/tmp/dep{i}.${format}")
            if deps:
                print(guest_succeed(host, "rpm -Uvh /tmp/dep*.${format}"))

        with subtest("the packages install; the agent of a device stays off; the edge waits for its configuration"):
            rc, out = install("/tmp/magrathea.${format}", "/tmp/edge.${format}")
            print(out)
            assert rc == 0, out
            guest_succeed(host, "systemctl is-enabled magrathea-edge.service")
            guest_succeed(host, "! systemctl is-active --quiet magrathea-edge")
            guest_succeed(host, "! systemctl is-active --quiet magrathea-agent")
            rc, out = guest_execute(host, "/usr/bin/magrathea install -edge 2>&1")
            print(out)
            assert rc != 0 and "the package" in out, out

        with subtest("with its configuration, the edge runs and answers"):
            import base64
            b64 = base64.b64encode(config.encode()).decode()
            guest_succeed(host, f"echo {b64} | base64 -d > /etc/magrathea/edge.yaml && chmod 0644 /etc/magrathea/edge.yaml")
            guest_succeed(host, "timeout 60 systemctl start magrathea-edge")
            guest_succeed(host, "for i in $(seq 60); do code=$(" + ready + "); [ \"$code\" = 200 ] && exit 0; "
                                "sleep 1; done; exit 1")
            guest_succeed(host, "ps -o user:32= -C magrathea | grep -q magrathea-edge")
            # As in pkg-server.nix: --input-logs (else ausearch reads stdin), and an empty output is not a pass.
            rc, out = guest_execute(host, "timeout 60 ausearch --input-logs -m AVC -ts boot </dev/null 2>&1 || true")
            print(out)
            assert "denied" not in out and out.strip() != "", out

        with subtest("an update of both packages restarts the edge"):
            before = guest_succeed(host, "systemctl show -p MainPID --value magrathea-edge").strip()
            rc, out = install("/tmp/magrathea-update.${format}", "/tmp/edge-update.${format}")
            print(out)
            assert rc == 0, out
            after = guest_succeed(host, "systemctl show -p MainPID --value magrathea-edge").strip()
            assert before != after and after != "0", f"the edge did not restart: {before} {after}"

        with subtest("the removal stops the edge; the configuration stays"):
            rc, out = guest_execute(host, "rpm -e magrathea-edge 2>&1")
            print(out)
            assert rc == 0, out
            guest_succeed(host, "! systemctl is-active --quiet magrathea-edge")
            guest_succeed(host, "test -f /etc/magrathea/edge.yaml")
    except Exception:
        guest_diagnose(host)
        raise
  '';
}
