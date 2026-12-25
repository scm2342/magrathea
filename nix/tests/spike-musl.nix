# The spike of plan 66 §9 (question 575): does libmagrathea-serviceid load and operate on musl? The library for musl
# (amd64) on the image of Alpine 3.23 (nested QEMU, the setup of pkg-alpine): the C test of the library (built with the
# musl of nixpkgs, without AddressSanitizer) loads it with the dynamic linker of Alpine, and Python of Alpine loads it
# with ctypes (dlopen). Both run the cases of magrathea-serviceid testheader, the threads and the fork case. The files
# of nixpkgs name the libc libc.so; Alpine names it libc.musl-x86_64.so.1: patchelf changes the name and the
# interpreter. Not in check (legacyPackages.spikes). The result (plan 66 §9): musl does not load the library.
{
  foreign,
  # The library for musl (nix/serviceid-lib.nix with pkgsCross.musl64).
  serviceidLib,
  # The C test abi_test, built for musl.
  abiTest,
  # The static binary magrathea-serviceid (testheader).
  serviceid,
}:
{
  name = "spike-musl";

  nodes.host = foreign.hostModule;

  testScript = ''
    ${foreign.python}

    start_all()
    host.wait_for_unit("multi-user.target")
    try:
        with subtest("the image of Alpine boots"):
            boot_guest(host, "${foreign.images.alpine323}", doas=True)
            print(guest_succeed(host, "cat /etc/os-release; ls -l /lib/ld-musl-* /lib/libc.musl-*; "
                                      "command -v python3 && python3 --version"))
        with subtest("the files"):
            guest_succeed(host, "mkdir -p /tmp/s && chmod 0777 /tmp/s")
            guest_copy(host, "${serviceidLib}/lib/libmagrathea-serviceid.so.0", "/tmp/s/libmagrathea-serviceid.so.0")
            guest_copy(host, "${abiTest}/bin/abi_test", "/tmp/s/abi_test")
            guest_copy(host, "${abiTest}/share/abi_test.py", "/tmp/s/abi_test.py")
            guest_copy(host, "${serviceid}/bin/magrathea-serviceid", "/tmp/s/magrathea-serviceid")
            print(guest_succeed(host, "cd /tmp/s && ls -l && ./magrathea-serviceid help 2>&1 | head -n 3 || true"))
            print(guest_succeed(host, "ldd /tmp/s/abi_test; ldd /tmp/s/libmagrathea-serviceid.so.0 || true"))

        def headers():
            guest_succeed(host, "cd /tmp/s && rm -rf th && ./magrathea-serviceid testheader -out th > /dev/null && "
                                "python3 -I -c 'import json; [print(c[\"file\"], c[\"reason\"] or \"-\", c[\"remote\"]) "
                                "for c in json.load(open(\"th/cases.json\"))[\"cases\"]]' > cases.txt")

        with subtest("C: the C test with the dynamic linker of Alpine"):
            headers()
            # The output goes to a file: a crash of the process can end the ssh session before it reads the output.
            print(guest_succeed(host, "cd /tmp/s && (LD_LIBRARY_PATH=/tmp/s timeout 300 ./abi_test th cases.txt "
                                      "> c.out 2>&1; echo rc=$? >> c.out) || true; sleep 1; cat c.out"))
        with subtest("Python: the Python test with ctypes (dlopen)"):
            headers()
            print(guest_succeed(host, "cd /tmp/s && (timeout 300 python3 -I abi_test.py "
                                      "/tmp/s/libmagrathea-serviceid.so.0 th > p.out 2>&1; echo rc=$? >> p.out) "
                                      "|| true; sleep 1; cat p.out"))
        # The result of the spike (2026-12-25, Go 1.27, Alpine 3.23): musl does not load a c-shared library of Go.
        # The C test stops with SIGSEGV when the library loads (probably the start of the Go runtime: musl gives no
        # argc and argv to the init functions of a library); dlopen refuses the library (its TLS model is
        # initial-exec). The test expects
        # this result: when a later Go or musl changes it, the test fails, and plan 66 §9 gets a new decision.
        with subtest("the result: musl does not load the library"):
            guest_succeed(host, "grep -qx rc=139 /tmp/s/c.out")
            guest_succeed(host, "grep -q 'initial-exec TLS resolves to dynamic definition' /tmp/s/p.out")
    except Exception:
        guest_diagnose(host)
        raise
  '';
}
