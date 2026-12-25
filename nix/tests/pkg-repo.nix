# Question 444 (release 0.42): the signed package repositories (nix/repo.nix, nix/repo-sign.sh) on the image of a
# distribution (Debian 13: apt; Fedora 43: dnf). The host serves a repository with the packages of this build, signed
# with a test key, over HTTP (the guest reaches it at 10.0.2.2, the address of the host in the user network of QEMU).
# The guest follows the steps of doc/installation.md (only the address differs): with a wrong key, apt and dnf refuse
# the repository; with the key of the repository, they install magrathea and the minimal build is available. S-269:
# the key is a local file; a repository signed with another key, which also serves that key (forged/: an attacker
# who can write gh-pages), is refused. Plan 66 step (h): apt and dnf install the development package of the C
# library, with the library as its dependency.
{
  foreign,
  name,
  image,
  # deb or rpm.
  format,
  # The signed repository of the test (repo/ with magrathea-repo.asc) and another key (wrong-key.asc).
  repo,
  deps ? [ ],
}:
{
  inherit name;

  nodes.host =
    { pkgs, ... }:
    {
      imports = [ foreign.hostModule ];
      environment.systemPackages = [ pkgs.python3 ];
    };

  testScript = ''
    ${foreign.python}

    start_all()
    host.wait_for_unit("multi-user.target")
    # The repository on the port 8080 of the host: the guest reaches it at 10.0.2.2.
    host.succeed("systemd-run --unit repo -p WorkingDirectory=${repo} python3 -m http.server 8080 --bind 127.0.0.1")
    host.wait_for_open_port(8080)
    base = "http://10.0.2.2:8080"

    def copy(src, dst):
        host.succeed(f"scp -P 2222 -i /root/guest_key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
                     f"-o LogLevel=ERROR {src} test@127.0.0.1:{dst}")

    try:
        with subtest("the image boots; the test has no internet: the repositories of the distribution go"):
            boot_guest(host, "${image}", memory=2048)
            deps = "${toString deps}".split()
            for i, d in enumerate(deps):
                copy(d, f"/tmp/dep{i}.rpm")
            if deps:
                print(guest_succeed(host, "rpm -Uvh /tmp/dep*.rpm"))
            if "${format}" == "deb":
                guest_succeed(host, "rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*")
            else:
                guest_succeed(host, "rm -f /etc/yum.repos.d/*.repo")
            guest_succeed(host, f"curl -fsS {base}/magrathea-repo.asc > /dev/null")

        if "${format}" == "deb":
            sources = (f"Types: deb\nURIs: {base}/apt\nSuites: stable\nComponents: main\n"
                       "Signed-By: /etc/apt/keyrings/magrathea.asc\n")
            guest_succeed(host, f"printf '%s' '{sources}' > /etc/apt/sources.list.d/magrathea.sources")

            with subtest("apt refuses the repository with another key"):
                guest_succeed(host, f"install -d -m 0755 /etc/apt/keyrings && "
                                    f"curl -fsSL -o /etc/apt/keyrings/magrathea.asc {base}/wrong-key.asc")
                rc, out = guest_execute(host, "apt-get update 2>&1")
                print(out)
                # E-06: the text that doc/installation.md quotes.
                assert "is not signed" in out, out
                rc, out = guest_execute(host, "DEBIAN_FRONTEND=noninteractive apt-get -y install magrathea 2>&1")
                assert rc != 0, out

            with subtest("with the key of the repository, apt installs magrathea"):
                guest_succeed(host, f"curl -fsSL -o /etc/apt/keyrings/magrathea.asc {base}/magrathea-repo.asc")
                print(guest_succeed(host, "apt-get update 2>&1"))
                print(guest_succeed(host, "DEBIAN_FRONTEND=noninteractive apt-get -y install magrathea 2>&1"))
                print(guest_succeed(host, "magrathea version && apt-cache policy magrathea magrathea-agent"))
                guest_succeed(host, "systemctl is-active magrathea-agent.service")
                guest_succeed(host, "apt-cache show magrathea-agent magrathea-server")
                print(guest_succeed(host, "DEBIAN_FRONTEND=noninteractive apt-get -y install libmagrathea-serviceid-dev 2>&1"))
                out = guest_succeed(host, "dpkg-query -W libmagrathea-serviceid0 libmagrathea-serviceid-dev; "
                                          "ldconfig -p | grep libmagrathea-serviceid")
                print(out)
                assert "libmagrathea-serviceid.so.0 (libc6,x86-64)" in out, out

            with subtest("S-269: a forged repository with its own key is refused"):
                forged = sources.replace(f"{base}/apt", f"{base}/forged/apt")
                guest_succeed(host, f"printf '%s' '{forged}' > /etc/apt/sources.list.d/magrathea.sources")
                rc, out = guest_execute(host, "apt-get update 2>&1")
                print(out)
                assert "is not signed" in out, out
        else:
            # S-269: the key is a local file (gpgkey=file://), not the URL of the repository.
            conf = (f"[magrathea]\nname=Magrathea\nbaseurl={base}/rpm\nenabled=1\ngpgcheck=0\nrepo_gpgcheck=1\n"
                    "gpgkey=file:///etc/pki/rpm-gpg/magrathea.asc\n")
            guest_succeed(host, f"printf '%s' '{conf}' > /etc/yum.repos.d/magrathea.repo")

            with subtest("dnf refuses the repository with another key"):
                guest_succeed(host, f"curl -fsSL -o /etc/pki/rpm-gpg/magrathea.asc {base}/wrong-key.asc")
                rc, out = guest_execute(host, "dnf -y install magrathea 2>&1")
                print(out)
                assert rc != 0, out
                # E-06: the text that doc/installation.md quotes.
                assert "GPG signature verification error" in out, out
                guest_succeed(host, "! rpm -q magrathea")

            with subtest("with the key of the repository, dnf installs magrathea"):
                guest_succeed(host, f"curl -fsSL -o /etc/pki/rpm-gpg/magrathea.asc {base}/magrathea-repo.asc")
                guest_succeed(host, "dnf clean all")
                print(guest_succeed(host, "dnf -y install magrathea 2>&1"))
                print(guest_succeed(host, "magrathea version && rpm -q magrathea"))
                guest_succeed(host, "systemctl is-active magrathea-agent.service")
                guest_succeed(host, "dnf -q list --available magrathea-agent magrathea-server")
                print(guest_succeed(host, "dnf -y install libmagrathea-serviceid-devel 2>&1"))
                out = guest_succeed(host, "rpm -q libmagrathea-serviceid libmagrathea-serviceid-devel; "
                                          "ldconfig -p | grep libmagrathea-serviceid")
                print(out)
                assert "libmagrathea-serviceid.so.0 (libc6,x86-64)" in out, out

            with subtest("S-292: held server packages; the documented update takes them"):
                guest_succeed(host, "echo 'exclude=magrathea*' >> /etc/yum.repos.d/magrathea.repo")
                guest_succeed(host, "! dnf -q list --available magrathea-server")
                print(guest_succeed(host, "dnf -q --setopt=disable_excludes=magrathea list --available magrathea-server 2>&1"))
                guest_succeed(host, "sed -i '/^exclude=/d' /etc/yum.repos.d/magrathea.repo")

            with subtest("S-269: a forged repository with its own key is refused, also with -y"):
                guest_succeed(host, f"printf '%s' '{conf.replace('/rpm', '/forged/rpm')}' > /etc/yum.repos.d/magrathea.repo")
                guest_succeed(host, "dnf clean all")
                rc, out = guest_execute(host, "dnf -y install magrathea-server 2>&1")
                print(out)
                assert rc != 0, out
                assert "GPG signature verification error" in out, out
                guest_succeed(host, "! rpm -q magrathea-server")
    except Exception:
        guest_diagnose(host)
        raise
  '';
}
