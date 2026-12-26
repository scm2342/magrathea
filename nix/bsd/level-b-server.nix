# Level B of OpenBSD and FreeBSD, the server node (plan 57 §7 and step l, ADR-0087). Part 1: a cluster of two NixOS
# nodes (n1 with an offline root, n2) and the BSD as the third voter (`magrathea install -server`,
# magrathea-server-join): Raft, the signer as its own user, the report of the key protection "file", a change set,
# the zone in unbound, and the loss of n1 (the BSD and n2 have the quorum). Part 2: a new network with the BSD as its
# only node (magrathea-server-init) and a NixOS device. The BSD is behind the NAT of QEMU: the host forwards the API
# and the Nebula port 4242 into it, and the endpoint of the BSD is the address of the host. SSH never uses an agent of
# the host.
{
  magratheaModule,
  magrathea,
  # The binary for the BSD (amd64) and the test image (nix/bsd/<os>-image.nix).
  bsdMagrathea,
  image,
  os,
}:
let
  guest = import ./guest.nix { inherit os image; };
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
  server = {
    imports = [ common ];
    services.magrathea.server.enable = true;
  };
in
{
  name = "bsd-level-b-server-${os}";

  nodes = {
    n1 = server;
    n2 = server;
    laptop =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.agent.enable = true;
        services.magrathea.agent.users = [ "alice" ];
        users.users.alice.isNormalUser = true;
        environment.systemPackages = [ pkgs.oath-toolkit ];
      };
    # The device of part 2.
    dev =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.agent.enable = true;
        environment.systemPackages = [ pkgs.curl ];
      };
    host = guest.hostModule;
  };

  testScript = ''
    import base64
    import re
    import shlex

    start_all()
    for m in (n1, n2, laptop, dev, host):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    def ip_of(m):
        found = re.search(r"inet (\S+)/", m.succeed("ip -4 -o addr show dev eth1"))
        assert found is not None
        return found.group(1)

    def copy(src, path, dst, dpath, mode="0644"):
        data = base64.b64encode(src.succeed(f"cat {path}").encode()).decode()
        dst.succeed(f"echo {data} | base64 -d > {dpath} && chmod {mode} {dpath}")

    ${guest.python}
    SBIN = "/usr/local/sbin"

    def revision(m):
        return m.succeed("curl -sf http://127.0.0.1:9464/metrics | sed -n 's/^magrathea_revision //p'").strip()

    def diagnose():
        for m in (n1, n2, laptop, dev):
            for unit in ("magrathea-agent", "magrathea-server", "magrathea-server-nebula"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 25")
                show(f"{m.name} {unit}", out)
        if host.execute("test -e /root/vm.qcow2")[0] == 0:
            show("the BSD", bsd("tail -n 80 /var/log/magrathea-server.log; ps -axo uid,pid,args | grep magrathea; "
                                "ifconfig; ls -la /var/db/magrathea-server /var/db/magrathea-signer /var/run/magrathea-signer; "
                                f"{BSD_UNBOUND_CONTROL} list_forwards; dmesg | tail -n 20", check=False))
            _, out = host.execute("tail -n 40 /root/console.log")
            show("the console of the BSD", out)

    used_codes = []

    def login(step_up=False):
        code = laptop.succeed("oathtool --totp -b $(cat /home/alice/totp)").strip()
        while code in used_codes:
            laptop.sleep(5)
            code = laptop.succeed("oathtool --totp -b $(cat /home/alice/totp)").strip()
        used_codes.append(code)
        flag = "-step-up " if step_up else ""
        laptop.succeed(f"echo {code} | " + as_alice(f"magrathea login {flag}-password-file /tmp/pass"))

    def alice(cmd):
        return laptop.succeed(as_alice("magrathea " + cmd))

    def node_list():
        out = alice("admin -yes node list")
        show("node list", out)
        return out

    ips = {m.name: ip_of(m) for m in (n1, n2, host)}

    try:
        with subtest("n1 with an offline root, the laptop of the owner, n2 joins"):
            n1.succeed("echo 'root passphrase' > /tmp/pass && chmod 0644 /tmp/pass")
            n1.succeed("magrathea-server-init -network home -owner alice -node-name n1 "
                       f"-endpoint {ips['n1']} -cidr4 10.87.0.0/16 -root-on-node -root-key /tmp/root.key "
                       "-root-passphrase-file /tmp/pass")
            n1.wait_for_open_port(4242)
            copy(n1, "/var/lib/magrathea-server/owner.mgjoin", laptop, "/tmp/owner.mgjoin")
            laptop.succeed("magrathea-join -yes -name laptop /tmp/owner.mgjoin")
            laptop.wait_for_file("/run/magrathea-agent/agent.sock")
            copy(n1, "/tmp/root.key", laptop, "/tmp/root.key")
            copy(n1, "/tmp/pass", laptop, "/tmp/rootpass")
            laptop.succeed("echo 'a long password of alice' > /tmp/pass && chmod 0644 /tmp/pass")
            laptop.succeed(
                "mkfifo /tmp/code && chmod 0666 /tmp/code && "
                "(" + as_alice("magrathea credential -password-file /tmp/pass -totp-secret-out /home/alice/totp setup")
                + " 0<>/tmp/code > /tmp/setup.out 2>&1; echo $? > /tmp/setup.rc) & "
                "for i in $(seq 600); do test -s /home/alice/totp && break; sleep 0.1; done; "
                "oathtool --totp -b $(cat /home/alice/totp) > /tmp/code; "
                "for i in $(seq 600); do test -s /tmp/setup.rc && break; sleep 0.1; done"
            )
            assert laptop.succeed("cat /tmp/setup.rc").strip() == "0", laptop.succeed("cat /tmp/setup.out")
            used_codes.append(laptop.succeed("oathtool --totp -b $(cat /home/alice/totp)").strip())
            login()
            fp = re.search(r"Network fingerprint ([0-9a-f]{64})", node_list())
            assert fp is not None
            fingerprint = fp.group(1)
            n2.succeed(f"magrathea-server-join prepare -name n2 -endpoint {ips['n2']}")
            copy(n2, "/var/lib/magrathea-server/join-request.mgnode", laptop, "/tmp/n2.mgnode")
            login(step_up=True)
            alice("admin -yes node add -voter -root-key /tmp/root.key -root-passphrase-file /tmp/rootpass /tmp/n2.mgnode")
            n2.succeed(f"magrathea-server-join complete -fingerprint {fingerprint} https://{ips['n1']}:4242")
            n2.wait_for_open_port(4242)
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes node list") + " | grep -E '^n2 +voter +raft voter'",
                                       timeout=180)

        with subtest("the BSD boots; install -server"):
            boot_bsd(host, forwards=[("tcp", 4242), ("udp", 4242)])
            show("the BSD", bsd("uname -srm"))
            bsd_copy("${bsdMagrathea}/bin/*/magrathea", "/root/magrathea")
            show("install -server", bsd("chmod 0755 /root/magrathea && /root/magrathea install -server"))
            show("unbound", bsd(f"{BSD_UNBOUND_START}; {BSD_UNBOUND_CONTROL} status"))
            # Before the join: only the service, no signer and no server.
            out = bsd("ps -axo uid,args | grep '[m]agrathea'")
            show("the processes before the join", out)
            assert "service -server" in out and "signer -dir" not in out, out

        with subtest("the BSD joins as the third voter"):
            show("prepare", bsd(f"{SBIN}/magrathea-server-join prepare -name bsd -endpoint {ips['host']}"))
            host.succeed(f"scp -P 2222 {BSD_SSH_OPTS} root@127.0.0.1:/var/db/magrathea-server/join-request.mgnode "
                         "/root/bsd.mgnode")
            copy(host, "/root/bsd.mgnode", laptop, "/tmp/bsd.mgnode")
            login(step_up=True)
            alice("admin -yes node add -voter -root-key /tmp/root.key -root-passphrase-file /tmp/rootpass /tmp/bsd.mgnode")
            show("complete", bsd(f"{SBIN}/magrathea-server-join complete -fingerprint {fingerprint} "
                                 f"https://{ips['n1']}:4242"))
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes node list") + " | grep -E '^bsd +voter +raft voter'",
                                       timeout=300)
            # Plan 57 step i, ADR-0100: the signer and the server process of the BSD keep their wrapping keys in
            # files; the list warns. The key protection comes with the first version report of the node, some
            # seconds after it is a voter: wait.
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes node list") +
                                       " | grep -q 'the keys of bsd have their wrapping keys in files'", timeout=120)
            out = node_list()
            assert "the keys of bsd have their wrapping keys in files" in out, out
            # n1 (NixOS, no TPM) has only the warning of the host key, not the ones of files or of plain keys.
            assert "the keys of n1 have" not in out and "the keys of n1 are plain" not in out, out
            # The three processes with their users (ADR-0049).
            # ps cuts long user names: the UIDs.
            signer_uid, server_uid = bsd("id -u _magrathea_signer; id -u _magrathea_server").split()
            ps = bsd("ps -axo uid,args | grep '[m]agrathea'")
            show("the processes", ps)
            assert re.search(rf"^ *{signer_uid} +\S+ signer -dir", ps, re.M), ps
            assert re.search(rf"^ *{server_uid} +\S+ server run", ps, re.M), ps
            assert re.search(r"^ *0 +\S+ nebula -config", ps, re.M), ps
            show("the folders", bsd("ls -ld /var/db/magrathea-signer /var/db/magrathea-server /var/db/magrathea-backup "
                                    "/var/run/magrathea-signer /var/run/magrathea-server; "
                                    "ls -l /var/db/magrathea-signer/wrapping-key"))

        with subtest("a change set reaches the BSD; the zone in unbound"):
            login()
            alice("admin -yes group create on-bsd")
            rev = revision(n1)
            host.wait_until_succeeds(BSD_SSH + shlex.quote(f"{BSD_GET} http://127.0.0.1:9464/metrics | "
                                                           f"grep -q '^magrathea_revision {rev}$'"), timeout=120)
            bsd_wait("host n1.home.internal 127.0.0.1 | grep -q 10.87.0.1", timeout=120)
            show("unbound", bsd(f"{BSD_UNBOUND_CONTROL} list_forwards; host bsd.home.internal 127.0.0.1"))

        with subtest("the loss of n1: n2 and the BSD have the quorum"):
            n1.succeed("systemctl stop magrathea-server.path magrathea-server-nebula.path magrathea-server "
                       "magrathea-server-nebula")
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes group create without-n1"), timeout=240)
            rev = revision(n2)
            host.wait_until_succeeds(BSD_SSH + shlex.quote(f"{BSD_GET} http://127.0.0.1:9464/metrics | "
                                                           f"grep -q '^magrathea_revision {rev}$'"), timeout=120)
            n1.succeed("systemctl start magrathea-server.path magrathea-server-nebula.path")
            n1.wait_for_open_port(4242)
            n1.wait_until_succeeds(f"curl -sf http://127.0.0.1:9464/metrics | grep -q '^magrathea_revision {rev}$'",
                                   timeout=180)
            # A restart of the service of the BSD: one set of processes, the node is a voter again.
            bsd("rcctl restart magrathea_server" if BSD_OPENBSD else "service magrathea_server restart")
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes node list") + " | grep -E '^bsd +voter +raft voter'",
                                       timeout=180)
            bsd_wait("test $(ps -axo args | grep -c '[s]igner -dir') -eq 1 && "
                     "test $(ps -axo args | grep -c '[s]erver run') -eq 1", timeout=60)
            show("the processes after the restart", bsd("ps -axo uid,args | grep '[m]agrathea'"))

        with subtest("a new network with the BSD as its only node, and a NixOS device"):
            # S-374: without -yes it asks for the name of the network; a wrong answer removes nothing.
            out = bsd(f"echo wrong | {SBIN}/magrathea uninstall -server -purge", check=False)
            assert "not confirmed" in out, out
            bsd("test -e /var/db/magrathea-signer && test -e /var/db/magrathea-server/node.json")
            show("uninstall -purge", bsd(f"{SBIN}/magrathea uninstall -server -purge -yes"))
            bsd("test ! -e /var/db/magrathea-signer && test ! -e /var/db/magrathea-server")
            bsd_copy("${bsdMagrathea}/bin/*/magrathea", "/root/magrathea")
            bsd("/root/magrathea install -server")
            show("init", bsd(f"{SBIN}/magrathea-server-init -network lab -owner bob -node-name b1 "
                             f"-endpoint {ips['host']} -cidr4 10.88.0.0/16 -no-offline-root"))
            bsd_wait("test -s /var/db/magrathea-server/owner.mgjoin", timeout=60)
            # The NAT of QEMU accepts the connection before the server listens: wait for the API in the BSD.
            bsd_wait("nc -z 127.0.0.1 4242", timeout=120)
            host.succeed(f"scp -P 2222 {BSD_SSH_OPTS} root@127.0.0.1:/var/db/magrathea-server/owner.mgjoin /root/lab.mgjoin")
            copy(host, "/root/lab.mgjoin", dev, "/tmp/lab.mgjoin")
            dev.succeed("magrathea-join -yes -name dev /tmp/lab.mgjoin")
            dev.wait_until_succeeds("curl -sk --max-time 5 -o /dev/null https://10.88.0.1:4242/healthz", timeout=240)
            show("dev status", dev.succeed("magrathea status"))
            bsd_wait("host b1.lab.internal 127.0.0.1 | grep -q 10.88.0.1", timeout=120)
    except Exception:
        diagnose()
        raise
  '';
}
