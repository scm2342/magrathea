# Release 0.56 (ADR-0100, plan 69 §3): the keys of the server process encrypted with two wrapping keys in systemd
# credentials. n1 has a TPM2 (a software TPM): the seal tpm, the report credential; n2 has none: the seal host, the
# report host and a warning. server init and server join write plain key files; the first start of the unit encrypts
# them. The three units that load nebula-key (the server, its Nebula, its bridges) start with the one credential. No
# plain key stays; the Nebula of the node starts again with the encrypted key, also after a reboot. Without the
# credential the server does not start; -make-wrapping-keys refuses a new key while encrypted key files are there.
{ magratheaModule, magrathea }:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
in
{
  name = "server-keys";

  nodes = {
    n1 = {
      imports = [ common ];
      virtualisation.tpm.enable = true;
      services.magrathea.server.enable = true;
    };
    n2 = {
      imports = [ common ];
      services.magrathea.server.enable = true;
    };
    laptop =
      { pkgs, ... }:
      {
        imports = [ common ];
        environment.systemPackages = [ pkgs.oath-toolkit ];
        services.magrathea.agent.enable = true;
        services.magrathea.agent.users = [ "alice" ];
        users.users.alice.isNormalUser = true;
      };
  };

  testScript = ''
    import re
    import shlex

    start_all()
    for m in (n1, n2, laptop):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    def ip_of(m):
        found = re.search(r"inet (\S+)/", m.succeed("ip -4 -o addr show dev eth1"))
        assert found is not None
        return found.group(1)

    def copy(src, path, dst, dpath):
        data = src.succeed(f"base64 -w0 {path}").strip()
        dst.succeed(f"echo -n {data} | base64 -d > {dpath} && chmod 0644 {dpath}")

    def diagnose():
        for m in (n1, n2):
            for unit in ("magrathea-server-key", "magrathea-server", "magrathea-server-nebula", "magrathea-signer",
                         "magrathea-server-wgbridge"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 40")
                show(f"{m.name} {unit}", out)
            _, out = m.execute("ls -la /var/lib/magrathea-server /var/lib/magrathea-server/keys")
            show(f"{m.name} files", out)

    D = "/var/lib/magrathea-server"

    def no_plain_key(m, credential=True):
        out = m.succeed(f"ls -la {D}/keys")
        show(f"{m.name} keys", out)
        m.fail(f"ls {D}/keys | grep -E '^(credential|credential-share|nebula)\\.key$|\\.tmp-'")
        names = ["credential-share.key.enc", "nebula.key.enc"] + (["credential.key.enc"] if credential else [])
        for f in names:
            m.succeed(f"test -s {D}/keys/{f}")
        assert m.succeed(f"stat -c %a {D}/keys/nebula.key.enc").strip() == "640"
        assert m.succeed(f"stat -c %a {D}/keys/credential-share.key.enc").strip() == "600"
        # No private key in plain text below the data directory (the keys, the generations, the state).
        m.fail(f"grep -rlE 'PRIVATE KEY|CREDENTIAL KEY|CREDENTIAL SHARE KEY' {D}")
        key = m.succeed(f"grep -E '^ +key:' {D}/nebula/current/nebula.yml").strip()
        assert key == f"key: {D}/keys/nebula.key.enc", key

    def lighthouse_reached(timeout=180):
        # A handshake with the Nebula of n1 (the lighthouse): the API of n1 through the overlay.
        laptop.wait_until_succeeds("curl -skf -o /dev/null https://10.87.0.1:4242/healthz", timeout=timeout)

    ips = {m.name: ip_of(m) for m in (n1, n2)}
    used_codes = []
    secret = "/home/alice/totp.secret"

    def login(step_up=False):
        code = laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip()
        while code in used_codes:
            laptop.sleep(5)
            code = laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip()
        used_codes.append(code)
        flag = "-step-up " if step_up else ""
        laptop.succeed(f"echo {code} | " + as_alice(f"magrathea login {flag}-password-file /tmp/pass"))

    def node_list():
        out = laptop.succeed(as_alice("magrathea admin -yes node list"))
        show("node list", out)
        return out

    try:
        with subtest("n1 (TPM): server init writes plain keys; the first start encrypts them"):
            n1.succeed("magrathea-server-init -network home -owner alice -node-name n1 "
                       f"-endpoint {ips['n1']} -cidr4 10.87.0.0/16 -no-offline-root")
            n1.wait_for_unit("magrathea-server.service")
            n1.wait_for_open_port(4242)
            show("n1 has-tpm2", n1.execute("systemd-creds has-tpm2")[1])
            assert n1.succeed(f"cat {D}/key-protection").strip() == "tpm"
            n1.succeed(f"test -s {D}/server-key.cred && test -s {D}/server-nebula-key.cred")
            n1.wait_until_succeeds(f"! test -e {D}/keys/nebula.key", timeout=120)
            no_plain_key(n1)
            n1.wait_for_unit("magrathea-server-nebula.service")
            n1.succeed("journalctl -u magrathea-server --no-pager | grep -q 'key files encrypted with the wrapping keys'")

        with subtest("the owner joins; the lighthouse answers through the overlay"):
            copy(n1, f"{D}/owner.mgjoin", laptop, "/tmp/owner.mgjoin")
            laptop.succeed("magrathea-join -yes -name laptop /tmp/owner.mgjoin")
            laptop.wait_for_file("/run/magrathea-agent/agent.sock")
            lighthouse_reached()
            laptop.succeed("echo 'correct horse battery staple' > /tmp/pass && chmod 0644 /tmp/pass")
            laptop.succeed(
                "mkfifo /tmp/code && chmod 0666 /tmp/code && "
                "(" + as_alice("magrathea credential -password-file /tmp/pass -totp-secret-out " + secret + " setup")
                + " 0<>/tmp/code > /tmp/setup.out 2>&1; echo $? > /tmp/setup.rc) & "
                "for i in $(seq 600); do test -s " + secret + " && break; sleep 0.1; done; "
                "oathtool --totp -b $(cat " + secret + ") > /tmp/code; "
                "for i in $(seq 600); do test -s /tmp/setup.rc && break; sleep 0.1; done"
            )
            assert laptop.succeed("cat /tmp/setup.rc").strip() == "0", laptop.succeed("cat /tmp/setup.out")
            used_codes.append(laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip())
            login()

        with subtest("n2 (no TPM) joins: plain keys of server join, then encrypted; the credential key from the share"):
            fp = re.search(r"Network fingerprint ([0-9a-f]{64})", node_list())
            assert fp is not None
            show("n2 prepare", n2.succeed(f"magrathea-server-join prepare -name n2 -endpoint {ips['n2']}"))
            copy(n2, f"{D}/join-request.mgnode", laptop, "/tmp/n2.mgnode")
            login(step_up=True)
            show("add n2", laptop.succeed(as_alice("magrathea admin -yes node add -voter /tmp/n2.mgnode")))
            n2.succeed(f"magrathea-server-join complete -fingerprint {fp.group(1)} https://{ips['n1']}:4242")
            n2.wait_for_unit("magrathea-server.service")
            n2.wait_for_open_port(4242)
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes node list") + " | grep -E '^n2 +voter +raft voter'",
                                       timeout=180)
            assert n2.succeed(f"cat {D}/key-protection").strip() == "host"
            # A voter is a credential node: n1 shares the credential key; n2 writes it only encrypted.
            n2.wait_until_succeeds(f"test -s {D}/keys/credential.key.enc", timeout=120)
            n2.wait_until_succeeds(f"! test -e {D}/keys/nebula.key", timeout=120)
            no_plain_key(n2)

        with subtest("the report: the weaker seal; a warning for n2 only"):
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes node list") +
                                       " | grep -q 'the wrapping keys of the keys of n2 are sealed only with the host key'",
                                       timeout=180)
            out = node_list()
            assert "keys of n1" not in out, out

        with subtest("the three units load nebula-key: the Nebula of the nodes and the bridge supervisor start again"):
            for m in (n1, n2):
                m.succeed("systemctl restart magrathea-server-nebula")
                m.wait_for_unit("magrathea-server-nebula.service")
                # The bridge supervisor of the node: its start loads the credential nebula-key (systemd checks the
                # name in the file).
                m.succeed("systemctl start magrathea-server-wgbridge.service")
                show(f"{m.name} wgbridge", m.succeed("systemctl status magrathea-server-wgbridge --no-pager || true"))
            lighthouse_reached()

        with subtest("a reboot of n2: the units start with the encrypted keys"):
            n2.shutdown()
            n2.start()
            n2.wait_for_unit("magrathea-server.service")
            n2.wait_for_unit("magrathea-server-nebula.service")
            n2.wait_for_open_port(4242)
            no_plain_key(n2)
            laptop.wait_until_succeeds(f"curl -skf -o /dev/null https://{ips['n2']}:4242/healthz", timeout=120)
            # n2 answers through its own Nebula (its overlay address).
            n2_ip = re.search(r"^n2 .*?(10\.87\.\d+\.\d+)", node_list(), re.M)
            if n2_ip is not None:
                laptop.wait_until_succeeds(f"curl -skf -o /dev/null https://{n2_ip.group(1)}:4242/healthz", timeout=180)

        with subtest("a reboot of n1: the credentials sealed with the TPM open again (SR-2026-12-26b, E-04)"):
            n1.shutdown()
            n1.start()
            n1.wait_for_unit("magrathea-server.service")
            n1.wait_for_unit("magrathea-server-nebula.service")
            n1.wait_for_open_port(4242)
            no_plain_key(n1)
            assert n1.succeed(f"cat {D}/key-protection").strip() == "tpm"
            laptop.wait_until_succeeds(f"curl -skf -o /dev/null https://{ips['n1']}:4242/healthz", timeout=120)

        with subtest("without the credentials the server does not start; -make-wrapping-keys refuses a new key"):
            n2.succeed("systemctl stop magrathea-server.path magrathea-server")
            cmd = ("runuser -u magrathea -- magrathea server run -dir /var/lib/magrathea-server "
                   "-signer-socket /run/magrathea-signer/signer.sock -metrics-listen= -dns=false")
            out = n2.fail(cmd + " 2>&1")
            show("no credential", out)
            assert "no wrapping keys" in out, out
            out = n2.fail(cmd + " -allow-plain-keys 2>&1")
            show("no credential, -allow-plain-keys", out)
            assert "is encrypted, and the server process has no wrapping key" in out, out
            no_plain_key(n2)
            n2.succeed(f"mv {D}/server-key.cred /root/server-key.cred")
            out = n2.fail(f"magrathea server -dir {D} -make-wrapping-keys 2>&1")
            show("make-wrapping-keys", out)
            assert "the keys of this node are lost" in out, out
            n2.fail(f"test -e {D}/server-key.cred")
            n2.succeed(f"mv /root/server-key.cred {D}/server-key.cred")
            n2.succeed("systemctl start magrathea-server.path magrathea-server")
            n2.wait_for_open_port(4242)
            no_plain_key(n2)
    except Exception:
        diagnose()
        raise
  '';
}
