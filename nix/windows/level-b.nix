# Level B of Windows (plan 52 §5.2 and step k): a NixOS test with a server node and the laptop of the owner, and the
# Windows test image as a third machine. The test script starts the Windows VM with run.sh (the same harness as the
# runs) and a second network card on the VDE network of the test (192.168.1.50), and runs the commands in Windows
# through SSH. Steps: magrathea install, the join with a token of the owner, the ping through the tunnel, the login of
# the owner on Windows, the device list (the agent and the keys of DPAPI), the agent refuses a second user after the
# join (S-402; the user who joined without elevation: TestClientWithoutElevation of level A), the overlay DNS through
# the NRPT rule, disconnect and connect, an installation over the running one, and magrathea uninstall -purge. SSH never
# uses an agent of the host.
#
# The image contains Windows: the test stays in the local store (allowSubstitutes = false) and is not in checks.
{
  lib,
  pkgs,
  magratheaModule,
  magrathea,
  magratheaWindows,
  wintun,
  image,
  common,
}:
let
  # The harness of the runs: it boots the VM, writes "ready", and waits for the file "stop" of the test script.
  wait = pkgs.writeText "windows-level-b-wait" ''
    touch ready
    while [ ! -e stop ]; do sleep 2; done
    echo passed > $out/status
  '';
  path = lib.makeBinPath [
    pkgs.qemu_test # with VDE, as the NixOS test VMs
    pkgs.swtpm
    pkgs.cdrkit
    pkgs.socat
    pkgs.openssh
    pkgs.util-linux
    pkgs.coreutils
    pkgs.gnugrep
    pkgs.gawk # pcores.sh
    pkgs.gnused
    pkgs.findutils
    pkgs.procps
    pkgs.bash
  ];
  common' = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
in
{
  name = "windows-level-b";

  nodes = {
    server = {
      imports = [ common' ];
      services.magrathea.server.enable = true;
    };
    laptop =
      { pkgs, ... }:
      {
        imports = [ common' ];
        services.magrathea.agent.enable = true;
        services.magrathea.agent.users = [ "alice" ];
        users.users.alice.isNormalUser = true;
        environment.systemPackages = [ pkgs.oath-toolkit ];
      };
  };

  testScript = ''
    import os
    import pathlib
    import re
    import shlex
    import subprocess
    import time

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    # The Windows VM: run.sh in its own folder, with a second network card on the VLAN 1 of the test.
    work = pathlib.Path(os.environ.get("TMPDIR", "/tmp")) / "windows"
    work.mkdir()
    out = work / "out"
    env = dict(os.environ, PATH="${path}", HOME=str(work), CPU="${common.cpu}",
               PCORES="${./pcores.sh}",
               WIN_QEMU_EXTRA=f"-netdev vde,id=n1,sock={vlans[0].socket_dir} "
                              "-device e1000e,netdev=n1,mac=52:54:00:12:01:50")
    vm = subprocess.Popen(["bash", "${./run.sh}", "${image}", str(out), "${wait}"], cwd=work, env=env,
                          stdout=open(work / "run.log", "w"), stderr=subprocess.STDOUT)
    SSH_OPTS = ["-p", "2222", "-i", str(work / "key"), "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
                "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                "-o", "ConnectTimeout=5", "-o", "LogLevel=ERROR"]

    def win(cmd, check=True, user="admin"):
        r = subprocess.run(["${pkgs.openssh}/bin/ssh", *SSH_OPTS, f"{user}@127.0.0.1", cmd], capture_output=True,
                           text=True, stdin=subprocess.DEVNULL, timeout=600)
        text = (r.stdout + r.stderr).replace("\r", "")
        if check and r.returncode != 0:
            show(f"Windows: {cmd} (exit {r.returncode})", text)
            raise Exception(f"Windows command failed: {cmd}")
        return text

    def win_ok(cmd):
        try:
            win(cmd)
            return True
        except Exception:
            return False

    def win_wait(cmd, timeout):
        end = time.time() + timeout
        while time.time() < end:
            r = subprocess.run(["${pkgs.openssh}/bin/ssh", *SSH_OPTS, "admin@127.0.0.1", cmd], capture_output=True,
                               text=True, stdin=subprocess.DEVNULL, timeout=120)
            if r.returncode == 0:
                return (r.stdout + r.stderr).replace("\r", "")
            time.sleep(3)
        raise Exception(f"Windows: timeout: {cmd}")

    def win_copy(src, dst):
        subprocess.run(["${pkgs.openssh}/bin/scp", "-P", "2222", *SSH_OPTS[2:], str(src), f"admin@127.0.0.1:{dst}"],
                       check=True, stdin=subprocess.DEVNULL, timeout=600)

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    def addr(m, dev):
        found = re.search(r"inet (\S+)/", m.succeed(f"ip -4 -o addr show dev {dev}"))
        assert found is not None, dev
        return found.group(1)

    used_codes = []

    def totp():
        code = laptop.succeed("oathtool --totp -b $(cat /home/alice/totp)").strip()
        while code in used_codes:
            laptop.sleep(5)
            code = laptop.succeed("oathtool --totp -b $(cat /home/alice/totp)").strip()
        used_codes.append(code)
        return code

    alice = lambda cmd: laptop.succeed(as_alice("magrathea " + cmd))
    MG = "& 'C:\\Program Files\\Magrathea\\magrathea.exe'"
    PING = "if ((ping.exe -n 1 -w 2000 10.87.0.1) -match 'TTL=') { exit 0 } else { exit 1 }"

    def diagnose():
        for unit in ("magrathea-server", "magrathea-nebula", "magrathea-agent"):
            for m in (server, laptop):
                _, text = m.execute(f"journalctl -u {unit} --no-pager | tail -n 20")
                show(f"{m.name} {unit}", text)
        show("run.sh", (work / "run.log").read_text() if (work / "run.log").exists() else "")
        if (work / "ready").exists():
            show("Windows", win(f"{MG} status; Get-Service Magrathea*; ipconfig; "
                                "Get-Content -Tail 40 C:\\ProgramData\\Magrathea\\log\\service.log; "
                                "Get-Content -Tail 40 C:\\ProgramData\\Magrathea\\log\\agent\\agent.log", check=False))

    try:
        start_all()
        for m in (server, laptop):
            m.wait_for_unit("multi-user.target")
        server_ip = addr(server, "eth1")

        with subtest("the network, the laptop of the owner, a token for Windows"):
            server.succeed(f"magrathea-server-init -network home -owner alice -node-name n1 -endpoint {server_ip} "
                           "-cidr4 10.87.0.0/16 -no-offline-root")
            server.wait_for_open_port(4242)
            laptop.succeed("echo '" + server.succeed("cat /var/lib/magrathea-server/owner.mgjoin").strip() +
                           "' > /tmp/owner.mgjoin")
            laptop.succeed("magrathea-join -yes -name laptop /tmp/owner.mgjoin")
            laptop.wait_for_file("/run/magrathea-agent/agent.sock")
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
            laptop.succeed(f"echo {totp()} | " + as_alice("magrathea login -password-file /tmp/pass"))
            # A server node drops ICMP by default (the dns test): the ping of the tunnel needs a rule.
            laptop.succeed("printf 'allow from user:alice to node:n1 icmp\\n' > /tmp/policy.mgpolicy")
            show("policy set", alice("admin -yes policy set /tmp/policy.mgpolicy"))
            alice("admin -yes token create -user alice -out /tmp/win.mgjoin")
            token = laptop.succeed("cat /tmp/win.mgjoin").strip()
            (work / "win.mgjoin").write_text(token + "\n")

        with subtest("Windows boots, and reaches the server node on the test network"):
            end = time.time() + 900
            while not (work / "ready").exists():
                assert vm.poll() is None, "run.sh stopped: " + (work / "run.log").read_text()
                assert time.time() < end, "Windows: no SSH"
                time.sleep(5)
            win("$a = Get-NetAdapter | Where-Object MacAddress -eq '52-54-00-12-01-50'; "
                "New-NetIPAddress -InterfaceIndex $a.ifIndex -IPAddress 192.168.1.50 -PrefixLength 24 | Out-Null")
            win_wait(f"if ((ping.exe -n 1 -w 2000 {server_ip}) -match 'TTL=') {{ exit 0 }} else {{ exit 1 }}", 120)
            win("New-Item -ItemType Directory -Force C:\\dl\\dist\\windows\\wintun\\bin\\amd64 | Out-Null")
            win_copy("${magratheaWindows}/bin/windows_amd64/magrathea.exe", "C:/dl/magrathea.exe")
            subprocess.run(["${pkgs.unzip}/bin/unzip", "-q", "${wintun}"], cwd=work, check=True)
            win_copy(work / "wintun/bin/amd64/wintun.dll", "C:/dl/dist/windows/wintun/bin/amd64/wintun.dll")
            win_copy(work / "win.mgjoin", "C:/dl/win.mgjoin")
            (work / "pass").write_text("a long password of alice\n")
            win_copy(work / "pass", "C:/dl/pass")

        with subtest("install, the join, the tunnel to the server node"):
            show("install", win("C:\\dl\\magrathea.exe install; exit $LASTEXITCODE"))
            win_wait(f"{MG} status; exit $LASTEXITCODE", 60)
            show("join", win(f"{MG} join -yes -name win C:\\dl\\win.mgjoin; exit $LASTEXITCODE"))
            win_wait(PING, 300)
            show("status", win(f"{MG} status"))

        with subtest("the login of the owner on Windows; the device list"):
            show("login", win(f"'{totp()}' | {MG} login -password-file C:\\dl\\pass; exit $LASTEXITCODE"))
            devices = win(f"{MG} admin device list; exit $LASTEXITCODE")
            show("the device list on Windows", devices)
            line = next((l for l in devices.splitlines() if re.search(r"\bwin\b", l)), "")
            assert "Windows DPAPI" in line, devices
            laptop.succeed(f"echo {totp()} | " + as_alice("magrathea login -password-file /tmp/pass"))
            listed = alice("admin device list")
            show("the device list on the laptop", listed)
            line = next((l for l in listed.splitlines() if re.search(r"\bwin\b", l)), "")
            assert "keys: Windows DPAPI" in line and "agent " in line, listed

        with subtest("S-402: a second user can not use the agent after the join"):
            # The account user (no administrator, not the user who joined): SSH with the key of this run.
            win_copy(work / "key.pub", "C:/ProgramData/ssh/user_keys")
            win('"`r`nMatch User user`r`n  AuthorizedKeysFile __PROGRAMDATA__/ssh/user_keys`r`n" | '
                "Add-Content C:\\ProgramData\\ssh\\sshd_config; "
                "icacls C:\\ProgramData\\ssh\\user_keys /inheritance:r /grant SYSTEM:F /grant Administrators:F | "
                "Out-Null; Restart-Service sshd", check=False)
            win_wait("exit 0", 60)
            assert "\\user" in win("whoami", user="user"), "no SSH as the account user"
            text = win(f"{MG} status; \"exit code: $LASTEXITCODE\"", check=False, user="user")
            show("status as the account user", text)
            assert "network home" not in text and "exit code: 0" not in text, text

        with subtest("the overlay DNS: the NRPT rule for the zone"):
            text = win_wait("Resolve-DnsName -Type A n1.home.internal -ErrorAction Stop | "
                            "Format-Table -AutoSize Name, IPAddress", 120)
            show("Resolve-DnsName", text)
            assert "10.87.0.1" in text, text
            win("if (-not (Test-Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\"
                "DnsPolicyConfig\\{6D616772-6174-6865-6120-4E5250540001}')) { exit 1 }")
            rules = win("Get-DnsClientNrptRule | Format-List Namespace, NameServers")
            show("Get-DnsClientNrptRule", rules)
            assert "home.internal" in rules, rules

        with subtest("disconnect and connect"):
            show("disconnect", win(f"{MG} disconnect; exit $LASTEXITCODE"))
            win_wait("if ((ping.exe -n 1 -w 2000 10.87.0.1) -match 'TTL=') { exit 1 } else { exit 0 }", 120)
            show("status while disconnected", win(f"{MG} status", check=False))
            show("connect", win(f"{MG} connect; exit $LASTEXITCODE"))
            win_wait(PING, 300)

        with subtest("an installation over the running one keeps the network"):
            show("install again", win("C:\\dl\\magrathea.exe install; exit $LASTEXITCODE"))
            win_wait(PING, 300)
            win_wait("Resolve-DnsName -Type A n1.home.internal -ErrorAction Stop | Out-Null", 120)

        with subtest("uninstall -purge"):
            show("uninstall", win("C:\\dl\\magrathea.exe uninstall -purge; exit $LASTEXITCODE"))
            win("if (Get-Service MagratheaAgent, Magrathea -ErrorAction SilentlyContinue) { exit 1 }; "
                "if (Test-Path C:\\ProgramData\\Magrathea) { exit 1 }; "
                "if (Test-Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\"
                "DnsPolicyConfig\\{6D616772-6174-6865-6120-4E5250540001}') { exit 1 }")
    except Exception:
        diagnose()
        raise
    finally:
        (work / "stop").touch()
        try:
            vm.wait(timeout=300)
        except Exception:
            vm.kill()
  '';
}
