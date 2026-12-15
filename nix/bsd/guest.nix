# The BSD VM of the level B tests (plan 57 §7, ADR-0087): a node "host" of the NixOS test boots the test image of
# OpenBSD or FreeBSD in QEMU (nested KVM; without KVM, TCG), as nix/tests/lib/foreign.nix. The guest network is the
# user network of QEMU 10.77.0.0/24 (the test VMs have 10.0.2.0/24 on eth0); the host is 10.77.0.2 in it. SSH never
# uses an agent of the host.
{ os, image }:
let
  openbsd = os == "openbsd";
in
{
  hostModule =
    { pkgs, ... }:
    {
      virtualisation.memorySize = 3072;
      virtualisation.cores = 2;
      virtualisation.diskSize = 8192;
      boot.kernelModules = [
        "kvm-intel"
        "kvm-amd"
      ];
      environment.systemPackages = [
        pkgs.qemu_kvm
        pkgs.openssh
        pkgs.dosfstools
        pkgs.mtools
        pkgs.cdrkit
        pkgs.python3
      ];
      # The forwards of the host into the guest (the Nebula and API ports).
      networking.firewall.enable = false;
    };

  # Python for the test script (it imports shlex): boot_bsd(host, forwards), bsd(cmd), bsd_ok(cmd), bsd_wait(cmd,
  # timeout) and bsd_copy(src, dst).
  python = ''
    BSD_OPENBSD = ${if openbsd then "True" else "False"}
    BSD_SSH_OPTS = ("-i /root/key -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes "
                    "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR")
    BSD_SSH = "ssh -p 2222 " + BSD_SSH_OPTS + " root@127.0.0.1 "
    BSD_UNBOUND_CONTROL = "${if openbsd then "unbound-control" else "local-unbound-control"}"
    # unbound of the system with its control socket (the default configuration of both systems).
    BSD_UNBOUND_START = ("rcctl enable unbound && rcctl start unbound" if BSD_OPENBSD else
                         "sysrc local_unbound_enable=YES && service local_unbound start")
    # A plain HTTP GET in the guest (OpenBSD: ftp; FreeBSD: fetch).
    BSD_GET = "${if openbsd then "ftp -o -" else "fetch -q -o -"}"

    def boot_bsd(host, forwards=()):
        # forwards: (proto, port) from all addresses of the host into the guest.
        host.succeed("ssh-keygen -q -t ed25519 -N ''' -f /root/key")
        if BSD_OPENBSD:
            host.succeed("cd /root && printf 'true\\n' > setup.sh && mkfs.vfat -C seed.img 1440 >/dev/null && "
                         "mcopy -i seed.img key.pub ::authorized_keys && mcopy -i seed.img setup.sh ::setup.sh")
            seed = "-drive file=/root/seed.img,if=virtio,format=raw"
        else:
            host.succeed("mkdir -p /root/cidata && printf 'instance-id: level-b\\nlocal-hostname: bsd\\n' > /root/cidata/meta-data")
            host.succeed("cd /root && { echo '#cloud-config'; echo 'users:'; echo '  - name: root'; "
                         "echo '    ssh_authorized_keys:'; echo \"      - $(cat key.pub)\"; echo 'runcmd:'; "
                         "echo \"  - echo 'PermitRootLogin prohibit-password' >> /etc/ssh/sshd_config\"; "
                         # No reverse lookup of the client: with local_unbound, the DNS of QEMU has no internet, and
                         # the lookup takes longer than the SSH timeout.
                         "echo \"  - echo 'UseDNS no' >> /etc/ssh/sshd_config\"; "
                         "echo '  - service sshd restart'; echo '  - touch /var/run/seed-done'; } > cidata/user-data && "
                         "genisoimage -quiet -output seed.iso -volid cidata -joliet -rock cidata/user-data cidata/meta-data")
            seed = "-drive file=/root/seed.iso,media=cdrom"
        host.succeed("qemu-img create -q -f qcow2 -F qcow2 -b ${image}/${os}.qcow2 /root/vm.qcow2 16G")
        accel = "kvm" if host.execute("test -c /dev/kvm")[0] == 0 else "tcg"
        print(f"the BSD: the accelerator {accel}")
        fwd = "".join(f",hostfwd={p}::{n}-:{n}" for p, n in forwards)
        host.succeed(
            "systemd-run --unit bsd "
            f"qemu-system-x86_64 -machine accel={accel} -cpu max -m 1536 -smp 2 -display none "
            "-serial file:/root/console.log -drive file=/root/vm.qcow2,if=virtio " + seed + " "
            "-netdev user,id=n0,net=10.77.0.0/24,hostfwd=tcp:127.0.0.1:2222-:22" + fwd + " "
            "-device virtio-net-pci,netdev=n0"
        )
        try:
            # FreeBSD: cloud-init restarts sshd at its end (runcmd); a command during the restart fails. The marker is
            # the last step of runcmd.
            host.wait_until_succeeds(BSD_SSH + ("true" if BSD_OPENBSD else "test -e /var/run/seed-done"), timeout=900)
        except Exception:
            _, out = host.execute("tail -n 80 /root/console.log")
            print(f"===== the console of the BSD =====\n{out}\n=====")
            raise

    def bsd(cmd, check=True):
        # A command in the BSD as root; the errors in the output.
        rc, out = host.execute(BSD_SSH + shlex.quote(cmd + " 2>&1"))
        if check and rc != 0:
            raise Exception(f"the BSD: {cmd!r} failed (exit code {rc}):\n{out}")
        return out

    def bsd_ok(cmd):
        return host.execute(BSD_SSH + shlex.quote(cmd) + " >/dev/null 2>&1")[0] == 0

    def bsd_wait(cmd, timeout):
        host.wait_until_succeeds(BSD_SSH + shlex.quote(cmd), timeout=timeout)

    def bsd_copy(src, dst):
        host.succeed(f"scp -P 2222 {BSD_SSH_OPTS} {src} root@127.0.0.1:{dst}")
  '';
}
