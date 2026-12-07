# VM tests with the image of another distribution (plan 42 §2.5, step a): a node of the NixOS test (the "host") boots
# the pinned cloud image in QEMU (nested KVM; without KVM, TCG, slow) and drives it through SSH. A NoCloud seed of
# cloud-init gives the SSH key that the host makes at the start of the test. The guest reaches the other nodes of the
# test through the user-mode network of QEMU (NAT through the host).
{ pkgs }:
{
  # The pinned images: fixed-output downloads (the URL and the hash of the SHA512SUMS file of the build).
  images = {
    debian13 = pkgs.fetchurl {
      url = "https://cloud.debian.org/images/cloud/trixie/20261130-2678/debian-13-genericcloud-amd64-20261130-2678.qcow2";
      hash = "sha512-9buOhOsrmd5T84ss+q1oNkvc66zjAHI1w2dnjwO2KNGLCfwg7iFMJchabz5utM22j86ZeDN+iTnKHzXXbs+EBw==";
    };
    fedora43 = pkgs.fetchurl {
      url = "https://dl.fedoraproject.org/pub/fedora/linux/releases/43/Cloud/x86_64/images/Fedora-Cloud-Base-Generic-43-1.6.x86_64.qcow2";
      sha256 = "846574c8a97cd2d8dc1f231062d73107cc85cbbbda56335e264a46e3a6c8ab2f";
    };
    alpine323 = pkgs.fetchurl {
      url = "https://dl-cdn.alpinelinux.org/alpine/v3.23/releases/cloud/nocloud_alpine-3.23.4-x86_64-bios-cloudinit-r0.qcow2";
      sha512 = "05bd2071f54cb47307fd1f9ff99333b3426dafa7fea95253b1100119b4da537e5f415c369a7c74b8c4d11cc22db178e26f39ecb27b7757edbe25d19a9944f061";
    };
    ubuntu2404 = pkgs.fetchurl {
      url = "https://cloud-images.ubuntu.com/releases/noble/release-20261017/ubuntu-24.04-server-cloudimg-amd64.img";
      sha256 = "04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94";
    };
  };

  # Packages of the distribution that the image does not have and that a package of Magrathea needs (the test has no
  # internet; the package manager of a user gets them). Fedora 43: polkit (from the release repository).
  extraPackages = {
    fedora43 =
      map
        (
          { name, sha256 }:
          pkgs.fetchurl {
            url = "https://dl.fedoraproject.org/pub/fedora/linux/releases/43/Everything/x86_64/os/Packages/${builtins.substring 0 1 name}/${name}";
            inherit sha256;
          }
        )
        [
          {
            name = "polkit-126-6.fc43.x86_64.rpm";
            sha256 = "98400f18e3e4960e95d9118397401f4e72a2f5462edbde1914a17c5beb6d33e9";
          }
          {
            name = "polkit-libs-126-6.fc43.x86_64.rpm";
            sha256 = "697d27e5ca5495e909d1dc4b25549e137e13e06467d02ee45300eb50a011a6ea";
          }
          {
            name = "duktape-2.7.0-10.fc43.x86_64.rpm";
            sha256 = "1fdf70cd1f02cdbf01ae5712304d299b00a8d746f3cf284d7add8db460555e10";
          }
        ];
  };

  # The NixOS configuration of the host node.
  hostModule =
    { pkgs, ... }:
    {
      virtualisation.memorySize = 3072;
      virtualisation.cores = 2;
      virtualisation.diskSize = 6144;
      boot.kernelModules = [
        "kvm-intel"
        "kvm-amd"
      ];
      environment.systemPackages = [
        pkgs.qemu_kvm
        pkgs.cloud-utils
        pkgs.openssh
        pkgs.dosfstools # the vfat seed of Alpine
        pkgs.mtools
      ];
    };

  # Python for the test script. boot_guest starts the guest from the image (an overlay, the image stays read-only)
  # and waits until SSH answers; guest_succeed runs a command in the guest as root (sudo) and returns its output.
  python = ''
    import shlex

    GUEST_OPTS = "-p 2222 -i /root/guest_key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null " \
        "-o ConnectTimeout=5 -o LogLevel=ERROR"
    GUEST_SSH = "ssh " + GUEST_OPTS + " test@127.0.0.1"
    GUEST_SUDO = "sudo "

    def boot_guest(host, image, memory=1536, doas=False, ports=()):
        # doas: the image has doas, not sudo (Alpine); cloud-init writes the rule of doas for the user test.
        # ports: more forwards of the host into the guest (TCP and UDP, on all addresses of the host): a server node in
        # the guest (release 0.37, plan 42 step h) answers on the port 4242 of the host.
        global GUEST_SUDO
        if doas:
            GUEST_SUDO = "doas "
        host.succeed("ssh-keygen -q -t ed25519 -N ''' -f /root/guest_key")
        key = host.succeed("cat /root/guest_key.pub").strip()
        user_data = "\n".join([
            "#cloud-config",
            "users:",
            "  - name: test",
            "    sudo: ALL=(ALL) NOPASSWD:ALL",
            # sshd refuses a user whose shell does not exist: Alpine has no bash.
            "    shell: " + ("/bin/sh" if doas else "/bin/bash"),
            "    ssh_authorized_keys:",
            f"      - {key}",
        ] + ([
            # sshd of Alpine has no PAM and refuses a key for a locked account ("!"): "*" is no password, not locked.
            "    lock_passwd: false",
            "    hashed_passwd: '*'",
        ] if doas else []) + [
            "package_update: false",
            "package_upgrade: false",
        ] + ([
            "runcmd:",
            "  - mkdir -p /etc/doas.d",
            "  - echo 'permit nopass test' > /etc/doas.d/test.conf",
            "  - chmod 0600 /etc/doas.d/test.conf",
        ] if doas else []))
        host.succeed(f"printf '%s\\n' {shlex.quote(user_data)} > /root/user-data")
        host.succeed("printf 'instance-id: guest\\nlocal-hostname: guest\\n' > /root/meta-data")
        # Alpine finds the seed as vfat (the label cidata); the others also as ISO 9660.
        host.succeed("cloud-localds " + ("--filesystem vfat " if doas else "") +
                     "/root/seed.iso /root/user-data /root/meta-data")
        host.succeed(f"qemu-img create -q -f qcow2 -F qcow2 -b {image} /root/guest.qcow2 8G")
        cdrom = "" if doas else ",media=cdrom"
        accel = "kvm" if host.execute("test -c /dev/kvm")[0] == 0 else "tcg"
        print(f"guest: the accelerator {accel}")
        host.succeed(
            "systemd-run --unit guest --property=StandardOutput=file:/root/guest-console.log "
            f"qemu-system-x86_64 -machine accel={accel} -cpu max -m {memory} -smp 2 -nographic "
            "-drive file=/root/guest.qcow2,if=virtio "
            f"-drive file=/root/seed.iso,if=virtio,format=raw{cdrom} "
            "-netdev user,id=n0,hostfwd=tcp:127.0.0.1:2222-:22"
            + "".join(f",hostfwd=tcp::{p}-:{p},hostfwd=udp::{p}-:{p}" for p in ports)
            + " -device virtio-net-pci,netdev=n0"
        )
        try:
            host.wait_until_succeeds(GUEST_SSH + " true", timeout=600)
        except Exception:
            _, out = host.execute("tail -n 80 /root/guest-console.log")
            print(f"===== the console of the guest =====\n{out}\n=====")
            raise
        # Without sudo or doas: the rule of doas comes from cloud-init.
        host.execute(GUEST_SSH + " 'cloud-init status --wait >/dev/null 2>&1 || true'")

    def guest_succeed(host, cmd):
        rc, out = guest_execute(host, cmd + " 2>&1")
        if rc != 0:
            raise Exception(f"the guest: {cmd!r} failed (exit code {rc}):\n{out}")
        return out

    # The errors of ssh before the command starts (the guest is slow under load: the banner comes after the
    # ConnectTimeout). Only these are tried again: a command that started does not run twice.
    SSH_NOT_STARTED = ("during banner exchange", "Connection timed out", "Connection refused")

    def guest_execute(host, cmd):
        for attempt in range(6):
            # The errors (of ssh and of the command) go to a file, not into the output that the caller reads.
            rc, out = host.execute(GUEST_SSH + " " + shlex.quote(GUEST_SUDO + "sh -c " + shlex.quote(cmd)) +
                                   " 2>/root/ssh.err")
            if rc == 0:
                return rc, out
            _, err = host.execute("cat /root/ssh.err")
            if rc != 255 or attempt == 5 or not any(e in err for e in SSH_NOT_STARTED):
                if err.strip():
                    print(f"guest: the errors of {cmd!r} (exit code {rc}):\n{err}")
                return rc, out
            print(f"guest: ssh did not connect (attempt {attempt + 1}), again in 5 seconds: {err.strip()[-120:]}")
            host.sleep(5)

    def guest_copy(host, src, dst):
        user = GUEST_SSH.rsplit(" ", 1)[1]
        host.succeed(f"scp {GUEST_OPTS.replace('-p 2222', '-P 2222')} {src} {user}:{dst}")

    def guest_diagnose(host):
        rc, out = guest_execute(host, "if command -v systemctl >/dev/null; then "
                                      "journalctl --no-pager -n 60 -u 'magrathea-*'; systemctl --failed --no-pager; "
                                      "systemctl status --no-pager 'magrathea-*' | head -n 60; "
                                      "(command -v pkcheck && echo polkit installed) || echo no polkit; "
                                      "else grep magrathea /var/log/messages | tail -n 80; rc-status; ps -o user,pid,args; fi")
        print(f"===== the guest (rc {rc}) =====\n{out}\n=====")
  '';
}
