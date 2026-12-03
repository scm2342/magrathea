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
    ubuntu2404 = pkgs.fetchurl {
      url = "https://cloud-images.ubuntu.com/releases/noble/release-20261017/ubuntu-24.04-server-cloudimg-amd64.img";
      sha256 = "04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94";
    };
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
      ];
    };

  # Python for the test script. boot_guest starts the guest from the image (an overlay, the image stays read-only)
  # and waits until SSH answers; guest_succeed runs a command in the guest as root (sudo) and returns its output.
  python = ''
    import shlex

    GUEST_SSH = "ssh -p 2222 -i /root/guest_key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null " \
        "-o ConnectTimeout=5 -o LogLevel=ERROR test@127.0.0.1"

    def boot_guest(host, image, memory=1536):
        host.succeed("ssh-keygen -q -t ed25519 -N ''' -f /root/guest_key")
        key = host.succeed("cat /root/guest_key.pub").strip()
        user_data = "\n".join([
            "#cloud-config",
            "users:",
            "  - name: test",
            "    sudo: ALL=(ALL) NOPASSWD:ALL",
            "    shell: /bin/bash",
            "    ssh_authorized_keys:",
            f"      - {key}",
            "package_update: false",
            "package_upgrade: false",
        ])
        host.succeed(f"printf '%s\\n' {shlex.quote(user_data)} > /root/user-data")
        host.succeed("printf 'instance-id: guest\\nlocal-hostname: guest\\n' > /root/meta-data")
        host.succeed("cloud-localds /root/seed.iso /root/user-data /root/meta-data")
        host.succeed(f"qemu-img create -q -f qcow2 -F qcow2 -b {image} /root/guest.qcow2 8G")
        accel = "kvm" if host.execute("test -c /dev/kvm")[0] == 0 else "tcg"
        print(f"guest: the accelerator {accel}")
        host.succeed(
            "systemd-run --unit guest --property=StandardOutput=file:/root/guest-console.log "
            f"qemu-system-x86_64 -machine accel={accel} -cpu max -m {memory} -smp 2 -nographic "
            "-drive file=/root/guest.qcow2,if=virtio -drive file=/root/seed.iso,if=virtio,media=cdrom "
            "-netdev user,id=n0,hostfwd=tcp:127.0.0.1:2222-:22 -device virtio-net-pci,netdev=n0"
        )
        try:
            host.wait_until_succeeds(GUEST_SSH + " true", timeout=600)
        except Exception:
            _, out = host.execute("tail -n 80 /root/guest-console.log")
            print(f"===== the console of the guest =====\n{out}\n=====")
            raise
        guest_succeed(host, "cloud-init status --wait >/dev/null || true")

    def guest_succeed(host, cmd):
        return host.succeed(GUEST_SSH + " " + shlex.quote("sudo sh -c " + shlex.quote(cmd)))

    def guest_execute(host, cmd):
        return host.execute(GUEST_SSH + " " + shlex.quote("sudo sh -c " + shlex.quote(cmd)))

    def guest_diagnose(host):
        rc, out = guest_execute(host, "journalctl --no-pager -n 80; systemctl --failed --no-pager")
        print(f"===== the guest (rc {rc}) =====\n{out}\n=====")
  '';
}
