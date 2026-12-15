# The OpenBSD test image (plan 57 §7, ADR-0087; the spike bsd-vm). QEMU boots the installer through PXE (the TFTP
# server of the user network; the boot file auto_install starts autoinstall(8)), the installer fetches install.conf
# and the sets from an HTTP server in the build (a guest forward of the type cmd:, the type tcp: does not end the
# connection), installs without a person and without a network outside the build, and stops (-no-reboot).
#
# The image has no key and no password for a login: the site set puts /etc/rc.local into it, which reads a FAT disk
# (the seed of the test, the second disk) at each boot: authorized_keys for root, and setup.sh. The test node makes
# the key at the start of the test, as for the cloud images (nix/tests/lib/foreign.nix).
{
  lib,
  runCommand,
  fetchurl,
  qemu_kvm,
  python3,
  socat,
  gnutar,
  gzip,
}:
let
  version = "8.0";
  short = lib.replaceStrings [ "." ] [ "" ] version;
  mirror = "https://cdn.openbsd.org/pub/OpenBSD/${version}/amd64";
  # The hashes of the file SHA256 of the mirror (signed with signify in SHA256.sig). The installer does not check them
  # (install.conf: "Continue without verification"); these Nix hashes pin each file, and they are the control.
  get =
    name: sha256:
    fetchurl {
      url = "${mirror}/${name}";
      inherit sha256;
    };
  pxeboot = get "pxeboot" "a8da20fc927c2050b53523a805f5e44a65f2c2ec044dd6559e1af413452ad7fe";
  sets = {
    "bsd" = get "bsd" "44c203162335dc90bc253cd4ee01b24c29e0d0a700c332f29fd5febb0729d431";
    "bsd.mp" = get "bsd.mp" "ee4eded280fb8e64e0b7ce0b601182f84610f8c220447afb9edef3efe8636033";
    "bsd.rd" = get "bsd.rd" "40cddcb7a5f4320588c4ec7f49ae28702e400fe49c8c78d94f40ddf76e1e45ce";
    "base${short}.tgz" =
      get "base${short}.tgz" "ec4957f6fd81756412265a6d2f394268d61927c953ef0677a8a2b7dc1cd6afd2";
    "BUILDINFO" = get "BUILDINFO" "e6b11fd81b68bc1b58c6e7a9fdaac77a56cd672ec003643cdaeb7f3d483766aa";
    "SHA256.sig" = get "SHA256.sig" "363a61a4ce9f55bf73db6acd4e42533b49210bf033b24da759190d4e8ba8dfa2";
  };
  rcLocal = ''
    # The Magrathea test image (plan 57, ADR-0087): the seed of the test is a FAT disk (sd1) with authorized_keys for
    # root and setup.sh. Without the disk, nothing happens.
    mkdir -p /mnt/seed
    for p in i c; do
      if mount -t msdos -o ro /dev/sd1$p /mnt/seed 2>/dev/null; then
        install -d -m 700 /root/.ssh
        [ -f /mnt/seed/authorized_keys ] && install -m 600 /mnt/seed/authorized_keys /root/.ssh/authorized_keys
        [ -f /mnt/seed/setup.sh ] && sh /mnt/seed/setup.sh
        umount /mnt/seed
        echo "magrathea-seed: done"
        break
      fi
    done
  '';
  installConf = ''
    System hostname = openbsd
    Network interfaces = vio0
    IPv4 address for vio0 = autoconf
    IPv6 address for vio0 = none
    Password for root account = *************
    Start sshd(8) by default = yes
    Allow root ssh login = prohibit-password
    Do you expect to run the X Window System = no
    Change the default console to com0 = yes
    Which speed should com0 use = 115200
    Setup a user = no
    What timezone are you in = UTC
    Which disk is the root disk = sd0
    Use (W)hole disk MBR, whole disk (G)PT or (E)dit = G
    Use (A)uto layout, (E)dit auto layout, or create (C)ustom layout = a
    Location of sets = http
    HTTP proxy URL = none
    HTTP Server = 10.0.2.2
    Server directory = sets
    Set name(s) = -all bsd bsd.mp bsd.rd base${short}.tgz site${short}.tgz
    Unverified sets = yes
    Continue anyway = yes
    Continue without verification = yes
  '';
in
runCommand "openbsd-${version}-amd64-test-image"
  {
    requiredSystemFeatures = [ "kvm" ];
    nativeBuildInputs = [
      qemu_kvm
      python3
      socat
      gnutar
      gzip
    ];
    passthru = { inherit version; };
  }
  ''
    mkdir -p www/sets tftp/etc site/etc
    ${lib.concatStringsSep "\n" (lib.mapAttrsToList (n: f: "cp ${f} www/sets/${n}") sets)}
    cp ${pxeboot} tftp/auto_install
    cp ${sets."bsd.rd"} tftp/bsd.rd
    printf 'stty com0 115200\nset tty com0\nboot tftp:/bsd.rd\n' > tftp/etc/boot.conf
    cat > site/etc/rc.local <<'EOF'
    ${rcLocal}
    EOF
    chmod 0644 site/etc/rc.local
    tar -C site --owner=0 --group=0 --numeric-owner --mtime=@1 -czf www/sets/site${short}.tgz .
    (cd www/sets && ls -ln > index.txt)
    cat > www/install.conf <<'EOF'
    ${installConf}
    EOF

    python3 -m http.server 8080 --bind 127.0.0.1 --directory www 2> http.log &
    printf '#!/bin/sh\nexec %s - TCP:127.0.0.1:8080\n' "$(command -v socat)" > fwd.sh
    chmod +x fwd.sh
    qemu-img create -q -f qcow2 disk.qcow2 8G
    start=$(date +%s)
    timeout 1200 qemu-system-x86_64 -machine accel=kvm -m 1024 -smp 2 -display none -serial file:serial.log \
      -drive file=disk.qcow2,if=virtio -boot n \
      -netdev user,id=n0,tftp=$PWD/tftp,bootfile=auto_install,guestfwd=tcp:10.0.2.2:80-cmd:$PWD/fwd.sh \
      -device virtio-net-pci,netdev=n0 -no-reboot || true
    echo "the installation took $(( $(date +%s) - start )) seconds"
    if ! grep -q "CONGRATULATIONS" serial.log; then
      echo "===== the serial console ====="; tail -n 60 serial.log; echo "===== HTTP ====="; cat http.log
      exit 1
    fi
    mkdir -p $out
    qemu-img convert -c -O qcow2 disk.qcow2 $out/openbsd.qcow2
    grep -a "Installing\|CONGRATULATIONS" serial.log | tr -d '\r' > $out/install.log
  ''
