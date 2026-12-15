# Spike: bsd-vm (OpenBSD and FreeBSD test VMs, plan 57 step b)

- Date: 2026-12-15
- Nebula version: 1.12 with the patches of `third_party/patches/nebula`
- Test: manual (QEMU with KVM in the agent session, in `.cache/bsd-spike/`); the Nix derivation is part 2 (below)

## Question

Can an agent make OpenBSD and FreeBSD VMs without a person and without a network in the VM, run the Go tests of
Magrathea in them (level A), and run Nebula with its TUN device and the routes of a subnet (the base of level B)?

## Method

- OpenBSD 8.0 amd64: `cd80.iso` (only the installer, 12 MB) and the sets `bsd`, `bsd.mp`, `bsd.rd`, `base80.tgz`
  with `SHA256.sig`, `index.txt` and `BUILDINFO` of the mirror. QEMU with the user network: its DHCP gives
  `10.0.2.2` as the server, and a guest forward of the type `cmd:` (`socat` to a local HTTP server) serves
  `install.conf` and the sets. At the first question of the installer, the QEMU monitor types `a` (autoinstall) and
  Enter: a boot from a CD has no automatic answer.
- FreeBSD 15.2 amd64: the official image `BASIC-CLOUDINIT-ufs.qcow2` (666 MB compressed, 2.7 GB) with a cloud-init
  disk (ISO 9660 with the label `cidata`: `meta-data`, `user-data` with the SSH key of the test and a `runcmd`).
- Level A: test binaries built on Linux (`GOOS=<os> go test -c`), copied with `scp`, run as an unprivileged user.
- Nebula: two OpenBSD VMs (copy-on-write layers on the installed image) on a point-to-point QEMU network
  (`-netdev dgram`), Nebula built from `third_party/nebula` for `openbsd/amd64`, certificates from `nebula-cert`; VM a
  has the subnet `192.168.77.0/24` (an address on `lo1`), VM b an `unsafe_routes` entry to it.

## Result

- **OpenBSD**: the autoinstall ran without a person in approximately 4 minutes. The installer checked the signature
  of the sets with its own key. Without `BUILDINFO` on the server, the installer stops ("Fetching of BUILDINFO
  failed"). With the forward of the type `tcp:` the installer hangs after `install.conf`: the forward does not give
  the end of the connection to the guest; the type `cmd:` does. The boot to SSH takes 12 seconds; the disk is 2.6 GB.
- **FreeBSD**: no installation; the boot to SSH takes 21 seconds. `nuageinit` reads the `cidata` disk (host name,
  keys, `runcmd`). FreeBSD refuses a root login with SSH by default: the `runcmd` sets
  `PermitRootLogin prohibit-password`. A second boot with the same `instance-id` does not run the configuration
  again: each new image gets a new `instance-id`.
- **Level A** on both systems: `internal/hooks` and `internal/zone` pass. `internal/agent` has 5 failures, the same on
  both: `TestConnLimit`, `TestConnLimitTotal`, `TestConnLimitByOwner` ("a fourth connection of the same UID") and
  `TestNotJoined`, `TestNotJoinedMethod` ("permission_denied: agent: unknown caller"). The cause is the missing peer
  credentials (`peercred_other.go`): the work of step c. These tests are the failing tests of step c.
- As root, `TestSettingsNeedTheirRight` panics (`overrides.go:37`, an agent that did not start): the test assumes a
  caller that is not root. On Linux the check runs the tests as the build user. Level A thus runs the tests as an
  unprivileged user, as on Linux.
- **Nebula on OpenBSD**: the handshake, `tun0` (MTU 1300), the overlay ping (3 of 3, approximately 1 ms) and the route
  of the subnet (`route -n get 192.168.77.1`: `tun0`; ping 3 of 3) operate. The first ping to the subnet failed with
  "no matching rule in firewall table": since Nebula 1.10 an inbound rule needs a `local_cidr` for the unsafe networks
  of the certificate. This is the configuration of the test, not OpenBSD; the compiler of Magrathea writes such rules.
- **The SSH agent of the host**: the first SSH calls of the spike offered the keys of the SSH agent of the owner to
  the VM. The harness uses `IdentitiesOnly=yes` and `IdentityAgent=none` (no test uses the agents of the host).

## Decision

- ADR-0087 stays Proposed until part 2. Part 1 shows that both images and level A operate with KVM, without a person.
  Part 2 shows level B on both systems: ADR-0087 is Accepted.
- The installation method: OpenBSD with `cd80.iso`, the sets over HTTP and `install.conf`; FreeBSD with the
  cloud-init image. Both are fixed by the hashes of the mirrors.
- Level A runs as an unprivileged user `tester`.

Part 2 (2026-12-15, plan 57 steps b to l):

- **The images in the Nix sandbox**: both derivations (`legacyPackages.bsdImages`) build without a network and
  without a person, with `requiredSystemFeatures = [ "kvm" ]`; the store keeps them as the cache. Level A
  (`legacyPackages.bsdTests`) runs all test binaries in both systems.
- **Nebula on FreeBSD**: the TUN device, the routes, IPv4 and IPv6 operate (by hand in the VM of step e, and in
  level B).
- **Level B with the NixOS test driver**: no VDE switch for the BSD. A node "host" of the test boots the BSD VM in
  QEMU (nested KVM) with the user network 10.77.0.0/24 and forwards the ports of Nebula and of the API; the endpoint
  of the BSD is the address of the host (`listen.advertise` for a device). This is the method of the tests of other
  distributions (plan 42 §2.5) and needs no change of the driver. A boot takes approximately 55 s (OpenBSD) and
  25 s (FreeBSD); each test takes 3 to 5 minutes.
- **The SSH of the FreeBSD image**: cloud-init restarts sshd at the end of `runcmd`; a command during the restart
  fails with the exit code 255. The test waits for a marker that `runcmd` writes last.
- **A finding**: the agent of OpenBSD ended with SIGABRT on a device with IPv6 overlay addresses (pledge and
  `IPV6_RECVPKTINFO` of the DNS library; plan 57 §7). A violation of pledge goes only to the terminal of the
  process: ktrace of the service (`ktrace -i`) showed the syscall.

## Effect on ADRs and ideas

- ADR-0087: no change of the decision; the method of §Decision goes into plan 57 §7.
