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
- The installation method: OpenBSD with `cd80.iso`, the sets over HTTP and `install.conf`; FreeBSD with the
  cloud-init image. Both are fixed by the hashes of the mirrors.
- Level A runs as an unprivileged user `tester`.

Part 2 (open): the derivations in the Nix sandbox (`requiredSystemFeatures = [ "kvm" ]`, the HTTP server and `socat`
in the build, the time and the size of the cached images), Nebula on FreeBSD, IPv6, and the network of a BSD VM with
the VMs of the NixOS test driver (its VDE switch) for level B.

## Effect on ADRs and ideas

- ADR-0087: no change of the decision; the method of §Decision goes into plan 57 §7.
