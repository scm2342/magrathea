# 57 – OpenBSD and FreeBSD: the agent on servers, firewalls and gateways

Status: design, no release yet. The owner set the order on 2026-12-15 (question 479, ADR-0086): OpenBSD first (the
request of a beta tester), then FreeBSD, then Windows (plan 52). Questions 480 to 482 are open.
Related: plan 09 (the formats), plan 51 (macOS: the model for a Unix that is not Linux), plan 54 (the firewall mode
and the local hooks; question 442), ADR-0087 (the test VMs).

## 1. The use

OpenBSD and FreeBSD hosts are mostly servers, firewalls, routers, VPN gateways and storage hosts (pfSense and
OPNsense are FreeBSD). They have no person at a screen. Thus the first release is for a host without a desktop:

- the agent as a service that starts at boot;
- the join with an invitation or a token from the CLI (no guided onboarding on a desktop, no tray);
- the host as a device of the overlay, and as a subnet gateway or an exit node for the other devices;
- DNS of the zone on the host.

A desktop of OpenBSD or FreeBSD is not a target of this plan. The tray of D-Bus can come later (§8).

## 2. Today

- `magrathea` and the minimal build `magrathea-agent` compile for `openbsd`, `freebsd` and `netbsd` (amd64 and
  arm64), and `go vet` finds no errors (2026-12-15). Go on OpenBSD calls the libc of the system without cgo
  (ADR-0004 stays true).
- Nebula (the patched copy in `third_party/nebula`) has a TUN device for OpenBSD (`tunN`) and FreeBSD. The spike of
  step b checks the routes, IPv6 and the MTU on each one.
- At runtime, the client path assumes Linux or macOS:

| Area | Linux and macOS | OpenBSD and FreeBSD today |
|------|-----------------|---------------------------|
| The agent socket | the peer as a uid (`SO_PEERCRED`, `LOCAL_PEERCRED`) | each call is refused (`peercred_other.go`) |
| The paths | `/var/lib/magrathea` (Linux); `/var/db/magrathea` and `/var/run` (macOS) | the defaults of Linux |
| The processes | systemd; launchd with `magrathea service` | `magrathea service` stops ("only on Linux") |
| Nebula | the device `mg0`; a `utunN` | not started |
| DNS | `resolvectl`; `/etc/resolver/<zone>` | not set, and no message |
| Gateway, exit node | nftables (Linux, the firewall modes); none on macOS | none |
| The local hooks | `magrathea-hooks` (systemd), `magrathea service` (macOS) | not started |
| Keys | systemd credentials (TPM2) or files | files with mode 0600 |
| The release | tarballs, packages, Homebrew | no files |

## 3. Decisions of the owner

- 405 (2026-12-06, macOS; the same rule here): no exit node in use and no kill switch on the device. The device says
  it, and the review warns.
- 442 (2026-12-13): on a host that is not Linux, Magrathea does not change the firewall, the forwarding or the NAT.
  The firewall mode is always `off` (the other modes are refused), and the host admin writes the pf rules with the
  local hooks. The Nebula firewall still enforces the policy. Conditions: the frontends show `off` as a warning; the
  documentation names the rules that protect (the site block, the input limit) with a pf example; the events of the
  hooks have the data for the rules, with an event when the routes change; the hook service runs with rc.d.
- 479 (2026-12-15): OpenBSD first, then FreeBSD, then Windows (ADR-0086 supersedes ADR-0030). NetBSD only after a
  request.

## 4. Decisions (the agent, small technical defaults)

- **One plan and one release for both systems.** The paths, rc.d, pf, the hooks, the release files and most tests
  are the same code (the build tag `openbsd || freebsd`). Each step is done and tested on OpenBSD first; FreeBSD
  follows in the same step when its difference is small (the peer credentials, DNS, the test image). When FreeBSD
  blocks the release (for example, its level B does not pass), OpenBSD goes first, and FreeBSD follows in the next
  release.
- **The architectures**: `amd64` (tested in the VMs) and `arm64` (built, not tested), for both systems.
- **The paths** (as macOS): the state in `/var/db/magrathea`, the sockets in `/var/run/magrathea-agent/agent.sock`
  and `/var/run/magrathea/nebula.sock`, the hooks in the directory of `hooks.DefaultDir`. The supervisor makes the
  folders at each start (`/var/run` is empty after a restart).
- **The processes** (as macOS, plan 51 §2): one rc.d service `magrathea` runs `magrathea service`, the root
  supervisor. It starts the agent as the user `_magrathea`, Nebula as root while the configuration exists and the
  device is connected, and the hook service as root when the installation turned it on. Nebula runs as root: a TUN
  device and the routes need it, and the systems have no capability as `CAP_NET_ADMIN` (the same conflict of
  ADR-0002 as on macOS, decided by the platform). OpenBSD: `/etc/rc.d/magrathea` with `rc.subr`, `rcctl enable`;
  FreeBSD: `/usr/local/etc/rc.d/magrathea` with `daemon(8)`, `sysrc magrathea_enable=YES`.
- **The installation**: `magrathea install [-hooks[=false]]` as root copies the binary to `/usr/local/sbin`, makes
  the user and the group `_magrathea` (OpenBSD `useradd`, FreeBSD `pw`), writes the rc.d script and starts it. An
  update is `magrathea install` again. `magrathea uninstall [-purge]` removes it. The log goes to
  `/var/log/magrathea.log`, with its rotation in `newsyslog.conf` (both systems have `newsyslog`).
- **The agent socket**: root, the members of the group `wheel`, and the user who joined. The peer credentials:
  OpenBSD `getsockopt(SO_PEERCRED)` with `struct sockpeercred` (uid and pid); FreeBSD `LOCAL_PEERCRED` with
  `struct xucred` (uid; the pid from FreeBSD 13). No polkit.
- **The device of Nebula**: no fixed device name (Nebula takes the next free `tunN`), as on macOS: the keepers ask
  Nebula (`Control.Device`).
- **The firewall** (question 442): the mode `off`; `magrathea nebula -firewall managed` or `protect` stops with a
  message. `magrathea gateway rules -format pf` shows the pf rules of the current routes (the accept, the NAT, the site
  block, the input limit) for the hook or for `pf.conf`. The forwarding (`net.inet.ip.forwarding`,
  `net.inet6.ip6.forwarding`) is a task of the host admin; the status warns when the routes need it and it is off.
- **pfSense and OPNsense**: they own `pf.conf` through their web interface. The mode `off` is right for them; the
  documentation says to enter the rules in their interface, not with a hook. A plugin of OPNsense is an idea, not a
  part of this plan.
- **Exit node in use, kill switch** (question 405): none. `magrathea exit` and `status` say why; the review names the
  device (its platform from the posture) for an exit mode or the DNS mode `full`.
- **Keys**: files with mode 0600, owner `_magrathea` (the protection "none", as on Alpine). No TPM: neither system
  has an interface for it that the agent can use without cgo.
- **The release**: the tarballs `magrathea-<VERSION>-openbsd-<arch>.tar.gz`,
  `magrathea-agent-<VERSION>-openbsd-<arch>.tar.gz` and the same for `freebsd`, with their SBOMs, in `SHA256SUMS` and
  signed with minisign. `release sign` refuses a release without them. The rc.d scripts are embedded in the binary
  (as the systemd units, `contrib/`). A FreeBSD port, a `pkg` repository and an OpenBSD port come later.
- **The feature gate** (plan 23): the device reports `openbsd/<arch>` or `freebsd/<arch>` as its platform in the
  posture.

## 5. The open questions

- 480: `magrathea server` (a server node) on OpenBSD and FreeBSD. **Recommendation:** not in the first release; only
  the device (with the gateway). A server node needs the signer, its key protection and more rc.d services; a later
  step after a request.
- 481: `pledge(2)` and `unveil(2)` for the agent on OpenBSD. **Recommendation:** yes, in the first release, for the
  agent only (it runs without root, and its access is small: its state folder, its socket, the network). Not for
  Nebula (the TUN `ioctl`s and the routes) and not for the hook service (it runs the programs of the host admin).
- 482: DNS of the zone. Neither system has a resolver for each domain as `/etc/resolver` of macOS.
  **Recommendation:** when `unbound` runs with its control socket (FreeBSD `local_unbound`, or `unbound` on OpenBSD),
  `magrathea nebula` adds a forward zone for the zone at runtime (`unbound-control forward_add`, removed when Nebula
  stops; no change of a file). Else it changes nothing, and the status says that the names of the zone do not
  resolve on the host, with the line for `unbound.conf` (and `unwind.conf` on OpenBSD) in the documentation.

## 6. Steps

| Step | Content |
|------|---------|
| a | `go vet` of the code and the tests for `openbsd/amd64` and `freebsd/amd64` in the check `go-test` (both builds) |
| b | The spike (`plans/spikes/bsd-vm.md`, ADR-0087): the images without a person and without a network in the Nix sandbox, the time and the size, SSH, Nebula with its TUN, the routes and IPv6, and a ping from a NixOS VM. Then level A (`check-bsd`) |
| c | The table of the defaults (§4 the paths) and the peer credentials of OpenBSD and FreeBSD; `magrathea service` on both (the agent as `_magrathea`, Nebula as root, the socket group `wheel`) |
| d | `magrathea install` and `uninstall [-purge]`: the rc.d scripts, the user, the log and its rotation |
| e | The firewall mode `off` (question 442); `magrathea gateway rules -format pf`; the warning of the forwarding; the hook service under `magrathea service` |
| f | DNS (question 482): the keeper and its check in `internal/hostdns` |
| g | `pledge` and `unveil` for the agent on OpenBSD (question 481) |
| h | No exit node in use and no kill switch (question 405): the device says it, and the review warns |
| i | The release: the tarballs, the SBOMs; `release sign` refuses a release without them |
| j | Level B: a server node in a NixOS VM, an OpenBSD VM as a gateway of a site with the pf rules of a hook, and a device that reaches the site; then the same with FreeBSD. The documentation (`doc/installation.md`, `doc/admin/`), with the pf example of level B |

## 7. The tests (ADR-0087)

The levels are the levels of macOS and Windows: A (the unit tests on the system), B (the agent as a service in a test
network). There is no level C: the target has no desktop.

- **The images**: the installation image of OpenBSD with `install.conf` (the installation without a person), and the
  official VM image of FreeBSD (qcow2) with a first-boot script. Both are free software, fetched with a fixed hash.
- A derivation with `requiredSystemFeatures = [ "kvm" ]` prepares each image without a network (the users, SSH with
  a test key, the sets that the tests need) and keeps it in the Nix store as the cache.
- Each run starts from a new copy-on-write layer on the image, as for Windows.
- **Level A** (`check-bsd`): the test binaries of all packages, built on Linux with `GOOS=openbsd go test -c` (and
  `freebsd`), copied with `scp` and run in the VM.
- **Level B** (`bsd-level-b`): the NixOS test driver with the BSD VM on its network, or a small driver of its own; the
  spike decides.
- The levels are not in `check` at first. A BSD VM needs less memory than a Windows VM (approximately 1 GB), and
  the images have no license problem. When the levels are stable, a later decision can move them into `check`
  (tier 1 of plan 09).

## 8. Not in this plan

- NetBSD (question 479: only after a request), DragonFly BSD.
- A desktop: the tray (D-Bus also operates on the BSDs), the guided onboarding in the web GUI for a person.
- A firewall mode `managed` with pf: a later decision (question 442 is the rule for the first release).
- A plugin for OPNsense or pfSense.
- A server node (question 480).
- The ports and the package repositories.

## 9. Related

- Plan 51 (macOS), plan 52 (Windows), plan 54 (the firewall mode, the hooks), plan 09 (the formats), plan 39 (no
  attacker changes; §4 runs Nebula as root, as on macOS).
- ADR-0030 (superseded by ADR-0086), ADR-0080 (macOS), ADR-0082 (the Windows VMs), ADR-0087 (the BSD VMs).
