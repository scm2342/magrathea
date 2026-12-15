# 57 – OpenBSD and FreeBSD: the agent and the server node on servers, firewalls and gateways (release 0.48)

Status: release 0.48 (question 483); steps a to l done (2026-12-15), the security round of the release is next.
The owner set the order on 2026-12-15 (question 479, ADR-0086): OpenBSD first (the request of a beta tester), then
FreeBSD, then Windows (plan 52). Questions 480 to 482 are decided (2026-12-15).
Related: plan 09 (the formats), plan 51 (macOS: the model for a Unix that is not Linux), plan 54 (the firewall mode
and the local hooks; question 442), ADR-0087 (the test VMs).

## 1. The use

OpenBSD and FreeBSD hosts are mostly servers, firewalls, routers, VPN gateways and storage hosts (pfSense and
OPNsense are FreeBSD). They have no person at a screen. Thus the first release is for a host without a desktop:

- the agent as a service that starts at boot;
- the join with an invitation or a token from the CLI (no guided onboarding on a desktop, no tray);
- the host as a device of the overlay, and as a subnet gateway or an exit node for the other devices;
- the host as a server node (question 480): a lighthouse, a member of Raft, the signer;
- DNS of the zone on the host.

A desktop of OpenBSD or FreeBSD is not a target of this plan. The tray of D-Bus can come later (§8).

## 2. Today

- `magrathea` and the minimal build `magrathea-agent` compile for `openbsd` and `freebsd` (amd64 and arm64), and
  `go vet` for amd64 finds no errors (2026-12-15; `netbsd/amd64` too). Go on OpenBSD calls the libc of the system
  without cgo (ADR-0004 stays true).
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
- 480 (2026-12-15): the first release has the device and the server node (§4.2).
- 481 (2026-12-15): `pledge(2)` and `unveil(2)` for the agent on OpenBSD, in the first release. Not for Nebula (the
  TUN and the routes) and not for the hook service (it runs the programs of the host admin).
- 482 (2026-12-15): DNS of the zone through `unbound` at runtime (§4.1).

## 4. Decisions (the agent, small technical defaults)

### 4.1 The device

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
  FreeBSD: `/usr/local/etc/rc.d/magrathea` with `daemon(8)`, `sysrc magrathea_enable=YES`. On FreeBSD, `daemon -r`
  starts the service again after a crash, and `-f` closes the output of the caller (without it, `service magrathea
  restart` waits). OpenBSD has no restart of a crashed rc.d service; the service restarts the agent and Nebula.
- **The installation**: `magrathea install [-hooks[=false]]` as root copies the binary to `/usr/local/sbin`, makes
  the user and the group `_magrathea` (OpenBSD `groupadd`/`useradd`, FreeBSD `pw`, with the first free ID from 300 to
  499), writes the rc.d script, enables it and starts it. An update is `magrathea install` again; without `-hooks`, the
  choice of the installed script stays. `magrathea uninstall [-purge]` removes it. The service writes
  `/var/log/magrathea.log` and rotates it itself (1000 KB, 5 old files), as on macOS (S-182): no `newsyslog` entry.
  The early output (before the log is open) goes to syslog.
- **The agent socket**: root, the members of the group `wheel`, and the user who joined. The peer credentials:
  OpenBSD `getsockopt(SO_PEERCRED)` with `struct sockpeercred` (uid and pid); FreeBSD `LOCAL_PEERCRED` with
  `struct xucred` (uid; the pid from FreeBSD 13). No polkit.
- **The stub resolver** (as macOS): the agent runs without root, and the systems permit a port below 1024 only to
  root. The stub resolver of the device uses the port 15353 on the overlay addresses (`zone.StubPort`).
- **DNS** (question 482): when `unbound` runs with its control socket (FreeBSD `local_unbound`, or `unbound` on
  OpenBSD), `magrathea nebula` adds a forward zone for the zone at runtime (`unbound-control forward_add <zone>
  <address>@15353`) and removes it when Nebula stops. It changes no file. Else it changes nothing, and the status says
  that the names of the zone do not resolve on the host; the documentation has the lines for `unbound.conf` and for
  `unwind.conf` (OpenBSD). The mode `full` is not available (the other names use the DNS of the system).
  The details (step f): `forward_add +i` (the zone has no DNSSEC) and a transparent local zone of the same name
  (`local_zone <zone> transparent`): unbound has built-in local zones for the special names (`test.`, `home.arpa.` and
  others), and without it such a zone answers NXDOMAIN before the forward zone. The keeper checks both zones at each
  step (after a restart of unbound, or a forward zone that a crash left), and removes both at the stop. The program:
  `local-unbound-control` (FreeBSD), else `unbound-control`. As on macOS (S-181), the zone goes to unbound only while
  the agent (the owner of `dns.json`) holds the stub port on each overlay address: `fstat -n` (OpenBSD) and `sockstat`
  (FreeBSD) give the users of the port.
- **The device of Nebula**: no fixed device name (Nebula takes the next free `tunN`), as on macOS: the keepers ask
  Nebula (`Control.Device`).
- **The firewall** (question 442): the mode `off`; `magrathea nebula -firewall managed` or `protect` stops with a
  message. `magrathea gateway rules -format pf` shows the pf rules of the current routes (the accept, the NAT, the site
  block, the input limit) for the hook or for `pf.conf`. The forwarding (`net.inet.ip.forwarding`,
  `net.inet6.ip6.forwarding`) is a task of the host admin; the status warns when the routes need it and it is off.
  The details (step e): `magrathea nebula` puts its device into the interface group `magrathea` (the device is the
  next free `tunN`), and the rules use the group. One format for both systems: FreeBSD 15 also reads `match … nat-to`.
  pf has no hook for the forwarded traffic: the rules on the group match also the traffic of the host, and `self`
  separates it. The rules have no negation: pf expands `! self` into one rule for each address, and each rule passes
  the other addresses. pf expands `self` and the interfaces at the load: the host admin loads the rules again after a
  change of the addresses or of the routes. The interface of the NAT (`-nat-interface`): `egress` on OpenBSD, the
  interface of the default route on FreeBSD (it has no group `egress`). `gateway check` and `gateway release` read
  and change no pf rules on these systems.
- **pfSense and OPNsense**: they own `pf.conf` through their web interface. The mode `off` is right for them; the
  documentation says to enter the rules in their interface, not with a hook. A plugin of OPNsense is an idea, not a
  part of this plan.
- **Exit node in use, kill switch** (question 405): none. `magrathea exit` and `status` say why; the review names the
  device (its platform from the posture) for an exit mode or the DNS mode `full`.
  The details (step h): the agent refuses an exit node as on macOS (`exitUnsupported`); the review gives the warnings
  of macOS with the name of the system ("device d (OpenBSD): exit.mode required does not apply …", "… DNS mode full:
  only the names of the zone go to the overlay DNS; the other names use the DNS of the host"). No feature gate: the
  warnings of the review are not in the state.
- **Keys**: files with mode 0600, owner `_magrathea` (the protection "none", as on Alpine). No TPM: neither system
  has an interface for it that the agent can use without cgo.
- **The release**: the tarballs `magrathea-<VERSION>-openbsd-<arch>.tar.gz`,
  `magrathea-agent-<VERSION>-openbsd-<arch>.tar.gz` and the same for `freebsd`, with their SBOMs, in `SHA256SUMS` and
  signed with minisign. `release sign` refuses a release without them. The rc.d scripts are embedded in the binary
  (as the systemd units, `contrib/`). A FreeBSD port, a `pkg` repository and an OpenBSD port come later.
- **The feature gate** (plan 23): the device reports `openbsd/<arch>` or `freebsd/<arch>` as its platform in the
  posture.
- **`pledge` and `unveil`** (question 481): the agent on OpenBSD calls `unveil` for its state folder, its socket
  folder, the Nebula socket and the files of the system that it reads (the certificates of the TLS roots, the time
  zones, `resolv.conf`), then `pledge` with the promises that it needs (`stdio rpath wpath cpath flock inet unix
  dns`). A test in level A shows that the agent runs its loop and that a read outside the folders fails.
  The details (step g): `unveil` "rwc" for the state folder and the socket folder, "rw" for the folder of the Nebula
  socket (also the status of the firewall), "r" for the join file, `/etc/ssl`, `/etc/resolv.conf`, `/etc/hosts`,
  `/etc/passwd`, `/etc/group`, `/etc/localtime` and `/usr/share/zoneinfo`. The promises also have `fattr` (the mode
  of the socket and of the state files) and `chown` (the group of the socket, when it is not the group of its
  folder); `proc` only for `magrathea up` (the agent stops its Nebula with a signal). No `exec`: the agent runs no
  program. The test `TestSandbox` runs the sandbox in a child process (pledge can not be undone).

### 4.2 The server node (question 480)

- **`magrathea server` operates**: SQLite in pure Go (`modernc.org/sqlite`) supports `openbsd` and `freebsd` on amd64
  and arm64 (plan 09).
- **The processes** (the three processes of Linux, ADR-0049): `magrathea service -server`, the root supervisor of a
  server node in its own rc.d service `magrathea_server`, starts the signer as the user `_magrathea_signer`, the
  server as `_magrathea_server`, and the Nebula of the node as root (as on a device). Each user has its own state
  folder (`/var/db/magrathea-signer`, `/var/db/magrathea-server`, `/var/db/magrathea-backup`), and
  the signer socket admits only the server user. The device service and the server service do not run on one host
  (as on Linux, plan 26: the node is the participant).
- **The keys** (ADR-0049): without systemd, the wrapping key of the signer is a file of the signer user (mode 0600).
  This is weaker than a systemd credential sealed with a TPM: root and a copy of the disk have the key. The node
  reports the protection `file` of its wrapping key, and the review of the network warns for each server node with
  it (as the protection "none" of a device). The documentation says to encrypt the disk.
  The details (step i): the signer gives its protection in `Info` (`credential` from `$CREDENTIALS_DIRECTORY`,
  `file` from `-wrapping-key`, `none` for plain key files); the server node sends it in `ReportNodeVersion` (field
  `key_protection`), and the state keeps it in `node_versions` after the gate `check/key-protection`. `ListNodes`
  gives it for each node (also MCP) and warns for `file` and for `none` (a node without the signer process has plain
  key files: also on Linux). The TUI has no list of the nodes and no warnings of the nodes (as before).
- **The ports**: the API port and the Nebula port of a node are above 1024. The stub resolver of the node uses the
  port 15353 (as on a device, the flag `DNSPort` of the node), and the DNS keeper of §4.1 forwards the zone to it.
- **The installation**: `magrathea install -server` makes the users, the folders and the rc.d service;
  `magrathea-server-init` and `magrathea-server-join` operate as on Linux.
  The details (step i): `magrathea service -server` (rc.d `magrathea_server`, the log `/var/log/magrathea-server.log`
  with its rotation) has the conditions of the path units of Linux: the signer and the server run when `node.json`
  exists (the server also needs the signer socket and no `stale-voter`; the exit status 78 stops its restarts), the
  Nebula of the node when its configuration exists. The modes of the units: the signer folder 0700, the server and
  backup folders 0750, the socket folders 0750 (the server user is a member of the group `_magrathea_signer`). The
  supervisor makes the wrapping key (`/var/db/magrathea-signer/wrapping-key`, 32 bytes, 0600) when it does not exist,
  and refuses when the signer has key files without it; before each start of the signer, root imports the key files
  of the server (as `ExecStartPre`). `server run -dns-port` has the default `zone.StubPort` (15353 on the BSDs). The
  scripts `magrathea-server-init` and `magrathea-server-join` (in the folder of the binary) run the commands as
  `_magrathea_server` with `chroot -u … /` (both systems; `su -c` differs). A host has the device service or the
  server service: `install` refuses the other one. `uninstall -server -purge` removes the folders (the keys), the log
  and the users; `uninstall -purge` of a device also removes the folders of its sockets (else they keep the ID of the
  removed user). Tested by hand in the VMs of OpenBSD 8.0 and FreeBSD 15.2: init, the three processes, the zone in
  unbound, a restart, the purge.
- **The routing** (plan 27): a server node as a gateway or an exit node uses the mode `off` and the pf rules of the
  hooks, as a device (question 442).
- **`pledge` and `unveil`**: not for the server and the signer in this plan; a later step after the spike of the
  agent (question 481 is for the agent).
- **The other parts of a node**: the automatic backups (the spool folder `/var/db/magrathea-backup`, S3, WebDAV) are
  Go code without a part of the operating system, and operate. The edge stays on Linux (an OCI image, a Helm chart).

## 5. The open questions

None.

## 6. Steps

| Step | Content |
|------|---------|
| a | `go vet` of the code and the tests for `openbsd/amd64` and `freebsd/amd64` in the check `go-test` (both builds) |
| b | The spike (`plans/spikes/bsd-vm.md`, ADR-0087): the images without a person and without a network in the Nix sandbox, the time and the size, SSH, Nebula with its TUN, the routes and IPv6, and a ping from a NixOS VM. Then level A (`check-bsd`) |
| c | The table of the defaults (§4 the paths) and the peer credentials of OpenBSD and FreeBSD; `magrathea service` on both (the agent as `_magrathea`, Nebula as root, the socket group `wheel`) |
| d | `magrathea install` and `uninstall [-purge]`: the rc.d scripts, the user, the log and its rotation |
| e | The firewall mode `off` (question 442); `magrathea gateway rules -format pf`; the warning of the forwarding; the hook service under `magrathea service` |
| f | DNS (question 482): the stub resolver on the port 15353; the `unbound` keeper and its check in `internal/hostdns` |
| g | `pledge` and `unveil` for the agent on OpenBSD (question 481) |
| h | No exit node in use and no kill switch (question 405): the device says it, and the review warns |
| i | The server node (question 480): `magrathea service -server`, the users and folders, `magrathea install -server`; the protection `file` of the wrapping key and its warning in the review |
| j | The release: the tarballs, the SBOMs; `release sign` refuses a release without them |
| k | Level B, the device: a server node in a NixOS VM, an OpenBSD VM as a gateway of a site with the pf rules of a hook, and a device that reaches the site |
| l | Level B, the server node: a cluster of two NixOS nodes and one OpenBSD node (Raft, the signer, a change set, the loss of a NixOS node); a network with one OpenBSD node and a NixOS device. Then both parts of level B with FreeBSD. The documentation (`doc/installation.md`, `doc/admin/`), with the pf example of level B |

## 7. The tests (ADR-0087)

The levels are the levels of macOS and Windows: A (the unit tests on the system), B (the agent as a service in a test
network). There is no level C: the target has no desktop.

- **The images** (the spike `bsd-vm`, part 1): OpenBSD from `cd80.iso` and the sets, served over HTTP to the QEMU
  user network (a guest forward of the type `cmd:`), with `install.conf` (approximately 4 minutes); FreeBSD from the
  official image `BASIC-CLOUDINIT-ufs.qcow2` with a `cidata` disk (no installation). Both are free software, fetched
  with the hashes of the mirrors. SSH to the VMs never uses an agent of the host (`IdentityAgent=none`).
- A derivation with `requiredSystemFeatures = [ "kvm" ]` prepares each image without a network (the users, SSH with
  a test key, the sets that the tests need) and keeps it in the Nix store as the cache.
- Each run starts from a new copy-on-write layer on the image, as for Windows.
- **Level A** (`check-bsd`): the test binaries of all packages, built on Linux with `GOOS=openbsd go test -c` (and
  `freebsd`), copied with `scp` and run in the VM as an unprivileged user (as the build user on Linux).
- **Level B** (`check-bsd`, `legacyPackages.bsdLevelB` and `bsdLevelBServer`): the NixOS test driver. A node
  "host" boots the BSD VM in QEMU (nested KVM, as the tests of other distributions, plan 42 §2.5) with the user
  network 10.77.0.0/24; the host forwards the ports of Nebula (and of the API of a node) into it, and the endpoint of
  the BSD is the address of the host. The device test (`nix/bsd/level-b.nix`): `install -hooks`, the join, the
  overlay, the zone in unbound, the BSD as the gateway of the user network of QEMU (the host answers on 10.77.0.2)
  with the pf rules of a hook (`gateway rules -format pf` in an anchor), the counter of the NAT rule. The server test
  (`nix/bsd/level-b-server.nix`): two NixOS nodes and the BSD as the third voter (`install -server`,
  `magrathea-server-join`), the warning of the key protection `file`, the processes and their users, a change set,
  the zone in unbound, the loss of n1 (the BSD and n2 keep the quorum), a restart of the service; then a new network
  with the BSD as its only node (`uninstall -server -purge`, `magrathea-server-init`) and a NixOS device.
- **A finding of level B** (step k): the agent of OpenBSD ended with SIGABRT some seconds after each start on a
  device with IPv6 overlay addresses. The DNS library set `IPV6_RECVPKTINFO` on the UDP sockets of the stub resolver,
  and `pledge "inet"` does not permit it (ktrace: `setsockopt(…, 41, 36)`; a violation of pledge goes only to the
  terminal, not to a log). The stub hides the socket type from the library (each socket has one address); the test
  `TestSandbox` serves the stub on `::1` in the sandbox.
- The levels are not in `check` at first. A BSD VM needs less memory than a Windows VM (approximately 1 GB), and
  the images have no license problem. When the levels are stable, a later decision can move them into `check`
  (tier 1 of plan 09).

## 8. Not in this plan

- NetBSD (question 479: only after a request), DragonFly BSD.
- A desktop: the tray (D-Bus also operates on the BSDs), the guided onboarding in the web GUI for a person.
- A firewall mode `managed` with pf: a later decision (question 442 is the rule for the first release).
- A plugin for OPNsense or pfSense.
- `pledge` and `unveil` for the server, the signer and Nebula.
- The ports and the package repositories.

## 9. Related

- Plan 51 (macOS), plan 52 (Windows), plan 54 (the firewall mode, the hooks), plan 09 (the formats), plans 26 and 27
  (server nodes), plan 39 (§4 runs Nebula as root, as on macOS; a server node with the wrapping key in a file is
  weaker against A6, a thief of the disk of a node: the review shows it, and step i adds a row of residual risk to
  plan 39 as for the plain device keys of Alpine).
- ADR-0049 (the signer and the wrapping key).
- ADR-0030 (superseded by ADR-0086), ADR-0080 (macOS), ADR-0082 (the Windows VMs), ADR-0087 (the BSD VMs).
