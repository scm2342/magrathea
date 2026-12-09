# 42 – Phase 8a: Linux for end users (packages, the NetworkManager plugin, the self-update)

Phase 8 (plan 05) starts with the parts that we can build and test completely on Linux (the owner, 2026-12-03):
the Linux packages, the NetworkManager VPN plugin and the self-update from the cluster. The other platforms come
after it: FreeBSD (8b, testable in QEMU), then macOS and Windows (8c, they need a Mac and a Windows machine for the
tests). Decisions: questions 301 to 309 (plans/06), ADR-0071 (the packages); the plugin gets ADR-0072 after its
spike (§3.2). The external mode of Nebula is not in
Phase 8 (IDEA-0033, question 305).

## 1. Goals

- A user installs Magrathea through the package manager or the software center of the distribution, and joins a
  network through the tray or the web GUI (the guided onboarding of release 0.32), without a terminal and without
  `sudo magrathea up`.
- The user connects and disconnects the network in the network menu of GNOME and KDE.
- The packages have the same security as `magrathea install`: the same units, users, polkit rules and key
  protection (ADR-0062, ADR-0069). The one exception is Alpine (§2.4), written down as a conflict.
- Each package has a VM test that boots the image of its distribution. No result says "tested" without a test.

## 2. The packages

### 2.1 The packages and the distributions (question 302)

| Package | Content | Format | Distributions (VM test) |
|---------|---------|--------|-------------------------|
| `magrathea` | the full binary: the agent, the tray, the web GUI, the TUI, the admin commands; the binary can be a server node or the edge, but the package has only the units of a device | deb, rpm | Debian 13, Ubuntu 24.04 (deb); Fedora 43 (rpm) |
| `magrathea-agent` | the minimal build (ADR-0067): the agent, Nebula, the local commands | deb, rpm, apk | the same, and Alpine (apk) |

- The two packages conflict (both have `/usr/bin/magrathea`); a change from one to the other keeps the state.
- The architectures of the release (`nix/release.nix`): deb and rpm for amd64, arm64, armv7 and riscv64; apk for
  the architectures of Alpine (amd64, arm64, armv7, riscv64). The VM tests run on amd64 only.
- `nfpm` in a Nix derivation builds the packages (plan 09); `nix/release.nix` puts them into `dist/<tag>/` and into
  `SHA256SUMS` (signed with minisign). The packages have no signature of their own and no new key (question 307):
  the minisign signature of `SHA256SUMS` covers them. The hosted service signs the repository metadata later
  (question 303). An Alpine user installs the file with `apk add --allow-untrusted` after the check of the signature;
  the documentation says why.
- The SBOM of each package is the SBOM of its binary (release 0.20, P-14 of ADR-0070).

### 2.2 The files and the scripts (systemd: Debian, Ubuntu, Fedora)

- One source for the files: the embedded files of `contrib/` (units, sysusers, polkit, `magrathea-join`). The
  package puts the units into `/usr/lib/systemd/system` (not `/etc`), the sysusers file into `/usr/lib/sysusers.d`,
  and the polkit files into `/usr/share/polkit-1`. A check compares the files of the packages with `contrib/`, as
  the rule of `contrib/` and `nix/module.nix` (AGENTS.md).
- The scripts of the package do the steps of `magrathea install`: `systemd-sysusers`, `systemctl daemon-reload`, the
  path units enabled; the services start when the first configuration exists (question 77). An update restarts the
  running units (S-31), also Nebula (the tunnels stop for a short time). The removal stops the units and keeps the
  state (`/var/lib/magrathea`) and the users (as `magrathea uninstall` without `-purge`). `apt purge` also deletes
  the state and `/etc/magrathea` (question 308); the users and groups stay (the practice of Debian; `magrathea
  uninstall -purge` deletes them too). The documentation and a message at the removal say that `magrathea forget`
  comes first. The packages refuse the self-update (plan 09).
- Only the units of a device (a default by the agent, 2026-12-03): the units of a device and of a server node on one
  host conflict, and a server node from a package needs its own design. A server node and the edge use `magrathea
  install -server` or `-edge` (on a host without the package) or the NixOS module.
- A host with an installation of `magrathea install` (units in `/etc/systemd/system`): the package stops with a
  message (`magrathea uninstall` first; it keeps the state). Units in `/etc` override the units of a package, and two
  sources of the same unit are an error that is hard to see.
- The key protection (ADR-0062) needs systemd 250 or later (S-56): Debian 13 (257), Ubuntu 24.04 (255) and Fedora 43
  have it.
- The desktop files (only in `magrathea`): the autostart entry of the tray (`/etc/xdg/autostart`), a desktop entry
  that opens the web GUI, and the AppStream metadata (`/usr/share/metainfo`) for the software center. A check runs
  `appstreamcli validate`. The NixOS option of release 0.29 starts the tray only for the members of
  `magrathea-users`; the XDG autostart can not check a group, so step e decides what the tray shows to a user who has
  no right to the agent socket (polkit, ADR-0069).
- The right to join without a group (ADR-0069): the user of the active local session can join (polkit). Thus a
  user who installs the package through the software center joins through the tray without a terminal.

### 2.3 SELinux (Fedora)

Fedora has SELinux in the enforcing mode. The VM test of Fedora runs in this mode. The first step finds out whether
the units need a policy module (the TUN device, the sockets in `/run`, the files in `/var/lib`). If yes, the package
gets a small policy module, and the plan records it; the units do not turn SELinux off.

### 2.4 Alpine (question 302, the addition)

- Only `magrathea-agent` (apk). Alpine has OpenRC, not systemd.
- An OpenRC service `magrathea` runs `magrathea service` (question 310): root supervises the agent (the user
  magrathea, only `CAP_NET_BIND_SERVICE`) and Nebula (the user magrathea-nebula with the group magrathea, only
  `CAP_NET_ADMIN`). Nebula runs while the configuration exists and the files `disconnected` and `forgotten` do not
  (S-96); the agent (`-nebula-supervised`) writes the file and waits for the control socket. A crash of the agent does
  not stop Nebula (ADR-0009). The output goes to syslog (`output_logger`, S-98), not through a pipe.
- **The second conflict (SR-2026-12-04, question 316):** the supervisor is a root process for the whole time, and
  the children have only a part of the sandbox of the units: `no_new_privs`, a reduced bounding set and the umask
  0027 (S-100); no read-only system, no system call filter, no private devices. Accepted for Alpine; the
  documentation of the installation says it.
- **The conflict (ADR-0002):** without systemd credentials, the keys of the device are plain files (mode 0600 and
  0640); the posture report shows `key_protection: none`. The owner accepted this on 2026-12-03; the documentation of
  the installation says it. IDEA-0032 has the seal to the TPM without systemd.
- Without logind, polkit has no active local session: root and the members of `magrathea-users` use the agent
  socket. The VM test checks that another user is refused (S-107).

### 2.5 The VM tests

- A NixOS VM test boots the pinned cloud image of the distribution in QEMU inside a node of the test (nested KVM).
  The images are fixed-output derivations (URL and hash). A cloud-init seed (NoCloud) gives an SSH key; the node of
  the test drives the guest through SSH. A Magrathea server node is a normal node of the test.
- The test of each distribution: the installation of the package from the build, the units or the OpenRC service,
  the join (with a join file, through the agent socket), the tunnel to the
  server node, the disconnect and the connect, an update to a second build of the package (the restart of the
  units), the removal (the state stays), and a host with `magrathea install` (the package stops).
- Fedora: the same in the SELinux mode enforcing, and no AVC denial in the audit log.
- Not tested automatically: the software center (GNOME Software, KDE Discover) and the autostart of the tray on a real
  desktop. The documentation marks them as tested by hand, with the record in plan 14.
- Each test prints its diagnostic data into the log (AGENTS.md). The images of four distributions are about 1.5 GB in
  the Nix store.

## 3. The NetworkManager VPN plugin

### 3.1 The design (question 301)

- A D-Bus service in pure Go (`github.com/godbus/dbus/v5`, already a dependency): the interface
  `org.freedesktop.NetworkManager.VPN.Plugin` (Connect, Disconnect, NeedSecrets; the signals StateChanged and Config).
  NetworkManager starts it as `magrathea nm-plugin` (the `.name` file in `/usr/lib/NetworkManager/VPN/`). No editor:
  the settings of the connection come from Magrathea, not from NetworkManager.
- The plugin is only a client of the agent socket: Connect and Disconnect are the switch of ADR-0066 (silent; the
  setting `connection.user_disconnect` of the admin applies). The plugin has no key and no configuration of Nebula.
- ADR-0084 (the bug of 2026-12-09, release 0.40): a Disconnect that NetworkManager starts itself (logind
  `PreparingForSleep`, the state `asleep`, the networking off, the base device not `activated`) does not switch the
  agent; `vpn.data disconnect=ignore` lets the menu stop only the profile (the owner: in 0.40, the choice on the page
  Desktop of the tray, which writes it into the profile).
- Nebula keeps its own TUN, routes and DNS (resolved). The plugin must not give the TUN to NetworkManager.
- The agent adds the connection profile (type `vpn`, the service type of the plugin, the network name) after a join
  when NetworkManager runs and the plugin is installed, and removes it at "Forget network". Changed after the spike
  (ADR-0072): the tray adds and removes the profile, because a system user needs the password of an admin for
  NetworkManager.

The result (2026-12-04, the spike nm-plugin, ADR-0072, question 353): the plugin reports no `tundev`, no IP
configuration and the gateway `127.0.0.1`, so NetworkManager does not touch `mg0`. The agent is the source of the
state; the tray (in the session of the user: the defaults of NetworkManager permit it) adds the profile with
`connection.permissions` of its user and activates it when the tunnel is up and the profile is not. The polkit
action `network-control` of NetworkManager decides who uses the menu; the setting `connection.user_disconnect`
applies.

### 3.2 A spike first

Before the code of the plugin, a spike (`spikes/`, the template of `plans/spikes/`) answers:

1. Can a VPN plugin report the state "activated" without an IP configuration that NetworkManager then applies to the
   TUN of Nebula (or with a configuration that NetworkManager does not change)?
2. When the agent connects without NetworkManager (at the start, by the CLI or the tray), can the profile show
   "active"? If not: which source of the state wins, and how does the menu show it?
3. Does GNOME Shell and KDE show a VPN connection of a plugin without an editor, with connect and disconnect?

The answers can change §3.1. Then ADR-0072 records the design of the plugin, with the results of the spike
(question 309), before the code.

### 3.3 Tests

- A NixOS VM test with NetworkManager: `nmcli connection up` and `down` drive the switch; the tunnels and the state
  of the agent follow; the profile after a join and its removal at "Forget network"; a disconnect by the admin
  setting `deny` is refused with its reason. After the spike (ADR-0072): a user with an active session (the
  autologin of a getty) runs the tray, which adds and activates the profile; `mg0`, its routes and its DNS do not
  change; another user does not see the profile.
- The menu of GNOME and KDE: tested by hand (plan 14).

## 4. The self-update from the cluster

The decision of plan 09 (question 18): only for installations from a tarball (`magrathea install`); the nodes only
distribute the binaries; the agent verifies the release signature with the release key in its binary; it refuses
an older version. The design (where the nodes keep the binaries, the change set of the version, the rollback, the
packages that refuse it) gets its own section of this plan, with its questions, at the start of this step. The
packages update through the package manager (plan 09).

## 5. Documentation

- `doc/installation.md`: the packages first for a Linux desktop (the download, the check of the signature, the
  installation through the software center or the package manager), then `magrathea install`, then the NixOS module.
- Alpine: the OpenRC service, the plain key files (§2.4), `apk add --allow-untrusted` after the check.
- `doc/user/`: the join through the tray after the installation of the package; the network menu.
- `doc/frontends.md` and `README.md`: the status of each distribution (tested in a VM test or by hand).

## 6. Steps

| Step | Release | Content | Tests |
|------|---------|---------|-------|
| a | 0.34 | the VM test framework for a foreign image (Debian 13 first): the image, the seed, SSH | the VM test boots the image and runs a command |
| b | 0.34 | nfpm: the deb packages `magrathea` and `magrathea-agent`, the scripts, the check against `contrib/` | the VM tests `pkg-debian` and `pkg-ubuntu` |
| c | 0.34 | the rpm packages; SELinux | the VM test `pkg-fedora` (enforcing) |
| d | 0.34 | the apk package, the OpenRC service | the VM test `pkg-alpine` |
| e | 0.35 | the desktop files, AppStream, the release (`dist/`, `SHA256SUMS`, the SBOMs, the release tool) | `appstreamcli validate`; the check of the release tool |
| f | 0.36 | the spike of the plugin (§3.2), ADR-0072, then the plugin and the profile | the VM test `nm-plugin` |
| g | not set | the self-update: the design and its questions, then the code | to be decided with the design |

Release 0.34 has the steps a to d and the findings of the review of the GUI (the owner, 2026-12-04, question 306;
first all parts were in 0.34). Release 0.35 has step e, release 0.36 has step f, and step g has no release yet: its
design comes with Phase 8b or 8c (question 344). The packages of 0.34 are not in the signed
release yet (step e): users build them with Nix. Before each release, a security round (the skill `security-round`)
as in the releases 0.30 to 0.33. The steps go in the order of the table.

Done (2026-12-03): step a. `nix/tests/lib/foreign.nix` has the pinned images (Debian 13: the build 20261130-2678,
the SHA-512 of its `SHA512SUMS`), the module of the host node and the Python helpers (an overlay of the image, a
NoCloud seed with an SSH key that the test makes, SSH as root through sudo). The VM test `pkg-debian` boots the image
with nested KVM (about 15 s to SSH) and reaches the server node of the test through the NAT of QEMU.

Done (2026-12-03): step b. `nix/linuxpkg.nix` builds the deb packages with nfpm (`nix build .#linux-packages`): the
static binary, the units of a device from `contrib/` (the list `contrib/packages/device-units`; `TestPackageUnits`
compares it with `magrathea install`), sysusers, polkit, and the scripts `contrib/packages/*.sh` (for deb and rpm). The
VM tests `pkg-debian` (Debian 13, systemd 257) and `pkg-ubuntu` (Ubuntu 24.04, release-20261017, systemd 255) run the
flow of §2.5: the installation, the agent in the mode "not joined", the join, the encrypted keys (no plain key file),
the tunnel, disconnect and connect, an update (`~dev2`, the agent restarts), remove (the state stays) and purge, the
minimal package, and the refusal on a host with `magrathea install`.

Done (2026-12-03): step c. `nix/linuxpkg.nix` also builds rpm (`nix build .#linux-packages`: deb and rpm of both
packages). The VM test `pkg-fedora` (Fedora 43, the cloud image 43-1.6, systemd 258) runs the flow of §2.5 with
`rpm -U` and `rpm -e` (no purge), with SELinux enforcing and no AVC denial: the units need no policy module (§2.3).
Found: the cloud image of Fedora has no polkit, and without polkit the agent (the user magrathea) can not stop and
start Nebula (`magrathea disconnect`: "StopUnit … Permission denied") and can not set the overlay DNS. Thus polkit is
a dependency of the packages (`polkitd`, `polkit`), not a recommendation; the test installs the pinned rpms of polkit
126 and duktape from the release repository of Fedora 43 first (the test has no internet). The same limit applies to
a host of `magrathea install` without polkit: from release 0.34, `install` refuses a device without the polkit
daemon (`systemctl show polkit.service`), unless `-without-polkit`; a server node gets a warning (only the overlay DNS
needs it). The check runs before the first file (question 312; the VM test `plain-systemd`). Found with the new
test: polkitd watches only the rule directories of its start; `install` restarts polkit when it makes the directory
of the rules (`systemctl try-restart polkit.service`), else "disconnect" fails also with polkit.

Done (2026-12-04): step d. `magrathea service` (question 310; also in the minimal build) and the agent flag
`-nebula-supervised`; the apk package `magrathea-agent` (`nix/linuxpkg.nix`, format apk; the version of a development
build is `_pre1`, apk has no "~") with `contrib/packages/openrc/`: the OpenRC script, a `magrathea-join` through the
agent socket (Alpine has no `runuser`), and the scripts of the installation (the users with busybox), the update and
the removal. Found: Alpine has no `/dev/net/tun` (no udev): the service loads the module `tun` or makes the device
node (10:200, 0666) as root before Nebula starts. The VM test `pkg-alpine` (Alpine 3.23.4, the NoCloud image with
cloud-init): the installation, the service at boot, the join through the agent, the users of the processes (root,
magrathea, magrathea-nebula), the plain key files, disconnect and connect, a crash of the agent (Nebula continues),
an update (the service restarts), and the removal (the state stays). The test logs in as a user with `doas` (the
image has no sudo; the seed of cloud-init is vfat; the user has `/bin/sh` and is not locked, else sshd refuses it).

Done (2026-12-04): step e. `contrib/desktop/`: the desktop entry `io.github.scm2342.magrathea.desktop` (it opens the
web GUI: `magrathea gui -idle-stop=30m`), the autostart entry of the tray (`/etc/xdg/autostart/magrathea-tray.desktop`,
a configuration file of the package), the AppStream metadata (the build puts in the version and the date of the
commit) and the icon (`docs/logo/magrathea-icon.svg`); only in the package `magrathea`. The ID
`io.github.scm2342.magrathea` follows the rule of AppStream for a project on GitHub (a default by the agent). The
check `desktop-files` validates the files of the package of the check build and of the release build.
`nix/release.nix` builds the 20 packages (§2.1) and puts them into `SHA256SUMS`; `release sign` signs them and stops
when one is missing (`dist_rule`, the check `release-tool-rules`). The tray for a user without the right (§2.2, a
default by the agent): the XDG autostart starts the tray for each user; when the agent refuses the user (polkit,
`CodePermissionDenied`), the icon is grey, the menu has only the reason and "Quit the tray", and there are no
notifications (`TestRefusedUser`, `TestMenuRefused`, `TestRunRefused`).

Done (2026-12-04): step f. The spike nm-plugin and ADR-0072 (question 353). `magrathea nm-plugin` (`internal/nmplugin`,
only the full build): the D-Bus service; NetworkManager starts the link `/usr/lib/magrathea/nm-magrathea-service`
without arguments, and the name of the program selects the command. The status of the agent has `switch_right`
(the caller may switch without `switch-other`). The tray adds the profile (`connection.permissions` of its user),
removes it, and activates it when the tunnel is up and the profile is inactive for 3 s (with a fresh status, at most
each 30 s). The package `magrathea` has the `.name` file, the D-Bus policy and the link; the post-installation
script reloads D-Bus (dbus-broker reads a new policy only then). NixOS: `services.magrathea.tray.networkmanager`.
The VM test `nm-plugin`. Found with it: the HTTP transport of the agent socket kept its idle connections, so a
tray reached the limit of S-80 (16 connections for each UID) and then each call of its user failed with "unexpected
EOF" (also the tray of the releases 0.33 to 0.35, after some minutes); fixed in `internal/devclient` (an idle
connection closes after 5 s). Also found: `su - alice` opens a session without a seat, and NetworkManager wants
the password of an admin for it; the test runs `nmcli` in the user manager of alice, as the tray.

### Release 0.37: the packages of the server node and the edge (plan 48 §3, questions 360, 361, 367 to 370)

New steps (the review of 2026-12-05):

| Step | Release | Content | Tests |
|------|---------|---------|-------|
| h | 0.37 | the package `magrathea-server` (deb, rpm): the units of the server, the signer, the key of the signer and the Nebula of the server, `magrathea-server-init` and `magrathea-server-join`; the scripts; `install -server` refuses a host with the package, and the reverse | the VM tests `pkg-server-debian`, `pkg-server-ubuntu`, `pkg-server-fedora` |
| i | 0.37 | the package `magrathea-edge` (deb, rpm): the unit of the edge, an example configuration | the VM test of the edge in a Fedora guest |

Technical defaults (the agent): `magrathea-server` and `magrathea-edge` need `magrathea` of the exact version (both
update in one transaction; the documentation gives `apt install ./magrathea_<v>.deb ./magrathea-server_<v>.deb`, else
apt removes the server package); sysusers and polkit stay only in `magrathea` (no file twice); the server units restart
only in the script of `magrathea-server` (one `try-restart` of the signer, the server and the Nebula of the server; the
signer first through `Requires=`), the path units start only at the first installation; the scripts never contact other
nodes, never run `server init` or a join, never make keys (the oneshot unit makes the wrapping key at the first start),
never change the firewall, never refuse a removal; the removal prints "the node stays in the cluster: `magrathea admin
node remove <name>`"; the list `contrib/packages/server-units` and `TestPackageUnits`; the purge of the edge deletes
only `/var/lib/magrathea-edge` (not `edge.yaml`). The update of a cluster stays a step of the admin: one server node
after the other, the check of `/healthz` and `admin node list` before the next. The purge of `magrathea-server` deletes
the state of the network, as the device packages (question 367, the owner; the conflict with ADR-0002 is written down:
the documentation warns, the backups of plan 44 are the way back); the scripts of `magrathea-server` and
`magrathea-edge` stop the agent of a device that did not join (question 368). A downgrade is not possible (the binary
refuses a newer state): the way back is a backup. The VM test of the server: a guest with the packages as node n1 (the
port 4242 forwarded to the guest), a second node with the NixOS module, a device that joins, an update to a second build
(the processes restart), the removal (the state stays), the refusal of `install -server`; the migration of the state:
the upgrade test from the `install -server` of v0.36.0 to the packages. Changes of the documentation:
`doc/installation.md` (the packages of the server and the edge, the update order, "not tested" goes),
`doc/admin/edge.md`, `contrib/README.md`.

Done (2026-12-05): step h. The package `magrathea-server` (deb `all`, rpm `noarch`: no binary; it needs `magrathea` of
the same version): the units of `contrib/packages/server-units` and the commands `magrathea-server-init` and
`magrathea-server-join`, the scripts of `contrib/packages/server/`. The package `magrathea-edge` and its scripts
(`contrib/packages/edge/`) for step i. The script of `magrathea` does not start the agent of a device on a host with
the server or the edge that did not join as a device (question 368). `magrathea install -server` and `-edge` refuse a
host with a package (`TestInstallRefusesPackageRoles`); the release has the four packages (`dist_rule`: deb 10, rpm
10). The VM tests `pkg-server-debian`, `pkg-server-ubuntu`, `pkg-server-fedora` (the guest is the server node; QEMU
forwards the port 4242 of the node host; `boot_guest(ports=…)`). Found with them: `server init` accepted
`-endpoint <host>:<port>` and made a network that no device could join; `init` and `prepare-join` refuse it now. Not in
the test: a second server node on a host with the package.

Done (2026-12-05): step i. The package `magrathea-edge` (deb `all`, rpm `noarch`) with the unit of the edge; the
script enables it (it starts when `/etc/magrathea/edge.yaml` exists) and restarts it at an update; `apt purge` deletes
`/var/lib/magrathea-edge`, the configuration stays. The VM test `pkg-edge` (Fedora 43, SELinux enforcing): the
installation, the edge in the mode proxy answers `/readyz`, the update restarts it, the refusal of `install -edge`,
the removal. The documentation: `doc/admin/edge.md`.

## 7. Related

- Questions 17, 18, 77, 301 to 309; ADR-0004, ADR-0009, ADR-0062, ADR-0066, ADR-0067, ADR-0069, ADR-0071, ADR-0072
  (after the spike).
- IDEA-0030 (a graphical first start) is close to §2.2: the package makes the step of `pkexec` unnecessary on the
  selected distributions.
- IDEA-0032 (the TPM seal without systemd), IDEA-0033 (the external mode).
