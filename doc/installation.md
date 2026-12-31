# Installation

This page tells how to install, update and remove Magrathea. To make a network after the installation, refer to
[Getting started](getting-started.md) or [Server nodes](admin/server-nodes.md).

## Requirements

- Linux, OpenBSD or FreeBSD (refer to [OpenBSD and FreeBSD](#openbsd-and-freebsd)), or macOS or Windows for a device
  (refer to [macOS](#macos) and [Windows](#windows)). A permanent installation on Linux needs systemd; `magrathea up`
  operates without it. The encrypted device keys need systemd 250 or later (`systemd-creds`); with an older systemd,
  `magrathea install` installs the device units without them.
- Tested (VM tests): NixOS with the NixOS module, `magrathea install` and `magrathea up`; the packages on the images
  of Debian 13, Ubuntu 24.04, Fedora 43 (SELinux enforcing) and Alpine 3.23 (OpenRC, without systemd); OpenBSD 8.0
  and FreeBSD 15.2 on amd64 (a device and a server node). Other distributions are not tested.
- Binaries: Linux on amd64, arm64, 386, armv6, armv7, riscv64, ppc64le, mips, mipsle, mips64 and mips64le; macOS,
  OpenBSD, FreeBSD and Windows on arm64 and amd64. The mips family has no `magrathea server` (no SQLite): these hosts
  can only be devices.
- A server host: a public address or host name; TCP 4242 (API) and UDP 4242 (Nebula) open.
- Nebula: the TUN device (`/dev/net/tun`) and `CAP_NET_ADMIN`.
- A device of the systemd installation or of the packages: polkit (`polkitd` on Debian and Ubuntu, `polkit` on
  Fedora). The agent uses it to stop and start Nebula (`magrathea disconnect` and `connect`), and Nebula uses it to set
  the overlay DNS. `magrathea install` refuses a device without polkit; `-without-polkit` installs anyway, and then
  these functions do not work. A server node needs polkit only for the overlay DNS: without it, `install -server`
  gives a warning.
- The overlay DNS (optional): systemd-resolved.
- A subnet gateway, an exit node, or a device that uses an exit node (optional): `nft` (nftables), `ip` (iproute2),
  and a kernel with nftables and NAT.
- The host of a [WireGuard bridge](admin/wireguard.md) (optional, Linux): `nft` and the kernel module `wireguard`.
- Each user with a login: an authenticator app (TOTP).
- The Android app: Android 13 (API 33) or later ([Android](user/android.md)).

## The ways to run Magrathea

| Way | For | Start at boot | Command |
|-----|-----|---------------|---------|
| **Linux package** | devices on Debian 13, Ubuntu 24.04, Fedora 43 and Alpine 3.23; server nodes on Debian 13, Ubuntu 24.04 and Fedora 43 | yes | from the [package repositories](#the-package-repositories-apt-and-dnf): `sudo apt install magrathea`, `sudo dnf install magrathea`; or from the release: `sudo apt install ./magrathea_<version>_amd64.deb`, `apk add --allow-untrusted ./magrathea-agent_<version>_x86_64.apk`; a server node also `magrathea-server` |
| **NixOS module** | NixOS hosts | yes | `services.magrathea.server.enable` or `services.magrathea.agent.enable` |
| **systemd installation** | other Linux hosts that must always be connected; server nodes without a package | yes | `sudo magrathea install [-server]` |
| **`magrathea up`** | one user on a laptop, a test; no installation, no systemd | no | `sudo magrathea up` |
| **macOS** | a Mac as a device | yes | from the release, then `sudo ./magrathea install` |
| **OpenBSD, FreeBSD** | devices and server nodes | yes | from the release, then `./magrathea install [-server]` as root |
| **Windows** | a Windows computer as a device | yes | from the release, then `.\magrathea.exe install` as administrator |

Each way runs the same two processes: Nebula and the Magrathea process ([Concepts](concepts.md)). Use one way for each
host; `magrathea up` refuses to start when the systemd units run.

No daemon runs as root. Nebula has only `CAP_NET_ADMIN`; the agent and the node have only `CAP_NET_BIND_SERVICE` (the
overlay DNS on port 53); the signer of a node has no privileges. Only the one-time units that make the wrapping keys
(`magrathea-agent-key`, `magrathea-signer-key`, `magrathea-server-key`) run as root, for `systemd-creds`. They write
each file as a new file and have a sandbox. The exceptions:

- Without systemd, a root process starts the two processes and stays: `magrathea up`, and the supervisor
  `magrathea service` on Alpine, macOS, OpenBSD and FreeBSD (below). On macOS, OpenBSD and FreeBSD, Nebula runs as
  root. On Windows, the service `Magrathea` runs Nebula as LocalSystem ([Windows](#windows)).
- On a device, the service `magrathea-hooks` (off by default) runs the [local hooks](admin/hooks.md) of the host admin
  as root, without a sandbox: the hooks change the firewall and the services of the host.
- The [WireGuard bridges](admin/wireguard.md) of a host: the unit `magrathea-wgbridge` (a server node:
  `magrathea-server-wgbridge`) has `CAP_NET_ADMIN`, `CAP_NET_BIND_SERVICE` and `CAP_SYS_ADMIN`, and only the
  namespace type `net`. It needs `CAP_SYS_ADMIN` to make the network namespace of each bridge. The supervisor keeps
  the capabilities; each bridge process drops `CAP_SYS_ADMIN` before it reads from the network. A path unit starts it
  only when the generation of the host has a bridge. The supervisor writes the state of each bridge into its runtime
  directory (`/run/magrathea-wgbridge/supervisor.json`); the agent reads it and reports it.
- The services of a device: the unit `magrathea-services` runs a proxy for each service, as the user
  `magrathea-services`, without a capability and without a device, in the network of the host (the backends are on
  its loopback addresses). Each proxy process gets only the key of its own service and closes its file access with
  Landlock before Nebula starts; on a kernel without Landlock (older than Linux 5.13, or without `landlock` in the
  list of the security modules) the proxies do not start. The host admin can let them start there with
  `magrathea services supervise -without-landlock` in a drop-in of the unit; each proxy can then read the files of the
  unit, also the keys of the other services. A path unit starts the unit only when the generation of the device has a
  service. The supervisor writes the state of each proxy into `/run/magrathea-services/supervisor.json` (the group
  `magrathea` reads it); the agent reports it.

## Get the release

Each release on <https://github.com/scm2342/magrathea/releases> has a static binary for each architecture (Linux,
macOS, OpenBSD and FreeBSD; a zip for Windows), the Linux packages, the Android APK, the C library for backends
([libmagrathea-serviceid](admin/service-identity-library.md)), the C library for the instances of a workload class
([libmagrathea-embed](admin/workload-library.md)), `SHA256SUMS` and minisign signatures. Verify a file before you use
it:

```sh
minisign -Vm SHA256SUMS -P RWTKfJh+BtQAflNta1hU8IbuOMJnuGvONiFbWCAJ+yUZm9lJAkMUpGHu
sha256sum -c --ignore-missing SHA256SUMS
tar xzf magrathea-<version>-linux-amd64.tar.gz
cd magrathea-<version>-linux-amd64
```

- `minisign -Vm …` checks that the release key signed the checksum list. The public key is also in
  [`release/minisign.pub`](../release/minisign.pub). The trusted comment of the output names the tag and the git
  commit of the release (`tag:v<version> commit:<hash>`).
- `sha256sum -c …` checks the tarball (or the package) against the list. The busybox `sha256sum` (Alpine) has no
  `--ignore-missing`: there, check the one line of the file ([Alpine](#alpine-openrc)).
- The tarball has the binary `magrathea`, the README, this documentation (`doc/`), the licenses,
  `THIRD_PARTY_NOTICES` (the licenses of the other software in the binary, as `magrathea licenses`) and `contrib/`
  (the installation files for package builders; `magrathea install` contains the same files).

## The Linux packages

The deb and rpm packages of a device are `magrathea` (the full build: the agent, the tray, the web GUI, the TUI and the
admin commands) and `magrathea-agent` (the [minimal build](#the-minimal-build-for-devices)). A host can have only one
of them. A server node also has the package `magrathea-server` (below).

### The package repositories (apt and dnf)

The apt and dnf repositories have the packages of the newest release for amd64, arm64, armv7 and riscv64. A GPG key
signs their metadata; the package manager checks the packages with the checksums of the metadata, and updates them
with the other packages of the host. Alpine has no repository: use the file of the release (below).

Get the key one time, and compare its fingerprint before the package manager trusts it:

```sh
curl -fsSL -o magrathea-repo.asc https://scm2342.github.io/magrathea/magrathea-repo.asc
gpg --show-keys magrathea-repo.asc
```

A minimal Debian or Ubuntu (for example a cloud image) has no `gpg`: `sudo apt update && sudo apt install gnupg`.

The fingerprint must be `1CAB32E559C2EB5D6BD52AC7D17F31CCB6450A44` (as in
[`release/README.md`](../release/README.md#the-key-of-the-package-repositories) and `release/repo-key.asc` of the git
repository). The package manager uses this local file, not the URL: a person who can change the website cannot give
it another key.

Debian 13 and Ubuntu 24.04:

```sh
sudo install -D -m 0644 magrathea-repo.asc /etc/apt/keyrings/magrathea.asc
sudo tee /etc/apt/sources.list.d/magrathea.sources >/dev/null <<'EOF'
Types: deb
URIs: https://scm2342.github.io/magrathea/apt
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/magrathea.asc
EOF
sudo apt update
sudo apt install magrathea          # or magrathea-agent; a server node also magrathea-server
```

Fedora 43:

```sh
sudo install -D -m 0644 magrathea-repo.asc /etc/pki/rpm-gpg/magrathea.asc
sudo tee /etc/yum.repos.d/magrathea.repo >/dev/null <<'EOF'
[magrathea]
name=Magrathea
baseurl=https://scm2342.github.io/magrathea/rpm
enabled=1
gpgcheck=0
repo_gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/magrathea.asc
EOF
sudo dnf install magrathea          # or magrathea-agent; a server node also magrathea-server
```

- apt and dnf check the signature of the metadata (`repo_gpgcheck=1`), not of each package (`gpgcheck=0`): the
  packages have no signature, and the signed metadata has their checksums. Thus the dnf message "Warning: skipped
  OpenPGP checks for 1 package from repository: magrathea" is correct.
- With a wrong key, apt says "The repository … is not signed", dnf says "repomd.xml GPG signature verification
  error", and neither installs a package. The same applies to repositories that another key signed, also when they
  supply that key (the VM tests `pkg-repo-debian` and `pkg-repo-fedora`, with a local copy of the repositories). The
  addresses on GitHub Pages have no VM test; they are tested by hand on the cloud images of Debian 13, Ubuntu 24.04
  and Fedora 43 (the steps above, up to the installation).
- The repositories do not prove that their release is the newest: the signed metadata has no end of validity. A
  person who can change the website can serve an older signed state, and the hosts then see no update. Compare the
  version with the [releases](https://github.com/scm2342/magrathea/releases) and `CHANGELOG.md`, mainly after a
  security release.
- On a server node, a package update migrates the state, and the node cannot go back
  ([Update Magrathea](#update-magrathea)). Hold the packages there, so that an automatic or routine upgrade does not
  update all server nodes at once: `sudo apt-mark hold magrathea magrathea-server`, or the line `exclude=magrathea*`
  in `/etc/yum.repos.d/magrathea.repo`. Update the nodes by hand, one after the other.

### The packages of the release

The signed release also has the packages. They have no signature of their own: `SHA256SUMS` and its minisign
signature cover them. Verify them as in [Get the release](#get-the-release), then install the file of your
architecture:

```sh
minisign -Vm SHA256SUMS -P RWTKfJh+BtQAflNta1hU8IbuOMJnuGvONiFbWCAJ+yUZm9lJAkMUpGHu
sha256sum -c --ignore-missing SHA256SUMS
sudo apt install ./magrathea_<version>_amd64.deb      # Debian, Ubuntu; or ./magrathea-agent_<version>_amd64.deb
sudo dnf install ./magrathea-<version>-1.x86_64.rpm   # Fedora; or ./magrathea-agent-<version>-1.x86_64.rpm
```

The other architectures: deb `arm64`, `armhf` (armv7) and `riscv64`; rpm `aarch64`, `armv7hl` and `riscv64`; apk
`aarch64`, `armv7` and `riscv64`. The VM tests run on amd64 only. The SBOM of a package is the SBOM of its build
(`magrathea-<version>.cdx.json` or `magrathea-agent-<version>.cdx.json`).

### The desktop (the package `magrathea`)

- The desktop menu entry "Magrathea" opens the web GUI (`magrathea gui`; it stops after 30 minutes without a page). A
  software center (GNOME Software, KDE Discover) shows the package from the AppStream metadata
  (`/usr/share/metainfo/io.github.scm2342.magrathea.metainfo.xml`).
- The tray starts with the desktop session of each user (`/etc/xdg/autostart/magrathea-tray.desktop`; GNOME needs the
  AppIndicator extension for the icon). To stop it for one user, put a file with the same name and the two lines
  `[Desktop Entry]` and `Hidden=true` into `~/.config/autostart`. To stop it for all users, add `Hidden=true` to the
  group `[Desktop Entry]` of the file in `/etc/xdg/autostart` (an update keeps the change).
- For a user that the agent refuses (polkit; for example a user of a remote session), the tray shows a grey icon and
  "This user can not use Magrathea on this computer", without a warning sign or a notification.
- The NetworkManager VPN plugin: `/usr/lib/NetworkManager/VPN/nm-magrathea-service.name`, the D-Bus policy
  `/usr/share/dbus-1/system.d/nm-magrathea-service.conf`, the link `/usr/lib/magrathea/nm-magrathea-service`
  (NetworkManager starts it as root; it runs `magrathea nm-plugin`, a client of the agent socket), and
  `/usr/lib/NetworkManager/conf.d/90-magrathea.conf` (NetworkManager does not manage the Nebula interface `mg0`;
  NixOS: `networking.networkmanager.unmanaged`). The tray adds the connection for its user
  ([Daily use](user/daily-use.md#connect-and-disconnect)). On NixOS: `services.magrathea.tray.networkmanager`
  (default: on with NetworkManager and the tray).

`desktop-file-validate` and `appstreamcli validate --pedantic` check the files of the package (the check
`desktop-files`). The software center and the autostart on a real desktop are not tested.

The packages need polkit ([Requirements](#requirements)); the package manager installs it. The cloud image of Fedora
43 does not have it.

- The package does the steps of `magrathea install` for a device: the users and groups (`systemd-sysusers`), the
  units in `/usr/lib/systemd/system`, the polkit files and the encrypted device keys. The agent starts at once in the
  mode "not joined". A user at the screen joins with the tray or the web GUI ([Join a
  device](user/join.md#the-guided-way)), or root runs `sudo magrathea-join <join file>`.
- An update (`apt install` of a newer package) restarts the agent and Nebula (the tunnels stop for some seconds), and
  `magrathea-hooks` when it runs. The removal stops `magrathea-hooks`.
- A server node: the package `magrathea-server` (below). The edge: the package `magrathea-edge`, `magrathea install
  -edge`, the Helm chart or the NixOS module ([The edge](admin/edge.md#the-installation)).
- A host with an installation of `magrathea install` refuses the package: run `sudo magrathea uninstall` first (it
  keeps the state).
- The package manager updates the packages; Magrathea does not update itself.
- `apt purge`: refer to [Remove Magrathea](#remove-magrathea).
- `magrathea install` and `uninstall` of a device refuse a host with the package: use the package manager.
  `install -server` and `install -edge` refuse a host with the package `magrathea`: install the package of the role.

Tested in the VM tests `pkg-debian`, `pkg-ubuntu` and `pkg-fedora` (SELinux enforcing, no denial): the installation,
the join, the encrypted keys, the tunnel, disconnect and connect, an update, the removal and a new installation (and
on Debian the purge), the minimal package and the change between the two packages, and both refusals between the
package and `magrathea install`. The installation through a software center is not tested.

### Alpine (OpenRC)

Alpine has no systemd: it gets only the minimal build, as the apk package `magrathea-agent`. `apk` does not know the
signature of the package and installs it only with `--allow-untrusted`, so the check of `SHA256SUMS` is the only check
of the file. The busybox `sha256sum` has no `--ignore-missing`: check the line of the file.

```sh
minisign -Vm SHA256SUMS -P RWTKfJh+BtQAflNta1hU8IbuOMJnuGvONiFbWCAJ+yUZm9lJAkMUpGHu   # minisign: apk add minisign
grep ' magrathea-agent_<version>_x86_64.apk$' SHA256SUMS | sha256sum -c       # "OK"; no line: no check
apk add --allow-untrusted ./magrathea-agent_<version>_x86_64.apk
magrathea-join <join file>                  # through the running agent; or -yes -name <device>
```

These steps (without the join) are tested by hand on the cloud image of Alpine 3.23, with the files of the release
page.

`magrathea-join` joins only through the running agent (the agent makes the keys as the user `magrathea`). When the
service does not run, the join fails and writes nothing.

- The OpenRC service `magrathea` starts at boot and at once. It runs `magrathea service`, a supervisor that runs as
  root all the time. The supervisor starts the agent as the user `magrathea` (only `CAP_NET_BIND_SERVICE`) and Nebula
  as `magrathea-nebula` (only `CAP_NET_ADMIN`), with `no_new_privs`, a reduced capability bounding set and the umask
  0027. The other parts of the systemd sandbox (a read-only system, the system call filter, private devices) are not
  there; this is accepted for Alpine. The output goes to syslog (the tag `magrathea`; busybox `syslogd` rotates
  `/var/log/messages`). `magrathea disconnect`, `connect` and "Forget network" operate as on systemd.
- **The device keys are plain files** (`/var/lib/magrathea/keys`, mode 0600 and 0640): without systemd there are no
  systemd credentials. A copy of the disk can use the keys; the device reports `key_protection: none`. This is
  accepted for Alpine; a seal to the TPM without systemd is not available.
- No overlay DNS in the resolver of the host (no systemd-resolved). The stub resolver of the agent answers on the
  overlay addresses, port 53; to use the names, put it into `/etc/resolv.conf`.
- No polkit: root and the members of `magrathea-users` use the agent socket.

Tested in the VM test `pkg-alpine`: the join only through the agent, the users and the restrictions of the processes,
the plain keys, the log in syslog, disconnect and connect, a crash of the agent (Nebula continues), an update, the
removal and "Forget network".


### A server node (the package `magrathea-server`)

The package `magrathea-server` has the units of a server node (the server, the signer, the keys of the signer and of the
server, and the Nebula of the server) and the commands `magrathea-server-init` and `magrathea-server-join`. It has no
binary: it needs the package `magrathea` of the same version. Install and update both together:

```sh
sudo apt install ./magrathea_<version>_amd64.deb ./magrathea-server_<version>_all.deb
sudo dnf install ./magrathea-<version>-1.x86_64.rpm ./magrathea-server-<version>-1.noarch.rpm
```

Give both files at an update too, else apt removes `magrathea-server`.

- The installation does not make a network. Open the port 4242 (TCP and UDP) in the firewall of the host. Then make a
  network with `sudo magrathea-server-init …`, or add the node to a network with `sudo magrathea-server-join prepare
  …` ([Server nodes](admin/server-nodes.md)). The node starts when it has its state.
- The agent of a device does not run on a server node, unless the host also joined as a device.
- An update restarts the signer, the server and the Nebula of the server: the lighthouse is not available for some
  seconds. Update the server nodes one after the other, and check each one (`curl -sk https://127.0.0.1:4242/healthz`
  on the node, `magrathea admin node list`) before the next. Make a backup first: a node cannot go back to an older
  release (the binary refuses a newer state, and a binary of 0.55 or older can not read the encrypted key files), and
  the only way back is the restore of a backup.
- The removal and the purge: refer to [Remove Magrathea](#remove-magrathea). On the last server node, the purge
  deletes the network: make a backup first.
- To move a server node of `magrathea install -server` to the packages, run `sudo magrathea uninstall -server` (it
  keeps the state), then install both packages. The node starts with its state.

Tested in the VM tests `pkg-server-debian`, `pkg-server-ubuntu` and `pkg-server-fedora` (SELinux enforcing, no
denial): the installation (the agent of a device stays off), `magrathea-server-init`, the join of a device, an update
of both packages (the processes restart), the removal and a new installation, the purge (Debian, Ubuntu), the refusal
of `magrathea install -server`, and the move from `magrathea install -server` to the packages. A second server node on
a host with the package is not tested. The update installs a second build of the same version: the update from the
package of 0.55 (the new unit `magrathea-server-key` and the encryption of the key files) is not tested with the
packages. The VM test `upgrade-v0_59_0` updates a server node and a device from 0.59 with the NixOS module; the
encryption of the key files of 0.55 has only unit tests in this version.

## macOS

A Mac can be a device, not a server node of a network in use. Tested on one Mac with Apple silicon (macOS 27): the
installation, the join, the tray, the overlay network and DNS. Not tested: an Intel Mac, and the download through a
browser (Gatekeeper).

```sh
grep ' magrathea-<version>-darwin-arm64.tar.gz$' SHA256SUMS | shasum -a 256 -c   # after the check of the signature
tar xzf magrathea-<version>-darwin-arm64.tar.gz   # an Intel Mac: darwin-amd64
cd magrathea-<version>-darwin-arm64
xattr -d com.apple.quarantine magrathea           # only for a file that a browser downloaded (Gatekeeper)
sudo ./magrathea install
magrathea join <join file | MGJ1 text | join link>   # as an administrator of the Mac; or: magrathea gui
```

- The binary has no Apple signature and is not notarized. Gatekeeper stops a file that a browser downloaded;
  `xattr -d com.apple.quarantine` removes the download mark. A file of `curl` has no such mark.
- The SBOMs of the macOS binaries are `magrathea-<version>-darwin.cdx.json` and
  `magrathea-agent-<version>-darwin.cdx.json` (other modules than the Linux binaries).
- `sudo magrathea install` copies the binary to `/Library/Magrathea/bin` (only root can change this folder). The link
  `/usr/local/bin/magrathea` and the file `/etc/paths.d/magrathea` put it into the `PATH` of new shells; a `magrathea`
  of another program in `/usr/local/bin` (for example of Homebrew on an Intel Mac) stays. The command also makes the
  system user `_magrathea`, writes the LaunchAgent of the tray for all users
  (`/Library/LaunchAgents/org.magrathea.tray.plist`; it starts the tray at once for the user at the screen), and
  starts the launchd daemon `org.magrathea.service` (`/Library/LaunchDaemons`).
- The daemon runs `magrathea service`, a supervisor that runs as root all the time. It starts the agent as
  `_magrathea` and Nebula **as root**: macOS gives the `utun` device and its routes only to root, and has no
  capability like `CAP_NET_ADMIN`. The service writes the log `/var/log/magrathea.log` (mode 0640, the group `admin`)
  and keeps 5 old files of 1000 KB (`magrathea.log.0` is the newest).
- `magrathea join` joins through the running agent; the agent makes the keys as `_magrathea`. This also applies to a
  join through an IdP or an access request (`-idp`, `-device`, `-web`, `-request`; [Join](user/join.md)). Run it
  without `sudo`, as an administrator of the Mac. Only `-dir` joins without the agent, into that folder. With
  `-request`, the join accepts the required documents of the network only with `-accept-documents`; else, accept them
  after the approval (`magrathea consent list`). The join through an IdP (by domain, in the tray) is tested by hand on
  a Mac; the access request is not tested on a Mac.
- The agent socket: root and the members of the group `admin` (the administrators of the Mac). The user who joined
  the Mac can also switch the user and forget the network. There is no password dialog.
- The state is in `/var/db/magrathea`. **The device keys are plain files** (the signing key mode 0600, the Nebula key
  0640 for the group `_magrathea`); the device reports `keys: plain files`. A copy of the disk or of the state folder
  can use them ([Devices](admin/devices.md#the-keys-of-a-device)). FileVault protects the disk when the Mac is off.
- `sudo magrathea install` excludes `/var/db/magrathea` from Time Machine, so that a backup has no copy of the keys
  (`tmutil isexcluded /var/db/magrathea` shows it; `uninstall -purge` removes the exclusion). The backups from before
  the exclusion keep their copy: delete them in Time Machine. When `tmutil` refuses (for example without Full Disk
  Access for the terminal), `install` shows a warning: then run `sudo tmutil addexclusion -p /var/db/magrathea`.
  Exclude the folder in other backup programs too.
- The overlay DNS: `magrathea nebula` writes `/etc/resolver/<zone>` (the stub resolver of the agent for the names of
  the zone) and removes it when Nebula stops. It keeps the file only while the agent listens on the port 15353 of the
  overlay addresses: when another user of the Mac holds this port, the file goes, and the log tells it. A file of
  another program for the same zone stays; then the names do not go to the overlay DNS (`magrathea status` tells it).
  On a Mac, the client setting `dns.mode full` covers only the names of the zone; the other names use the DNS of the
  Mac.
- **No exit node and no kill switch on macOS.** The device uses no exit node; `magrathea exit` and `magrathea status`
  tell why. The review of a change that gives a Mac an exit mode shows a warning
  ([Routing](admin/routing.md#exit-nodes)). A Mac cannot be a subnet gateway or an exit node.
- The [local hooks](admin/hooks.md) of the host admin (off by default): `sudo magrathea install -hooks`. Then the
  service runs the files of `/etc/magrathea/hooks.d` as root at the events of the agent. Not tested on a Mac.
- The tray is an icon in the menu bar. After `sudo magrathea install`, it starts at the login of each user (and at once
  for the user at the screen). To stop this from the next login, a user runs
  `launchctl disable gui/$(id -u)/org.magrathea.tray` (`launchctl enable` reverses it). Without the installation, run
  `magrathea tray` in your session; `magrathea tray -install-autostart` starts it at each login (a LaunchAgent in
  `~/Library/LaunchAgents`). Its notifications come from "Script Editor" (`osascript`); a click on one does not open a
  page.
- `magrathea gui` opens the web GUI in the browser. The CLI and the TUI operate as on Linux. There is no
  NetworkManager plugin.
- Homebrew: the tap `scm2342/magrathea` has the formula of the newest release (the tarball of your architecture with
  its checksum from `SHA256SUMS`):

  ```sh
  brew install scm2342/magrathea/magrathea
  sudo magrathea install                            # again after each brew upgrade
  ```

  The formula and `brew install` are tested by hand on a Mac with Apple silicon, not on an Intel Mac. `brew` checks the
  tarball only against the checksum in the formula, and the tap is a git repository on GitHub: a person who can change
  the tap can supply another tarball with its checksum. To check against the release key, compare the checksum of the
  formula with the line of the tarball in a `SHA256SUMS` that you checked with minisign (above):

  ```sh
  brew cat scm2342/magrathea/magrathea | grep sha256     # the checksum of your architecture
  grep ' magrathea-<version>-darwin-arm64.tar.gz$' SHA256SUMS
  ```

## Windows

A Windows computer can be a device (Windows 10 and 11), not a server node, a subnet gateway or an exit node (`magrathea
server` and `magrathea signer` stop there with an error). Tested in the Windows test VM (Windows 11 on amd64, with a
server node and a Linux device in a NixOS test): the installation, an installation over a running one, the join, the
tunnel, the login of the owner, the overlay DNS, disconnect and connect, and `uninstall -purge`. Not tested: Windows 10,
arm64, the tray on a desktop, a download through a browser (SmartScreen), and Scoop.

```powershell
# after the check of the signature of SHA256SUMS with minisign (above)
(Get-FileHash magrathea-<version>-windows-amd64.zip).Hash   # the same as the line of the zip in SHA256SUMS
Expand-Archive magrathea-<version>-windows-amd64.zip .      # arm64: windows-arm64
cd magrathea-<version>-windows-amd64
.\magrathea.exe install                                     # in a PowerShell with "Run as administrator"
magrathea join <join file | MGJ1 text | join link>          # in a new shell, also as administrator
```

- The zip has `magrathea.exe`, `wintun.dll` of the authors of wintun with its license
  (`dist\windows\wintun\`), the documentation and the licenses. The binary has no Authenticode signature: SmartScreen
  can warn about a file that a browser downloaded. The SBOM is `magrathea-<version>-windows.cdx.json`.
- `magrathea install` copies `magrathea.exe` and `wintun.dll` to `%ProgramFiles%\Magrathea` (only the administrators
  can change this folder) and adds the folder to the `Path` of the computer. It makes the state folder
  `%ProgramData%\Magrathea` (only SYSTEM, the administrators and the agent can open `state`; the users can not read
  the folder) and two services that start with Windows:
  - `MagratheaAgent` runs `magrathea agent` as the virtual account `NT SERVICE\MagratheaAgent`, without the rights of
    an administrator.
  - `Magrathea` runs `magrathea service` as LocalSystem: it starts Nebula (the adapter `Magrathea` of wintun needs
    the rights of SYSTEM) and sets the rule of the overlay DNS.

  The service manager starts a service again after a failure. A new `magrathea install` (an update) stops both
  services, replaces the files and starts them again. The logs are in `%ProgramData%\Magrathea\log`.
- The agent: the named pipe `\\.\pipe\magrathea-agent`. Before the join, only an administrator in a shell with "Run as
  administrator" can use it; after the join, also the Windows user who joined. Other users get "access denied". A
  second pipe, `\\.\pipe\magrathea-agent-admin`, is only for administrators with "Run as administrator"; the commands
  try it first. Thus the programs of the user who joined can not take all connections of an administrator.
- **The device keys** are encrypted with keys of DPAPI of the computer
  ([Devices](admin/devices.md#the-keys-of-a-device)): a copy of the state folder on another computer can not use
  them, but an administrator of this computer can.
- The overlay DNS: the service sets a rule of the Name Resolution Policy Table (NRPT) for the zone
  (`Get-DnsClientNrptRule` shows it) only while the agent listens on port 53 of the overlay address, and removes it
  when Nebula stops. The client setting `dns.mode full` covers only the names of the zone; the other names use the DNS
  of Windows.
- **No exit node and no kill switch on Windows.** The device uses no exit node; `magrathea exit` and
  `magrathea status` tell why ([Routing](admin/routing.md#exit-nodes)). There are no local hooks.
- **The Windows Firewall does not filter the overlay.** Nebula adds a WFP filter that lets all incoming traffic of its
  adapter pass the Windows Firewall. The policy of the network is the filter of the overlay: an allowed port of
  another device reaches each program on this device that listens on that port, also on all addresses (`0.0.0.0`).
  Magrathea changes no rule of the Windows Firewall.
- The files with secrets that the frontends write with the mode 0600 (join files, the backup of `admin backup`, the
  key of an unmanaged client, the link file of the web GUI) get a DACL on Windows instead: only your user, SYSTEM and
  the Administrators.
- The tray: `magrathea tray` in your session; `magrathea tray -install-autostart` starts it at each login
  ([Frontends](frontends.md#the-tray)). Join first in a terminal as administrator: before the join, the tray only
  says that this user can not use Magrathea.
- Scoop: the bucket `scm2342/scoop-magrathea` has the manifest of the newest release (the zip of your architecture
  with its checksum from `SHA256SUMS`). Scoop puts `magrathea.exe` into the `Path` of your user; the services need
  the install of the binary of Scoop as administrator, also after each `scoop update`. Give its full path: after the
  first installation, `magrathea` in a terminal finds the installed copy in `%ProgramFiles%\Magrathea` first (the
  `Path` of the computer comes before the `Path` of your user). That copy installs no new version, and says so.

  ```powershell
  scoop bucket add magrathea https://github.com/scm2342/scoop-magrathea
  scoop install magrathea/magrathea
  & "$(scoop prefix magrathea)\magrathea.exe" install       # as administrator; again after each scoop update
  ```

  Scoop checks the zip only against the hash in the manifest, and the bucket is a git repository on GitHub: a person
  who can change the bucket can supply another zip with its hash. To check against the release key, compare the hash of
  the manifest with the line of the zip in a `SHA256SUMS` that you checked with minisign (above):

  ```powershell
  scoop cat magrathea/magrathea | Select-String '"hash"'           # the hash of your architecture
  Select-String ' magrathea-<version>-windows-amd64.zip$' SHA256SUMS
  ```

- `magrathea uninstall` (as administrator) removes the services, the program folder and the `Path` entry; the state
  stays. `magrathea uninstall -purge` also removes `%ProgramData%\Magrathea` (the state, the device keys and the
  logs).

## OpenBSD and FreeBSD

A host with OpenBSD or FreeBSD can be a device (for example a server, a firewall or a subnet gateway) or a server
node. Tested in VMs on amd64 (OpenBSD 8.0, FreeBSD 15.2): the installation, the join, the overlay network, DNS
through unbound, a subnet gateway with pf, and a server node. The arm64 binaries are built, but not tested. pfSense
and OPNsense are not tested.

```sh
# after the check of the signature of SHA256SUMS with minisign (above)
sha256 -C SHA256SUMS magrathea-<version>-openbsd-amd64.tar.gz                   # OpenBSD
grep ' magrathea-<version>-freebsd-amd64.tar.gz$' SHA256SUMS | sha256sum -c -    # FreeBSD
tar xzf magrathea-<version>-openbsd-amd64.tar.gz
cd magrathea-<version>-openbsd-amd64
./magrathea install                                  # as root
magrathea join <join file | MGJ1 text | join link>   # as root or as a member of the group wheel
```

- The release has the tarballs `magrathea-<version>-<os>-<arch>.tar.gz` and the minimal build
  `magrathea-agent-<version>-<os>-<arch>.tar.gz` (`<os>`: `openbsd` or `freebsd`; `<arch>`: `amd64` or `arm64`), and
  their SBOMs `magrathea-<version>-<os>.cdx.json` and `magrathea-agent-<version>-<os>.cdx.json`.
- `magrathea install` (as root) copies the binary to `/usr/local/sbin`, makes the user and the group `_magrathea`
  (the first free ID from 300 to 499), writes the rc.d script `magrathea` (OpenBSD: `/etc/rc.d/magrathea`, enabled
  with `rcctl`; FreeBSD: `/usr/local/etc/rc.d/magrathea`, enabled with `sysrc magrathea_enable=YES`) and starts it.
- The service runs `magrathea service`, a supervisor that runs as root all the time. It starts the agent as
  `_magrathea` and Nebula **as root**: the TUN device and the routes need root, and the systems have no capability
  like `CAP_NET_ADMIN`. The service writes the log `/var/log/magrathea.log` and keeps 5 old files of 1000 KB
  (`magrathea.log.0` is the newest). On FreeBSD, `daemon(8)` starts the service again after a crash.
- On OpenBSD, the agent runs with `pledge` and `unveil`: it can read and write only its folders and the files of the
  system that it needs, and it runs no program.
- `magrathea join` joins through the running agent; the agent makes the keys as `_magrathea`. The agent socket:
  root and the members of the group `wheel` (a user who joined and leaves `wheel` has no access).
- The state is in `/var/db/magrathea`. **The device keys are plain files** (mode 0600, the user `_magrathea`); the
  device reports `keys: plain files`. Encrypt the disk.
- **No exit node and no kill switch.** The device uses no exit node; `magrathea exit` and `magrathea status` tell why.
  The review of a change that gives such a device an exit mode shows a warning
  ([Routing](admin/routing.md#exit-nodes)).
- The overlay DNS: refer to [OpenBSD and FreeBSD](admin/dns.md#openbsd-and-freebsd) in the DNS page.
- A subnet gateway: Magrathea does not change pf. Refer to [pf on OpenBSD and
  FreeBSD](admin/routing.md#pf-on-openbsd-and-freebsd).
- The [local hooks](admin/hooks.md) of the host admin (off by default): `magrathea install -hooks` as root. Then the
  service runs the files of `/etc/magrathea/hooks.d` as root at the events of the agent. `install` again without
  `-hooks` keeps the choice; `-hooks=false` turns them off.
- There is no tray, no NetworkManager plugin and no package (`pkg`, ports). The CLI operates as on Linux; the TUI
  and the web GUI (`magrathea gui`) are not tested on these systems.

### A server node on OpenBSD or FreeBSD

```sh
./magrathea install -server                                                      # as root
magrathea-server-init -network home -owner alice -endpoint vpn.example.com -root-pub MGK1:…   # a new network
magrathea-server-join prepare -name n2 -endpoint n2.example.org                  # or: another node
```

- The scripts run the commands of [Server nodes](admin/server-nodes.md) as `_magrathea_server`, with the folders of
  the BSDs; run them as root. The admin commands are the same as on Linux; for the procedures on the node, refer to
  [The procedures on a BSD node](#the-procedures-on-a-bsd-node).
- `install -server` makes the users `_magrathea_signer` and `_magrathea_server` (the server user is a member of the
  group `_magrathea_signer`), writes the rc.d service `magrathea_server` and the scripts `magrathea-server-init` and
  `magrathea-server-join` in `/usr/local/sbin`, and starts the service. A host is a device or a server node: `install`
  refuses the second service.
- The service runs `magrathea service -server`, a supervisor as root. It starts the signer as `_magrathea_signer`,
  the server as `_magrathea_server` (when the node has its state, after `magrathea-server-init` or
  `magrathea-server-join`) and the Nebula of the node as root. It writes the log `/var/log/magrathea-server.log`.
- The folders: `/var/db/magrathea-signer` (the keys of the node), `/var/db/magrathea-server` (the state),
  `/var/db/magrathea-backup` (the [spool folder](admin/backups.md#the-spool-folder)).
- **The wrapping key of the signer is a file** (`/var/db/magrathea-signer/wrapping-key`, mode 0600, the signer user):
  there are no systemd credentials. Root and a copy of the disk have the key. The node reports the protection `file`,
  and the list of the nodes shows a warning ([Server nodes](admin/server-nodes.md)). Encrypt the disk. Do not back
  up the folder of the signer: the wrapping key and the key files in it are all keys of the node. When the wrapping
  key is lost, the node is lost: remove it and join it again ([Recovery](admin/server-nodes.md#recovery)).
- **The wrapping keys of the server process are files** too (`/var/db/magrathea-server-keys/server-key` and
  `nebula-key`, mode 0600, the server user; the folder 0700), outside the data directory of the node. The service
  makes them at its first start and gives `nebula-key` to the Nebula of the node through a pipe. Do not back up this
  folder; when the keys are lost, the node is lost ([The keys of a node](admin/server-nodes.md#the-keys-of-a-node)).
- The stub resolver of the node uses the port 15353, and the zone goes to unbound as on a device.
- `pledge` and `unveil` are only for the agent of a device, not for the server and the signer. On these systems the
  signer and the server have no sandbox: only their users separate them. The signer has access to the network
  (on Linux it has none). FreeBSD 14 and older are not tested.

#### The procedures on a BSD node

The pages [Server nodes](admin/server-nodes.md), [Runbooks](admin/runbooks.md) and [Backups](admin/backups.md) give
the commands of Linux. On OpenBSD and FreeBSD, use these replacements. Not tested, except the start, the restart and
the uninstall.

| Linux | OpenBSD and FreeBSD |
|-------|---------------------|
| the users `magrathea`, `magrathea-signer` | `_magrathea_server`, `_magrathea_signer` |
| `/var/lib/magrathea-server`, `/var/lib/magrathea-signer`, `/var/lib/magrathea-backup` | `/var/db/magrathea-server`, `/var/db/magrathea-signer`, `/var/db/magrathea-backup` |
| `/var/lib/magrathea-server/server-key.cred`, `server-nebula-key.cred` (systemd credentials) | `/var/db/magrathea-server-keys/server-key`, `nebula-key` (files) |
| `sudo -u magrathea magrathea server …` | OpenBSD: `chroot -u _magrathea_server / /usr/local/sbin/magrathea server …`; FreeBSD: `chroot -u _magrathea_server -g _magrathea_server -G _magrathea_server / /usr/local/sbin/magrathea server …` (as root) |
| `systemctl stop magrathea-signer`, `systemctl stop magrathea-server` | `rcctl stop magrathea_server` (OpenBSD), `service magrathea_server stop` (FreeBSD): the service stops the signer, the server and Nebula together |
| `systemctl reset-failed …`, `systemctl restart …` | `rcctl restart magrathea_server`, `service magrathea_server restart` |
| `chown -R magrathea:magrathea /var/lib/magrathea-server` | `chown -R _magrathea_server:_magrathea_server /var/db/magrathea-server` |
| `journalctl -u magrathea-server` | `/var/log/magrathea-server.log` |

- The repair of the signer: stop the service, run `magrathea signer -repair-fingerprint <hex>` as root (the default
  folder is `/var/db/magrathea-signer`), and start the service. The service gives the folder to the signer user again
  before the start of the signer.
- After the exit status 78 (an old voter) the service does not start the server again: run `server rejoin` as
  `_magrathea_server`, then restart the service.
- The spool folder `/var/db/magrathea-backup` has the mode 0750 and the group `_magrathea_server`, and there is no group
  `magrathea-backup`. Read it with a backup tool as root. Do not put the user of the tool into the group
  `_magrathea_server`: that group can also read the state of the node.

## The minimal build for devices

The release also has the tarballs `magrathea-agent-<version>-linux-<arch>.tar.gz` (with their SBOM
`magrathea-agent-<version>.cdx.json` and the minisign signatures). Their binary is also `magrathea`, with only the
commands of a device: `agent`, `nebula`, `join`, `up`, `down`, `service`, `status`, `connect`, `disconnect`, `forget`,
`hooks`, `gateway`, `exit`, `tunnel`, `settings`, `install`, `uninstall`, `version` and `licenses`. It has no server,
edge, admin commands, login, TUI, web GUI, tray and MCP, and it is about a third of the size (21 MB instead of 60 MB on
amd64). Use it on a device that no person administers from, for example a server in a data center or a small
appliance. Use the full build on the computer of a person.

- `magrathea version` shows "(the minimal build magrathea-agent)"; the device list of the admins shows the agent
  version with `+minimal`.
- `magrathea install` installs only the units of a device with it (not `-server`, not `-edge`).
- The NixOS module: `services.magrathea.package = magrathea-agent` (the package `magrathea-agent` of the flake), on a
  host without `server.enable`, `edge.enable` and `tray.enable` (an assertion refuses them).

Both builds have the same device features of the feature gate. Tested in the VM test `agent-minimal` (the NixOS
module; the join, the operational certificate, the overlay, the switch).

## The systemd installation

On a server node:

```sh
sudo ./magrathea install -server
```

This copies the binary to `/usr/local/bin`; makes the users `magrathea`, `magrathea-nebula` and `magrathea-signer`;
installs the units `magrathea-server`, `magrathea-server-nebula`, `magrathea-signer`, `magrathea-signer-key`,
`magrathea-server-key` (the wrapping keys of the server process, once) and `magrathea-server-wgbridge` (only with a
[WireGuard bridge](admin/wireguard.md) on the node) and the commands `magrathea-server-init` and
`magrathea-server-join`; makes the spool folder of the automatic backups (`/var/lib/magrathea-backup`, the group
`magrathea-backup`; [Backups](admin/backups.md)); and enables the units. The units wait until the network exists. Open
TCP and UDP 4242 in your firewall. The keys of the node are in the signer and, encrypted, in the data directory
([the keys of a node](admin/server-nodes.md#the-keys-of-a-node)).

The units have a systemd sandbox (also with the NixOS module): the file system is read-only except the data directory,
the home directories are hidden, and the system calls are limited (`systemd-analyze security magrathea-server` shows
it). The daemons do not use `PATH`: they find `ip`, `nft` and `resolvectl` only in `/usr/sbin`, `/usr/bin`, `/sbin`
and `/bin`, or at an absolute path in `MAGRATHEA_IP`, `MAGRATHEA_NFT` and `MAGRATHEA_RESOLVECTL`.

The edge (the optional public component) has its own installation: `sudo ./magrathea install -edge`, the NixOS option
`services.magrathea.edge`, or the Helm chart ([The edge](admin/edge.md#the-installation)).

On a device:

```sh
sudo ./magrathea install
sudo usermod -a -G magrathea-users alice
```

- `install` does the same with the units of a device and the command `magrathea-join`. The units are
  `magrathea-agent`, `magrathea-nebula`, `magrathea-agent-key` (it makes the wrapping keys of the device keys one time:
  [The keys of a device](admin/devices.md#the-keys-of-a-device)), `magrathea-wgbridge` (only with a
  [WireGuard bridge](admin/wireguard.md) on the device), `magrathea-services` (only with a service on the device) and
  `magrathea-hooks` (off until you enable it).
  Before the join, the agent runs in the mode "not joined": its socket offers only the guided onboarding ([Join a
  device](user/join.md#the-guided-way)). Nebula starts when the device joined. When polkit is missing
  ([Requirements](#requirements)), `install` stops before it writes a file. When it makes the directory of the polkit
  rules, it restarts polkit, because polkit does not see the rules in a new directory.
- `usermod …`: the group `magrathea-users` lets `alice` use `login`, `admin` and `change` through the agent socket.
  Then log out and in again. The user of the active local desktop session needs no group: polkit decides ([Who can
  join a host](admin/devices.md#who-can-join-a-host)). The group is for other sessions (ssh) and for hosts without
  polkit. A member can also **join this host to a network** in the TUI (the guided onboarding, without root): the
  policy of the selected network then sets the DNS, the routes and an exit node of the host. Give the group only to
  users who may do this. The changes of the host settings (`magrathea settings set`, `magrathea exit use`) need root
  (`sudo`) or the group `magrathea-settings` (`sudo usermod -a -G magrathea-settings alice`), because the DNS and the
  routes are of the whole host.
- Nebula filters the overlay traffic. If the host has a firewall (for example firewalld or ufw), let it accept the
  traffic on the interface `mg0`.
- A declarative join: `sudo ./magrathea install -join-file db.mgjoin -fingerprint <hex> [-join-name db]` also writes
  the join file (mode 0600), the name and the fingerprint to `/etc/magrathea/`, and starts the unit
  `magrathea-agent-join`. The unit joins one time, while the device has no state, and tries again each 30 seconds when
  no server node answers. It refuses a join file of another network (`-fingerprint`, from the output of `server init`
  or `magrathea admin node list`). `magrathea join -fingerprint <hex>` does the same by hand. Tested in the VM test
  `plain-systemd` (on NixOS, with `-runtime`: `/run/magrathea-etc/`).

### Change a flag of a service

To add a flag to a unit of the packages or of `magrathea install` (for example `-audit-syslog` of
`magrathea server run`):

1. Run `sudo systemctl edit magrathea-server`.
2. In the section `[Service]`, add an empty `ExecStart=`. Then add the line `ExecStart=` of
   `systemctl cat magrathea-server` with the flag at the end.
3. Run `sudo systemctl restart magrathea-server`.

On Alpine (OpenRC), set the flags of `magrathea service` in `MAGRATHEA_SERVICE_ARGS` in `/etc/conf.d/magrathea`.
Then run `rc-service magrathea restart`. Not tested.

## The NixOS module

```nix
{
  inputs.magrathea.url = "github:scm2342/magrathea/v<version>";

  outputs = { nixpkgs, magrathea, ... }: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      modules = [
        magrathea.nixosModules.magrathea
        ./configuration.nix
      ];
    };
  };
}
```

The flake uses the git tag on GitHub; `flake.lock` keeps its commit. Compare that commit with the commit of the
release signature (the trusted comment of `minisign -Vm SHA256SUMS`, [Get the release](#get-the-release)):

```sh
nix flake metadata --json | jq -r '.locks.nodes.magrathea.locked.rev'   # must be the commit of the signature
```

A server node: `services.magrathea.server.enable = true;`, then `sudo nixos-rebuild switch`. This makes the same
users, units and commands as `magrathea install -server`, and opens TCP and UDP 4242. The units start when the network
exists.

A device:

```nix
services.magrathea.agent.enable = true;
services.magrathea.agent.users = [ "alice" ];           # the users of login, admin and change
services.magrathea.agent.settingsUsers = [ "alice" ];   # optional: magrathea settings and exit without sudo
```

The module makes the same users, units and command as the systemd installation. The options:

| Option | Default | Use |
|--------|---------|-----|
| `services.magrathea.server.enable` | `false` | a server node and its lighthouse |
| `services.magrathea.server.openFirewall` | `true` | open TCP and UDP 4242 |
| `services.magrathea.server.apiPort` | `4242` | the TCP port of the API (the firewall, `magrathea-server-init` and `magrathea-server-join`) |
| `services.magrathea.server.metricsListen` | `127.0.0.1:9464` | metrics and health of the node |
| `services.magrathea.server.auditSyslog` | `""` | the syslog target of the audit events of the node (refer to [monitoring](admin/monitoring.md#export-of-the-audit-log)) |
| `services.magrathea.server.networkFingerprint` | `null` | the network fingerprint for the check of the signer (null: from `node.json` at the first start; refer to [entitlements](admin/server-nodes.md#entitlements-one-compromised-node-can-not-mint-certificates)) |
| `services.magrathea.agent.enable` | `false` | the agent and Nebula of a device |
| `services.magrathea.agent.users` | `[ ]` | users that can use `login`, `admin` and `change` (the group `magrathea-users`) |
| `services.magrathea.agent.polkit` | `true` | polkit decides the agent socket calls of the users outside the groups; the user of the active local session gets `use` and `join` without a password ([Devices](admin/devices.md#who-can-join-a-host)); `false`: only root and the groups |
| `services.magrathea.agent.settingsUsers` | `[ ]` | users that can change the settings of the host (`magrathea settings`, `magrathea exit`); root can always |
| `services.magrathea.agent.metricsListen` | `127.0.0.1:9465` | metrics and health of the agent |
| `services.magrathea.agent.trustInterface` | `true` | trust `mg0` in the NixOS firewall (Nebula filters) |
| `services.magrathea.agent.nebulaPort` | `null` | a fixed UDP port of Nebula; it wins over the client setting `listen.port` (null: the setting decides, default random) |
| `services.magrathea.tray.enable` | `false` | `magrathea tray` in the graphical session of the users of the agent socket (a systemd user unit; refer to [Frontends](frontends.md#the-tray)) |
| `services.magrathea.agent.openFirewall` | `[ ]` | source networks (CIDR) that can reach `nebulaPort`, for example the home LAN (it needs `nebulaPort`; refer to [Server nodes](admin/server-nodes.md#direct-paths-first)) |
| `services.magrathea.agent.dns` | `true` | the overlay DNS: the stub resolver of the agent and the polkit rule for systemd-resolved |
| `services.magrathea.agent.joinFile` | `null` | a join file (a path in a string, for example a sops secret; not a Nix path: the token must not go into the store); the unit `magrathea-agent-join` joins one time while the device has no state; after "Forget network" it does not join again until a new join (the marker `forgotten`) |
| `services.magrathea.agent.joinName` | the host name | the name of the device of the join |
| `services.magrathea.agent.networkFingerprint` | `""` | necessary with `joinFile`: the join refuses a join file of another network (VM test `declarative-join`) |

## `magrathea up` (no installation)

```sh
sudo install -m 0755 magrathea /usr/local/bin/    # optional: put the binary into the PATH
sudo magrathea up -name laptop owner.mgjoin
```

`up` joins the device when necessary, then runs Nebula and the agent until Ctrl-C. The state is in
`~/.local/state/magrathea` of the user who runs `sudo`. Refer to [Join a device](user/join.md).

## Shell completion

`magrathea completion bash|zsh|fish` prints a completion script. It completes the commands, the flags, fixed values
(for example `on|off`, the states of `admin device list -state`, the roles, the keys of `settings set`) and file
names, not the names of devices or users. The Nix package installs the scripts (on
NixOS, the shells load them automatically). For the release binary:

```sh
source <(magrathea completion bash)            # bash: put this line into ~/.bashrc
source <(magrathea completion zsh)             # zsh: put this line into ~/.zshrc (after compinit)
magrathea completion fish | source             # fish: or save it as ~/.config/fish/completions/magrathea.fish
```

## Update Magrathea

| Way | Commands |
|-----|----------|
| Linux package | `sudo apt install ./magrathea_<new version>_amd64.deb`, `sudo dnf install ./magrathea-<new version>-1.x86_64.rpm` or `apk add --allow-untrusted ./magrathea-agent_<new version>_x86_64.apk`: it restarts the agent and Nebula (VM tests `pkg-debian`, `pkg-ubuntu`, `pkg-fedora`, `pkg-alpine`); a server node with both files (`magrathea` and `magrathea-server`): it restarts the signer, the server and the Nebula of the server (VM tests `pkg-server-*`) |
| Linux package from the repositories | `sudo apt update && sudo apt install --only-upgrade magrathea magrathea-server` or `sudo dnf upgrade 'magrathea*'`; a server node with held packages: first `sudo apt-mark unhold magrathea magrathea-server`, or for dnf `sudo dnf upgrade --setopt=disable_excludes=magrathea 'magrathea*'`. A routine upgrade of the host updates them too, unless they are held. The repositories have only the newest release; the older ones are on the releases page. Not tested in a VM test. |
| NixOS module | update the flake input of Magrathea, then `sudo nixos-rebuild switch` (the VM test `upgrade-v0_59_0` tests this from v0.59.0) |
| systemd installation | verify and unpack the new release, `sudo ./magrathea install [-server]`, then `sudo systemctl restart magrathea-agent magrathea-nebula` and `sudo systemctl try-restart magrathea-wgbridge magrathea-services` (and `magrathea-hooks` when you enabled it; a server node: `magrathea-signer magrathea-server magrathea-server-nebula` and `try-restart magrathea-server-wgbridge`; the host of the edge: `magrathea-edge`). Restart the signer too, else the old signer keeps running. Not tested. |
| `magrathea up` | `magrathea down`, then `sudo ./magrathea up` with the new binary. Not tested. |
| macOS | verify and unpack the new release, then `sudo ./magrathea install`: it copies the new binary and restarts the daemon. Not tested. |
| OpenBSD, FreeBSD | verify and unpack the new release, then `./magrathea install [-server]` as root: it copies the new binary and restarts the service. Not tested. |
| Windows | verify and unpack the new zip, then `.\magrathea.exe install` in a PowerShell with "Run as administrator": it stops the services, replaces the files and starts the services again (also after a failure); the Windows test level B tests an installation over the running one. Scoop: `scoop update magrathea`, then the install of the binary of Scoop ([Windows](#windows)) |

`install` writes the new binary, units and files (for example the polkit rule of the overlay DNS), but does not
restart the running services. The restart of Nebula stops the tunnels for some seconds. A server node migrates its
state database at the start. Update the parts in this order:

1. The server nodes, one after the other ([Server nodes](admin/server-nodes.md#upgrade)).
2. The edge and the Kubernetes operator ([Update the operator](admin/kubernetes.md#update-the-operator)). From an
   edge of 0.23.0 or older: [the edge first](admin/edge.md#the-update-from-release-0230-or-older).
3. The devices, also the hosts of a WireGuard bridge, and the Android app.

- An update from 0.32 or older opens the agent socket to the user of the active local session through polkit (`use`
  and `join`; [Devices](admin/devices.md#who-can-join-a-host)). On a host of more persons where only the group may use
  the socket, turn polkit off.
- An update from 0.34 or older brings the first device feature, `device/consent`. Some days after most devices have
  0.35 or newer, the devices with an older agent or app get no certificate ([Server
  nodes](admin/server-nodes.md#device-features)). Update all devices.

## Remove Magrathea

| Way | Command | Result |
|-----|---------|--------|
| Linux package | `sudo apt remove magrathea`, `sudo dnf remove magrathea` (or `magrathea-agent`), `apk del magrathea-agent` | the units (or the service) stop; the host rules of Magrathea go (the kill switch, the full tunnel, the IP forwarding: `magrathea gateway release`); the state and the users stay; a message says that the device stays valid in its network |
| | `sudo apt purge magrathea` (Debian, Ubuntu) | also the state (`/var/lib/magrathea`, `/var/lib/magrathea-identity`) and the files of a declarative join in `/etc/magrathea` (`join.mgjoin`, `join.env`); other files there (for example `hooks.d` and `edge.yaml`) and the users and groups stay; the state stays while the other package or the units of `magrathea install` use it. rpm has no purge: remove the state by hand after `magrathea forget` |
| | `sudo apt remove magrathea-server`, `sudo dnf remove magrathea-server` | the node stops; its state stays; it stays a member of its cluster (`magrathea admin node remove <name>`) |
| | `sudo apt purge magrathea-server` | also the state of the node and of its signer (`/var/lib/magrathea-server`, `/var/lib/magrathea-signer`), but not while a node of `magrathea install -server` uses it: on the last server node, the network. `apt purge magrathea` on a server node also purges `magrathea-server`. The spool folder of the automatic backups (`/var/lib/magrathea-backup`, the group `magrathea-backup`; [Backups](admin/backups.md#the-spool-folder)) stays |
| NixOS module | first `sudo systemctl stop magrathea-nebula.path magrathea-nebula` and `sudo magrathea gateway release` (after the switch the command is gone), then remove the options, `sudo nixos-rebuild switch` | the units stop; the state in `/var/lib/magrathea…` stays. Without the first step, the kill switch and the rules of the full tunnel stay until a restart |
| systemd installation | `sudo magrathea uninstall [-server]` | the units, the host rules of Magrathea, the commands, the users file and the binary go; the state and the users stay |
| | `sudo magrathea uninstall -purge [-server]` | also the state and the users; on a server node, it asks for the name of the network, because the state is the network |
| `magrathea up` | `magrathea down -purge` | `up` stops, and the state in `~/.local/state/magrathea` goes (after a question; `-yes`: none) |
| macOS | `sudo magrathea uninstall` | the daemon and the tray of the user at the screen stop; the plists of the daemon and of the tray, the binary in `/Library/Magrathea/bin`, the link `/usr/local/bin/magrathea`, `/etc/paths.d/magrathea`, `/etc/newsyslog.d/magrathea.conf` (of an older release) and the files of the overlay DNS go; the state, the log and the user `_magrathea` stay |
| | `sudo magrathea uninstall -purge` | also the state (`/var/db/magrathea`), the log (`/var/log/magrathea.log` and its old files) and the user `_magrathea` |
| OpenBSD, FreeBSD | `magrathea uninstall` as root | the service stops; the rc.d script and the binary go; the state, the log and the user stay |
| | `magrathea uninstall -purge` as root | also the state (`/var/db/magrathea`), the folders of the sockets, the log and the user `_magrathea` |
| | `magrathea uninstall -server [-purge]` as root | a server node: the service `magrathea_server`, the binary and the scripts go; with `-purge` also the folders of the node (with its keys: on the last server node, the network), the log and the two users; `-purge` asks for the name of the network (`-yes`: no question). `uninstall` without `-server` refuses a server node, and `-server` refuses a device |
| Windows | `magrathea uninstall` in a PowerShell with "Run as administrator" | the services, the program folder (the running binary goes at the next start of Windows), the `Path` entry, the sources of the Event Log and the NRPT rule go; the state and the logs stay |
| | `magrathea uninstall -purge` | also `%ProgramData%\Magrathea` (the state, the device keys and the logs) |

Before you remove the state of a device, remove the device from its network: `magrathea forget` on the device, or
`magrathea admin device revoke <name>` by an admin.

### Remove a whole network

1. On each device: `magrathea forget`, then remove Magrathea (the table above).
2. Detach the network from the edge (`magrathea admin edge detach <URL>`), and remove it from `networks` in the
   configuration of the edge ([The edge](admin/edge.md#attach-a-network)).
3. Remove each Kubernetes cluster (`magrathea admin k8s cluster remove <name>`), then
   `helm uninstall magrathea-k8s -n magrathea-system`.
4. Purge each server node (the table above). The purge of the last server node removes the network.

Some data stays outside the hosts: the backups on the backup targets, the client of the network at each IdP, and the
offline root key. Delete them yourself. Not tested.
