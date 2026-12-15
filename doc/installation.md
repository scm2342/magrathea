# Installation

This page tells how to get Magrathea onto a host, how to update it and how to remove it. To make a network after
the installation, refer to [Getting started](getting-started.md) or [Server nodes](admin/server-nodes.md).

## Requirements

- Linux, or macOS for a device (refer to [macOS](#macos)). On Linux: with systemd for the
  permanent installation; `magrathea up` operates without systemd. The encrypted device
  keys need systemd 250 or later (`systemd-creds`); with an older systemd, `magrathea
  install` installs the device units without them. The tests run on
  NixOS: with the NixOS module, with `magrathea install`, and with `magrathea up` (VM tests); and on Debian 13,
  Ubuntu 24.04, Fedora 43 (SELinux enforcing) and Alpine 3.23 (OpenRC, without systemd) with the packages (VM
  tests that boot the images of the distributions). Other distributions are not tested.
- Binaries for Linux on amd64, arm64, 386, armv6, armv7, riscv64, ppc64le, mips, mipsle, mips64 and mips64le, and for
  macOS on arm64 and amd64. On the mips family, `magrathea server` is not available (no SQLite); these hosts can only
  be devices.
- The server host needs a public address or host name, TCP 4242 (API) and UDP 4242 (Nebula) open.
- The TUN device (`/dev/net/tun`) and `CAP_NET_ADMIN` for Nebula.
- The systemd installation of a device and the packages: polkit (the daemon; `polkitd` on Debian and Ubuntu, `polkit`
  on Fedora). The agent stops and starts Nebula through it (`magrathea disconnect` and `connect`), and Nebula sets
  the overlay DNS. `magrathea install` refuses a device without polkit (`-without-polkit`
  installs anyway; then these functions do not work). A server node needs polkit only for the overlay DNS: without
  it, `install -server` gives a warning.
- For the overlay DNS (optional): systemd-resolved.
- For a subnet gateway or an exit node, and on a device that uses an exit node (optional): the programs `nft`
  (nftables) and `ip` (iproute2), and a kernel with nftables and NAT.
- An authenticator app (TOTP) for each user with a login.
- For the Android app: Android 13 (API 33) or later. Refer to [Android](user/android.md).

## The ways to run Magrathea

| Way | For | Start at boot | Command |
|-----|-----|---------------|---------|
| **Linux package** | devices on Debian 13, Ubuntu 24.04, Fedora 43 and Alpine 3.23; server nodes on Debian 13, Ubuntu 24.04 and Fedora 43 | yes | from the [package repositories](#the-package-repositories-apt-and-dnf): `sudo apt install magrathea`, `sudo dnf install magrathea`; or from the release: `sudo apt install ./magrathea_<version>_amd64.deb`, `apk add --allow-untrusted ./magrathea-agent_<version>_x86_64.apk`; a server node also `magrathea-server` |
| **NixOS module** | NixOS hosts | yes | `services.magrathea.server.enable` or `services.magrathea.agent.enable` |
| **systemd installation** | other Linux hosts that must always be connected; server nodes without a package | yes | `sudo magrathea install [-server]` |
| **`magrathea up`** | one user on a laptop, a test; no installation, no systemd | no | `sudo magrathea up` |
| **macOS** | a Mac as a device | yes | from the release, then `sudo ./magrathea install` |

All of them run the same two processes: Nebula and the Magrathea process (refer to [Concepts](concepts.md)). No
daemon runs as root: Nebula has only `CAP_NET_ADMIN`, the agent and the node have only `CAP_NET_BIND_SERVICE` (the
overlay DNS on port 53), and the signer of a node has no privileges. Only the one-time units that make the wrapping
keys (`magrathea-agent-key`, `magrathea-signer-key`) run as root, for `systemd-creds`; they write each file
as a new file and have a sandbox too. Two exceptions: without systemd, a root process starts the two processes and
stays: `magrathea up`, and on Alpine and macOS the supervisor `magrathea service` (below). On macOS, Nebula runs as
root. Use one way for each host. One more exception on a device: the service `magrathea-hooks` (off by default)
runs the [local hooks](admin/hooks.md) of the host admin as root; it has no sandbox, because the hooks change the
firewall and the services of the host.
`magrathea up` refuses to start when the systemd units run.

## Get the release

Each release on the releases page (<https://github.com/scm2342/magrathea/releases>) has a static binary for each
architecture (Linux and macOS), the Linux packages, the Android APK, `SHA256SUMS` and minisign signatures. Verify them
before you use a file:

```sh
minisign -Vm SHA256SUMS -P RWTKfJh+BtQAflNta1hU8IbuOMJnuGvONiFbWCAJ+yUZm9lJAkMUpGHu
sha256sum -c --ignore-missing SHA256SUMS
tar xzf magrathea-<version>-linux-amd64.tar.gz
cd magrathea-<version>-linux-amd64
```

- `minisign -Vm …` checks that the release key signed the list of checksums. The public key is also in
  [`release/minisign.pub`](../release/minisign.pub). The trusted comment in its output names the tag and the git
  commit of the release (`tag:v<version> commit:<hash>`).
- `sha256sum -c …` checks the tarball (or the package) against the list. The `sha256sum` of busybox (Alpine) has no
  `--ignore-missing`: there, check the one file (below).
- The tarball has the binary `magrathea`, the README, this documentation (`doc/`), the licenses, the licenses of
  the other software in the binary (`THIRD_PARTY_NOTICES`, the same text as `magrathea licenses`) and `contrib/`
  (the installation files for package builders; `magrathea install` contains the same files).

## The Linux packages

There are deb and rpm packages for the devices: `magrathea` (the full build: the agent, the
tray, the web GUI, the TUI and the admin commands) and `magrathea-agent` (the minimal build, below). Only one of
them can be on a host. A server node has the package `magrathea-server` too (below).

### The package repositories (apt and dnf)

The apt and dnf repositories have the packages of the newest release, for amd64, arm64, armv7 and riscv64. A GPG key
signs their metadata; the package manager then checks the packages with the checksums of the metadata, and
installs the updates with the other packages of the host. Alpine has no repository: use the file of the release
(below).

First get the key once, and compare its fingerprint before the package manager trusts it:

```sh
curl -fsSL -o magrathea-repo.asc https://scm2342.github.io/magrathea/magrathea-repo.asc
gpg --show-keys magrathea-repo.asc
```

A minimal Debian or Ubuntu (for example a cloud image) has no `gpg`: `sudo apt update && sudo apt install gnupg`.

The fingerprint must be `1CAB32E559C2EB5D6BD52AC7D17F31CCB6450A44` (the same as in
[`release/README.md`](../release/README.md#the-key-of-the-package-repositories) and of `release/repo-key.asc` of the
git repository). The package manager uses this local file, not the URL: who can change the files of the website can
not give it another key.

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

- dnf checks the signature of the metadata (`repo_gpgcheck=1`), not of each package (`gpgcheck=0`: the packages
  have no signature of their own); the signed metadata has the checksums of the packages. apt does the same. Thus
  dnf shows "Warning: skipped OpenPGP checks for 1 package from repository: magrathea": this is correct.
- A wrong key: apt says "The repository … is not signed", dnf says "repomd.xml GPG signature verification error",
  and neither installs a package. The same for repositories that another key signed, also when they come with that
  key (the VM tests `pkg-repo-debian` and `pkg-repo-fedora`, with a local copy of the repositories). The addresses
  on GitHub Pages are not tested in a VM test: they are tested by hand with the cloud images of Debian 13,
  Ubuntu 24.04 and Fedora 43 (the steps above, up to the installation).
- The repositories do not prove that their release is the newest: the signed metadata has no end of validity, so
  who can change the files of the website can serve an older signed state, and the hosts then see no update.
  Compare the version with the [releases](https://github.com/scm2342/magrathea/releases) and `CHANGELOG.md`,
  mainly after a security release.
- A server node: an update of the package migrates its state, and it can not go back (refer to
  [Update Magrathea](#update-magrathea)). Hold the packages there, so that an automatic or routine upgrade of the host
  does not update all server nodes at once: `sudo apt-mark hold magrathea magrathea-server`, or the line
  `exclude=magrathea*` in `/etc/yum.repos.d/magrathea.repo`. Update them by hand, one node after the other.

### The packages of the release

The packages are also in the signed release. They have no signature of their own: `SHA256SUMS` and its minisign
signature cover them. Verify them as in [Get the release](#get-the-release), then install the file of your
architecture:

```sh
minisign -Vm SHA256SUMS -P RWTKfJh+BtQAflNta1hU8IbuOMJnuGvONiFbWCAJ+yUZm9lJAkMUpGHu
sha256sum -c --ignore-missing SHA256SUMS
sudo apt install ./magrathea_<version>_amd64.deb      # Debian, Ubuntu; or ./magrathea-agent_<version>_amd64.deb
sudo dnf install ./magrathea-<version>-1.x86_64.rpm   # Fedora; or ./magrathea-agent-<version>-1.x86_64.rpm
```

The names of the other architectures: deb `arm64`, `armhf` (armv7) and `riscv64`; rpm `aarch64`, `armv7hl` and
`riscv64`; apk `aarch64`, `armv7` and `riscv64`. The VM tests run on amd64 only. The SBOM of a package is the SBOM
of its build (`magrathea-<version>.cdx.json` or `magrathea-agent-<version>.cdx.json`).

### The desktop (the package `magrathea`)

- The menu of the desktop has the entry "Magrathea": it opens the web GUI (`magrathea gui`, it stops after 30
  minutes without a page). A software center (GNOME Software, KDE Discover) shows the package with the AppStream
  metadata (`/usr/share/metainfo/io.github.scm2342.magrathea.metainfo.xml`).
- The tray starts with the desktop session of each user (`/etc/xdg/autostart/magrathea-tray.desktop`; GNOME needs
  the AppIndicator extension for the icon). A user can stop it: a file with the same name in `~/.config/autostart`
  with the two lines `[Desktop Entry]` and `Hidden=true`. The admin can stop it for all users: the line `Hidden=true`
  in the group `[Desktop Entry]` of the file in `/etc/xdg/autostart`
  (the package keeps the change at an update).
- A user that the agent refuses (polkit: for example a user of a remote session) sees a grey icon and the text "This
  user may not use Magrathea on this computer": no warning sign and no notification.
- The NetworkManager VPN plugin: `/usr/lib/NetworkManager/VPN/nm-magrathea-service.name`,
  the D-Bus policy `/usr/share/dbus-1/system.d/nm-magrathea-service.conf` and the link
  `/usr/lib/magrathea/nm-magrathea-service` (NetworkManager starts it as root; it runs `magrathea nm-plugin`, a
  client of the agent socket), and `/usr/lib/NetworkManager/conf.d/90-magrathea.conf` (NetworkManager does not
  manage the Nebula interface `mg0`; NixOS: `networking.networkmanager.unmanaged`). The tray adds the connection for
  its user
  ([Daily use](user/daily-use.md#connect-and-disconnect)). On NixOS:
  `services.magrathea.tray.networkmanager` (default: on with NetworkManager and the tray).

`desktop-file-validate` and `appstreamcli validate --pedantic` check the files of the package (the check
`desktop-files`). The software center and the autostart on a real desktop are not tested.

The packages need polkit (`polkitd` on Debian and Ubuntu, `polkit` on Fedora; the package manager installs it): the
agent uses it to stop and start Nebula (`magrathea disconnect` and `connect`) and to set the overlay DNS. The cloud
image of Fedora 43 does not have it.

- The package does the steps of `magrathea install` for a device: the users and groups (`systemd-sysusers`), the
  units in `/usr/lib/systemd/system`, the polkit files, and the encrypted device keys. The agent starts at
  once in the mode "not joined": a user at the screen joins with the tray or the web GUI ([Join a
  device](user/join.md#the-guided-way)), or `sudo magrathea-join <join file>`.
- An update (`apt install` of a newer package) restarts the agent and Nebula: the tunnels stop for some seconds. It
  also restarts `magrathea-hooks` when it runs; the removal stops it.
- A server node: the package `magrathea-server` (below). The edge: the package `magrathea-edge`, `magrathea install
  -edge`, the Helm chart or the NixOS module (refer to [The edge](admin/edge.md#the-installation)).
- A host with an installation of `magrathea install` refuses the package: run `sudo magrathea uninstall` first (it
  keeps the state), then install the package.
- The package manager updates the packages (Magrathea does not update itself).
- `apt purge` also deletes the state (`/var/lib/magrathea`) and the files of a declarative join
  (`/etc/magrathea/join.mgjoin`, `join.env`), not other files in `/etc/magrathea` (for example `edge.yaml` of the
  edge). It keeps the state while the other package or the units of `magrathea install` use it.
- `magrathea install` and `uninstall` of a device refuse a host with the package: use the package
  manager. `install -server` and `install -edge` refuse a host with the package `magrathea`: install the package of
  the role.

Tested in the VM tests `pkg-debian`, `pkg-ubuntu` and `pkg-fedora` (SELinux enforcing, no denial): the
installation, the join, the encrypted keys, the tunnel, disconnect and connect, an update, the removal and a new
installation (and on Debian the purge), the minimal package and the change between the two packages, and the
refusals on a host with `magrathea install` and of `magrathea install` on a host with the package. The installation
through a software center is not tested.

### Alpine (OpenRC)

Alpine has no systemd: it gets only the minimal build, as the apk package `magrathea-agent`. The
package has no signature that `apk` knows, so `apk` installs it only with `--allow-untrusted`. The check of
`SHA256SUMS` (above) is your only check of the file. The `sha256sum` of busybox has no `--ignore-missing`: check the
line of the file.

```sh
minisign -Vm SHA256SUMS -P RWTKfJh+BtQAflNta1hU8IbuOMJnuGvONiFbWCAJ+yUZm9lJAkMUpGHu   # minisign: apk add minisign
grep ' magrathea-agent_<version>_x86_64.apk$' SHA256SUMS | sha256sum -c       # "OK"; no line: no check
apk add --allow-untrusted ./magrathea-agent_<version>_x86_64.apk
magrathea-join <join file>                  # through the running agent; or -yes -name <device>
```

These steps (without the join) are tested by hand with the cloud image of Alpine 3.23, with the files of the release
page.

`magrathea-join` joins only through the running agent (the agent makes the keys as the user `magrathea`); when the
service does not run, the join fails and writes nothing.

- The OpenRC service `magrathea` (at boot, started at once) runs `magrathea service`: a supervisor that runs as root
  for the whole time. It starts the agent as the user `magrathea` (only `CAP_NET_BIND_SERVICE`) and Nebula as the user
  `magrathea-nebula` (only `CAP_NET_ADMIN`), with `no_new_privs`, a reduced capability bounding set and the umask
  0027. The other parts of the sandbox of the systemd units are not there (a read-only system, the
  system call filter, private devices): this is accepted for Alpine. The output goes to syslog (the tag
  `magrathea`; busybox `syslogd` rotates `/var/log/messages`). `magrathea disconnect`, `connect` and "Forget network"
  operate as on systemd.
- **The device keys are plain files** (`/var/lib/magrathea/keys`, mode 0600 and 0640): without systemd there are no
  systemd credentials. A copy of the disk can use the keys; the device reports `key_protection: none`. This
  is accepted for Alpine; a seal to the TPM without systemd is not available.
- No overlay DNS in the resolver of the host (no systemd-resolved): the stub resolver of the agent answers on the
  overlay addresses, port 53; use it in `/etc/resolv.conf` if you want the names.
- No polkit: root and the members of `magrathea-users` use the agent socket.

Tested in the VM test `pkg-alpine`: the join only through the agent, the users and the restrictions of the
processes, the plain keys, the log in syslog, disconnect and connect, a crash of the agent (Nebula continues), an
update, the removal and "Forget network".


### A server node (the package `magrathea-server`)

The package `magrathea-server` has the units of a server node (the server, the signer, the key of the signer and the
Nebula of the server) and the commands `magrathea-server-init` and `magrathea-server-join`. It has no binary: it needs
the package `magrathea` of the same version, so both packages install and update together:

```sh
sudo apt install ./magrathea_<version>_amd64.deb ./magrathea-server_<version>_all.deb
sudo dnf install ./magrathea-<version>-1.x86_64.rpm ./magrathea-server-<version>-1.noarch.rpm
```

Give both files also at an update: else apt removes `magrathea-server` (it needs the same version of `magrathea`).

- The installation does not make a network. Open the port 4242 (TCP and UDP) in the firewall of the host, then make
  a new network with `sudo magrathea-server-init …`, or add the node to a network with `sudo magrathea-server-join
  prepare …` (refer to [Server nodes](admin/server-nodes.md)). The node starts when it has its state.
- On a server node, the agent of a device does not run, unless the host also joined as a device.
- An update restarts the signer, the server and the Nebula of the server of this host: the lighthouse is away for some
  seconds. Update the server nodes one after the other, and check each one (`curl -sk https://127.0.0.1:4242/healthz`
  on the node, `magrathea admin node list`) before the next. Make a backup first: a node can not go back to an older
  release (the binary refuses a newer state); the way back is the restore of a backup.
- The removal stops the node and keeps its state; the node stays a member of its cluster: remove it with `magrathea
  admin node remove <name>`. `apt purge magrathea-server` also deletes the state of the node and of its signer
  (`/var/lib/magrathea-server`, `/var/lib/magrathea-signer`), but not while a node of `magrathea install -server` uses
  it. On the last server node, this deletes the network: make a backup first. `apt purge magrathea` on a server node
  also purges `magrathea-server` (it needs `magrathea`). The spool folder of the automatic backups
  (`/var/lib/magrathea-backup`, the group `magrathea-backup`; refer to [Backups](admin/backups.md#the-spool-folder))
  stays.
- A server node of `magrathea install -server` moves to the packages: `sudo magrathea uninstall -server` (it keeps the
  state), then install both packages; the node starts with its state.

Tested in the VM tests `pkg-server-debian`, `pkg-server-ubuntu` and `pkg-server-fedora` (SELinux enforcing, no
denial): the installation (the agent of a device stays off), `magrathea-server-init`, the join of a device, an update of
both packages (the processes restart), the removal and a new installation, the purge (Debian, Ubuntu), the refusal of
`magrathea install -server`, and the move of a node of `magrathea install -server` to the packages. A second server
node on a host with the package is not tested.

## macOS

A Mac can be a device (not a server node of a network in use). Tested on one Mac with Apple silicon (macOS 27): the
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

- The binary has no signature of Apple and is not notarized. Gatekeeper stops a file that a browser downloaded;
  `xattr -d com.apple.quarantine` removes the mark of the download. A file of `curl` has no such mark.
- The SBOMs of the binaries of macOS are `magrathea-<version>-darwin.cdx.json` and
  `magrathea-agent-<version>-darwin.cdx.json` (they have other modules than the binaries of Linux).
- `sudo magrathea install` copies the binary to `/Library/Magrathea/bin` (a folder that only root can change; the
  link `/usr/local/bin/magrathea` and the file `/etc/paths.d/magrathea` put it into the `PATH` of new shells; a
  `magrathea` of another program in `/usr/local/bin`, for example of Homebrew on an Intel Mac, stays), makes the
  system user `_magrathea`, writes the LaunchAgent of the tray for all users
  (`/Library/LaunchAgents/org.magrathea.tray.plist`; it starts the tray at once for the user at the screen), and
  starts the launchd daemon `org.magrathea.service` (`/Library/LaunchDaemons`). The
  daemon runs `magrathea service`: a supervisor that runs as root for the whole time. It starts the agent as the user
  `_magrathea` and Nebula **as root**: macOS gives the `utun` device and its routes only to root, and it has no
  capability as `CAP_NET_ADMIN`. The log is `/var/log/magrathea.log` (mode 0640, the group `admin`): the service
  writes it and keeps 5 old files of 1000 KB (`magrathea.log.0` is the newest).
- `magrathea join` joins through the running agent: the agent makes the keys as `_magrathea`. This is also true for
  a join through an IdP or an access request (`-idp`, `-device`, `-web`, `-request`; refer to
  [Join](user/join.md)). With `-request`, the required documents of the network are accepted only with
  `-accept-documents`; else you read and accept them after the approval (`magrathea consent list`). Run it without
  `sudo`, as an administrator of the Mac. Only `-dir` joins without the agent, into that folder. The join through an
  IdP (by domain, in the tray) is tested by hand on a Mac; the access request is not tested on a Mac.
- The agent socket: root and the members of the group `admin` (the administrators of the Mac). The user who joined
  the Mac can also switch the user and forget the network. There is no password dialog.
- The state is in `/var/db/magrathea`. **The device keys are plain files** (the signing key with the mode 0600, the
  Nebula key 0640 for the group `_magrathea`); the device reports `keys: plain files`. A copy of the disk or of the
  state folder can use them (refer to [Devices](admin/devices.md#the-keys-of-a-device)). FileVault protects the disk
  when the Mac is off. `sudo magrathea install` excludes `/var/db/magrathea` from Time Machine (`tmutil isexcluded
  /var/db/magrathea` shows it), so that a backup has no copy of the keys; `uninstall -purge` removes the exclusion.
  The backups from before the exclusion keep their copy: delete them in Time Machine. When `tmutil` refuses (for
  example without Full Disk Access for the terminal), `install` shows a warning; then run `sudo tmutil addexclusion
  -p /var/db/magrathea` yourself. Other backup programs do not know it: exclude the folder there yourself.
- The overlay DNS: `magrathea nebula` writes `/etc/resolver/<zone>` (the stub resolver of the agent for the names of the
  zone) and removes it when Nebula stops. It writes the file only while the agent listens on the port 15353 of the
  overlay addresses: when another user of the Mac holds this port, the file goes, and the log says it. A file of another
  program for the same zone stays, and the names then do not go to the overlay DNS (`magrathea status` says it). The
  client setting `dns.mode full` covers only the names of the zone on a Mac; the other names use the DNS of the Mac.
- **No exit node and no kill switch on macOS.** The device uses no exit node; `magrathea exit` and `magrathea status`
  say why, and the review of a change that gives a Mac an exit mode warns (refer to
  [Routing](admin/routing.md#exit-nodes)). A Mac can not be a subnet gateway or an exit node.
- The [local hooks](admin/hooks.md) of the host admin (off by default): `sudo magrathea install -hooks`; the service
  then runs the files of `/etc/magrathea/hooks.d` as root at the events of the agent. Not tested on a Mac.
- The tray is an icon in the menu bar. After `sudo magrathea install`, it starts at the login of each user (and at
  once for the user at the screen); a user stops this from the next login with
  `launchctl disable gui/$(id -u)/org.magrathea.tray` (`launchctl enable` reverses it).
  Without the installation: `magrathea tray` in the session of your user, and `magrathea tray -install-autostart`
  starts it at each login (a LaunchAgent in `~/Library/LaunchAgents`). Its
  notifications come from "Script Editor" (`osascript`); a click on a notification does not open a page. `magrathea
  gui` opens the web GUI in the browser; the CLI and the TUI operate as on Linux. No NetworkManager plugin.
- Homebrew: the tap `scm2342/magrathea` has the formula of the newest release (the tarball of your architecture with
  its checksum of `SHA256SUMS`):

  ```sh
  brew install scm2342/magrathea/magrathea
  sudo magrathea install                            # again after each brew upgrade
  ```

  The formula and the command `brew install` are tested by hand on a Mac with Apple silicon, not on an Intel Mac.
  `brew` checks the tarball only against the checksum in the formula, and the tap is a git repository on GitHub: who
  can change the tap can give another tarball with its checksum. To check it against the release key, compare the
  checksum of the formula with the line of the tarball in a `SHA256SUMS` that you checked with minisign (above):

  ```sh
  brew cat scm2342/magrathea/magrathea | grep sha256     # the checksum of your architecture
  grep ' magrathea-<version>-darwin-arm64.tar.gz$' SHA256SUMS
  ```

## The minimal build for devices

The release also has the tarballs `magrathea-agent-<version>-linux-<arch>.tar.gz` (with their SBOM
`magrathea-agent-<version>.cdx.json` and the minisign signatures). The binary in them is also called `magrathea`, but
it has only the commands of a device: `agent`, `nebula`, `join`, `up`, `down`, `status`, `connect`, `disconnect`,
`forget`, `exit`, `tunnel`, `settings`, `install`, `uninstall` and `version`. It has no server, edge, admin commands,
login, TUI, web GUI, tray and MCP, and it is about a third of the size (21 MB instead of 60 MB on amd64). Use it on a
device that no person administers from, for example a server in a data center or a small appliance; use the full
build on a computer of a person.

- `magrathea version` says "(the minimal build magrathea-agent)", and the device list of the admins shows the agent
  version with `+minimal`.
- `magrathea install` installs the units of a device with it (not `-server` and not `-edge`).
- The NixOS module: `services.magrathea.package = magrathea-agent` (the package `magrathea-agent` of the flake) on a
  host without `server.enable`, `edge.enable` and `tray.enable` (an assertion refuses them).

The device features of the feature gate are the same in both builds. Tested in the VM test `agent-minimal` (the
NixOS module; the join, the operational certificate, the overlay, the switch).

## The systemd installation

On a server node:

```sh
sudo ./magrathea install -server
```

This copies the binary to `/usr/local/bin`, makes the users `magrathea`, `magrathea-nebula` and
`magrathea-signer`, installs the units `magrathea-server`, `magrathea-server-nebula`, `magrathea-signer` and
`magrathea-signer-key` and the commands `magrathea-server-init` and `magrathea-server-join`, makes the spool folder
of the automatic backups (`/var/lib/magrathea-backup`, the group `magrathea-backup`; refer to
[Backups](admin/backups.md)), and enables the units.
They wait until the network exists. Open TCP and UDP 4242 in your firewall. The keys of the node are in the signer
(refer to [the keys of a node](admin/server-nodes.md#the-keys-of-a-node)).

The units have a systemd sandbox (the same with the NixOS module): the file system is read-only except the data
directory, the home directories are hidden, and the system calls are limited (`systemd-analyze security
magrathea-server` shows it). The daemons find `ip`, `nft` and `resolvectl` only in `/usr/sbin`, `/usr/bin`,
`/sbin` and `/bin` (or at an absolute path in `MAGRATHEA_IP`, `MAGRATHEA_NFT` and `MAGRATHEA_RESOLVECTL`), not
through `PATH`.

The edge (the optional public component) has its own installation: `sudo ./magrathea install -edge`,
the NixOS option `services.magrathea.edge`, or the Helm chart. Refer to [The edge](admin/edge.md#the-installation).

On a device:

```sh
sudo ./magrathea install
sudo usermod -a -G magrathea-users alice
```

- `install`: the same, but with the units of a device (`magrathea-agent`, `magrathea-nebula`,
  `magrathea-agent-key`, which makes the wrapping keys of the device keys one time: [The keys of a
  device](admin/devices.md#the-keys-of-a-device), and `magrathea-hooks`, off until you enable it) and the command
  `magrathea-join`. The agent also runs before the join, in the mode "not joined": its socket
  offers only the guided onboarding (refer to [Join a device](user/join.md#the-guided-way)); Nebula
  starts when the device joined. `install` needs the polkit daemon (the requirements above), and it
  stops before it writes a file when polkit is missing. When it makes the directory of the polkit rules, it
  restarts polkit, because polkit does not see the rules in a new directory.
- `usermod …`: the group `magrathea-users` lets `alice` use `login`, `admin` and `change` through the agent socket.
  The user of the active local desktop session needs no group: polkit decides (refer
  to [Who can join a host](admin/devices.md#who-can-join-a-host)). The group is for other sessions (ssh)
  and for hosts without polkit.
  A member can also **join this host to a network** in the TUI (the guided onboarding, without
  root). The member selects the network, and the policy of that network then sets the DNS, the routes and an exit
  node of the host: give the group only to users who may do this.
  Log out and in again. The changes of the settings of the host (`magrathea settings set`, `magrathea exit use`)
  need root (`sudo`) or the group `magrathea-settings` (`sudo usermod -a -G magrathea-settings alice`): the DNS and
  the routes are of the whole host.
- Nebula filters the traffic of the overlay. If the host has a firewall (for example firewalld or ufw), let it
  accept the traffic on the interface `mg0`.
- A declarative join: `sudo ./magrathea install -join-file db.mgjoin -fingerprint <hex>
  [-join-name db]` also writes the join file (mode 0600) and the name and the fingerprint to `/etc/magrathea/`, and
  starts the unit `magrathea-agent-join`. It joins once, while the device has no state, and tries again each 30
  seconds when no server node answers. It refuses a join file of another network (`-fingerprint`, from the output
  of `server init` or `magrathea admin node list`). `magrathea join -fingerprint <hex>` does the same by hand.
  Tested in the VM test `plain-systemd` (on NixOS, with `-runtime`: `/run/magrathea-etc/`).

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

A server node: `services.magrathea.server.enable = true;`, then `sudo nixos-rebuild switch`. This makes the users
`magrathea`, `magrathea-nebula` and `magrathea-signer`, the units `magrathea-server`, `magrathea-server-nebula`,
`magrathea-signer` and `magrathea-signer-key`, the commands `magrathea-server-init` and `magrathea-server-join`, and
opens TCP and UDP 4242. The units wait: they start when the network exists.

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
| `services.magrathea.agent.joinFile` | `null` | a join file (a path in a string, for example a sops secret; not a Nix path: the token must not go into the store); the unit `magrathea-agent-join` joins once while the device has no state; after "Forget network" it does not join again until a new join (the marker `forgotten`) |
| `services.magrathea.agent.joinName` | the host name | the name of the device of the join |
| `services.magrathea.agent.networkFingerprint` | `""` | necessary with `joinFile`: the join refuses a join file of another network (VM test `declarative-join`) |

## `magrathea up` (no installation)

```sh
sudo install -m 0755 magrathea /usr/local/bin/    # optional: put the binary into the PATH
sudo magrathea up -name laptop owner.mgjoin
```

`up` joins the device when necessary, and then runs Nebula and the agent until Ctrl-C. The state is in
`~/.local/state/magrathea` of the user who runs `sudo`. Refer to [Join a device](user/join.md).

## Shell completion

`magrathea completion bash|zsh|fish` prints a completion script. It completes the commands, the flags, fixed
values (for example `on|off`) and file names, but not the names of devices or users. The Nix package installs
the scripts (on NixOS, the shells load them automatically). For the release binary:

```sh
source <(magrathea completion bash)            # bash: put this line into ~/.bashrc
source <(magrathea completion zsh)             # zsh: put this line into ~/.zshrc (after compinit)
magrathea completion fish | source             # fish: or save it as ~/.config/fish/completions/magrathea.fish
```

## Update Magrathea

| Way | Commands |
|-----|----------|
| Linux package | `sudo apt install ./magrathea_<new version>_amd64.deb`, `sudo dnf install ./magrathea-<new version>-1.x86_64.rpm` or `apk add --allow-untrusted ./magrathea-agent_<new version>_x86_64.apk`: it restarts the agent and Nebula (VM tests `pkg-debian`, `pkg-ubuntu`, `pkg-fedora`, `pkg-alpine`); a server node with both files (`magrathea` and `magrathea-server`): it restarts the signer, the server and the Nebula of the server (VM tests `pkg-server-*`) |
| Linux package from the repositories | `sudo apt update && sudo apt install --only-upgrade magrathea magrathea-server` or `sudo dnf upgrade 'magrathea*'` (a server node with held packages: first `sudo apt-mark unhold magrathea magrathea-server`, or `sudo dnf upgrade --setopt=disable_excludes=magrathea 'magrathea*'` for dnf); a routine upgrade of the host updates them too, unless they are held. The repositories have only the newest release: the older ones are on the releases page. Not tested in a VM test. |
| NixOS module | update the flake input of Magrathea, then `sudo nixos-rebuild switch` (the VM test `upgrade-v0.47.0` tests this from v0.47.0) |
| systemd installation | verify and unpack the new release, `sudo ./magrathea install [-server]`, then `sudo systemctl restart magrathea-agent magrathea-nebula` (and `magrathea-hooks` when you enabled it; a server node: `magrathea-signer magrathea-server magrathea-server-nebula`; the host of the edge: `magrathea-edge`). The signer must restart too: else the old signer keeps running. Not tested. |
| `magrathea up` | `magrathea down`, then `sudo ./magrathea up` with the new binary. Not tested. |
| macOS | verify and unpack the new release, then `sudo ./magrathea install`: it copies the new binary and restarts the daemon. Not tested. |

`install` writes the new binary, units and files (for example the polkit rule of the overlay DNS), but it does not
restart the running services. An update from 0.32 or older opens the agent socket to the user of the active local
session through polkit (`use` and `join`; refer to [Devices](admin/devices.md#who-can-join-a-host)); turn
polkit off on a host of more persons where only the group may use it. An update from 0.34 or older brings the first
device feature, `device/consent`: some days after most devices have 0.35 or newer, the devices with an older agent or
app get no certificate (refer to [Server nodes](admin/server-nodes.md#device-features)); update all devices.
The restart of Nebula stops the tunnels for some seconds. The server node migrates
its state database at the start. Upgrade the server nodes first, one after the other (refer to
[Server nodes](admin/server-nodes.md#upgrade)).

## Remove Magrathea

| Way | Command | Result |
|-----|---------|--------|
| Linux package | `sudo apt remove magrathea`, `sudo dnf remove magrathea` (or `magrathea-agent`), `apk del magrathea-agent` | the units (or the service) stop; the rules of the host of Magrathea go (the kill switch, the full tunnel, the IP forwarding: `magrathea gateway release`); the state and the users stay; a message says that the device stays valid in its network |
| | `sudo apt purge magrathea` (Debian, Ubuntu) | also the state (`/var/lib/magrathea`) and the files of a declarative join in `/etc/magrathea` (`join.mgjoin`, `join.env`); other files there stay (for example `hooks.d` and `edge.yaml`), and the users and groups stay. rpm has no purge: remove the state by hand after `magrathea forget` |
| | `sudo apt remove magrathea-server`, `sudo dnf remove magrathea-server` | the node stops; its state stays; it stays a member of its cluster (`magrathea admin node remove <name>`) |
| | `sudo apt purge magrathea-server` | also the state of the node and of its signer: on the last server node, the network |
| NixOS module | first `sudo systemctl stop magrathea-nebula.path magrathea-nebula` and `sudo magrathea gateway release` (after the switch the command is gone), then remove the options, `sudo nixos-rebuild switch` | the units stop; the state in `/var/lib/magrathea…` stays. Without the first step, the kill switch and the rules of the full tunnel stay until a restart |
| systemd installation | `sudo magrathea uninstall [-server]` | the units, the rules of the host of Magrathea, the commands, the users file and the binary go; the state and the users stay |
| | `sudo magrathea uninstall -purge [-server]` | also the state and the users; on a server node, it asks for the name of the network, because the state is the network |
| `magrathea up` | `magrathea down -purge` | `up` stops, and the state in `~/.local/state/magrathea` goes (after a question; `-yes`: none) |
| macOS | `sudo magrathea uninstall` | the daemon and the tray of the user at the screen stop; the plists of the daemon and of the tray, the binary in `/Library/Magrathea/bin`, the link `/usr/local/bin/magrathea`, `/etc/paths.d/magrathea`, `/etc/newsyslog.d/magrathea.conf` (of an older release) and the files of the overlay DNS go; the state, the log and the user `_magrathea` stay |
| | `sudo magrathea uninstall -purge` | also the state (`/var/db/magrathea`), the log (`/var/log/magrathea.log` and its old files) and the user `_magrathea` |

Before you remove the state of a device, the device leaves its network (`magrathea forget`), or an admin revokes it:
`magrathea admin device revoke <name>`.
