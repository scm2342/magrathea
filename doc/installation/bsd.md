# Installation on OpenBSD and FreeBSD

A host with OpenBSD or FreeBSD can be a device (for example a server, a firewall or a subnet gateway) or a server
node. For Linux and the general steps (get and verify the release, the order of an update), refer to
[Installation](../installation.md).

Tested in VMs on amd64 (OpenBSD 8.0, FreeBSD 15.2): the installation, the join, the overlay network, DNS through
unbound, a subnet gateway with pf, and a server node. The arm64 binaries are built, but not tested. pfSense and
OPNsense are not tested. FreeBSD 14 and older are not tested.

## Install a device

You need:

- the tarball of your system and architecture and `SHA256SUMS`, with the signature of `SHA256SUMS` checked with
  minisign ([Get the release](../installation.md#get-the-release));
- root on the host;
- a join file, an `MGJ1` text or a join link from your admin.

1. Check the tarball against `SHA256SUMS`:

   ```sh
   sha256 -C SHA256SUMS magrathea-<version>-openbsd-amd64.tar.gz                   # OpenBSD
   grep ' magrathea-<version>-freebsd-amd64.tar.gz$' SHA256SUMS | sha256sum -c -    # FreeBSD
   ```

2. Unpack it:

   ```sh
   tar xzf magrathea-<version>-openbsd-amd64.tar.gz
   cd magrathea-<version>-openbsd-amd64
   ```

3. Install, as root: `./magrathea install`
4. Join, as root or as a member of the group `wheel`:

   ```sh
   magrathea join <join file | MGJ1 text | join link>
   ```

5. Check the result: `magrathea status` shows the device.

The release has the tarballs `magrathea-<version>-<os>-<arch>.tar.gz` and the minimal build
`magrathea-agent-<version>-<os>-<arch>.tar.gz` (`<os>`: `openbsd` or `freebsd`; `<arch>`: `amd64` or `arm64`), and
their SBOMs `magrathea-<version>-<os>.cdx.json` and `magrathea-agent-<version>-<os>.cdx.json`.

## What the installation of a device does

- `magrathea install` (as root) copies the binary to `/usr/local/sbin` and makes the user and the group `_magrathea`
  (the first free ID from 300 to 499).
- It writes the rc.d script `magrathea` and starts it. OpenBSD: `/etc/rc.d/magrathea`, enabled with `rcctl`.
  FreeBSD: `/usr/local/etc/rc.d/magrathea`, enabled with `sysrc magrathea_enable=YES`.
- The service runs `magrathea service`, a supervisor that runs as root all the time. It starts the agent as
  `_magrathea` and Nebula **as root**: the TUN device and the routes need root, and the systems have no capability
  like `CAP_NET_ADMIN`.
- The service writes the log `/var/log/magrathea.log` and keeps 5 old files of 1000 KB (`magrathea.log.0` is the
  newest). On FreeBSD, `daemon(8)` starts the service again after a crash.
- On OpenBSD, the agent runs with `pledge` and `unveil`: it can read and write only its folders and the files of the
  system that it needs, and it runs no program.
- `magrathea join` joins through the running agent; the agent makes the keys as `_magrathea`. The agent socket: root
  and the members of the group `wheel`. A user who joined and leaves `wheel` has no access.
- The state is in `/var/db/magrathea`. **The device keys are plain files** (mode 0600, the user `_magrathea`); the
  device reports `keys: plain files`. Encrypt the disk.

## Limits and other functions of a device

- **No exit node and no kill switch.** The device uses no exit node; `magrathea exit` and `magrathea status` tell why.
  The review of a change that gives such a device an exit mode shows a warning
  ([Routing](../admin/routing.md#exit-nodes)).
- The overlay DNS: refer to [OpenBSD and FreeBSD](../admin/dns.md#openbsd-and-freebsd) in the DNS page.
- A subnet gateway: Magrathea does not change pf. Refer to
  [pf on OpenBSD and FreeBSD](../admin/routing.md#pf-on-openbsd-and-freebsd).
- The [local hooks](../admin/hooks.md) of the host admin (off by default): `magrathea install -hooks` as root. Then
  the service runs the files of `/etc/magrathea/hooks.d` as root at the events of the agent. `install` again without
  `-hooks` keeps the choice; `-hooks=false` turns them off.
- There is no tray, no NetworkManager plugin and no package (`pkg`, ports). The CLI operates as on Linux; the TUI
  and the web GUI (`magrathea gui`) are not tested on these systems.

## A server node on OpenBSD or FreeBSD

As root:

```sh
./magrathea install -server
magrathea-server-init -network home -owner alice -endpoint vpn.example.com -root-pub MGK1:…   # a new network
magrathea-server-join prepare -name n2 -endpoint n2.example.org                  # or: another node
```

- The scripts run the commands of [Server nodes](../admin/server-nodes.md) as `_magrathea_server`, with the folders
  of the BSDs; run them as root. The admin commands are the same as on Linux. For the procedures on the node, refer
  to [The procedures on a BSD node](#the-procedures-on-a-bsd-node).
- `install -server` makes the users `_magrathea_signer` and `_magrathea_server` (the server user is a member of the
  group `_magrathea_signer`). It writes the rc.d service `magrathea_server` and the scripts `magrathea-server-init`
  and `magrathea-server-join` in `/usr/local/sbin`, and starts the service.
- A host is a device or a server node: `install` refuses the second service.
- The service runs `magrathea service -server`, a supervisor as root. It starts the signer as `_magrathea_signer`,
  the server as `_magrathea_server` (when the node has its state, after `magrathea-server-init` or
  `magrathea-server-join`) and the Nebula of the node as root. It writes the log `/var/log/magrathea-server.log`.
- The folders: `/var/db/magrathea-signer` (the keys of the node), `/var/db/magrathea-server` (the state),
  `/var/db/magrathea-backup` (the [spool folder](../admin/backups.md#the-spool-folder)).
- The stub resolver of the node uses the port 15353, and the zone goes to unbound as on a device.

### The keys and the sandbox of a BSD node

- **The wrapping key of the signer is a file** (`/var/db/magrathea-signer/wrapping-key`, mode 0600, the signer user):
  there are no systemd credentials. **Root and a copy of the disk have the key.** The node reports the protection
  `file`, and the list of the nodes shows a warning ([Server nodes](../admin/server-nodes.md)). Encrypt the disk.
- **Do not back up the folder of the signer**: the wrapping key and the key files in it are all keys of the node.
  When the wrapping key is lost, the node is lost: remove it and join it again
  ([Recovery](../admin/recovery.md#recovery)).
- **The wrapping keys of the server process are files** too (`/var/db/magrathea-server-keys/server-key` and
  `nebula-key`, mode 0600, the server user; the folder 0700), outside the data directory of the node. The service
  makes them at its first start and gives `nebula-key` to the Nebula of the node through a pipe. Do not back up this
  folder; when the keys are lost, the node is lost ([The keys of a node](../admin/node-keys.md#the-keys-of-a-node)).
- `pledge` and `unveil` are only for the agent of a device, not for the server and the signer. **On these systems the
  signer and the server have no sandbox: only their users separate them.** The signer has access to the network (on
  Linux it has none).

### The procedures on a BSD node

The pages [Server nodes](../admin/server-nodes.md), [Runbooks](../admin/runbooks.md) and
[Backups](../admin/backups.md) give the commands of Linux. On OpenBSD and FreeBSD, use these replacements. Not
tested, except the start, the restart and the uninstall.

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
- The spool folder `/var/db/magrathea-backup` has the mode 0750 and the group `_magrathea_server`, and there is no
  group `magrathea-backup`. Read it with a backup tool as root. **Do not put the user of the tool into the group
  `_magrathea_server`: that group can also read the state of the node.**

## Update on OpenBSD or FreeBSD

Verify and unpack the new release, then run `./magrathea install [-server]` as root: it copies the new binary and
restarts the service. Not tested. Update the server nodes one after the other, before the devices
([Update Magrathea](../installation.md#update-magrathea)).

## Remove Magrathea from OpenBSD or FreeBSD

Before you remove the state of a device, remove the device from its network: `magrathea forget` on the device, or
`magrathea admin device revoke <name>` by an admin.

| Command | Result |
|---------|--------|
| `magrathea uninstall` as root | the service stops; the rc.d script and the binary go; the state, the log and the user stay |
| `magrathea uninstall -purge` as root | also the state (`/var/db/magrathea`), the folders of the sockets, the log and the user `_magrathea` |
| `magrathea uninstall -server [-purge]` as root | a server node: the service `magrathea_server`, the binary and the scripts go; with `-purge` also the folders of the node (with its keys: on the last server node, the network), the log and the two users; `-purge` asks for the name of the network (`-yes`: no question). `uninstall` without `-server` refuses a server node, and `-server` refuses a device |
