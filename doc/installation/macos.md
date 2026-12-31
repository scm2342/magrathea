# Installation on macOS

A Mac can be a device, not a server node of a network in use. A Mac cannot be a subnet gateway or an exit node. For
Linux and the general steps (get and verify the release, the order of an update), refer to
[Installation](../installation.md).

Tested on one Mac with Apple silicon (macOS 27): the installation, the join, the tray, the overlay network and DNS.
Not tested: an Intel Mac, and the download through a browser (Gatekeeper).

## Install on a Mac

You need:

- the release tarball of your architecture (`darwin-arm64`, or `darwin-amd64` for an Intel Mac) and `SHA256SUMS`,
  with the signature of `SHA256SUMS` checked ([Get the release](../installation.md#get-the-release));
- an administrator account of the Mac;
- a join file, an `MGJ1` text or a join link from your admin, or an invitation for the web GUI.

1. Check the tarball against `SHA256SUMS`:

   ```sh
   grep ' magrathea-<version>-darwin-arm64.tar.gz$' SHA256SUMS | shasum -a 256 -c
   ```

2. Unpack it:

   ```sh
   tar xzf magrathea-<version>-darwin-arm64.tar.gz   # an Intel Mac: darwin-amd64
   cd magrathea-<version>-darwin-arm64
   ```

3. Only for a file that a browser downloaded (Gatekeeper), remove the download mark:

   ```sh
   xattr -d com.apple.quarantine magrathea
   ```

4. Install:

   ```sh
   sudo ./magrathea install
   ```

5. Join, as an administrator of the Mac and without `sudo` (or use `magrathea gui`):

   ```sh
   magrathea join <join file | MGJ1 text | join link>
   ```

6. Check the result: `magrathea status` shows the device.

The binary has no Apple signature and is not notarized. Gatekeeper stops a file that a browser downloaded;
`xattr -d com.apple.quarantine` removes the download mark. A file of `curl` has no such mark.

The SBOMs of the macOS binaries are `magrathea-<version>-darwin.cdx.json` and
`magrathea-agent-<version>-darwin.cdx.json` (other modules than the Linux binaries).

## What the installation does

- `sudo magrathea install` copies the binary to `/Library/Magrathea/bin` (only root can change this folder).
- The link `/usr/local/bin/magrathea` and the file `/etc/paths.d/magrathea` put it into the `PATH` of new shells. A
  `magrathea` of another program in `/usr/local/bin` (for example of Homebrew on an Intel Mac) stays.
- The command makes the system user `_magrathea`.
- It writes the LaunchAgent of the tray for all users (`/Library/LaunchAgents/org.magrathea.tray.plist`). The tray
  starts at once for the user at the screen.
- It starts the launchd daemon `org.magrathea.service` (`/Library/LaunchDaemons`).

The daemon runs `magrathea service`, a supervisor that runs as root all the time. It starts the agent as
`_magrathea` and Nebula **as root**: macOS gives the `utun` device and its routes only to root, and has no
capability like `CAP_NET_ADMIN`. The service writes the log `/var/log/magrathea.log` (mode 0640, the group `admin`)
and keeps 5 old files of 1000 KB (`magrathea.log.0` is the newest).

## The join and the agent socket

- `magrathea join` joins through the running agent; the agent makes the keys as `_magrathea`. This also applies to a
  join through an IdP or an access request (`-idp`, `-device`, `-web`, `-request`; [Join](../user/join.md)).
- Run it without `sudo`, as an administrator of the Mac. Only `-dir` joins without the agent, into that folder.
- With `-request`, the join accepts the required documents of the network only with `-accept-documents`. Else,
  accept them after the approval (`magrathea consent list`).
- The agent socket: root and the members of the group `admin` (the administrators of the Mac). The user who joined
  the Mac can also switch the user and forget the network. There is no password dialog.

The join through an IdP (by domain, in the tray) is tested by hand on a Mac. The access request is not tested on a
Mac.

## The keys and the backups

- The state is in `/var/db/magrathea`. **The device keys are plain files** (the signing key mode 0600, the Nebula key
  0640 for the group `_magrathea`); the device reports `keys: plain files`. **A copy of the disk or of the state folder
  can use them** ([The host of a device](../admin/hosts.md#the-keys-of-a-device)). FileVault protects the disk when the
  Mac is off.
- `sudo magrathea install` excludes `/var/db/magrathea` from Time Machine, so that a backup has no copy of the keys.
  `tmutil isexcluded /var/db/magrathea` shows it; `uninstall -purge` removes the exclusion.
- **The backups from before the exclusion keep their copy of the keys: delete them in Time Machine.**
- When `tmutil` refuses (for example without Full Disk Access for the terminal), `install` shows a warning. Then run
  `sudo tmutil addexclusion -p /var/db/magrathea`.
- Exclude the folder in other backup programs too.

## DNS, exit nodes and hooks

- The overlay DNS: `magrathea nebula` writes `/etc/resolver/<zone>` (the stub resolver of the agent for the names of
  the zone) and removes it when Nebula stops.
- It keeps the file only while the agent listens on the port 15353 of the overlay addresses. When another user of
  the Mac holds this port, the file goes, and the log tells it.
- A file of another program for the same zone stays. Then the names do not go to the overlay DNS (`magrathea status`
  tells it).
- On a Mac, the client setting `dns.mode full` covers only the names of the zone; the other names use the DNS of the
  Mac.
- **No exit node and no kill switch on macOS.** The device uses no exit node; `magrathea exit` and `magrathea status`
  tell why. The review of a change that gives a Mac an exit mode shows a warning
  ([Routing](../admin/routing.md#exit-nodes)).
- The [local hooks](../admin/hooks.md) of the host admin (off by default): `sudo magrathea install -hooks`. Then the
  service runs the files of `/etc/magrathea/hooks.d` as root at the events of the agent. Not tested on a Mac.

## The tray and the other frontends

- The tray is an icon in the menu bar. After `sudo magrathea install`, it starts at the login of each user (and at
  once for the user at the screen).
- To stop the tray from the next login, a user runs `launchctl disable gui/$(id -u)/org.magrathea.tray`
  (`launchctl enable` reverses it).
- Without the installation, run `magrathea tray` in your session. `magrathea tray -install-autostart` starts it at each
  login (a LaunchAgent in `~/Library/LaunchAgents`).
- Its notifications come from "Script Editor" (`osascript`); a click on one does not open a page.
- `magrathea gui` opens the web GUI in the browser. The CLI and the TUI operate as on Linux. There is no
  NetworkManager plugin.

## Homebrew

The tap `scm2342/magrathea` has the formula of the newest release (the tarball of your architecture with its
checksum from `SHA256SUMS`):

```sh
brew install scm2342/magrathea/magrathea
sudo magrathea install                            # again after each brew upgrade
```

**`brew` checks the tarball only against the checksum in the formula.** The tap is a git repository on GitHub: a
person who can change the tap can supply another tarball with its checksum. To check against the release key,
compare the checksum of the formula with the line of the tarball in a `SHA256SUMS` that you checked with minisign:

```sh
brew cat scm2342/magrathea/magrathea | grep sha256     # the checksum of your architecture
grep ' magrathea-<version>-darwin-arm64.tar.gz$' SHA256SUMS
```

The formula and `brew install` are tested by hand on a Mac with Apple silicon, not on an Intel Mac.

## Update on a Mac

Verify and unpack the new release, then run `sudo ./magrathea install`: it copies the new binary and restarts the
daemon. Not tested. Update the server nodes first ([Update Magrathea](../installation.md#update-magrathea)).

## Remove Magrathea from a Mac

Before you remove the state, remove the device from its network: `magrathea forget` on the device, or
`magrathea admin device revoke <name>` by an admin.

| Command | Result |
|---------|--------|
| `sudo magrathea uninstall` | the daemon and the tray of the user at the screen stop; the plists of the daemon and of the tray, the binary in `/Library/Magrathea/bin`, the link `/usr/local/bin/magrathea`, `/etc/paths.d/magrathea`, `/etc/newsyslog.d/magrathea.conf` (of an older release) and the files of the overlay DNS go; the state, the log and the user `_magrathea` stay |
| `sudo magrathea uninstall -purge` | also the state (`/var/db/magrathea`), the log (`/var/log/magrathea.log` and its old files) and the user `_magrathea` |
