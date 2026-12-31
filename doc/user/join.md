# Join a device

You need an invitation from your admin: a join file (`.mgjoin`), `MGJ1:` text, or a QR code (Android:
[Android](android.md)). By default, an invitation is valid for 24 hours and for one device. You also need the
**network fingerprint** from your admin (or from `magrathea admin node list` on another device of the network).

The device makes its keys at the join; they never leave the device. Each way below shows the network name and the
fingerprint first: compare the fingerprint, then type `y`.

## The guided way

Start the join in a terminal without an argument, and answer the questions:

```sh
sudo magrathea up                  # no installation (refer to the next section)
sudo magrathea-join                # the systemd or NixOS installation
```

On Windows, run `magrathea join` in a PowerShell with "Run as administrator" (after `magrathea install`,
[Windows](../installation.md#windows)). The Windows user who joined can then use the device without elevation.

Give the `MGJ1:` text, the join link, the name of the join file, or the domain of your organization (`example.org`,
or `example.org/prod` for one network). The command selects the way to join, as the diagram shows:

```mermaid
flowchart TD
    IN["Your input"] --> K{"Which input?"}
    K -->|"MGJ1 text, join link or join file with a token"| C["Confirmation: compare the fingerprint, then type y"]
    K -->|"the same without a token"| C
    K -->|"a domain, or an invitation link of the edge"| D["Ask the domain<br/>more than one network: select one"]
    D -->|"a login or an access request"| C
    C -->|"a token"| TK["Join with the token"]
    C -->|"a login"| O["Login at the IdP of your organization"]
    C -->|"an access request"| R["Access request<br/>your admin decides"]
```

When the network offers both a login and access requests, the command asks (the login first). An invitation without
a token and without an identity provider (IdP) gives an error: ask your admin.

Then it asks for the name of the device (default: the host name). For an access request, it also asks for your name
and e-mail address for the admin (not verified; both can be empty).

The confirmation shows the network, the domain, the **fingerprint**, and whether the fingerprint is verified:

- verified: the invitation has a secret of the network (a token);
- **not verified**: the invitation came from the web site of a domain, or has no token. Anybody can make a public QR
  code or link: compare the fingerprint with your admin.

Without an offline root, the line "Offline root: none" also tells you to compare the fingerprint. Type `y` to join.
The confirmation shows the fingerprint in groups of 4 hex digits; `magrathea admin node list` shows the same digits
without spaces. `magrathea-join -fingerprint <hex>` (or `magrathea join -fingerprint <hex>`) compares the fingerprint
for you; it accepts both forms. `magrathea up` has no `-fingerprint` flag.

For the login at the IdP, the command opens the browser of this computer in a graphical session. Else it shows a link
for a browser on any device (with an edge of your organization) or a code for another device.

For an access request, the command shows the verification code: tell it to your admin through another channel. When a
join stops while the request waits, the next join without an input shows the network and asks:

- "Continue the request": the code again, then the decision;
- "Start again": the request ends on this device. The network ends it at its time.

With the agent socket, only the user who made the request sees it.

The other frontends ask the same questions:

- `magrathea tui` on a host with the systemd or NixOS installation that did not join, for a member of
  `magrathea-users`, without `sudo`. The agent runs before the join (the mode "not joined") and makes the keys. The
  TUI sends your answers and reads a join file of your user. Only the user who started a join can answer or cancel
  it. One join runs at a time. The user of the active desktop session can do it without the group (polkit). In
  another session (ssh), a user outside the group needs the password of an admin.
- `magrathea gui` and the tray ("Join a network…"), in the browser.

`sudo magrathea-join` runs the join as the user `magrathea`, which can not read a join file in your home directory.
Give the file as the argument (`sudo magrathea-join invite.mgjoin`, next sections), or its `MGJ1:` text.

Scripts use the flags of the next sections. The guided way starts only on a terminal, without an argument and without
`-yes`, `-idp`, `-device`, `-web` or `-request`.

## With `magrathea up` (no installation)

For one user on a laptop, or a test. It needs no systemd units:

```sh
sudo install -m 0755 magrathea /usr/local/bin/    # optional: put the binary into the PATH
sudo magrathea up -name laptop invite.mgjoin
```

`up` joins the device, then runs Nebula and the agent until Ctrl-C. Keep this terminal open and use another one.
The state is in `~/.local/state/magrathea`.

- `sudo magrathea up` starts it again later, without the invitation.
- `magrathea down` stops it.
- `magrathea down -purge` stops it and deletes the state of the device (after a question). Then an admin revokes the
  device.

The output of Nebula goes into `~/.local/state/magrathea/nebula.log`. When Nebula does not start, `up` shows the new
lines of this file (at most 20). The file has a size limit of 5 MB: `up` examines the size each 5 seconds or later.
Above the limit, `up` keeps the newest 5 MB as the old file `nebula.log.1.gz` (gzip; `zcat` shows it), and `nebula.log`
starts again empty. There is only one old file: the next one replaces it. Some lines between the copy and the start
of the empty file are lost. When `up` can not keep the old file (for example, the disk is full), it empties
`nebula.log` without a copy and logs a warning. While the compression of the old file fails, `nebula.log` can become
10 MB before `up` empties it. All sizes can be larger by the growth between two checks. `up` never follows a link and
empties `nebula.log` only when it is a regular file of your user with one link; else it logs a warning, and the log
has no limit until Nebula starts again (then `up` makes a new file). Another kind of file with the name of the old
file (`nebula.log.1`) stops only the copy: `up` empties `nebula.log` without a copy at 10 MB. `up` replaces the names
`nebula.log.1.gz`, `nebula.log.1.tmp` and `nebula.log.1.gz.tmp`. While `up` does not run, a Nebula that continues has
no limit.

`up` also operates on a host with the systemd or NixOS installation that did not join yet (for example, to make the
first device of the owner before the host joins). The commands of the user (`status`, `login`, `admin`, the TUI, the
GUI, MCP) use the running `up` of this user first. To select it yourself, give its state directory or socket:
`magrathea status -dir ~/.local/state/magrathea`, `magrathea login -socket ~/.local/state/magrathea/run/agent.sock`.

## With the systemd installation

For a device that must always be connected (refer to [Installation](../installation.md#the-systemd-installation)):

```sh
sudo ./magrathea install
sudo usermod -a -G magrathea-users $USER      # then log out and in again
sudo magrathea-join -name laptop invite.mgjoin
```

`magrathea-join` joins the device and writes the first configuration; then the units start. When the server node
just started or does not answer, the join tries again for up to 60 seconds. The join runs as the user
`magrathea`, but `magrathea-join` opens the join file as the caller: a file in your home directory (mode 0600)
operates.

### The `MGJ1:` text without the command line

All users of the host see the arguments of a command (for example with `ps`), and the `MGJ1:` text contains the
token. Give the text on stdin:

- `magrathea join` and `magrathea-join` without the invitation read it from stdin (one line);
- `sudo magrathea up -name laptop -` does the same.

The confirmation reads the next line. On a terminal, these commands start the guided way, which also asks for the
text. A join file is not visible: the argument is its name, not its content.

`-yes` confirms each network without a check, and `magrathea join` gives a warning for it. For automation, use
`-fingerprint <hex>`: the join then confirms only the network with this fingerprint.

## With NixOS

```nix
services.magrathea.agent.enable = true;
services.magrathea.agent.users = [ "alice" ];
```

Then `sudo nixos-rebuild switch` and `sudo magrathea-join -name laptop invite.mgjoin`.

## With the account of your organization (OIDC)

Your admin can give you a join file **without a token** for the identity provider (IdP) of your organization
(`magrathea admin idp descriptor`). It is not a secret and is valid for a long time. You log in at the IdP, and the
identity rules of the network decide whether the device joins, and in which state (active, pending for an approval,
or quarantined):

```sh
sudo magrathea up -name laptop corp.mgjoin              # opens the browser; log in at the IdP
sudo magrathea up -name laptop -no-browser corp.mgjoin  # only prints the link of the IdP
sudo magrathea up -name server -device corp.mgjoin      # a code to type in a browser on another device
```

- `magrathea join` (the systemd installation) has the same flags (`-idp`, `-device`, `-web`, `-no-browser`).
- On a Mac, `magrathea join -name laptop corp.mgjoin` (without `sudo`) does the same through the agent of the Mac.
- Through the agent (a Mac, Alpine, and `magrathea-join`), the link of the IdP does not show with `-no-browser` or in a
  session without a display. The login then goes through the edge of the network (a link for a browser on any device)
  when the invitation has one, else through the device grant (`-device`). Give `-web` or `-device` to select the login.
- With an edge of your organization, the domain is enough: `sudo magrathea up -name laptop example.org` (or
  `example.org/prod` for one network). The command reads `https://example.org/.well-known/magrathea` (else
  `https://magrathea.example.org/…`). Without a fingerprint from your admin, the web PKI is the only proof: compare the
  fingerprint on the confirmation screen with your admin.
- The first login at the IdP makes your user in the network (the login comes from your account, for example
  `dave-smith`). It needs a cluster with quorum; without quorum, it ends with an error: try again later. A later
  device of the same account belongs to the same user.
- With `-device`, type the code only at the address that the command shows, and only for a join that you started.
- When your network has a confirmation limit of 24 hours or shorter, the IdP must ask for your credentials again. When
  it did not ask (for example, you logged in at the IdP some hours before), the join stops with "the IdP did not ask
  for the login again (auth_time) …", and no device is made. Start the join again with `-device` or `-web`: then the
  command asks the IdP for a new login. Or log out at the IdP first. When the message stays, tell your admin.

## With an access request (no token, no account)

When the admin turns on **access requests** (`magrathea admin access on`), a device can ask for access without a token
and without an account at an IdP. An admin decides:

```sh
sudo magrathea up -name phone -request -claim-name "Dana Smith" -claim-email dana@example.com example.org
sudo magrathea join -name phone -request -claim-name "Dana Smith" example.org/prod   # the systemd installation
```

The argument is a domain of an edge (previous section) or a join file without a token. The command shows a
**verification code** and waits. Tell the admin the code through another channel (for example, by phone): the name and
the e-mail address are not verified, and the admin compares the code before the approval.

- When the admin approves the request, the device gets its certificates and the command continues as a normal join.
- A denied request ends with an error.
- A request ends after 7 days. Ctrl-C stops the wait; then start again with a new request.

When the network has required documents (for example, the terms of use or a guest document), the command shows them
before the request and asks you to accept them (type yes; `magrathea join -accept-documents`: no question). Through
the agent (macOS, Alpine, and `magrathea-join` of the other installations), the command does not ask:

- without `-accept-documents`, it shows the titles, and you accept the documents after the join;
- with `-accept-documents`, it shows the text of each document and accepts it.

The request carries the accepted versions, signed by the key of the device. When the admin approves the request for
a new user, they become your acceptances. Else accept the documents after the join (`magrathea consent list`). The
guided join (`magrathea join` without arguments, the web GUI, the tray and the Android app) does not show the
documents: accept them after the join.

## After the join

The output and `magrathea status` show the state:

- `active`: the device has its certificate and is in the network.
- `quarantined` or `pending`: the device waits for the approval of an admin. Give the admin the **verification
  code** of the output; the admin compares it before the approval. Until then, the device can reach only the API of
  the server nodes. While the device waits, `magrathea status` (the line `Notice:`), the page "This device" of the
  web GUI, the TUI and the Android app show the code again.
- `auto-restricted`: the device has restricted access until an admin approves it. Give the admin the verification code.
- `suspended`: the device has no access to the network. Ask your admin to activate it again.
- `revoked`: [forget the network](daily-use.md#forget-network) and join again.

A device is in one network. To join another network, or to leave the network, use
[Forget network](daily-use.md#forget-network) first.

Check the device with `magrathea status` (with `up`) or `sudo magrathea status`. If the invitation is for your user
and you have no credentials yet, set them now: [Your account](account.md).
