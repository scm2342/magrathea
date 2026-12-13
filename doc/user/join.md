# Join a device

You need an invitation from your admin: a join file (`.mgjoin`), `MGJ1:` text, or a QR code (for the Android app,
refer to [Android](android.md)). An invitation is valid for a limited time (default 24 hours) and for a number of
devices (default one). You also need the **network fingerprint** from your admin (or from
`magrathea admin node list` on another device of the network).

When you join, the device makes its keys; they never leave the device. Each way below shows the network name and
the fingerprint first: compare the fingerprint, then type `y`.

## The guided way

Start the join without an argument in a terminal, and answer the questions:

```sh
sudo magrathea up                  # no installation (refer to the next section)
sudo magrathea-join                # the systemd or NixOS installation
```

The command asks for what you got: the `MGJ1:` text, the join link, the name of the join file, or the domain of your
organization (`example.org`, or `example.org/prod` for one network). It finds the way to join:

- an invitation with a token: the join with the token;
- an invitation without a token or a domain: the login at the identity provider (IdP) of your organization, or an
  access request; when the network offers both, it asks which one (the login first);
- a domain with more than one network: it asks for the network.

Then it asks for the name of the device (default: the host name) and, for an access request, your name and your
e-mail address for the admin (not verified; both can be empty). The confirmation shows the network, the domain, the
**fingerprint**, and whether the fingerprint is verified: from your invitation when the invitation has a secret of
the network (a token), or **not verified** when it came from the web site of a domain or is an invitation without a
token (anybody can make a public QR code or link; compare the fingerprint with your admin then). Without an offline
root, the line "Offline root: none" says to compare the fingerprint too. Type `y` to join. With
`magrathea-join -fingerprint <hex>` (or `magrathea join -fingerprint <hex>`), the confirmation compares the fingerprint
for you; `magrathea up` without an argument has no such flag (its `-fingerprint` is for a join file without a
question).

For the login at the IdP, the command opens the browser of this computer when it has a graphical session; without
one, it shows a link for a browser on any device (with an edge of your organization) or a code for another device.
For an access request, it shows the verification code: tell it to your admin through another channel.
When a join stops while the request waits, the next join without an input shows the network and asks: "Continue the
request" (the code again, then the decision) or "Start again" (the request ends on this device; the network ends it at
its time). With the agent socket, only the user who made the request sees it.

With the systemd or NixOS installation and a member of `magrathea-users`, `magrathea tui` on a host that
did not join asks the same questions, without `sudo`: the agent runs before the join (the mode "not joined") and makes
the keys; the TUI sends your answers and reads a join file of your user. Only the user who started a join can answer or
cancel it, and one join runs at a time. The user of the active desktop session can do it without the group
(polkit); in another session (ssh), a user outside the group needs the password of an admin. `magrathea gui` and the
tray ("Join a network…") ask the same questions in the browser.

With `sudo magrathea-join`, the join runs as the user `magrathea`: it can not read a join file in your home
directory. Give the file as the argument (`sudo magrathea-join invite.mgjoin`, the next sections), or its `MGJ1:`
text. Scripts use the flags of the next sections; the guided way starts only on a terminal, without an argument and
without `-yes`, `-idp`, `-device`, `-web` or `-request`.

## With `magrathea up` (no installation)

For one user on a laptop, or a test. It needs no systemd units:

```sh
sudo install -m 0755 magrathea /usr/local/bin/    # optional: put the binary into the PATH
sudo magrathea up -name laptop invite.mgjoin
```

`up` enrolls the device and then runs Nebula and the agent until Ctrl-C. Keep this terminal open and use another
one. The state is in `~/.local/state/magrathea`. Later, `sudo magrathea up` starts it again without the
invitation; `magrathea down` stops it. `magrathea down -purge` stops it and deletes the state of the device (after a
question); then an admin revokes the device.

On a host with the systemd or NixOS installation that has not joined yet (for example to make the first device of
the owner before the host itself joins), `up` also operates. The commands of the user (`status`, `login`, `admin`,
the TUI, the GUI, MCP) use the running `up` of this user first. To select it yourself, give its state directory or
socket: `magrathea status -dir ~/.local/state/magrathea`, `magrathea login -socket
~/.local/state/magrathea/run/agent.sock`.

## With the systemd installation

For a device that must always be connected (refer to [Installation](../installation.md#the-systemd-installation)):

```sh
sudo ./magrathea install
sudo usermod -a -G magrathea-users $USER      # then log out and in again
sudo magrathea-join -name laptop invite.mgjoin
```

`magrathea-join` enrolls the device and writes the first configuration; the units then start. When the server
node just started or does not answer, the enrollment tries again for up to 60 seconds.
The join runs as the user `magrathea`. `magrathea-join` opens the join file itself, as the caller, so a file in
your home directory (mode 0600) operates.

### The `MGJ1:` text without the command line

An argument of a command is visible to all users of the host (for example with `ps`), and the `MGJ1:` text has the
token. Give it on stdin: `magrathea join` and `magrathea-join` without the invitation read it from stdin (one
line), and `sudo magrathea up -name laptop -` does the same. The confirmation reads the next line. On a terminal,
they start the guided way (refer to above), which also asks for the text. A join file
is not visible: its name is the argument, not its content.

`-yes` confirms each network without a check, and `magrathea join` gives a warning for it. For automation, use
`-fingerprint <hex>`: the join then confirms only the network with this fingerprint.

## With NixOS

```nix
services.magrathea.agent.enable = true;
services.magrathea.agent.users = [ "alice" ];
```

Then `sudo nixos-rebuild switch` and `sudo magrathea-join -name laptop invite.mgjoin`.

## With the account of your organization (OIDC)

Your admin can give you a join file **without a token** for the identity provider (IdP) of your
organization (`magrathea admin idp descriptor`). It is not a secret, and it is valid for a long time. You log in at
the IdP, and the identity rules of the network decide whether the device can join, and in which state (active,
pending for an approval, or quarantined):

```sh
sudo magrathea up -name laptop corp.mgjoin              # opens the browser; log in at the IdP
sudo magrathea up -name laptop -no-browser corp.mgjoin  # only prints the link of the IdP
sudo magrathea up -name server -device corp.mgjoin      # a code to type in a browser on another device
```

`magrathea join` (the systemd installation) has the same flags (`-idp`, `-device`, `-web`, `-no-browser`). On a Mac,
`magrathea join -name laptop corp.mgjoin` (without `sudo`) does the same through the agent of the Mac. Through the
agent (a Mac, Alpine, and `magrathea-join`), `-no-browser`, or a session without a display, does not print the link of
the IdP: the login goes through the edge of the network (a link for a browser on any device) when the invitation has
one, else it is the device grant (`-device`). Give `-web` or `-device` to select the login.
With an edge of your organization, the domain is enough: `sudo magrathea up -name laptop
example.org` (or `example.org/prod` for one network). The command reads `https://example.org/.well-known/magrathea`
(else `https://magrathea.example.org/…`). Without a fingerprint from your admin, the web PKI is the only proof:
compare the fingerprint on the confirmation screen with your admin. The first login
at the IdP makes your user in the network (the login comes from your account, for example `dave-smith`); a later
device of the same account belongs to the same user. With `-device`, type the code only at the address that the
command shows, and only for a join that you started yourself. The first join of your account needs a cluster with
quorum (it makes your user); without quorum it ends with an error: try again later.

## With an access request (no token, no account)

A network can accept **access requests** (the admin turns them on: `magrathea admin access on`).
Then a device can ask for access without a token and without an account at an IdP. An admin decides:

```sh
sudo magrathea up -name phone -request -claim-name "Dana Smith" -claim-email dana@example.com example.org
sudo magrathea join -name phone -request -claim-name "Dana Smith" example.org/prod   # the systemd installation
```

The argument is a domain of an edge (see above) or a join file without a token. The command shows a **verification
code** and waits. Tell the admin the code through another channel (for example, by phone): the name and the e-mail
address that you give are not verified, and the admin compares the code before the approval. When the admin approves
the request, the device gets its certificates and the command continues as a normal join. A denied request ends with
an error. A request ends after 7 days; Ctrl-C stops the wait, and then you start again with a new request.

When the network has required documents (for example the terms of use or a guest document), the command shows them
before the request and asks you to accept them (type yes; `-accept-documents` accepts them without the question).
Through the agent (macOS, Alpine, and `magrathea-join` of the other installations), the command does not ask: without
`-accept-documents` it shows the titles, and you accept the documents after the join; with `-accept-documents` it
shows the text of each document and accepts it. The request carries the versions that you accepted, signed by the key of the device; when the admin approves the request
for a new user, they are your acceptances. Without them, you accept the documents after the join (`magrathea consent
list`). The guided join (`magrathea join` without arguments, the web GUI, the tray and the Android app) does not show
the documents: accept them after the join.

## After the join

The output shows the state:

- `active`: the device has its certificate and is in the network.
- `quarantined` or `pending`: the device waits for the approval of an admin. Give the admin the **verification
  code** of the output; the admin compares it before the approval. Until then, the device can reach only the API of
  the server nodes.

Check the device with `magrathea status` (with `up`) or `sudo magrathea status`. If the invitation is for your
user and you have no credentials yet, set them now: [Your account](account.md).
