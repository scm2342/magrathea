# Join a device

You need an invitation from your admin: a join file (`.mgjoin`), `MGJ1:` text, or a QR code (for the Android app,
refer to [Android](android.md)). An invitation is valid for a limited time (default 24 hours) and for a number of
devices (default one). You also need the **network fingerprint** from your admin (or from
`magrathea admin node list` on another device of the network).

When you join, the device makes its keys; they never leave the device. Each way below shows the network name and
the fingerprint first: compare the fingerprint, then type `y`.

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
the owner before the host itself joins), `up` also operates. From release 0.16.1, the commands of the user (`status`,
`login`, `admin`, the TUI, the GUI, MCP) use the running `up` of this user first; with release 0.16.0 give its state
directory or socket: `magrathea status -dir ~/.local/state/magrathea`, `magrathea login -socket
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
The join runs as the user `magrathea`. From release 0.16.1, `magrathea-join` opens the join file itself, as the
caller, so a file in your home directory (mode 0600) operates; with release 0.16.0, put it into `/run` (owner
`magrathea`, mode 0600) or give the `MGJ1:` text.

### The `MGJ1:` text without the command line

An argument of a command is visible to all users of the host (for example with `ps`), and the `MGJ1:` text has the
token. From release 0.25.2, give it on stdin: `magrathea join` and `magrathea-join` without the invitation read it
from stdin (one line; on a terminal they ask for it), and `sudo magrathea up -name laptop -` does the same. The
confirmation reads the next line. A join file is not visible: its name is the argument, not its content.

`-yes` confirms each network without a check, and `magrathea join` gives a warning for it. For automation, use
`-fingerprint <hex>`: the join then confirms only the network with this fingerprint.

## With NixOS

```nix
services.magrathea.agent.enable = true;
services.magrathea.agent.users = [ "alice" ];
```

Then `sudo nixos-rebuild switch` and `sudo magrathea-join -name laptop invite.mgjoin`.

## With the account of your organization (OIDC)

From release 0.21, your admin can give you a join file **without a token** for the identity provider (IdP) of your
organization (`magrathea admin idp descriptor`). It is not a secret, and it is valid for a long time. You log in at
the IdP, and the identity rules of the network decide whether the device can join, and in which state (active,
pending for an approval, or quarantined):

```sh
sudo magrathea up -name laptop corp.mgjoin              # opens the browser; log in at the IdP
sudo magrathea up -name laptop -no-browser corp.mgjoin  # only prints the link of the IdP
sudo magrathea up -name server -device corp.mgjoin      # a code to type in a browser on another device
```

`magrathea join` (the systemd installation) has the same flags (`-idp`, `-device`, `-web`, `-no-browser`).
From release 0.22, with an edge of your organization, the domain is enough: `sudo magrathea up -name laptop
acme.org` (or `acme.org/prod` for one network). The command reads `https://acme.org/.well-known/magrathea` (else
`https://magrathea.acme.org/…`). Without a fingerprint from your admin, the web PKI is the only proof: compare the
fingerprint on the confirmation screen with your admin. The first login
at the IdP makes your user in the network (the login comes from your account, for example `dave-smith`); a later
device of the same account belongs to the same user. With `-device`, type the code only at the address that the
command shows, and only for a join that you started yourself. The first join of your account needs a cluster with
quorum (it makes your user); without quorum it ends with an error: try again later.

## With an access request (no token, no account)

From release 0.22, a network can accept **access requests** (the admin turns them on: `magrathea admin access on`).
Then a device can ask for access without a token and without an account at an IdP. An admin decides:

```sh
sudo magrathea up -name phone -request -claim-name "Dana Smith" -claim-email dana@example.com acme.org
sudo magrathea join -name phone -request -claim-name "Dana Smith" acme.org/prod   # the systemd installation
```

The argument is a domain of an edge (see above) or a join file without a token. The command shows a **verification
code** and waits. Tell the admin the code through another channel (for example, by phone): the name and the e-mail
address that you give are not verified, and the admin compares the code before the approval. When the admin approves
the request, the device gets its certificates and the command continues as a normal join. A denied request ends with
an error. A request ends after 7 days; Ctrl-C stops the wait, and then you start again with a new request.

## After the join

The output shows the state:

- `active`: the device has its certificate and is in the network.
- `quarantined` or `pending`: the device waits for the approval of an admin. Give the admin the **verification
  code** of the output; the admin compares it before the approval. Until then, the device can reach only the API of
  the server nodes.

Check the device with `magrathea status` (with `up`) or `sudo magrathea status`. If the invitation is for your
user and you have no credentials yet, set them now: [Your account](account.md).
