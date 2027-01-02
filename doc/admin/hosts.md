# The host of a device

This page is for the admin of a host with the agent: who on the host can join it to a network and use the agent, and
how the host protects the keys of the device. The network side (tokens, approvals) is in [Devices](devices.md).

## Who can join a host

On a host with the systemd or NixOS installation, the agent runs before the join (the mode "not joined"). The members
of the host group `magrathea-users` can then join the host to a network through the agent socket, without root (the
guided onboarding in `magrathea tui`, [Join a device](../user/join.md#the-guided-way)). With `magrathea up` (no
installation), the `sudo` of the user is the right to join.

**The member selects the network, also an own network.** The policy of that network then sets the DNS, the routes and
an exit node of the host (more than the group `magrathea-settings` gives). The network decides only whether it accepts
the device: the join needs an invitation, an IdP account, or an approved access request. Give the group only to users
who may join the host to any network.

Who gets the right:

- Without polkit: only root and the groups. A removal from the group takes the right away.
- With polkit (the default): also the user of the active local session gets `use` and `join`, without the group.
  On a host of more persons, set the [polkit rule](#polkit) below, or turn polkit off (NixOS:
  `services.magrathea.agent.polkit = false`; the systemd installation: remove `-polkit` from the agent unit).

One join runs at a time. Only the user who started it can answer or cancel it. When a user starts another join, the
old join ends if no frontend watched it for 2 minutes (a closed browser tab, a stopped TUI), or if its question waited
for 15 minutes.

### Polkit

With the systemd installation and the NixOS module (`services.magrathea.agent.polkit`, default on), the agent socket
has the mode 0666. Polkit decides the calls of users that are not root and not in the groups:

| Actions `org.magrathea.agent.…` | The active local session | Another session (ssh, an inactive one) |
|---------------------------------|--------------------------|----------------------------------------|
| `use`, `join`, `switch` | yes | the password of an admin |
| `grant`, `service`, `forget`, `prove` | the password of the user | the password of an admin |
| `settings`, and each action that ends with `-other` | the password of an admin | the password of an admin |

The actions:

- `use`: the status, login, admin, change. `join`: join the host.
- `switch`: connect and disconnect. `forget`: "Forget network".
- `grant`: accept or withdraw a grant of the host: the debug grant (`magrathea debug grant`), the carrier grant and
  the locked settings (`magrathea consent accept carrier`).
- `service`: the services of the host: `magrathea services publish`, `start` and `remove` outside the pre-approval,
  `backend` and `allow`.
- `prove`: permit proofs of the device ID for another system, or withdraw the permission (`magrathea device prove`).
- `settings`: the settings, the exit node, the debug consent.
- `switch`, `grant`, `service`, `forget` and `prove` are for the user who joined the host. On a host that another user
  joined, the same function is `switch-other`, `grant-other`, `service-other`, `forget-other` or `prove-other`.
  `prove-other` is also necessary for each proof of a user who did not join, after a permission too.
- `credential-other`: the first password and TOTP of a user (`magrathea credential setup`) on a host that another user
  joined.

The members of `magrathea-users` get all actions in each session without a polkit check, except `settings` and the
`-other` actions. The members of `magrathea-settings` get `settings`. **The `-other` actions always need the password
of an admin, also for a member of `magrathea-users`.**

On a host with more than one person (a shared workstation), require the password of an admin with a polkit rule, for
example in `/etc/polkit-1/rules.d/60-magrathea.rules`:

```js
polkit.addRule(function(action, subject) {
  if (action.id.indexOf("org.magrathea.agent.") == 0 && !subject.isInGroup("magrathea-users")) {
    return polkit.Result.AUTH_ADMIN;
  }
});
```

Without polkit, or without its file of the actions (`/usr/share/polkit-1/actions/org.magrathea.agent.policy`), the
agent logs a warning that starts with "polkit does not answer". It keeps the socket at the mode 0660: only root and
the groups.

### The NetworkManager plugin

NetworkManager starts the plugin as root. Its polkit action `org.freedesktop.NetworkManager.network-control` decides
who can use the menu (default: the user of the active local session).

- The tray adds the connection only for a user who can switch without the password of an admin (the user who joined,
  root, the members of `magrathea-users`). It sets `connection.permissions` to that user: other users do not see it.
- The plugin switches only for the one user in `connection.permissions`. The agent checks that this user can switch
  without the password of an admin. Thus a connection that another user adds (with the service type of Magrathea)
  does not switch the device.
- The agent records the user of the connection as the user of the disconnect. The network setting
  `connection.user_disconnect` still applies.
- If you restrict `org.magrathea.agent.switch` with a polkit rule, also restrict `network-control`, or remove the
  plugin (NixOS: `services.magrathea.tray.networkmanager = false`).

## The keys of a device

The device has a signing key and a Nebula key. The protection is for the keys at rest. **A root process on the
running device can read the keys on each platform.**

| Platform | The keys at rest | Who can still open them |
|----------|------------------|-------------------------|
| Linux with systemd and a TPM2 | encrypted; the wrapping keys are systemd credentials, sealed with the TPM2 and the systemd host key | a root process on the running device; not a copy of the disk on other hardware |
| Linux with systemd, no TPM2 | encrypted; the wrapping keys are sealed with the systemd host key only | a root process on the running device; a copy of the whole disk |
| Linux without the protection (see below) | plain files | each process and each copy that can read the files |
| macOS | plain files in `/var/db/magrathea/keys`; only root and the user `_magrathea` can read them | a copy of the disk or of the state folder |
| Windows | encrypted; the wrapping keys are DPAPI blobs with the scope of the machine | each program of the same computer that can read a blob; an administrator of the device; a copy of the whole disk; not a copy of the state folder on another computer |

When the device must join again:

- With the TPM2: after a copy of the disk to other hardware, or after a reset of the TPM.
- On Windows: when the encrypted keys exist without the two blobs (for example after a restore of only a part of the
  folder). The agent does not make new keys. Restore the two files `agent-key.dpapi` and `nebula-key.dpapi`, or remove
  the device and let it join again.

### Linux

- The protection needs `systemd-creds` of systemd 250 or later. On an older systemd, `magrathea install` installs the
  units without it and says so; the keys stay plain files (not tested).
- The keys also stay plain files with the NixOS option `services.magrathea.agent.keyProtection = "off"`, and with
  `magrathea up` (no installation).
- The unit `magrathea-agent-key` makes the wrapping keys one time, as the credentials `agent-key`, `nebula-key` and
  `services-key`. The agent writes the encrypted keys `keys/signing.key.enc` and `keys/nebula.key.enc`. Nebula gets
  only the wrapping key of its own key, and decrypts that key in memory.
- The keys of the services of the device are in `services/`, encrypted with `services-key`. The unit
  `magrathea-services` loads only `services-key`. Each proxy process gets only the keys of its own service: the Nebula
  key, and the signing key when a port has a `signed:` backend.
- Without the credentials (no systemd-creds), the keys of the services are plain files. The Nebula key of the host is
  then a plain file that the group `magrathea` can read, so the unit `magrathea-services` can read it too. The proxy
  processes can not: Landlock closes their file access.
- `sudo magrathea-join`, the TUI, the web GUI and the tray join through the agent in the mode "not joined": the agent
  encrypts the keys at once, and no plain key file is written. The declarative join (the unit `magrathea-agent-join`)
  also writes no plain key.
- **When the agent does not run** (for example after `systemctl stop magrathea-agent`), `magrathea-join` writes plain
  key files first. The agent encrypts them at its start, but the free blocks of the disk can keep the plain files.

### macOS

The system keychain is no protection: macOS gives its items only to the program that made them, and each new version
of Magrathea is another program for macOS (the binary has no signature of Apple). FileVault protects the disk of a Mac
that is off. `magrathea install` excludes the state folder from Time Machine; exclude it from other backup programs
yourself.

### Windows

The encrypted keys are `keys\signing.key.enc` and `keys\nebula.key.enc` in `%ProgramData%\Magrathea\state`. The agent
makes the two wrapping keys at its first start. Only SYSTEM, the administrators and the service account of the agent
can read the state folder. BitLocker protects the disk of a computer that is off.

### The protection in the device list

`magrathea admin device list` shows a weaker or unknown protection. The TUI and the web GUI show it in the device
details. Nothing shows for the TPM and for a phone (the Android Keystore).

- `keys: host key`: no TPM.
- `keys: plain files`: also each Mac.
- `keys: Windows DPAPI`.
- `keys: not reported`: an older agent (see [below](#networks-with-older-server-nodes)).
- `keys: unknown`: the device reported a value that the server does not know.

**The device reports the value itself: it is information, not a control.** The server shows only the known values,
and a version of the agent only in the form of a version (else `invalid`).

## Networks with older server nodes

- A device that joined with a release older than 0.31 encrypts its plain keys at the first start of a newer agent. It
  removes the plain files after a test decryption.
- `keys: not reported`: an agent older than 0.31.
- A downgrade to a release older than 0.31 can not read the encrypted keys: the device must join again.
- A device of an older release gets the credential `services-key` at the update.
