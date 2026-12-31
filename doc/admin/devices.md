# Devices

A device is a host with the agent: a laptop of a user, a server of a profile, a phone. The terms are in
[Concepts](../concepts.md#devices-and-enrollment).

## Profiles

A profile has the settings of a group of service devices:

```sh
magrathea admin profile put -name servers -outage-budget 72h -groups servers -mode holding
```

- `-outage-budget`: how long the devices operate without a server node (default 24 h). With 72 h, the certificates
  live 4/3 × (72 h + 2 min).
- `-groups`: the groups of each device. `-mode`: the approval mode of the devices.
- `-bootstrap-lifetime`, `-key-rotation`: the lifetime of the bootstrap certificate, the interval of the key rotation.
- `-strict-outbound`: the outbound rules of the devices go only to the hosts that accept them.

`magrathea admin profile list` shows each profile with these values, its idle and confirmation limits, and the number
of its devices that are not revoked. Look at the current values before `profile put` changes an existing profile.
No command removes a profile.

A device of a profile belongs to the profile, not to a user. Its DNS name is `<device>.<zone>`.

## Join tokens

```sh
magrathea admin token create -profile servers -mode holding -out db.mgjoin   # a device of the profile
magrathea admin token create -user alice -out phone.mgjoin                   # a device of a user
```

- `-mode`: `auto` (`active` at once), `auto-restricted` ([Restricted devices](#restricted-devices)), `holding` (in
  quarantine until you approve it), `approval` (`pending` until you approve it).
- `-uses N` (default 1), `-valid 24h`: the number of devices, the lifetime of the token.
- `-out` writes the join file. The command also prints the `MGJ1:` text.
- `-qr` also shows a QR code in the terminal. `magrathea admin token show -qr <ID>` shows only a token that an MCP
  session of this user proposed. The TUI and the GUI show it at "add device". With an edge, the QR code has the join
  link `https://<edge>/j#v1.…` (a phone camera opens it; the token is after `#`, which the edge never sees), else the
  `MGJ1:` text. **The QR code of a token is a secret: do
  not share your screen.**
- Risk class high: a token for a device of another user, and a profile token with the mode `auto` and more than one
  use.
- `-ip4 <address>` (single-use tokens only): a fixed overlay address, for example the address of the host in a plain
  Nebula network. The address must be in the overlay network, not of a server node, and free: not in use, not in its
  reuse time, not reserved by another valid token. While the token is valid, no other device gets it. The IPv6
  address has the same host number. A join with this token needs the quorum of the cluster.
- Each server node leases the highest free addresses for the joins without quorum (its IP pool: at most 1/8 of the
  free addresses; at most 64 by default, `ip_lease_size` in `node.json`, up to 256). `-ip4` also accepts a leased
  address: the command names the node, and that node gives the address back some seconds later (when it is
  reachable). A join before that is refused ("it waits for the release by that node"): try again. If the node gave
  the address to a join without quorum, it refuses, and the token is revoked: make a token for another address.
- `-replace <device>` (a name or an ID; risk high): a token for a new device that replaces `<device>`, for example a
  host that you installed again. The new device gets the name, the owner (user or profile), the groups and the
  address of the old one. If the old device is not revoked, the same change set revokes it: its certificates go on
  the blocklist, and its address is free at once (not after its reuse time). The token is single-use; `-profile`,
  `-user`, `-ip4` and `-uses` are not possible with it.
- No command revokes a token. To revoke it, roll back its change set: `magrathea change rollback <revision>` (the
  revision is in `magrathea change list`; [Revisions and rollback](changes.md#revisions-and-rollback)). Use a short
  `-valid` and one use.

The new device joins with the token ([Join a device](../user/join.md)) and shows a **verification code**. In
quarantine, it can reach only the API of the server nodes.

## Invitations without a token

```sh
magrathea admin invite -qr                 # the invitation link of the edge: https://join.example.org/n/prod/j
magrathea admin invite -qr -idp corp       # the join descriptor of the IdP corp (the link with an edge, else MGJ1)
```

An invitation without a token is not a secret. The device joins through a login at the IdP
([Identity providers](users.md#identity-providers-oidc)) or through an [access request](#access-requests). The
identity rules or an approver decide. When the network has no IdP and access requests are off, the device shows "the
network offers no way to join for this invitation (no token, no IdP, no access requests): ask your admin".

An invitation can not be revoked. To stop the joins through it, change the `enroll` rules
([Identity rules](users.md#identity-rules)) or run `magrathea admin access off`.

- The landing page of the edge (`https://<edge>/n/<network>/j`) shows the QR code of its own address, so a user can
  open it on a computer and scan it with the phone.
- The web GUI (People, "Invitations") shows the link, the QR code and the text to copy. The invitation of an IdP is a
  signed descriptor, valid for one year by default: "Make the invitation" makes it with the validity of the field
  "Valid for", and writes an audit record. The TUI: the key `i`.
- The page and the TUI also show the fingerprint of the network, in groups of 4. Give it with the invitation: the new
  device shows it before it joins, and its user compares it.

## Who can join a host

On a host with the systemd or NixOS installation, the agent runs before the join (the mode "not joined"). The members
of the host group `magrathea-users` can then join the host to a network through the agent socket, without root (the
guided onboarding in `magrathea tui`, [Join a device](../user/join.md#the-guided-way)). With `magrathea up` (no
installation), the `sudo` of the user is the right to join.

The member selects the network, also an own network: its policy then sets the DNS, the routes and an exit node of the
host (more than the group `magrathea-settings` gives). The network decides only whether it accepts the device: the
join needs an invitation, an IdP account, or an approved access request. Give the group only to users who may join
the host to any network.

Without polkit, a removal from the group takes this right away. With polkit (the default), the user of the active
local session has `use` and `join` without the group. On a host of more persons, set the rule below, or turn polkit
off (NixOS: `services.magrathea.agent.polkit = false`; the systemd installation: remove `-polkit` from the agent
unit).

**Polkit.** With the systemd installation and the NixOS module (`services.magrathea.agent.polkit`, default on), the
agent socket has the mode 0666. Polkit decides the calls of users that are not root and not in the groups:

| Action `org.magrathea.agent.…` | The active local session | Another session (ssh, an inactive one) |
|--------------------------------|--------------------------|----------------------------------------|
| `use` (the status, login, admin, change) | yes | the password of an admin |
| `join` | yes | the password of an admin |
| `settings` (the settings, the exit node, the debug consent) | the password of an admin | the password of an admin |
| `grant` (accept or withdraw a grant of the host: the debug grant, `magrathea debug grant`, the carrier grant and the locked settings, `magrathea consent accept carrier`; the user who joined the host) | the password of the user | the password of an admin |
| `grant-other` (a grant of a host that another user joined; also a member of `magrathea-users`) | the password of an admin | the password of an admin |
| `service` (the services of the host: `magrathea services publish`, `start` and `remove` outside the pre-approval, `backend` and `allow`; the user who joined the host) | the password of the user | the password of an admin |
| `service-other` (the services of a host that another user joined; also a member of `magrathea-users`) | the password of an admin | the password of an admin |
| `switch` (connect, disconnect; the user who joined the host) | yes | the password of an admin |
| `switch-other` (connect, disconnect of a host that another user joined) | the password of an admin | the password of an admin |
| `forget` ("Forget network"; the user who joined the host) | the password of the user | the password of an admin |
| `forget-other` ("Forget network" of a host that another user joined) | the password of an admin | the password of an admin |
| `credential-other` (the first password and TOTP of a user, `magrathea credential setup`, on a host that another user joined) | the password of an admin | the password of an admin |

The members of `magrathea-users` (all except `settings`) and of `magrathea-settings` (`settings`) get these actions in
each session, without a polkit check. On a host with more than one person (a shared workstation), require the
password of an admin with a polkit rule, for example in `/etc/polkit-1/rules.d/60-magrathea.rules`:

```js
polkit.addRule(function(action, subject) {
  if (action.id.indexOf("org.magrathea.agent.") == 0 && !subject.isInGroup("magrathea-users")) {
    return polkit.Result.AUTH_ADMIN;
  }
});
```

Without polkit, or without its file of the actions (`/usr/share/polkit-1/actions/org.magrathea.agent.policy`), the
agent logs a warning that starts with "polkit does not answer". It keeps the socket at the mode 0660: only root and
the groups. Tested in the VM test `polkit`.

**The NetworkManager plugin.** NetworkManager starts the plugin as root. Its polkit action
`org.freedesktop.NetworkManager.network-control` decides who can use the menu (default: the user of the active local
session).

- The tray adds the connection only for a user who can switch without the password of an admin (the user who joined,
  root, the members of `magrathea-users`), with `connection.permissions` of that user: other users do not see it.
- The plugin switches only for the one user in `connection.permissions`, and the agent checks that this user can
  switch without the password of an admin. Thus a connection that another user adds (with the service type of
  Magrathea) does not switch the device.
- The agent records the user of the connection as the user of the disconnect. The network setting
  `connection.user_disconnect` still applies.
- If you restrict `org.magrathea.agent.switch` with a polkit rule, also restrict `network-control`, or remove the
  plugin (NixOS: `services.magrathea.tray.networkmanager = false`).

One join runs at a time; only the user who started it can answer or cancel it. When a user starts another join, the
old join ends if no frontend watched it for 2 minutes (a closed browser tab, a stopped TUI) or its question waited for
15 minutes.

## The keys of a device

On Linux with systemd (the systemd installation and the NixOS module), the signing key and the Nebula key of a device
are encrypted:

- The unit `magrathea-agent-key` makes the wrapping keys one time, as systemd credentials: sealed with the TPM2 and
  the systemd host key when the host has a TPM2, else with the host key only. It makes each missing credential:
  `agent-key`, `nebula-key`, and `services-key` for the keys of the services of the device (a device of an older
  release gets `services-key` at the update).
- The agent loads both and encrypts the keys (`keys/signing.key.enc`, `keys/nebula.key.enc`). Nebula loads only the
  wrapping key of its own key and decrypts that key in memory.
- The keys of the services of the device are in `services/`, encrypted with `services-key`. The agent makes them; the
  unit `magrathea-services` loads only `services-key`, and each proxy process gets only the keys of its own service (the
  Nebula key, and the signing key when a port has a `signed:` backend).
  Without the credentials (no systemd-creds), these keys are plain files, and the Nebula key of the host is a plain
  file that the group `magrathea` can read: the unit `magrathea-services` can then read it too (the proxy processes
  can not: Landlock closes their file access).
- A device that joined with a release older than 0.31 encrypts its plain keys at the first start of the new agent,
  and removes the plain files after a test decryption.
- `sudo magrathea-join`, the TUI, the web GUI and the tray join through the agent in the mode "not joined": the agent
  encrypts the keys at once, and no plain key file is written. The declarative join (the unit `magrathea-agent-join`)
  loads the credentials itself and also writes no plain key.
- Only when the agent does not run (for example after `systemctl stop magrathea-agent`), `magrathea-join` writes plain
  key files first. The agent encrypts them at its start, but the free blocks of the disk can keep the plain files.

On macOS, the device keys are plain files in `/var/db/magrathea/keys` (only root and the user `_magrathea` can read
them): a copy of the disk or of the state folder can use them. FileVault protects the disk of a Mac that is off.
`magrathea install` excludes the state folder from Time Machine; exclude it from other backup programs yourself. The
system keychain is no protection: macOS gives its items only to the program that made them, and each new version of
Magrathea is another program for macOS (the binary has no signature of Apple).

On Windows, the device keys are encrypted (`keys\signing.key.enc`, `keys\nebula.key.enc` in
`%ProgramData%\Magrathea\state`). At its first start, the agent makes two wrapping keys and keeps them as DPAPI blobs
with the scope of the machine (`agent-key.dpapi`, `nebula-key.dpapi`). Only SYSTEM, the administrators and the service
account of the agent can read the state folder. Each program of the same computer that can read a blob can open it,
and no other computer can: a copy of the state folder on another computer can not use the keys, but an administrator
of the device, or a copy of the whole disk, can. BitLocker protects the disk of a computer that is off. When the encrypted keys exist
without the two blobs (for example after a restore of only a part of the folder), the agent does not make new keys:
restore the two files, or remove the device and join again.

- `magrathea admin device list` shows a weaker or unknown protection: `keys: host key` (no TPM), `keys: plain files`
  (also a Mac), `keys: Windows DPAPI`, `keys: not reported` (an agent older than 0.31), `keys: unknown` (the device
  reported a value that the server does not know). Nothing shows for the TPM and for a phone (the Android Keystore). The
  TUI and the web GUI show it in the device details. The device reports the value itself: it is information, not a
  condition. The server shows only the known values and a version of the agent in the form of a version (else
  `invalid`).
- With the TPM, a copy of the disk to other hardware, or a reset of the TPM, can not open the keys: the device must
  join again. With the host key only, a copy of the whole disk opens them.
- A downgrade to a release older than 0.31 can not read the encrypted keys: the device must join again.
- The keys stay plain files with the NixOS option `services.magrathea.agent.keyProtection = "off"` and with
  `magrathea up` (no installation). The protection needs `systemd-creds` of systemd 250 or later. On an older systemd,
  `magrathea install` installs the units without it and says so; the keys stay plain files (not tested).
- A root process on the running device can still read the keys: the protection is for the keys at rest.

Tested in the VM test `device-keys` (a software TPM, and a device without a TPM). On Windows, the Go tests of DPAPI
and the Windows test `services` test the blobs.

## The kill switch of Android

The app reads the Android settings "Always-on VPN" and "Block connections without VPN" from its running VPN when the
VPN starts and when the app is open. It sends them with the posture report: soon after a change that it read, and each
hour. A change while the app is closed shows after the next start of the VPN or of the app. The device lists show a
kill switch that is not complete:

- `magrathea admin device list` and the web GUI (page "Devices", the state column): `kill switch: off` (no "Always-on
  VPN") or `kill switch: always-on, not blocking` (no "Block connections without VPN"). The app tab "Admin" shows the
  same line for a device that waits.
- The TUI shows both switches in the details of a phone ("Kill switch").
- Nothing shows for a Linux device, an app older than 0.35, or a phone with both switches on.

The phone reports the switches itself: this is information, not a control, and a changed app can report other values.
Only the user can turn the switches on, in the Android settings.

## Approve a device

```sh
magrathea admin device list
magrathea admin device approve db
```

- `device list`: a table with a header line: the name, the state, the overlay address, the verification code, the
  owner, the groups and the notes; `-` for an empty value. The pending and quarantined devices come first, the server
  nodes last. The notes mark the devices with custom settings, the unmanaged devices and the instances of a workload
  class (the class and the place of the keys: `memory`, `file` or `encrypted`). It hides the revoked devices (a note
  on stderr gives their number).
- After the devices, the list has the identities of the [services of devices](services.md): the name of the
  identity, the state of its service, its address, its host (in the column of the owner) and its groups. An identity
  is not a device: it has no actions of a device. The filters `current`, `all` and `service` show each identity of a
  service that is not removed; `waiting` and `pending` the identities of a waiting service; `active` the identities
  in the overlay; the other filters none.
- `-state` filters: `current` (the default: all but the revoked devices), `all`, `revoked`, `waiting` (the devices
  that wait for a person: pending, quarantined, an access request, auto-restricted, an OIDC device without a
  confirmation, an idle device; not a user device with a short limit whose network access ended), `service` (the
  proxies of [Kubernetes Services](kubernetes.md) and the instances of [workload classes](workloads.md)),
  `short-limit` (the user devices with a confirmation limit of 24 hours or shorter), or one state, for example
  `active`. The web GUI (pages Devices and Certificates) has the same filter. The TUI (key `s`) has only `current`, `waiting`, `revoked`, `service` and `all`.
- More filters, also together: `-owner alice` (a login, or `profile:<name>`), `-group <group>` (a group of the owner
  or of the device), `-name build-` (the names that start with the text). MCP `list_devices` has the same filters. An
  identity of a service has no owner: `-owner` hides the identities.
- Compare the verification code with the code that the device showed. `device approve db` then makes `db` `active`
  with its certificate and its groups.
- The verification code has 8 characters (`XXXX-XXXX`, 40 bits) when all server nodes have release 0.24 or later,
  else 6 (`XXX-XXX`). An attacker can search keys for a code equal to the code of another waiting device. The review
  of an approval warns when two waiting devices or access requests have the same code: then also compare the name and
  the time of the request.
- A pending or quarantined device that nobody approves is revoked after the pending expiry (default 30 days;
  `device setting -pending-expiry`).

## Access requests

A network can accept requests of devices without a token and without an IdP account (off by default).

```sh
magrathea admin access on                      # high; `access off` deletes the open requests
magrathea admin access list
# Access requests: on
# open     acr_01M8… phone                code 7KQM-M2PX  claims "Dana Smith" <dana@example.com>  android  until …
magrathea admin access approve -new-user dana -display-name "Dana Smith" phone
magrathea admin access approve -user carol -mode approval acr_01M8…
magrathea admin access approve -profile kiosk phone
magrathea admin access deny phone
```

- The user sends the request with `magrathea join -request` or `magrathea up -request` ([Join a
  device](../user/join.md)). It has the keys of the device, its name, and a claimed name and e-mail address. **The
  claims are not verified.** Before the approval, compare the verification code with the person through another
  channel.
- The argument is the ID of the request, or the device name of one open request.
- `access approve` needs one owner: an existing user (`-user`), a new local user (`-new-user`, with `-display-name`
  and `-roles`; the user sets the credentials on the device, as after an invitation), or a profile (`-profile`).
  `-mode` is the approval mode of the device (default `auto`). The state machine gives the device the lowest free
  address; the device gets its certificates at its next poll (each 10 seconds).
- When the network requires the attestation `device-approval` ([Documents and consent](consent.md)), the device is
  `pending` with each mode: approve it with `magrathea admin device approve -code <code> <name>`.
- While access requests are on, the required documents of the network (target `network`) are public: `magrathea join
  -request` shows them, and the requester can accept them in the signed request. `access list` shows them ("accepted:
  Guests (version 1)"). An approval records them as the acceptances of the user: for a new user always (the accepter
  `request`; the export has the signed request as the proof), for an existing user when they are newer than the last
  record of the user.
- The risk: `access on` and an approval are high; an approval with a new user with roles is critical; `access off`
  and a denial are low.
- At most 50 open requests in a network; a request ends after 7 days. The enrollment rate limits of the source address
  apply.
- The web GUI: page Devices (Access requests), with the same functions and fields, also the roles of a new user.

## Restricted devices

A token or a profile with the mode `auto-restricted` (owners and admins) makes a device that is `active` at once, but
restricted: its certificate has only the group `mg:new-device`. It reaches the API of the server nodes and the overlay
DNS, but `any` in the policy does not select it, as source or destination. Give it more with rules for
`group:mg:new-device`, for example `allow from group:mg:new-device to exit:home any`. When all server nodes have
release 0.35 or later (the gate `check/fixes-0.35`), a rule with `device:<name>` does not apply to a restricted device
either, and a restricted gateway gets no networks of its routes.

- `device list` shows "restricted until <date>". `device approve <name>` (TUI: `a`; GUI: "Promote") ends the
  restriction: the device gets the groups of its owner or profile, and its agent renews at once.
- Without a promotion, the device becomes `pending` at the end of the period (default 7 days): only the bootstrap
  certificate, and the approvers see it in the badge.
- The settings of the network (risk high; GUI: Advanced, "New devices"):

```sh
magrathea admin device setting                                  # the current values
magrathea admin device setting -restricted 3d -pending-expiry 14d
magrathea admin device setting -restricted-for-users on         # "add device" of a user without a role
```

With `-restricted-for-users on`, "add device" of a user without a role makes an `auto-restricted` device, not a
pending one. The end of the period and the pending expiry use the time that a majority of the voters signed (each
hour), not the clock of one node.

## Groups, names, states

```sh
magrathea admin device groups db servers postgres     # the complete list of groups of the device
magrathea admin device rename db db1
magrathea admin device suspend db1                    # the certificates go on the blocklist; activate undoes it
magrathea admin device activate db1
magrathea admin device revoke db1
magrathea admin device reject laptop2                 # a waiting device (pending or quarantined)
```

`device reject` refuses a waiting device: the device is revoked and must join again. It refuses a device that is
not waiting; use `device revoke` for an approved device. The TUI and the web GUI use the same words: "Reject" for a
waiting device, "Revoke" for an approved device, and "Deny" for an access request.

**A device that leaves.** The user can remove a device from the network with `magrathea forget` or a frontend
([Daily use](../user/daily-use.md#forget-network)). The device signs a self-revocation with its key, and a server node
revokes it. The audit log has the event `device.left` with the operating-system user of the device (not verified).
When no server node answered, the user can delete the network on the device only; the device then stays in the
network until you revoke it. The user gets a text that starts with `MGL1:`. Send it from any device of the network,
without a login, or revoke the device as above:

```sh
magrathea admin device left MGL1:CgQ…        # or: magrathea admin device left - (the text on stdin)
# Revoked: the device left the network (the audit log has "device.left").
```

The web GUI has the same function (Devices: "The self-revocation of a device"). The signature of the device is the
proof: a node refuses a text of another device or another network. The function needs release 0.33 or later on each
server node (the feature gate). Tested in the VM test `forget`.

A revoked device loses its tunnels when each host has the new blocklist. A host gets it with its next configuration:
in some seconds when it is online; else when it is online again, and until then it still accepts the revoked device.
A revocation can not be rolled back: enroll the device again with a new token. A revocation also ends the services of
the device ([Services of a device](services.md)). Without quorum, refer to
[Server nodes](server-nodes.md#without-quorum).

## A device that was offline for a long time

When it runs again, the device renews its certificates without a user action (on Android: at "Connect"). The renewal
uses the signing key of the device, not its old certificate. The device also keeps its trust in the network after a
CA rotation, new keys of the server nodes or new voters while it was offline: it checks the chain of the manifests
from the last one that it saw.

A new join is necessary when:

- an admin revoked the device, or removed it or its user;
- the device lost its signing key (a new phone, a reset of the app or its data, a new installation without
  `/var/lib/magrathea`);
- all server node endpoints that the device knows changed while it was offline (for example, all nodes moved to new
  addresses). Use DNS names in the endpoints, or keep one old endpoint until the devices know the new ones.

## The idle limit and the confirmation limit

A lost or stolen device that nobody revoked keeps its access while it renews its certificates. Two limits ask a person
again:

- **The idle limit:** the device did not renew for longer than this time.
- **The confirmation limit:** the device had no confirmation for longer than this time, also when it renews all the
  time (a device that stays on). For a user device, a confirmation is a login of its owner on the device; the users
  see the time until the confirmation is due as their **network access** ("Network access until 17:30").

The diagram shows the states of the certificates of an active device and who changes them:

```mermaid
stateDiagram-v2
    Renews: The device renews its certificates
    Refused: Limit reached<br/>the server nodes refuse new certificates
    Bootstrap: Only the bootstrap certificate<br/>it reaches the server nodes and the login
    [*] --> Renews
    Renews --> Refused: idle limit or confirmation limit
    Refused --> Bootstrap: the operational certificate ends<br/>(confirmation limit: at the due time)
    Refused --> Renews: confirmed
    Bootstrap --> Renews: confirmed: a login of the owner on the device,<br/>or an admin or an approver (a service device)
```

At a limit, the server nodes refuse new certificates for the device. Its state stays `active`. At the idle limit, its
tunnels end when its operational certificate expires (at most about 1.4 days with the default outage budget). At the
confirmation limit, its tunnels end at the due time: no certificate of the device (also of its bridges and services)
is valid after the due time, and the server nodes refuse a new operational certificate in the last 10 minutes before
it. This needs the feature gate `check/session-limit` (all server nodes have the release); before it, the tunnels end
up to one operational lifetime after the due time. Until then, the agent still applies a new configuration, the
manifests and the blocklist. The device keeps its bootstrap certificate: it reaches the server nodes and the login.
To continue without a new join:

- **A user device** (with an owner user): the owner logs in on the device (`magrathea login`, "Log in" in the TUI,
  the web GUI, the tray or the Android app). The login confirms the device, and the agent renews at once.
- **A service device** (of a profile, without a user): an admin or an approver confirms it.

```sh
magrathea admin device idle-defaults                             # show the network defaults
magrathea admin device idle-defaults -user-devices 30d -confirm-user-devices 180d
magrathea admin user idle bob -idle 60d                          # longer than the layer above: high
magrathea admin group idle contractors -confirm 8h               # the users of the group log in each 8 hours
magrathea admin profile idle servers -idle 14d -confirm 90d      # a limit for the servers of a profile
magrathea admin device idle laptop -confirm inherit              # without flags: the values and the effective ones
magrathea admin device confirm-idle web1                         # an idle service device (medium)
```

- The defaults: user devices idle 30 days, confirmation 180 days; service devices off (a server must not stop without
  a person; set a value for a profile only when a person can confirm its devices).
- The layers of a service device: the network default, then the profile, then the device. The layers of a user
  device: the network default, then the groups of its owner, then the user, then the device. The most specific value
  applies; `inherit` takes the value of the next layer. A device with an owner user and a profile is a user device.
- **The group layer** (only for user devices): the active groups of the owner count (the local groups, the groups
  of the identity rules and of SCIM). A membership that waits for an approver gives no value, and a device as a member
  of a group gets no value from it. When the user is in more groups with a value, the shortest duration applies;
  `off` on a group applies only when no other group of the user has a duration. A value of the user or of the device
  applies before the groups. The idle limit and the confirmation limit are separate. The client settings have a
  group layer too, but there the group with the highest priority applies ([Client settings](client-settings.md)).
- A value is at most 10 years (`off`: no limit). The confirmation limit of a user device (on the network, a group, a
  user or a device) is at least 1 hour, and it can be shorter than the idle limit; then the idle limit has no effect.
  Each other value is at least 7 days and two operational lifetimes of the device, and the confirmation limit of a
  profile or a service device is not shorter than its idle limit. The values in hours, the group layer and a
  confirmation limit shorter than the idle limit need the feature gate `check/session-limit`.
- **The risk classes:** a value of a user, a group, a profile or a device that is longer than the layer above, or
  `off` under a duration, is high, with a warning in the review; a shorter value is low. The network default: longer
  is critical, shorter is medium. A change that makes the effective limit of a user device longer is high too, on
  each layer: through the groups (a user comes into a group with a longer value, leaves a group with a shorter value,
  or a group is removed), and through a value of the user or of the device (`inherit` under a longer layer, or a
  longer value that is still shorter than the layer above). These rules need the feature gate `check/session-limit`.
  The review of a group value names its users and the users and devices that keep their own values.
- The limits start when all server nodes have release 0.28 or later (the gate): no device is idle at the update.
- The approval of a device counts as a confirmation; the end of a lapse or of a suspension of its owner does not.
  These two rules need release 0.30 or later on all server nodes. With older nodes, a login on another device
  restarts the limits of a lost device. A step-up and a login of another user on the device do not confirm it.
- `device list` marks `idle: …`, `confirmation due: …` and a confirmation that is due soon; `-state waiting` includes
  the idle devices, but not a user device with a short limit whose network access ended (`-state short-limit` lists
  the devices with a short limit). The device itself warns in the last quarter of the limit, at most 14 days before
  its confirmation is due (`magrathea status`, the TUI, the web GUI, the tray, the Android app). For example, a limit
  of 7 days warns 42 hours before. `device list` marks a confirmation that is due soon at the same time.
- `magrathea admin user list` shows the effective confirmation limit of the devices of each user and its layer (for
  example `8 h (group:contractors)`); `admin user idle <login>` shows both effective limits, and `admin group list`
  the values of each group.
- The web GUI: the defaults on the page "Advanced" ("Idle devices and network access"); the forms "Set the limits"
  (of a device, a user, a group, a profile) and "Confirm the idle device" in the actions. The TUI: the key `c` (on a
  device, and on a group for its limits). MCP: `propose_device_confirm`, `propose_group_idle`. The metric
  `magrathea_device_idle{kind}` counts the refused devices: `user`, `service`, and `access-ended` (the end of the
  network access of a user device with a short limit; [Monitoring](monitoring.md)).
- Not included: the server nodes and the devices that are not active. The unmanaged devices have no limits, also
  when they have an owner user.
- The server node that renews makes the check (as the state of the device). A compromised server node can renew an
  idle device; that helps only an attacker who also has the signing key of the device. A confirmation is the
  statement of one credential node.
- Tested: the unit tests (the state machine, the node, the agent) and the VM test `auto-restricted` (the start, the
  confirmation by a login, a profile limit, `confirm-idle`, a group with a confirmation limit of 1 hour, the end of
  the certificate at the due time, `connection.end_session`). Only the unit tests test the refusal after the idle
  time and after the end of a network access (a VM test can not wait 7 days or 1 hour). Not tested with a short limit:
  the texts and the login in the TUI, the web GUI and the tray (only unit tests), the Android app (only the unit tests
  of its Go core), and the devices on macOS, Windows, OpenBSD and FreeBSD.

### A short limit: a login each work day

A **short limit** is a confirmation limit of a user device of 24 hours or shorter. With it, the users log in on each
device again at the end of each network access. A stolen or lost device that nobody revoked loses its network access
at the end of the limit, not after months. A revocation stops a device at once.

```sh
magrathea admin group idle contractors -confirm 8h                    # the contractors log in each 8 hours
magrathea admin device idle-defaults -confirm-user-devices 12h        # all users: one login each work day
magrathea admin group idle trusted -confirm 180d                      # a longer value for some users (high)
```

- For one login each work day, use 10 to 12 hours: the network access then ends in the night, not during the work.
  A value of more than 24 hours is not a short limit: the texts of the network access, the fresh login at the IdP and
  `connection.end_session` do not apply to it (the review tells it for a value of at most 48 hours).
- **The fail-closed pattern:** put the short limit on the network default and a longer value on a group of trusted
  users. A user who leaves the group (also through the IdP or SCIM) then gets the short limit. With the other order
  (a short limit on a group), a user who leaves the group gets the longer value. The IdP is trusted for the group
  memberships: a membership change of the identity rules or of SCIM is not a change set. When it makes the limit of a
  device longer, the node writes the audit event `device.limit_longer` and counts it in
  `magrathea_device_limit_longer_total` ([Monitoring](monitoring.md)).
- **The users see** the end of their network access in `magrathea status` ("Access:"), the TUI, the web GUI, the tray
  and the Android app: "Network access until 17:30" from the start; "Network access until 17:30. Log in to continue."
  from 1/4 of the limit before the end (2 hours for 8 hours); "Network access ended. Log in to connect again." after
  the end. The login on the device tells the result ("Network access until …"). A login in the first 1/8 of the
  limit (at most 1 hour) does not start a new network access. An agent before release 0.55 shows "The
  confirmation of this device is due on …" for the whole network access.
- **IdP users:** with a short limit, a login through an IdP starts the network access at the `auth_time` of the IdP,
  not at the time of the login. With a limit of more than 24 hours, the network access starts at the time of the
  login. With a short limit, Magrathea asks the IdP for a fresh authentication: `max_age` = 1/2 of the limit for
  the login in the browser on the device, and `prompt=login` with `max_age` for the device grant (`-device`) and the
  login through the edge (`-web`). An IdP that does not send a fresh `auth_time` can not start a network access: the
  login works, but the device stays as it was ("Your identity provider did not ask for your login again"). The node
  then writes the audit event `idp.auth_time` (one for each IdP and day), and `magrathea admin idp list` counts the
  users whose last login had no `auth_time`. An enrollment through an IdP needs the same fresh authentication, but
  the result is different: without it, the server nodes refuse the join ("the IdP did not ask for the login again
  (auth_time) …"), and no device is made. `magrathea join` and `magrathea up` do not try again with a new login at
  the IdP; with `-device` or `-web`, they ask the IdP for `prompt=login`. Refer to
  [Users and authentication](users.md#the-confirmation-limit-and-the-liveness-of-an-idp) for the differences to the
  liveness settings of an IdP.
- **The transition:** a change that makes a limit shorter does not end a network access at once. Each affected device
  keeps its network access for at least the warning time (1/4 of the new limit, at most 14 days) after the change, but
  not longer than before. The review tells it: "42 devices of 30 users are over this limit: their network access
  ends at … unless the users log in." The same applies when a user comes into a group with a shorter value.
- **The review of a short limit** also lists the decisions that you must make first:
  - the users without credentials (no password, no passkey, no IdP account): the server nodes refuse the change until
    each of them has credentials, or until the user or the device has its own value;
  - the user devices that never had a login of the owner on the device (for example a home server of a user): give
    such a device its own value (`magrathea admin device idle <device> -confirm 180d`, high), or move it to a profile
    (then it is a service device);
  - the IdPs that did not send `auth_time` in the last login of the affected users;
  - the WireGuard peers that end with the network access of their owners ([WireGuard bridges](wireguard.md));
  - the WireGuard bridges, the exit nodes and the subnet gateways on the affected user devices: they stop for all their
    users at the end of the network access of the owner of the host; give the host its own value or move it to a
    profile;
  - the devices of IdP users with `exit.mode required` or the kill switch: after the end of the network access, the
    kill switch blocks all traffic outside the tunnel, so the browser on the device can not reach the IdP. These users
    must log in before the end, or with `magrathea login -idp <name> -device` (or `-web`) and a browser on another
    device, or with a password where the network permits it;
  - the unmanaged devices of the affected users: they have no limit;
  - the effect: the limit applies to all certificates after at most one operational lifetime (about 32 hours with the
    default outage budget). A server node without contact to the cluster issues with the old limit for up to the
    outage budget.
- **A join token** for a user with a short limit needs a step-up (medium), also for an own device: a new device gets a
  new network access without a login on it.
- **The disconnect:** the client setting `connection.end_session` ends the network access at an explicit disconnect
  of the user ([Client settings](client-settings.md)). It is not a control.
- **Security and resilience:** a short limit needs the server nodes. A new network access needs the Raft quorum, a
  credential node, and for IdP users the IdP (and the edge for `-web`). There is no queue for a confirmation: without
  quorum, the login tells the user "The server nodes can not start your network access now (no quorum). Try again
  later.", and the devices stop at the end of their network access. An admin with credentials is not locked out while
  the server nodes have a quorum. Tell the users through another channel (for example a status page) when the server
  nodes have no quorum ([Runbooks](runbooks.md#the-loss-of-the-quorum)). The devices of the admins stop too: keep a
  path to the server nodes outside the overlay, or give the devices that you use for a repair a long value of their
  own. The default (180 days) is the resilient choice.
- **The bound:** a stolen user device keeps its access for at most the rest of its network access. On an unlocked
  device with a valid session at the IdP (younger than 1/2 of the limit), the thief can log in through the IdP; the
  network access then ends at the `auth_time` of that session plus the limit. That login gives no step-up, so a join
  token for a new device and each other change need the credentials at the IdP. With `-device` and `-web`, the thief
  needs the owner to type the credentials at the IdP (a phishing link). A modified client keeps its certificate until
  the end of its network access, also with `connection.end_session`.
- **The load:** each user logs in once for each network access, mostly at the start of the work day. Each network
  access of 8 hours gives about 13 to 14 renewals of each device (the agent renews after 1/4 of the remaining
  lifetime), with an entry in the issue log for each.

## The number of devices of a user

A user can have at most 20 devices (the setting `devices.max_per_user`). The server nodes check the limit at each new
device of a user: with a join token, a login with an IdP, an access request, and an unmanaged device.

```sh
magrathea admin device limit                      # show the network default
magrathea admin device limit 10                   # fewer devices: low; more devices or off (no limit): high
magrathea admin user device-limit bob             # the own value of the user and the number of the devices
magrathea admin user device-limit bob 40          # more than the network default: high
magrathea admin user device-limit bob inherit     # the network default again
```

- The limit counts all devices of the user that are not revoked, also the pending, the suspended and the unmanaged
  ones. WireGuard peers do not count: their offer has its own limit ([WireGuard](wireguard.md)).
- The devices of a profile without an owner user (servers) have no limit here: the uses of the join token limit them.
- The devices that are there stay, also when a new limit is lower. The review of the change names the users above it.
- A refused device does not use the join token. A revoked device frees a place at once.
- The address of a revoked device stays held until its last certificate ends (at most 90 days: the bootstrap
  certificate). Thus a user can have at most 40 revoked devices with a certificate that did not end (two times the
  limit of the user, when that is more); a new device above this is refused. For more, set a higher limit for the user,
  or `off`.
- `magrathea admin user list`, the page Users of the web GUI, the TUI and MCP show the devices and the limit of each
  user. From 80 % of the limit, the user sees a notice (`magrathea whoami`, the page Account, This device in the TUI).
- A server node without quorum can still enroll a device from its queue. When the quorum is back, the server nodes
  refuse this device if the user is at the limit.
- The limit applies when all server nodes have the feature gate `check/device-limit`. Before that, no server node
  refuses a device, and the frontends show "waits" at the limit.

## Which devices are connected

The state `active` does not say that a device is connected. Every 5 minutes, each server node reports the devices that
it sees: a tunnel to the node, or an open agent connection to its API. The device list shows the result:

```sh
magrathea admin device list
# laptop  active  10.87.0.16  …  (online via n1, n2)
# phone   active  10.87.0.17  …  (seen 3h ago)
```

- "online via …": the server nodes that saw the device in the last 10 minutes. "seen … ago": the newest observation.
  Nothing: never seen. A device without a tunnel to a server node (for example, it only talks to other devices) and
  without an agent connection is not seen.
- The state keeps only the newest time of each device and node, no history.
- The owners, admins and viewers see all devices; each user sees the own devices (a user without a role gets only the
  own devices in `admin device list`). The web GUI (Devices, the column Seen), the TUI (the column SEEN), MCP
  (`list_devices`: `last_seen`, `online_via`) and the Android app (the devices that wait) show the same.
- The view is on by default. To turn it off (risk high; the server nodes delete all observations):

  ```sh
  magrathea admin device presence off       # on: again
  ```

  In the web GUI: Advanced, Cluster.
