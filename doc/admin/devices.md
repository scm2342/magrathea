# Devices

A device is a host with the agent: a laptop of a user, a server of a profile, a phone. The terms are in
[Concepts](../concepts.md#devices-and-enrollment). Two topics have their own pages:

- [The host of a device](hosts.md): who on the host can join it to a network, and how the host protects the keys.
- [Idle devices and network access](network-access.md): the idle limit and the confirmation limit.

## Profiles

Use a profile for servers and other service devices without a user. A device of a profile belongs to the profile, not
to a user. Its DNS name is `<device>.<zone>`. The profile has the settings of its devices:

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

## Join tokens

A join token lets a new device join the network: a device of a profile (a server) or a device of a user.

```sh
magrathea admin token create -profile servers -mode holding -out db.mgjoin   # a device of the profile
magrathea admin token create -user alice -out phone.mgjoin                   # a device of a user
```

- `-mode`: `auto` (`active` at once), `auto-restricted` ([Restricted devices](#restricted-devices)), `holding` (in
  quarantine until you approve it), `approval` (`pending` until you approve it).
- `-uses N` (default 1), `-valid 24h`: the number of devices, the lifetime of the token.
- `-out` writes the join file. The command also prints the `MGJ1:` text.
- `-qr` also shows a QR code in the terminal. With an edge, the QR code has the join link `https://<edge>/j#v1.…`: a
  phone camera opens it, and the token is after `#`, which the edge never sees. Else it has the `MGJ1:` text.
  **The QR code of a token is a secret: do not share your screen.**
- `magrathea admin token show -qr <ID>` shows only a token that an MCP session of this user proposed. The TUI and the
  GUI show the QR code at **add device**.
- `-ip4 <address>` (single-use tokens only): a fixed overlay address ([A fixed address](#a-fixed-address)).
- `-replace <device>` (a name or an ID): a token for a new device that replaces `<device>`, for example a host that you
  installed again. The new device gets the name, the owner (user or profile), the groups and the address of the old
  one. If the old device is not revoked, the same change set revokes it: its certificates go on the blocklist, and its
  address is free at once (not after its reuse time). The token is single-use. `-profile`, `-user`, `-ip4` and
  `-uses` are not possible with it.
- Risk class high: a token for a device of another user, a profile token with the mode `auto` and more than one use,
  and a token with `-replace`.

The new device joins with the token ([Join a device](../user/join.md)) and shows a **verification code**. In
quarantine, it can reach only the API of the server nodes.

No command revokes a token. To revoke it, roll back its change set: `magrathea change rollback <revision>` (the
revision is in `magrathea change list`; [Revisions and rollback](changes.md#revisions-and-rollback)). Use a short
`-valid` and one use.

### A fixed address

`-ip4` gives the device a fixed overlay address, for example the address of the host in a plain Nebula network. The
IPv6 address has the same host number. While the token is valid, no other device gets the address. A join with this
token needs the quorum of the cluster.

The address must be in the overlay network, not of a server node, and free: not in use, not in its reuse time, and not
reserved by another valid token.

Each server node holds some free addresses for the joins without quorum (its IP pool). `-ip4` also accepts such an
address:

- The command names the node. That node gives the address back some seconds later, when it is reachable.
- A join before that is refused ("it waits for the release by that node"): try again.
- If the node already gave the address to a join without quorum, it refuses, and the token is revoked: make a token
  for another address.

The IP pool of a node has the highest free addresses: at most 1/8 of them, and at most 64 by default
(`ip_lease_size` in `node.json`, up to 256).

## Invitations without a token

An invitation lets devices join through a login at the IdP ([Identity providers](users.md#identity-providers-oidc)) or
through an [access request](#access-requests). The identity rules or an approver decide. **An invitation without a
token is not a secret.**

```sh
magrathea admin invite -qr                 # the invitation link of the edge: https://join.example.org/n/prod/j
magrathea admin invite -qr -idp corp       # the join descriptor of the IdP corp (the link with an edge, else MGJ1)
```

- The web GUI: **People > Invitations** shows the link, the QR code and the text to copy. The TUI: the key `i`.
- The invitation of an IdP is a signed descriptor, valid for one year by default. **Make the invitation** makes it with
  the validity of the field **Valid for**, and writes an audit record.
- The page and the TUI also show the fingerprint of the network, in groups of 4. Give it with the invitation: the new
  device shows it before it joins, and its user compares it.
- The landing page of the edge (`https://<edge>/n/<network>/j`) shows the QR code of its own address. A user can open
  it on a computer and scan it with the phone.

When the network has no IdP and access requests are off, the device shows "the network offers no way to join for this
invitation (no token, no IdP, no access requests): ask your admin".

An invitation can not be revoked. To stop the joins through it, change the `enroll` rules
([Identity rules](users.md#identity-rules)) or run `magrathea admin access off`.

## Access requests

A network can accept requests of devices without a token and without an IdP account (off by default). The user sends
the request with `magrathea join -request` or `magrathea up -request` ([Join a device](../user/join.md)). It has the
keys of the device, its name, and a claimed name and e-mail address.

**The claims are not verified.** Before the approval, compare the verification code with the person through another
channel.

```sh
magrathea admin access on                      # high; `access off` deletes the open requests
magrathea admin access list
magrathea admin access approve -new-user dana -display-name "Dana Smith" phone
magrathea admin access approve -user carol -mode approval acr_01M8…
magrathea admin access approve -profile kiosk phone
magrathea admin access deny phone
```

The output of `access list` is, for example:

```text
Access requests: on
open     acr_01M8… phone                code 7KQM-M2PX  claims "Dana Smith" <dana@example.com>  android  until …
```

- The argument is the ID of the request, or the device name of one open request.
- `access approve` needs one owner: an existing user (`-user`), a new local user (`-new-user`, with `-display-name`
  and `-roles`; the user sets the credentials on the device, as after an invitation), or a profile (`-profile`).
- `-mode` is the approval mode of the device (default `auto`). The device gets the lowest free address, and its
  certificates at its next poll (each 10 seconds).
- When the network requires the attestation `device-approval` ([Documents and consent](consent.md)), the device is
  `pending` with each mode: approve it with `magrathea admin device approve -code <code> <name>`.
- The risk: `access on` and an approval are high; an approval with a new user with roles is critical; `access off`
  and a denial are low.
- At most 50 open requests in a network; a request ends after 7 days. The enrollment rate limits of the source address
  apply.
- The web GUI: page **Devices** (**Access requests**), with the same functions and fields, also the roles of a new
  user.

While access requests are on, the required documents of the network (target `network`) are public. `magrathea join
-request` shows them, and the requester can accept them in the signed request. `access list` shows them ("accepted:
Guests (version 1)"). An approval records them as the acceptances of the user:

- For a new user always (the accepter `request`; the export has the signed request as the proof).
- For an existing user when they are newer than the last record of the user.

## Approve a device

A device in quarantine (`holding`) or `pending` waits until you approve it.

1. List the waiting devices:

   ```sh
   magrathea admin device list -state waiting
   ```

2. Compare the verification code in the list with the code that the device showed. When the review warns that two
   waiting devices or access requests have the same code, also compare the name and the time of the request.
3. Approve the device:

   ```sh
   magrathea admin device approve db
   ```

The device `db` is then `active`, with its certificate and its groups. `magrathea admin device list` shows it.

- The verification code has 8 characters (`XXXX-XXXX`, 40 bits). **An attacker can search keys for a code equal to
  the code of another waiting device:** thus the review warns about equal codes.
- A pending or quarantined device that nobody approves is revoked after the pending expiry (default 30 days;
  `magrathea admin device setting -pending-expiry`).
- To refuse a waiting device, [reject it](#suspend-revoke-or-reject-a-device).

### The device list

`magrathea admin device list` shows a table with a header line: the name, the state, the overlay address, the
verification code, the owner, the groups and the notes (`-` for an empty value).

- The pending and quarantined devices come first, the server nodes last. The revoked devices are hidden; a note on
  stderr gives their number.
- The notes mark the devices with custom settings, the unmanaged devices, and the instances of a workload class (the
  class and the place of the keys: `memory`, `file` or `encrypted`).
- The notes give the causes of a restriction: `consent` (a document waits), `gatekeeper <name> (<reason>)`, `no
  current report for <name>` (the mode required), `(exempt)`, a notice with its deadline, and "the agent can not show
  the reason to its user" for an older agent ([Gatekeepers](gatekeepers.md#the-display)). The texts of the
  gatekeepers are in the details of the device (web GUI, TUI) and in MCP. `magrathea admin device exempt` holds the
  causes of the gatekeepers of a device for a time ([The exemption](gatekeepers.md#the-exemption)).
- After the devices, the list has the identities of the [services of devices](services.md): the name of the identity,
  the state of its service, its address, its host (in the column of the owner) and its groups. An identity is not a
  device: it has no actions of a device.

The filters (also together; `magrathea admin device list -h` lists all):

- `-state`: `current` (the default: all but the revoked devices), `all`, `revoked`, `waiting`, `service` (the proxies
  of [Kubernetes Services](kubernetes.md) and the instances of [workload classes](workloads.md)), `short-limit` (the
  user devices with a confirmation limit of 24 hours or shorter), or one state, for example `active`.
- `waiting`: the devices that wait for a person: pending, quarantined, an access request, auto-restricted, an OIDC
  device without a confirmation, and an idle device. A user device whose short limit ended is not in it.
- `-owner alice` (a login, or `profile:<name>`), `-group <group>` (a group of the owner or of the device), `-name
  build-` (the names that start with the text).
- The identities of services: `current`, `all` and `service` show each identity that is not removed. `waiting` and
  `pending` show the identities of a waiting service, `active` the identities in the overlay. The other `-state`
  values show none, and `-owner` hides the identities.

The web GUI (pages **Devices** and **Certificates**) has the same `-state` filter. The TUI (key `s`) has `current`,
`waiting`, `revoked`, `service` and `all`.

## Restricted devices

A token or a profile with the mode `auto-restricted` (owners and admins) makes a device that is `active` at once, but
restricted: its certificate has only the group `mg:new-device`.

- It reaches the API of the server nodes and the overlay DNS.
- **`any` in the policy does not select it**, as source or destination. A rule with `device:<name>` does not apply to
  it either, and a restricted gateway gets no networks of its routes.
- Give it more with rules for `group:mg:new-device`, for example `allow from group:mg:new-device to exit:home any`.

`device list` shows "restricted until <date>". To end the restriction, run `magrathea admin device approve <name>`
(TUI: `a`; web GUI: **Promote**). The device gets the groups of its owner or profile, and its agent renews at once.

Without a promotion, the device becomes `pending` at the end of the period (default 7 days). It then has only the
bootstrap certificate, and the approvers see it in the badge.

The settings of the network (risk high; web GUI: **Advanced**, **New devices**):

```sh
magrathea admin device setting                                  # the current values
magrathea admin device setting -restricted 3d -pending-expiry 14d
magrathea admin device setting -restricted-for-users on         # "add device" of a user without a role
```

With `-restricted-for-users on`, **add device** of a user without a role makes an `auto-restricted` device, not a
pending one. The end of the period and the pending expiry use the time that a majority of the voters signed (each
hour), not the clock of one node.

## Groups and names

```sh
magrathea admin device groups db servers postgres     # the complete list of groups of the device
magrathea admin device rename db db1
```

When you remove a group from a device, its open connections stop only at a destination with release 0.60 or later
([The open connections](gatekeepers.md#the-open-connections)).

## Suspend, revoke or reject a device

```sh
magrathea admin device suspend db1                    # the certificates go on the blocklist
magrathea admin device activate db1                   # undoes a suspension
magrathea admin device revoke db1                     # an approved device
magrathea admin device reject laptop2                 # a waiting device (pending or quarantined)
```

- `device reject` refuses a waiting device: the device is revoked and must join again. It refuses a device that is
  not waiting: use `device revoke` for an approved device.
- The TUI and the web GUI use the same words: **Reject** for a waiting device, **Revoke** for an approved device, and
  **Deny** for an access request.

The effect of a revocation:

- A revoked device loses its tunnels when each host has the new blocklist. A host gets it with its next configuration:
  in some seconds when it is online. Else it gets it when it is online again, and until then it still accepts the
  revoked device.
- **A revocation can not be rolled back:** enroll the device again with a new token.
- A revocation also ends the services of the device ([Services of a device](services.md)).
- Without quorum, refer to [Server nodes](server-nodes.md#without-quorum).

### A device that leaves

The user can remove a device from the network with `magrathea forget` or a frontend
([Daily use](../user/daily-use.md#forget-network)). The device signs a self-revocation with its key, and a server node
revokes it. The audit log has the event `device.left` with the operating-system user of the device (not verified).

When no server node answered, the user can delete the network on the device only. The device then stays in the network
until you revoke it. The user gets a text that starts with `MGL1:`. Send it from any device of the network, without a
login, or revoke the device as above:

```sh
magrathea admin device left MGL1:CgQ…        # or: magrathea admin device left - (the text on stdin)
```

The output is:

```text
Revoked: the device left the network (the audit log has "device.left").
```

The web GUI has the same function (**Devices**: **The self-revocation of a device**). The signature of the device is
the proof: a node refuses a text of another device or another network.

## A device that was offline for a long time

When it runs again, the device renews its certificates without a user action (on Android: at **Connect**). The
renewal uses the signing key of the device, not its old certificate. The device also keeps its trust in the network
after a CA rotation, new keys of the server nodes or new voters while it was offline: it checks the chain of the
manifests from the last one that it saw.

A new join is necessary when:

- an admin revoked the device, or removed it or its user;
- the device lost its signing key (a new phone, a reset of the app or its data, a new installation without
  `/var/lib/magrathea`);
- all server node endpoints that the device knows changed while it was offline (for example, all nodes moved to new
  addresses). Use DNS names in the endpoints, or keep one old endpoint until the devices know the new ones.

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
  limit of the user, when that is more). A new device above this is refused. For more, set a higher limit for the
  user, or `off`.
- `magrathea admin user list`, the page **Users** of the web GUI, the TUI and MCP show the devices and the limit of
  each user. From 80 % of the limit, the user sees a notice (`magrathea whoami`, the page **Account**, **This device**
  in the TUI).
- A server node without quorum can still enroll a device from its queue. When the quorum is back, the server nodes
  refuse this device if the user is at the limit.

## Which devices are connected

The state `active` does not say that a device is connected. Every 5 minutes, each server node reports the devices that
it sees: a tunnel to the node, or an open agent connection to its API. `magrathea admin device list` shows the result,
for example:

```text
laptop  active  10.87.0.16  …  (online via n1, n2)
phone   active  10.87.0.17  …  (seen 3h ago)
```

- "online via …": the server nodes that saw the device in the last 10 minutes. "seen … ago": the newest observation.
  Nothing: never seen. A device without a tunnel to a server node (for example, it only talks to other devices) and
  without an agent connection is not seen.
- The state keeps only the newest time of each device and node, no history.
- **The owners, admins and viewers see all devices. Each user sees the own devices** (a user without a role gets only
  the own devices in `admin device list`). The web GUI (**Devices**, the column **Seen**), the TUI (the column `SEEN`),
  MCP (`list_devices`: `last_seen`, `online_via`) and the Android app (the devices that wait) show the same.
- The view is on by default. To turn it off (risk high; the server nodes delete all observations):

  ```sh
  magrathea admin device presence off       # on: again
  ```

  In the web GUI: **Advanced**, **Cluster**.

## The kill switch of Android

The app reads the Android settings "Always-on VPN" and "Block connections without VPN" from its running VPN when the
VPN starts and when the app is open. It sends them with the posture report: soon after a change that it read, and each
hour. A change while the app is closed shows after the next start of the VPN or of the app. The device lists show a
kill switch that is not complete:

- `magrathea admin device list` and the web GUI (page **Devices**, the state column): `kill switch: off` (no
  "Always-on VPN") or `kill switch: always-on, not blocking` (no "Block connections without VPN"). The app tab
  **Admin** shows the same line for a device that waits.
- The TUI shows both switches in the details of a phone (**Kill switch**).
- Nothing shows for a Linux device, an older app, or a phone with both switches on.

**The phone reports the switches itself: this is information, not a control**, and a changed app can report other
values. Only the user can turn the switches on, in the Android settings.

## Who can join a host

Refer to [The host of a device](hosts.md#who-can-join-a-host): the host groups, polkit and the NetworkManager plugin.

## The keys of a device

Refer to [The host of a device](hosts.md#the-keys-of-a-device): the protection of the keys on each platform.

## The idle limit and the confirmation limit

Refer to [Idle devices and network access](network-access.md): the idle limit, the confirmation limit and the short
limit (a login each work day).

## Networks with older server nodes

- The verification code has 6 characters (`XXX-XXX`) until all server nodes have release 0.24 or later.
- A rule with `device:<name>` applies to a restricted device, and a restricted gateway gets the networks of its routes,
  until all server nodes have release 0.35 or later (the feature gate `check/fixes-0.35`).
- `magrathea admin device left` needs release 0.33 or later on each server node (the feature gate).
- The device limit applies when all server nodes have the feature gate `check/device-limit`. Before that, no server
  node refuses a device, and the frontends show "waits" at the limit.
- The kill switch of an Android app older than 0.35 does not show.
