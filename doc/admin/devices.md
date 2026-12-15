# Devices

A device is a host with the agent: a laptop of a user, a server of a profile, a phone. Refer to
[Concepts](../concepts.md#devices-and-enrollment) for the terms.

## Profiles

A profile has the settings of a group of service devices:

```sh
magrathea admin profile put -name servers -outage-budget 72h -groups servers -mode holding
```

- `-outage-budget`: the time that the devices of the profile operate without any server node; the certificates
  then live 4/3 × (72 h + 2 min). Default 24 h.
- `-groups`: the groups of each device of the profile. `-mode`: the approval mode of the devices.
- `-bootstrap-lifetime`, `-key-rotation`: the lifetime of the bootstrap certificate and the interval of the key
  rotation. `-strict-outbound`: the outbound rules of the devices only to the hosts that accept them.

A device of a profile belongs to the profile, not to a user. Its name in the DNS is `<device>.<zone>`.

## Join tokens

```sh
magrathea admin token create -profile servers -mode holding -out db.mgjoin   # a device of the profile
magrathea admin token create -user alice -out phone.mgjoin                   # a device of a user
```

- `-mode auto|auto-restricted|holding|approval`: `auto` (the device is `active` at once), `auto-restricted`
  (refer to [Restricted devices](#restricted-devices)), `holding` (the device stays in quarantine until you approve
  it), `approval` (the device is `pending` until you approve it).
- `-uses N` (default 1), `-valid 24h`: the number of devices and the lifetime of the token.
- `-out` writes the join file; the command also prints the `MGJ1:` text. The TUI and the GUI show a QR code
  ("add device"). `-qr` shows it in the terminal too, also with `magrathea admin token show -qr <ID>`:
  when the network has an edge, the QR code has the join link `https://<edge>/j#v1.…` (the camera of a phone opens
  it; the token stays in the part after `#`, which the edge never sees), else the `MGJ1:` text. The QR code of a token
  is a secret: do not share your screen.

## Invitations without a token

```sh
magrathea admin invite -qr                 # the invitation link of the edge: https://join.example.org/n/prod/j
magrathea admin invite -qr -idp corp       # the join descriptor of the IdP corp (the link with an edge, else MGJ1)
```

An invitation without a token is not a secret: the device joins through the login at the IdP or an access request,
as the network offers them, and the identity rules or an approver decide. The landing page of the edge
(`https://<edge>/n/<network>/j`) shows the QR code of its own address, so a user who opens it on a computer can scan
it with the phone. The web GUI has the page "Invitations" (People) with the link, the QR code and the text to copy
(the invitation of an IdP is a signed descriptor, by default for one year: the button "Make the invitation" makes
it with the validity of the field "Valid for", and an audit record); in the TUI, the key `i` shows it.
- A token for a device of another user, and a profile token with the mode `auto` and more than one use, have the
  risk class high.
- `-ip4 <address>`: a fixed overlay address for the device, for example the address that a host had in a plain Nebula
  network. Only a single-use token. The address must be in the network of the overlay and not of a server node, and
  free: not in use, not in its reuse time, and not reserved by another valid token. While the token is valid, no other
  device gets the address; the IPv6 address has the same host number. A join with this token needs the quorum of the
  cluster. Each server node leases the highest free addresses of the network for the joins without quorum (its IP pool:
  at most 1/8 of the free addresses, at most 64 by default; `ip_lease_size` in `node.json`, up to 256). `-ip4` also
  takes an address of a lease: the command tells you which node has it, and that node gives it back some seconds later
  (when it is reachable). A join before that is refused ("it waits for the release by that node"); try again. If the
  node gave the address to a join without quorum, it refuses, and the token is revoked: make a token for another
  address.
- `-replace <device>` (risk high): a token for a new device that replaces `<device>` (a name or
  an ID), for example a host that you installed again. The new device gets the name, the owner (user or profile),
  the groups and the address of the old one. When the old device is not revoked, the same change set revokes it:
  its certificates go on the blocklist, so its address is free at once (not after its reuse time). The token is
  single-use; `-profile`, `-user`, `-ip4` and `-uses` are not possible with it.

The new device joins with the token (refer to [Join a device](../user/join.md)). The output shows a
**verification code**. In quarantine, the device can reach only the API of the server nodes.

## Who can join a host

On a host with the systemd or NixOS installation, the agent runs before the join (the mode "not joined"). The members of
the group `magrathea-users` of the host can then join it to a network through the agent socket, without root (the guided
onboarding in `magrathea tui`, [Join a device](../user/join.md#the-guided-way)). With `magrathea up` (no
installation), the `sudo` of the user is the right to join. The member selects the network: also a network of its own,
whose policy then sets the DNS, the routes and an exit node of the host (more than the group `magrathea-settings`
gives). The network decides only whether it accepts the device: the join needs an invitation, an account at the IdP, or
an approved access request. Give the group only to users who may join the host to any network. Without polkit, the
removal of a user from the group takes this right away. With polkit (below, the default), the user of the active local
session has `use` and `join` without the group: on a host of more persons, set the rule below or turn polkit off
(`services.magrathea.agent.polkit = false`; the systemd installation: remove `-polkit` from the unit of the agent).

**Polkit.** With the systemd installation and the NixOS module
(`services.magrathea.agent.polkit`, default on), the agent socket has the mode 0666, and polkit decides the calls of the
users that are not root and not in the groups:

| Action | The active local session | Another session (ssh, an inactive one) |
|--------|--------------------------|----------------------------------------|
| `org.magrathea.agent.use` (the status, login, admin, change) | yes | the password of an admin |
| `org.magrathea.agent.join` | yes | the password of an admin |
| `org.magrathea.agent.settings` (the settings, the exit node, the debug consent) | the password of an admin | the password of an admin |
| `org.magrathea.agent.grant` (accept or withdraw a grant of the host: the debug grant, `magrathea debug grant`, the carrier grant and the locked settings, `magrathea consent accept carrier`; the user who joined the host) | the password of the user | the password of an admin |
| `org.magrathea.agent.grant-other` (a grant of a host that another user joined; also a member of `magrathea-users`) | the password of an admin | the password of an admin |
| `org.magrathea.agent.switch` (connect, disconnect; the user who joined the host) | yes | the password of an admin |
| `org.magrathea.agent.switch-other` (connect, disconnect of a host that another user joined) | the password of an admin | the password of an admin |
| `org.magrathea.agent.forget` ("Forget network"; the user who joined the host) | the password of the user | the password of an admin |
| `org.magrathea.agent.forget-other` ("Forget network" of a host that another user joined) | the password of an admin | the password of an admin |
| `org.magrathea.agent.credential-other` (the first password and TOTP of a user, `magrathea credential setup`, on a host that another user joined) | the password of an admin | the password of an admin |

The members of `magrathea-users` (all but the settings) and of `magrathea-settings` (the settings) get these
actions in each session without polkit. On a host with more than one person (a shared workstation), give the actions
the password of an admin with a polkit rule, for example in `/etc/polkit-1/rules.d/60-magrathea.rules`:

```js
polkit.addRule(function(action, subject) {
  if (action.id.indexOf("org.magrathea.agent.") == 0 && !subject.isInGroup("magrathea-users")) {
    return polkit.Result.AUTH_ADMIN;
  }
});
```

Without polkit, or without its file of the actions (`/usr/share/polkit-1/actions/org.magrathea.agent.policy`), the
agent logs "polkit does not answer" and keeps the socket at the mode 0660: only root and the groups. Tested in the
VM test `polkit`.

The NetworkManager plugin: NetworkManager starts the plugin as root. The polkit action
`org.freedesktop.NetworkManager.network-control` of NetworkManager decides who can use the menu (its default: the
user of the active local session). The tray adds the connection only for a user who can switch without the
password of an admin (the user who joined, root, the members of `magrathea-users`), with `connection.permissions`
of that user, so other users do not see it. The plugin switches only for the one user of `connection.permissions`
of the connection, and the agent checks that this user can switch without the password of an admin: a connection
that another user adds (with the service type of Magrathea) does not switch the device. The agent records the user of
the connection as the user of the disconnect. The setting `connection.user_disconnect` of the network still applies.
If you restrict `org.magrathea.agent.switch` with a polkit rule, also restrict `network-control`, or remove the plugin
(NixOS: `services.magrathea.tray.networkmanager = false`).

One join runs at a time, and only the user who started it can answer or cancel it. A join that no frontend watched for
2 minutes (a closed browser tab, a stopped TUI), or whose question waits for 15 minutes, ends when a user starts
another join.

## The keys of a device

On Linux with systemd (the systemd installation and the NixOS module), the signing key and the Nebula key of a device
are encrypted. The unit `magrathea-agent-key` makes two wrapping keys one time, as systemd credentials:
sealed with the TPM2 and the host key of systemd when the host has a TPM2, else with the host key only. The agent
loads both and encrypts the keys (`keys/signing.key.enc`, `keys/nebula.key.enc`); Nebula loads only the wrapping key
of its own key and decrypts it in memory. A device that was joined with a release older than 0.31 encrypts its plain
keys at the first start of the new agent, and removes the plain files after a test decryption. `sudo magrathea-join`
joins through the agent in the mode "not joined", as the TUI, the web GUI and the tray do: the agent makes the
keys encrypted at once, and no plain key file is written. The declarative join (the unit `magrathea-agent-join`)
loads the credentials itself and also writes no plain key. Only when the agent does not run (for example after
`systemctl stop magrathea-agent`) does `magrathea-join` write the keys as plain files first; the agent encrypts them
at its start, but the free blocks of the disk can keep the plain files.

On macOS, the keys of the device are plain files in `/var/db/magrathea/keys` (only root and the user `_magrathea`
can read them): a copy of the disk or of the state folder can use them. FileVault protects the disk of a Mac that is
off. `magrathea install` excludes the state folder from Time Machine; exclude it in other backup programs yourself.
The system keychain does not protect them: macOS gives its items only to the program that made them, and a new
version of Magrathea is another program for macOS (the binary has no signature of Apple).

- `magrathea admin device list` shows `keys: host key` (no TPM), `keys: plain files` (also a Mac), or
  `keys: not reported` (an agent older than 0.31) for a device with a weaker or an unknown protection; nothing for
  the TPM and for a phone (the Android Keystore). The TUI and the web GUI show it in the details of the device. The
  device reports the value itself: it is information, not a condition.
- With the TPM, a copy of the disk to other hardware, or a reset of the TPM, can not open the keys: the device must
  join again. With the host key only, a copy of the whole disk opens them.
- A downgrade to a release older than 0.31 can not read the encrypted keys: the device must join again.
- The NixOS option `services.magrathea.agent.keyProtection = "off"` keeps plain files. `magrathea up` (no
  installation) also keeps plain files. The protection needs `systemd-creds` of systemd 250 or later: on an older
  systemd, `magrathea install` installs the units without it, says so, and the keys stay plain files (not tested).
- A process of root on the running device can still read the keys: the protection is for the keys at rest.

Tested in the VM test `device-keys` (a software TPM, and a device without a TPM).

## The kill switch of Android

The app reads "Always-on VPN" and "Block connections without VPN" of Android from its running VPN when the VPN starts
and when the app is open, and reports them to the server nodes (with the posture report: soon after a change that the
app read, and each hour). A switch that the user changes in the settings of Android while the app is closed shows in
the report after the next start of the VPN or of the app. The device lists show a kill switch that
is not complete:

- `magrathea admin device list` and the web GUI (the page "Devices", the column of the state): `kill switch: off` (no
  "Always-on VPN") or `kill switch: always-on, not blocking` (no "Block connections without VPN"). The tab "Admin"
  of the app shows the same line for a device that waits.
- The TUI shows both switches in the details of a phone ("Kill switch").
- Nothing for a Linux device, for an app older than 0.35, and for a phone with both switches on.

The phone reports the switches itself: this is information, not a control. A changed app can report
other values. Magrathea can not turn the switches on: only the user can, in the settings of Android.

## Approve a device

```sh
magrathea admin device list
magrathea admin device approve db
```

- `device list`: the devices with their state, overlay address, verification code, owner and groups; the pending
  and quarantined devices first, the server nodes last. It also marks the devices with custom settings and the
  unmanaged devices. It does not show the revoked devices (a note on stderr gives their number);
  `-state all` shows all devices, `-state revoked` only the revoked ones, `-state waiting` the devices that wait for
  a person (pending, quarantined, an access request, auto-restricted, an OIDC device without a confirmation),
  `-state service` the proxies of the Kubernetes Services (refer to [Kubernetes Services](kubernetes.md)), and
  `-state active` (or another state) the devices in that state. The web GUI (the pages Devices and Certificates)
  and the TUI (the key `s`) have the same filter.
- Compare the verification code with the code that the device showed. Then `device approve db`: `db` becomes
  `active` and gets its certificate with its groups.
- The verification code has 8 characters (`XXXX-XXXX`, 40 bits) when all server nodes have release 0.24 or later, else 6
  (`XXX-XXX`). An attacker can search keys for a code that is equal to the code of another waiting device: the review
  of an approval warns when two waiting devices or access requests have the same code. Then compare
  the name and the time of the request too.
- A pending or quarantined device that nobody approves is revoked after the pending expiry (default 30 days;
  `device settings -pending-expiry`).

## Access requests

A network can accept requests of devices without a token and without an IdP account. The setting is off by default.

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

- The user sends the request with `magrathea join -request` or `magrathea up -request`
  ([Join a device](../user/join.md)). The request has the keys of the device, its name and a claimed name and
  e-mail address. **The claims are not verified.** Compare the verification code with the person through another
  channel before the approval.
- `access approve` needs one owner: an existing user (`-user`), a new local user (`-new-user`, with
  `-display-name` and `-roles`; the user sets the credentials on the device, as after an invitation), or a profile
  (`-profile`). The web GUI (page Devices, the access requests) has the same fields, also the roles of a new user.
  `-mode` is the approval mode of the device (default `auto`). The state machine gives the device the
  lowest free address. The device gets its certificates at its next poll (each 10 seconds). When the network requires
  the attestation `device-approval` ([Documents and consent](consent.md)), the device is `pending` with each mode:
  approve it after the request with `magrathea admin device approve -code <code> <name>`.
- The argument is the ID of the request or the device name of one open request.
- The required documents of the network (target `network`) are public while access requests are on: `magrathea join
  -request` shows them and the requester can accept them in the signed request. `access list` shows the accepted
  documents ("accepted: Guests (version 1)"); an approval for a new user records them as the acceptances of the user
  (the accepter `request`; the export has the signed request as the proof). An approval for an existing user records
  them too, when they are newer than the last record of the user.
- The risk: `access on` and an approval are high, an approval with a new user with roles is critical; `access off`
  and a denial are low.
- At most 50 open requests are in a network; a request ends after 7 days. The enrollment rate limits of the source
  address apply.
- The web GUI has the same functions on the page Devices (Access requests).

## Restricted devices

A token or a profile with the mode `auto-restricted` (owners and admins) makes a device that is
`active` at once, but restricted: its certificate has only the group `mg:new-device`. It reaches the API of the
server nodes and has the overlay DNS, but `any` in the policy does not select it, as source or destination. Give it
more with rules for `group:mg:new-device`, for example `allow from group:mg:new-device to exit:home any`.
When all server nodes have release 0.35 or later (the gate `check/fixes-0.35`), a rule with `device:<name>` does not
apply to a restricted device either, and a restricted gateway gets no networks of its routes.

- `device list` shows "restricted until <date>". `device approve <name>` (the TUI: `a`; the GUI: "Promote")
  ends the restriction: the device gets the groups of its owner or profile, and its agent renews at once.
- Without a promotion, the device becomes `pending` at the end of the period (default 7 days): only the bootstrap
  certificate, and the approvers see it in the badge.
- The settings of the network (risk high; the GUI: Advanced, "New devices"):

```sh
magrathea admin device settings                                  # the current values
magrathea admin device settings -restricted 3d -pending-expiry 14d
magrathea admin device settings -restricted-for-users on         # "add device" of a user without a role
```

With `-restricted-for-users on`, "add device" of a user without a role makes an `auto-restricted` device instead
of a pending one. The end of the period and the pending expiry use the time that a majority of the voters signed
(each hour), not the clock of one node.

## Groups, names, states

```sh
magrathea admin device groups db servers postgres     # the complete list of groups of the device
magrathea admin device rename db db1
magrathea admin device suspend db1                    # the certificates go on the blocklist; activate undoes it
magrathea admin device activate db1
magrathea admin device revoke db1
```

**A device that leaves.** The user of a device can remove it from the network: `magrathea forget`
(and the frontends, [Daily use](../user/daily-use.md#forget-network)). The device signs a
self-revocation with its key, and a server node revokes it; the audit log has the event `device.left` with the
operating-system user of the device (not verified). When no server node answered, the user can delete the network on
the device only: the device then stays in the network until you revoke it. The user gets a text that starts with
`MGL1:`; send it from any device of the network, without a login, or revoke the device as above:

```sh
magrathea admin device left MGL1:CgQ…        # or: magrathea admin device left - (the text on stdin)
# Revoked: the device left the network (the audit log has "device.left").
```

The web GUI has the same function (Devices: "The self-revocation of a device"). The signature of the device is the
proof: a node refuses a text of another device or of another network. The function needs release 0.33 or later on each
server node (the feature gate). Tested in the VM test `forget`.

A revoked device loses its tunnels when each host has the new blocklist: its certificates go on the blocklist, and
each host gets it with its next configuration (in some seconds when the host is online; a host that is offline gets
it when it is online again, and until then it still accepts the revoked device). A revocation
can not be rolled back; enroll the device again with a new token. Without quorum, refer to
[Server nodes](server-nodes.md#without-quorum).

## A device that was offline for a long time

A device that was off for a long time renews its certificates when it runs again, without a user action (on
Android: at "Connect"). The renewal uses the signing key of the device, not its old certificate.
The device also keeps its trust in the network after a CA rotation, new keys of the server nodes or new voters while
it was offline: it checks the chain of the manifests from the last one that it saw.

A new join is necessary when:

- an admin revoked the device, or removed it or its user;
- the device lost its signing key (a new phone, a reset of the app or its data, a new installation without
  `/var/lib/magrathea`);
- all server node endpoints that the device knows changed while it was offline (for example all nodes moved to new
  addresses). Use DNS names in the endpoints, or keep one old endpoint until the devices know the new ones.

## The idle limit and the confirmation limit

A lost or stolen device that nobody revoked keeps its access while it renews its certificates. Two limits ask a
person again:

- **The idle limit:** a device that did not renew for longer than this time.
- **The confirmation limit:** a device without a confirmation for longer than this time, also when it renews all
  the time (a device that stays on).

When a limit is reached, the server nodes refuse new certificates for the device; its state stays `active`, and
its tunnels end when its operational certificate expires (at most about 1.4 days with the default outage budget).
Until then, the agent still applies a new configuration, the manifests and the blocklist.
Then it continues without a new join:

- **A user device** (a device with an owner user): its owner logs in on the device (`magrathea login`, the TUI, the
  web GUI, or the Android app). The login confirms the device; the agent renews within a minute.
- **A service device** (a device of a profile, without a user): an admin or an approver confirms it.

```sh
magrathea admin device idle-defaults                             # show the network defaults
magrathea admin device idle-defaults -user-devices 30d -confirm-user-devices 180d
magrathea admin user idle bob -idle 60d                          # longer than the network: high
magrathea admin profile idle servers -idle 14d -confirm 90d      # a limit for the servers of a profile
magrathea admin device idle laptop -confirm inherit              # without flags: the values and the effective ones
magrathea admin device confirm-idle web1                         # an idle service device (medium)
```

- The defaults: user devices idle 30 days and confirmation 180 days; service devices off (a server must not stop
  without a person; set a value for a profile when a person can confirm its devices).
- The layers: the network default, then the user (a user device) or the profile (a service device), then the
  device. The most specific value applies; `inherit` takes the value of the layer above. A device with an owner user
  and a profile is a user device.
- A value is at least 7 days and two operational lifetimes of the device; a confirmation limit is not shorter than
  the idle limit of the same layer. A longer value than the layer above, or `off` under a duration, is high (the
  network default: critical), with a warning in the review; a shorter value is low (the network default: medium).
- The limits start when all server nodes have release 0.28 or later (the gate): no device is idle at the update.
- A value is at most 10 years (`off` is the value for no limit). The approval of a device counts as a
  confirmation, but the end of a lapse or of a suspension of its owner does not. These two rules need release 0.30
  or later on all server nodes; with older nodes, a login on another device restarts the limits of a lost device.
- `device list` marks `idle: …`, `confirmation due: …` and a confirmation that is due in 14 days; `-state waiting`
  includes the idle devices. The device itself shows a warning 14 days before its confirmation is due
  (`magrathea status`, the TUI, the web GUI, the Android app). The web GUI has the defaults on the page "Advanced"
  and the forms "Set the limits" and "Confirm the idle device" in the actions; the TUI has the key `c`; MCP has
  `propose_device_confirm`. The metric `magrathea_device_idle{kind}` counts the refused devices.
- Not included: the server nodes, the unmanaged devices, and the devices that are not active.
- The check is on the server node that renews (as the state of the device). A compromised server node can renew an
  idle device; that helps only an attacker who also has the signing key of the device.
- Tested: the unit tests (the state machine, the node, the agent) and the VM test `auto-restricted` (the start, the
  confirmation by a login, a profile limit, `confirm-idle`). The refusal after the idle time is tested in the unit
  tests of the node only (a VM test can not wait 7 days).

## Which devices are connected

The state `active` does not say that a device is connected. Each server node reports
every 5 minutes the devices that it sees: a tunnel to the node, or an open connection of the agent to its API. The
device list shows the result:

```sh
magrathea admin device list
# laptop  active  10.87.0.16  …  (online via n1, n2)
# phone   active  10.87.0.17  …  (seen 3h ago)
```

- "online via …": the server nodes that saw the device in the last 10 minutes. "seen … ago": the newest
  observation. Nothing: never seen. A device that has no tunnel to a server node (for example, it only talks to
  other devices) and no agent connection is not seen.
- The state keeps only the newest time of each device and node, no history.
- The owners, admins and viewers see all devices; each user sees the own devices (a user without a role gets only
  the own devices in `admin device list`). The web GUI (Devices, the column Seen), the TUI (the column SEEN), MCP
  (`list_devices`: `last_seen`, `online_via`) and the Android app (the devices that wait) show the same.
- The view is on by default. To turn it off (risk high; the server nodes delete all observations):

  ```sh
  magrathea admin device presence off       # on: again
  ```

  In the web GUI: Advanced, Cluster.
