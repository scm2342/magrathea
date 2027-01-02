# Gatekeepers

A **gatekeeper** is a machine identity of the network for a device management system (the other system). The other
system knows facts that Magrathea does not know: for example, the agent of the other system was removed from a laptop,
or its disk is not encrypted. With a signed verdict, the gatekeeper restricts a device of its scope, and it ends its
own restriction when the device is correct again. No person approves a verdict. Magrathea does not examine the device
itself: the verdict comes from the other system, and it is only as good as the reports of that system.

A gatekeeper is not a management of the devices: it sends no settings, no commands and no software to a device. It can
only remove access, never give more access than the policy gives.

## What a gatekeeper can do

| A gatekeeper can | A gatekeeper can not |
|------------------|----------------------|
| restrict a device of its scope (`restrict`) | restrict a server node, or a device outside its scope |
| end its own restriction of a device (`ok`) | end a restriction of the documents, of another gatekeeper, a suspension or a revocation |
| read its verdicts, its scope (the devices with their names, states and key IDs, and its own restrictions) and the manifest chain | read other data of the network, or call another procedure of the API |
| read when the server nodes last saw the devices of its scope, with the right [presence](#the-presence) | read the presence without this right |
| let a restricted device reach its [destinations for the repair](#the-destinations-for-the-repair) | give a restricted device access to other hosts |
| | restrict the last free device of the active owners |

The key of a gatekeeper is an Ed25519 key. The state has only its public key; the token `MGK1:…` has the private key,
the network, its fingerprint and the API addresses of the server nodes. Keep the token in the store of secrets of the
other system. A gatekeeper has an expiry (at most 365 days). At most 8 gatekeepers that are not revoked are in a
network.

## The scope

The scope of a gatekeeper is one group or one profile. A device is in the scope when it is in the group (directly,
through its profile or through its user), or when it has the profile. These devices are never in a scope:

- a server node;
- a device without an agent: an unmanaged device, the device of a Kubernetes Service, an instance of a workload class
  and a WireGuard peer;
- a device that carries traffic for other hosts: a subnet gateway, an exit node and the host of a WireGuard bridge;
- a destination for the repair of a gatekeeper that is not revoked.

A change set that makes a device of a scope a gateway, an exit node or the host of a bridge is refused. A change set
that puts a destination for the repair into the group or the profile of a scope is refused too (`carries-traffic`). A
device that leaves the scope (another group, another profile) loses the restriction of this gatekeeper at once. The
review of such a change set has at least the risk class high, and it names the devices. When the device is a restricted
device of the author, another owner or admin must approve, as for [the exemption](#the-exemption).

### A scope from an identity provider

The scope can be a group whose members come from an identity provider: a group that the identity provider manages (also
through [SCIM](users.md#scim)), or a group of the identity rules. Then the devices enter and leave the scope without a
change set, and no person sees a review:

- **Into the group:** in the mode `required`, each device of the user is restricted until the first `ok`. The
  [brake](#the-brake) counts these devices, also the limit of half of the scope. When one change puts more devices into
  the scope than the limits permit, the mode `required` stops, and no device of the change stays restricted. The alert
  and the next steps are the same as for a held missing verdict. A new join does not count.
- **Out of the group:** the restrictions of the devices of the user by this gatekeeper end at once, also without an
  `ok`. The audit line and the webhook event `gatekeeper.released` show it. A person who can change the group at the
  identity provider can thus end a restriction.

Fill the group before you set the mode `required`: the members at the start of the mode are not restricted at once. When
a person must approve each new member, set `approve` for the group (refer to
[SCIM](users.md#scim) and [Identity rules](users.md#identity-rules)).

## The verdicts

A verdict is the wanted state of one device: `restrict` or `ok`, a reason code, a short text for the user and an
optional end. The gatekeeper sends the verdicts in a signed batch. This diagram shows a batch from the other system to
the blocklist of the other hosts:

```mermaid
sequenceDiagram
    participant G as The other system
    participant N as A server node
    participant S as The state machine of each node
    participant D as The device
    participant H as The other hosts
    G->>N: SetVerdicts, a signed request with the signed batch
    N->>N: check the gatekeeper key, the form and the signature of the batch
    N->>S: the batch in a node command (Raft)
    S->>S: check the gate, the key, the network and the time, then apply each entry
    N-->>G: the result of each entry, from the state
    G->>N: ListVerdicts on another server node (the check of the client)
    S-->>H: the new blocklist with the old certificates of the device
    D->>N: the renewal
    N-->>D: a certificate with only mg:restricted
```

The batch (the message `GatekeeperVerdictBatch`, signed with the purpose `gatekeeper-verdict`) has the network ID, the
gatekeeper ID, a time and 1 to 1000 entries, at most 256 KiB. A device is at most one time in a batch. The state
machine of each server node refuses the whole batch, with no change of the state, when one of these is true:

- The gate `gatekeeper/verdicts` is not open (a server node has an older release).
- The gatekeeper is revoked or expired, or the signature is not from its current key (also the old key after a key
  rotation).
- The network ID or the gatekeeper ID is another one.
- The time of the batch is not later than the time of the last accepted batch of this gatekeeper (an old or a repeated
  batch), or it is more than 10 minutes from the time of the state. When the state did not change for some time, the
  time of the server node that took the batch counts, but at most 3 hours after the last time that a majority of the
  server nodes gave. The message of the refusal has this time, so that you can compare the clock of the other system.

Thus one server node alone can not make, change or replay a verdict. Each entry has these checks:

| Field | Rule |
|-------|------|
| `device_id` | a device of the network |
| `state` | `restrict` or `ok` |
| `reason` | `a`-`z`, `0`-`9` and `-`, 1 to 32 characters; necessary for `restrict` |
| `text` | plain text of one line, at most 200 characters, no control characters |
| `end_ms` | 0 (no end), or after the time of the batch and at most 365 days later |

The result of each entry:

| Result | Meaning |
|--------|---------|
| `applied` | the state of the device changed: the restriction of this gatekeeper started, changed (a new reason, text or end) or ended |
| `unchanged` | the same state as before: no audit line, no webhook event |
| `recorded` | a `restrict` of a paused gatekeeper: recorded, no new restriction (the resume applies it) |
| `held` | the brake holds the `restrict`: no restriction until a person applies it (refer to [The brake](#the-brake)) |
| `last-owner` | a `restrict` of the last free device of the active owners: recorded, no restriction yet (refer to [The last owner](#the-last-owner)) |
| `outside-scope` | the device is not in the scope (also a device without an agent) |
| `carries-traffic` | the device is in the group or the profile, but it is a gateway, an exit node, the host of a bridge or a destination for the repair |
| `unknown-device` | no device has the ID in the network (also the ID of a server node) |
| `superseded` | the entry applied, but a later batch of this gatekeeper changed the verdict of the device before the answer: read the current verdict with `ListVerdicts` |
| `invalid-state`, `invalid-reason`, `invalid-text`, `invalid-end` | the entry has a wrong field; the other entries of the batch apply |

`ok` ends only the restriction of the same gatekeeper, also when the device left the scope. An `ok` of a paused
gatekeeper applies too. A verdict with an end stops at the next hourly step after the end (at most about one hour
later; the result becomes `ended`). `ListVerdicts` also shows the result `dropped`: a person dropped the held entry.

A `restrict` of a device outside the scope waits. When the device enters the scope later, the next hourly step starts
the restriction, through the rule of [the last owner](#the-last-owner) and [the brake](#the-brake). The same applies to
a restricted device that left the scope and came back. Send `ok` when the device is correct again, also when it is not
in the scope.

### The last owner

A gatekeeper can not restrict the last free device of the active owners: a device of an active owner stays free when no
other active device of an active owner is free of all restrictions. Only a device that can call the API counts: an
unmanaged device, a Kubernetes Service and a workload do not count. Such a verdict has the result `last-owner`. The
state machine tries again in each hourly step, and it starts the restriction when another active owner device is free.
An owner can always reach the API of the server nodes from a restricted device.

## The brake

The brake limits the new restrictions of a gatekeeper, so that a wrong or a stolen gatekeeper can not restrict its
whole scope. The state machine counts each new restriction of the gatekeeper (a `restrict` that starts a restriction,
or a missing verdict of the [mode `required`](#the-mode-required-and-new-devices)) with the time of the state. S is
the number of devices in the scope.

| Limit | The new restrictions are at most |
|-------|----------------------------------|
| One hour | the larger value of `brake_count` (1 to 100) and `brake_percent` (0 to 20) percent of S |
| 72 hours | the larger value of `window_count` (1 to 500) and `window_percent` (0 to 50) percent of S, but not more than half of S (at least 1) and not more than 500 |
| The network | 1,000 new restrictions of all gatekeepers of the network in 72 hours |

The defaults of `magrathea admin gatekeeper create` are 10 and 2 percent for one hour, 30 and 5 percent for 72 hours.
A higher value is a weaker brake, so a larger value is a critical change.

When a count is at its limit, the state machine holds the new restriction:

- The result is `held`. The entry goes into the list of the held entries, and the gatekeeper is braked.
- The audit log gets the line `gatekeeper.brake` (the counts and the limits), and the
  [webhook event](webhooks.md#the-events) `alert.gatekeeper_brake` comes. Both come one time until the decision.
- While the gatekeeper is braked, each new restriction is held. `ok` applies and removes a held entry of the same
  device. A new text or a new end of an existing restriction applies.
- A held missing verdict also stops the mode `required` until `magrathea admin gatekeeper resume`: a broken other
  system can not restrict more devices each hour. Too many devices that
  [an identity provider puts into the scope](#a-scope-from-an-identity-provider) do the same; the audit line
  `gatekeeper.brake` then has their number (`entered`).

A person decides with `magrathea admin gatekeeper decide`, and both decisions end the brake:

- `-apply` (high): the held entries become restrictions, and the brake counts them. When the apply goes over the
  limit of 72 hours, an owner must be the author or an approver.
- `-drop` (low): the held entries go. Their result becomes `dropped`.

A held entry of a device that left the scope, or whose end came, does not apply.

## The mode required and new devices

In the mode `verdict`, only a `restrict` restricts a device. In the mode `required`, the gatekeeper must send a fresh
`ok` for each device of its scope:

| Setting | Meaning | Default |
|---------|---------|---------|
| `fresh_ms` | an `ok` is fresh for this time (1 hour to 30 days) | 24 hours |
| `grace_ms` | the grace period after the fresh time (1 day to 30 days) | 7 days |
| `join_grace_ms` | the grace period after a new join (at most 7 days) | 0 (none) |

- The deadline of a device is the time of its last `ok` plus `fresh_ms` plus `grace_ms`. After a `restrict` that ended
  or that a person dropped, the time of the end or the drop counts. The first hourly step after the deadline gives the
  device the cause `missing`, through the rule of [the last owner](#the-last-owner) and the brake. A fresh `ok` ends it
  at once.
- The start of the mode (the creation, the change of the mode, or the resume) records the verdict `pending` for each
  device of the scope without a verdict. The deadline of each device starts at this time or later, also when its last
  `ok` is older. Thus the start restricts no device at once because of a missing `ok`.
- A new device of the scope (a new join, or a device that enters the scope, for example with a new group) has no
  verdict: it is restricted until the first `ok` of the gatekeeper. The same applies to a device that enters the scope
  and whose last verdict is a `restrict`. The brake does not count this restriction: a new join never had its groups,
  and a person sees the devices that enter with a change set in its review. Only the devices that [an identity provider
  puts into the scope](#a-scope-from-an-identity-provider) count. A `restrict` of such a device is no new restriction,
  so the brake does not hold it.
- With `join_grace_ms`, a new join gets a grace period. The first hourly step after its end starts the restriction. A
  device that enters the scope with a change of its groups gets no grace period.

The mode `verdict` alone does not stop a new join of a restricted user: the new device has a new device ID and no
verdict. Use the mode `required` when each new device must wait for the other system.

## The causes of a restriction

A device can have more causes of a restriction at the same time: the gate of the [documents](consent.md#the-gate) and
the verdict of each gatekeeper. Each cause ends alone, and the device stays restricted while it has one cause. This
diagram shows the states of one device for one gatekeeper:

```mermaid
stateDiagram-v2
    [*] --> Free: a device of the scope (mode verdict)
    [*] --> Restricted: a new device of a required scope, no ok
    Free --> Restricted: restrict, in the limits of the brake
    Free --> Held: a new restriction over a limit of the brake
    Held --> Restricted: a person applies the held entries
    Held --> Free: ok, or a person drops the held entries
    Free --> Restricted: mode required, no fresh ok after the grace period
    Restricted --> Free: ok, the end of the verdict, the device leaves the scope
    Restricted --> Free: the revocation or the expiry of the gatekeeper
```

An exemption holds all restrictions of the gatekeepers of a device (refer to [The exemption](#the-exemption)); it does
not hold the restriction of the documents. A restriction does this:

- Each operational certificate of the device with other groups goes on the blocklist of the other hosts. A new
  certificate has only the group `mg:restricted`. The agent renews at once when its groups change, or up to
  two minutes later when they changed a second time in one minute.
- The other hosts close the tunnels of the old certificates and refuse new connections to a service that needs a group.
  A host with release 0.60 or later also stops [the open connections](#the-open-connections).
- The device reaches only the API of the server nodes and the
  [destinations for the repair](#the-destinations-for-the-repair) of its gatekeepers. The user sees the reason, and
  the device gets its groups back without a new join.
- A cause comes before the restriction of a new device (`mg:new-device`).
- A restricted host serves no [service of a device](services.md), and a restricted device sends no reports.

A device that does not reach a server node keeps its certificate until its end. The other hosts refuse its old
certificates with their new blocklist, and they close its tunnels.

A suspension, a lapse and a revocation are states of the device, not causes: no verdict changes them.

### The open connections

A connection that is open when a device loses a group stops only at a destination with release 0.60 or later. This
applies to a restriction, and to each removal from a group. The destination checks the open connection again with the
new certificate of the device.

- **A destination with an older release refuses new connections, but an open connection continues until it ends.** The
  release of the destination counts: the agent, the Android app, the server node, the image of the Kubernetes proxy, or
  the library of a workload. Update these hosts, or restart the service on the destination after a restriction.
  `magrathea admin device list` shows the agent version of each device.
- An [unmanaged device](unmanaged-clients.md) is a plain Nebula: it gets no new blocklist, and it does
  not check its open connections again.
- **A silent connection is not surely stopped.** The destination stops a connection when it sees a packet of it after
  the change. If the connection is silent from the change until the end of the usual timeout (by default 12 minutes for
  TCP and 3 minutes for UDP), a packet that the destination sends first, for example a keepalive of the server, starts
  it again. The same applies after a restart of Nebula on the destination. A restricted device can use this: it stays
  silent.
- A stopped TCP connection stays stopped for at least 24 hours after its last packet, or for the configured TCP timeout
  of the connection tracking if that is longer. A stopped UDP flow stays stopped for at least the usual timeout.

**Give the hosts with important services strict outbound rules.** Such a host sends no packet first to a device that the
policy does not let it reach, and no rule lets it reach a restricted device. Use a profile with `-strict-outbound`
([Devices](devices.md#profiles)), and for a server node `magrathea admin node strict-outbound`
([Server nodes in the policy](policy.md#server-nodes-in-the-policy)). Without these rules, restart the service on the
destination after the change: this ends its old connections.

## The destinations for the repair

A device that the other system restricts must often reach the other system to become correct again, for example its
server for the agent and the reports. When that server is a host of the overlay, the gatekeeper can name it as a
destination for the repair. This diagram shows what a restricted device reaches:

```mermaid
flowchart LR
    D[A device with only causes of gatekeepers] -->|the API port| N[The server nodes]
    D -->|the ports of the destination| R[The destinations of its gatekeepers]
    D --x|no rule| H[The other hosts]
```

- A destination is a device or a Kubernetes Service of the network, with `tcp` or `udp` and 1 to 8 ports. A gatekeeper
  has at most 8 destinations. A server node is not a destination: each restricted device reaches the API of the
  server nodes. The device of a Kubernetes Service is named as the Service.
- A device whose causes are only causes of gatekeepers reaches the destinations of each gatekeeper that restricts it
  (the union), at their ports. The destination accepts the certificate name of the device; the policy does not select
  the device, and no other host accepts it.
- A device with a restriction of the [documents](consent.md#the-gate) reaches no destination, also when a gatekeeper
  restricts it too.
- A destination is never in a scope: it keeps its groups, and a verdict for it has the result `carries-traffic`.
- A new destination, a new port or another protocol is a larger power: the change is critical and needs an owner.
  The removal of a destination is medium.
- The review of a gatekeeper in the mode `required` without a destination warns: a restricted device can then not
  reach the other system, if that system is only in the overlay.
- The rules grow with the restricted devices: each destination gets one rule for each port and each restricted
  device. The brake limits the number of restricted devices.
- When a destination device is revoked or its Service is removed, the destination has no effect. `show` marks it
  `(gone)`. The next change of the settings in a frontend removes it.

An admin sets the destinations with `-destination` of `magrathea admin gatekeeper create` and `set`, or in the web GUI
(the field "Destinations for the repair"). `show` and the tool `list_gatekeepers` of MCP show them with their names.

## The presence

A gatekeeper with the right `presence` can read when the server nodes last saw each device of its scope
(`ListPresence`, `magrathea gatekeeper presence`). An admin gives the right with `-presence` of `magrathea admin
gatekeeper create` and `set` (in the web GUI: the check box "Presence"). The other system can then, for example,
ignore a device that is offline for a long time. The time is personal data: the
[privacy notice](consent.md#the-privacy-notice) names it.

- The time is the newest time when a server node saw the device (a tunnel, or a call of its agent), rounded down to 5
  minutes. The value 0 is a device that no server node saw, or a revoked device.
- Without the right, or when the view of the connected devices is off in the network, the answer is
  `PermissionDenied` with the reason.
- The right `presence` on is a larger power: the change is critical and needs an owner.

## The display

The configuration of each device has its causes of a restriction and the notices of the mode required (the same list
on each server node). The user of the device sees them (refer to
[A gatekeeper restricted your device](../user/problems.md#a-gatekeeper-restricted-your-device)):

- For each gatekeeper: "restricted by <gatekeeper> since <time>", with the end and the reason code of the verdict; then
  "Message of <gatekeeper>, not verified: <text>" (the text of the verdict); then "Help: <help>" (the help text of the
  gatekeeper, from the admins).
- A notice: "<gatekeeper> has no current report of this device: after <time>, this device is restricted". The time is
  the time of the last `ok` (or of the start of the mode required, when it is later) plus the fresh time and the grace
  period. The notice shows after the hourly step that comes after the end of the fresh time.
- A new device in a required scope: "has no report of this device yet". An exemption: the cause shows with the note
  that it has no effect.
- The gate of the documents shows as before, with the documents.
- `magrathea status`, the TUI, the page **This device** of the web GUI and the Android app show these lines. The tray
  shows a notification with only the names of the gatekeepers (the lock screen can show it), again each day.
- The clients show the texts as plain text. They never open an address from them.

The admins see the causes in the device list: `magrathea admin device list` (the notes), the page **Devices** of the
web GUI (the state, and all fields in the details of the device), the TUI (the preview of the device) and the MCP tool
`list_devices`. The note "the agent can not show the reason to its user" marks a restricted device whose agent does
not report `device/restriction-causes`: an agent of an older release. The restriction works the same; its user sees
only that the device reaches the server nodes. The metrics are in
[Monitoring](monitoring.md#the-metrics-of-the-features).

## The client: magrathea gatekeeper

The other system can use the command `magrathea gatekeeper`, or the API (refer to [The API](#the-api)). The command
reads the token from `-token-file`, from the file in `MAGRATHEA_GATEKEEPER_TOKEN_FILE`, or from
`MAGRATHEA_GATEKEEPER_TOKEN`. It checks the manifest chain of the network from the fingerprint of the token first.

```sh
export MAGRATHEA_GATEKEEPER_TOKEN_FILE=/run/secrets/magrathea-gatekeeper
magrathea gatekeeper verdict -device dev_01… -restrict -reason no-agent -text "The agent of Wonko is missing."
magrathea gatekeeper verdict -device dev_01… -ok
magrathea gatekeeper sync -file verdicts.json   # a JSON list; more than 1000 entries go in more batches
magrathea gatekeeper verdicts                   # the last verdict of each device
magrathea gatekeeper scope                      # the devices of the scope, also whether this gatekeeper restricts them
magrathea gatekeeper presence                   # when the server nodes last saw each device (the right presence)
magrathea gatekeeper show                       # the settings, the state and the time of the last batch
magrathea gatekeeper chain -out chain.txt       # the manifest chain from version 1 (base64)
magrathea gatekeeper verify-proof -audience mdm -data 3f7a… 'MGD1:…'  # a proof of the device ID
```

- `-end` accepts a time (RFC 3339) or a duration (`72h`, `7d`).
- The file of `sync` is a JSON list of objects with `device`, `state`, `reason`, `text` and `end` (the same values as
  the flags): `[{"device": "dev_01…", "state": "restrict", "reason": "no-agent", "end": "2027-02-01T00:00:00Z"}]`.
- The time of a batch is the clock of the host, and at least 1 ms after the time of the last batch. The command reads
  the time of the last batch from two server nodes of the token (when two answer) and uses the lower one. When a server
  node gives a time that puts a batch more than 10 minutes after the clock of the host, the command signs nothing. It
  ends with an error that names the server node and both times.
- The command refuses an answer that does not fit the batch: another number or another order of the devices, or an
  unknown result. Then it ends with an error.
- After each batch, the command compares each result with another server node of the token. A server node can answer
  `applied` and not submit the batch; the other node then does not have the verdicts. For `unknown-device`, the other
  node must have no verdict of the device and must not have it in the scope. The command waits at most 30 seconds for
  the replication, prints each difference and ends with an error. A token with one server node gets no check (the
  command says so).
- `-json` prints the results and the differences as one JSON object.

## The API

The Connect service `magrathea.api.v1.GatekeeperService` (`proto/magrathea/api/v1/gatekeeper.proto`) accepts only a
signed request with the key of an active gatekeeper (the request signature of the agent, with the key ID of the
gatekeeper). It has these procedures: `SetVerdicts`, `ListVerdicts`, `ListScope`, `GetGatekeeper`, `GetChain` and
`ListPresence`. Each other procedure of the API refuses the key. Each server node limits the calls of each
gatekeeper: 120 calls at once, then one more each 30 seconds; of these, 60 `SetVerdicts` at once, then one more each
minute.

- `SetVerdicts` gives the result of each entry in the order of the batch, and the time of the state. A refusal of the
  whole batch is `FailedPrecondition`; its metadata `Magrathea-State-Time-Ms` has the time of the state.
- **Compare `last_time_ms` of `GetGatekeeper` with your own clock before you sign a batch.** One compromised server
  node can give a time far in the future. Do not sign a batch with a time that is more than 10 minutes after your
  clock: a server node could keep this batch and submit it at that time, out of its order.
- A device ID stays the same across a key rotation of the device (`ListScope` shows a higher key epoch). A new join is
  a new device ID. A device that is not in `ListScope` left the scope or was removed.
- `restricted` in `ListScope` says that this gatekeeper restricts the device: with a verdict, or because the device has
  no `ok` in the mode `required`. It does not show a restriction of another gatekeeper or of the documents, and it does
  not show an exemption.

## The proof of the device ID

The other system knows its own devices (for example, by the serial number), and the gatekeeper knows the device IDs of
Magrathea. The proof of the device ID links the two: the other system asks a device for a proof, and the device signs
it with its key. The diagram shows the flow and where each check is.

```mermaid
sequenceDiagram
    participant V as Voters (server nodes)
    participant A as Agent of the device
    participant U as User of the device
    participant O as Other system
    V->>V: each voter signs the key of each active device of a scope (statement device-key)
    O->>U: the audience, the SHA-256 of its data, a new nonce
    U->>A: magrathea device prove
    A->>U: first proof for this audience: the consent?
    A->>V: GetOwnKeyStatements (signed by the device)
    V-->>A: the statements of the voters
    A-->>O: MGD1:… (signed by the device key)
    O->>O: verify: the chain, a majority of the voters, the signature, audience, data, time, nonce
```

- The voters sign the key of each active device in the scope of an active gatekeeper, in the round that signs the
  entitlements. A statement has the network ID, the device ID, the public key, the key epoch, the voter and an end.
  A voter signs again at a new key epoch and before the end. Without a gatekeeper, no voter signs a key.
- The agent gives a proof only for an active device, with the statements of a majority of the voters of the current
  manifest. The first proof for an audience needs the consent of the user who joined the device, or of root.
  Another user of the device needs the password of an admin for the consent and for each proof
  ([Daily use](../user/daily-use.md#the-proof-of-the-device-id)). Not tested: the proof on macOS, Windows, OpenBSD and
  FreeBSD, and the dialog of polkit on a graphical desktop.
- The proof `MGD1:…` is the base64url text (without padding) of the protobuf `DeviceProof`
  (`proto/magrathea/sign/v1/sign.proto`). It has two parts:
  - the body `DeviceProofBody`: the network ID, the device ID, the key epoch, the audience, the data, the nonce and
    the time of the device. The device key signs it with the purpose `device-proof`.
  - the statements `DeviceKeyStatement` of the voters. The vote keys sign them with the purpose `device-key`.
- A proof has at most 64 KiB and 64 statements.
- The other system gives the audience (a DNS label: `a-z`, `0-9` and `-`, at most 63 characters), the data (32 bytes,
  for example the SHA-256 of a value of its own session) and a nonce (16 to 64 random bytes, new for each proof).

**A proof says "this device had this key at this time", not "this device is active".** A proof stays valid until the
end of the statements in it (approximately 1.5 times the longest staleness of the replicas, at most the limit of an
entitlement), also after a revocation. Read the state of the device with `magrathea gatekeeper scope` (`ListScope`)
before each decision.

### Verify a proof

```sh
magrathea gatekeeper verify-proof -audience mdm -data 3f7a… -nonce 9c41… -nonce-file /var/lib/mdm/nonces 'MGD1:…'
magrathea gatekeeper chain -out chain.txt
magrathea gatekeeper verify-proof -audience mdm -data 3f7a… -nonce 9c41… -chain chain.txt - < proof.txt
```

- The command checks the manifest chain from the fingerprint of the gatekeeper token. Without `-chain`, it reads the
  chain from the server nodes. With `-chain`, it uses the file and needs no server node. It prints the device ID, the
  key epoch, the key ID, the time and the voters. A refused proof gives the reason and the exit code 1.
- **Renew the chain file after each change of the server nodes**, for example each day with `magrathea gatekeeper chain
  -out chain.txt`. With an old file, the command accepts the statements of a voter that is not in the network any more,
  and it refuses proofs with the statements of new voters. `chain -out` does not replace the file with a shorter chain:
  then it ends with the error `shorter-chain`.
- **Give the nonce of your request with `-nonce`.** The command then refuses a proof with another nonce. Without it, the
  device selects the nonce, and a proof is not surely the answer to your request.
- `-nonce-file` keeps the used nonces in a file until the end of their time. Parallel calls on one host can use the
  same file: each call locks the file `<nonce file>.lock`, so only one call accepts a nonce. Use a local file system,
  because a lock on a network file system is not safe on each system. Without `-nonce-file`, the command does not know
  the nonces of earlier calls, and the same proof is valid again: the other system must then refuse a nonce that it
  did not give, or that it got before.
- The Go package `github.com/scm2342/magrathea/pkg/deviceproof` does the same checks in the other system, without a
  server node: `New(Policy{Pin, Chain, Audience, MaxAge, Nonces, Now})`, `SetChain`, `VerifyNonce(proof, data, nonce)`
  and `Verify(proof, data)`. Use `VerifyNonce` with the nonce of your request.
  `Verify` refuses only a nonce that is in the store. The pin is the fingerprint of the network (`Pin` in the token).
  The verifier keeps the longest chain that it saw and refuses a shorter one, so that an old chain with old voters does
  not come back. The default store of the nonces is in memory; `Nonces` is an interface for a shared store.
- The reasons of a refusal: `bad-format`, `old-reader` (a newer format), `bad-chain`, `shorter-chain`, `no-majority`
  (the key of the device does not have the statements of a majority of the voters), `bad-signature`, `wrong-network`,
  `wrong-audience`, `wrong-data`, `wrong-nonce` (not the nonce of `-nonce` or `VerifyNonce`), `old` (more than 5 minutes
  old; `MaxAge`), `future` (more than 1 minute in the future) and `replay` (a used nonce).

### The link after a change of the device

- A new key of the device (a key rotation) keeps the device ID. `ListScope` gives a higher key epoch and the new key
  ID. The voters sign the new key in their next round. The old statements stay valid until their end: a holder of
  the old key can make proofs with them until then. Compare the key epoch of the result with the key epoch in
  `ListScope`, and refuse an older one.
- A new join of the same computer gives a new device ID: the other system asks for a new proof.
- A device that is not in `ListScope` left the scope or was removed.

## The audit log and the webhooks

The state machine writes an audit line for each change of the state of a device: `gatekeeper.restricted`,
`gatekeeper.released` and `gatekeeper.verdict` (a new reason, text or end of a restriction). The actor is the ID of
the gatekeeper; the details have the kind `gatekeeper`, its name, the state, the reason and the result. A repeated
verdict writes no line. The state machine also writes `gatekeeper.brake`, `gatekeeper.required_stopped` (a brake by a
missing verdict) and `gatekeeper.expired`. The [webhook events](webhooks.md#the-events) `gatekeeper.restricted` and
`gatekeeper.released` name the gatekeeper and the devices; the alerts are `alert.gatekeeper_brake`,
`alert.gatekeeper_ended`, `alert.gatekeeper_expiring`, `alert.gatekeeper_paused` and
`alert.gatekeeper_exemption_repeated`. The [runbooks](runbooks-devices.md#a-gatekeeper-restricts-too-many-devices)
have the steps.

## The commands of the admins

The admins control a gatekeeper with the commands of `magrathea admin gatekeeper` and `magrathea admin device
exempt|unexempt`. Each command makes a change set; the risk class decides if it applies at once or waits for
approvals. The TUI has the same commands in its command palette. The page **Gatekeepers** of the web GUI (group
Security) has the same functions: the forms "Add a gatekeeper" and "Exempt a device", and the actions of each row.
The result of `create` and `rotate` gives the token one time as a download; the token works when the change set
is applied. MCP reads the gatekeepers with the tool `list_gatekeepers` and proposes the other commands
([AI tools](mcp.md#all-tools)). MCP never proposes `create` and `rotate` (the token is a secret).

| Command | Operation | Risk class | Effect |
|---------|-----------|------------|--------|
| `admin gatekeeper create` | `CreateGatekeeper` | critical, an owner as the author or an approver (also in a network with one owner) | the name, the key, the scope, the mode and its times, the limits of the brake, the help text, the right `presence`, the destinations for the repair and the expiry; prints the token one time |
| `admin gatekeeper set` | `SetGatekeeper` | critical for more power (for example another scope, a weaker brake, a later expiry, the mode `required`, a longer join grace, the right `presence`, a new destination or port), with an owner; high for a change that can end or hold restrictions (refer to [The changes of the settings](#the-changes-of-the-settings)); else medium | the given settings; the others stay |
| `admin gatekeeper rotate` | `RotateGatekeeperKey` | critical, with an owner | a new key; the old key is refused at once; the restrictions stay; the time of the last batch goes back to the time of the state; prints the new token one time |
| `admin gatekeeper pause` | `PauseGatekeeper` | high with a restriction or the mode `required`, else low | no new restriction |
| `admin gatekeeper resume` | `ResumeGatekeeper` | high | the end of the pause and of a stop of the mode `required` |
| `admin gatekeeper revoke` | `RevokeGatekeeper` | high with a restriction or the mode `required`, else low | the key is refused at once; all restrictions end |
| `admin gatekeeper decide -apply` | `DecideGatekeeperHold` | high | refer to [The brake](#the-brake) |
| `admin gatekeeper decide -drop` | `DecideGatekeeperHold` | low | refer to [The brake](#the-brake) |
| `admin device exempt` | `ExemptDevice` | medium | all restrictions of the gatekeepers of one device stop for a time |
| `admin device unexempt` | `ExemptDevice` (the end) | low | the exemption ends at once |

An example: a gatekeeper for the devices of the group `managed`, with the token in a file (mode 0600):

```sh
magrathea admin gatekeeper create -name wonko -group managed -help-text "Ask IT, room 42" -out wonko.token
magrathea admin gatekeeper list             # the state, the scope, the mode, the restrictions, the held causes
magrathea admin gatekeeper show wonko       # all settings, the counts of the brake, the held causes
magrathea admin gatekeeper set -mode required -join-grace 1d wonko
magrathea admin gatekeeper set -destination mdm-server:tcp/443,8443 -destination prod/it/agent:udp/1194 wonko
magrathea admin gatekeeper held             # the held causes of all gatekeepers
magrathea admin gatekeeper decide -drop wonko
magrathea admin device exempt -for 48h -reason "on a trip, the disk check fails" laptop-alice
```

- The flags of `create` and their defaults: `-mode verdict`, `-fresh 24h`, `-grace 7d`, `-join-grace` (none),
  `-brake-count 10`, `-brake-percent 2`, `-window-count 30`, `-window-percent 5`, `-help-text` (none), `-presence`
  (off), `-destination` (none) and `-expires 90d`. The scope is `-group` or `-profile`.
- `-destination` is a [destination for the repair](#the-destinations-for-the-repair): `<device>:<tcp|udp>/<ports>` or
  `<cluster>/<namespace>/<service>:<tcp|udp>/<ports>`, with the ports separated by commas. Give the flag one time for
  each destination. With `set`, the given destinations replace all destinations; `-destination none` removes all.
- `set` has the same flags without `-name` and `-out`. It changes only the flags that you give, also to 0 (for example
  `-brake-percent 0`).
- `-out` of `create` and `rotate` opens the file and writes the token before the change set goes to the server nodes. If
  the file can not be written, the command makes no change. If the change set is refused, an older file stays.
- Without `-out`, `create` and `rotate` print the token on the standard output. It is not shown again. The token works
  when the change set is applied.
- `list` also shows the exemptions of the last 30 days. The state of a gatekeeper is `active` (with `paused`,
  `braked` and `required stopped`), `revoked` or `expired`.

### The changes of the settings

A change of the settings is never easier than the operation with the same effect. When the gatekeeper has a restriction
or the mode `required`, these changes have the class high, as the revocation and the pause:

- an earlier expiry: the restrictions end at the expiry;
- the mode `verdict` instead of `required`: the restrictions of the new devices without a verdict end;
- a lower limit of the brake: the brake holds new restrictions earlier;
- in the mode `required`, a longer `-fresh` or `-grace`: a device without an `ok` stays free for a longer time.

### The pause

During a pause the restrictions of the gatekeeper stay. A `restrict` is recorded (the result `recorded`), and no missing
verdict and no restriction of a new device start; `ok` applies. The webhook event `alert.gatekeeper_paused` comes one
time for each full day of the pause. `magrathea admin gatekeeper resume` applies the recorded `restrict` entries
through the rule of the last owner and the brake, and it starts the mode `required` again: the fresh time and the grace
period of each device start at the resume.

### The revocation and the expiry

The revocation ends all restrictions of the gatekeeper at once: its held entries and its grace periods go, and the
webhook event `alert.gatekeeper_ended` names the devices whose restriction ended. An expired gatekeeper can not send a
batch; the first hourly step after the expiry ends it in the same way (the audit line `gatekeeper.expired`). The
webhook event `alert.gatekeeper_expiring` comes 30 days and 7 days before the expiry, one time each. A new expiry
(`magrathea admin gatekeeper set -expires`) gives the alerts again.

### The exemption

`magrathea admin device exempt` (an owner or an admin) holds all restrictions of the gatekeepers of one device until its
end, with a reason (`-reason`, plain text, at most 200 characters). The end is at most 7 days later (`-for`, default 24
hours). The device gets its groups back at once. New verdicts are recorded, and they apply after the end. The exemption
does not hold the restriction of the documents.

- The exemption stops at the first hourly step after its end. `magrathea admin device unexempt` stops it at once.
- An exemption of a device of the author needs the approval of another owner or admin, also when the risk class alone
  does not need one.
- A second exemption of the same device in 30 days gives the webhook event `alert.gatekeeper_exemption_repeated`.
