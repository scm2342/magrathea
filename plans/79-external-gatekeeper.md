# 79. An external gatekeeper restricts a device

Status: draft (2027-01-01), for release 0.60. The decision is ADR-0105 (Proposed). The owner decided the frame in
questions 655 to 659. The open points of this plan are in §11 (Q-a to Q-i).
Related: IDEA-0079 (the request of the project Wonko, R-1 to R-16), ADR-0073 and plan 43 §6 (the proposer), ADR-0077
and plan 47 §4.4 (the restriction of the consent gate), ADR-0014, ADR-0018, ADR-0043 (the time of the voters), ADR-0052
(the entitlements), ADR-0053 (the brake of SCIM), ADR-0068 (webhooks), ADR-0104 and plan 77 (a restriction is a
reduction), plan 33 (the presence), plan 39 (the attackers).

## 1. The goal and the non-goals

A device management system (the gatekeeper) can restrict a device of its scope and end its own restriction, without a
human, with a signed verdict. The user sees the reason. A human can exempt a device, pause and revoke the gatekeeper.
The agent can prove the device ID to the other system, and a public Go package verifies the proof offline.

| In this plan | Not in this plan |
|--------------|------------------|
| one base of machine identities for the proposer and the gatekeeper (ADR-0105 item 1) | a change of the proposer token, the proposer table or the behaviour of a proposer |
| the verdicts, the scope, the causes of a restriction, the brake (items 2 to 5) | a posture check in Magrathea (ADR-0014): the verdict comes from outside |
| the required verdict and the pause (item 6, R-8) | settings, commands or software for a device (ADR-0018: no MDM) |
| the exemption, the revocation, the end with an alert (item 7, R-12) | a gatekeeper as an object of the network document (ADR-0073) or of the OpenTofu provider |
| the display for the user and the admins, webhooks, metrics, the audit (items 8, R-10, R-11) | a second kind of restriction effect (the effect is the one of plan 47 §4.4) |
| the destinations for the repair (item 9, R-16) and the presence (item 10, R-9) | a gatekeeper for an unmanaged device, a Kubernetes Service, a workload instance or a WireGuard peer |
| the proof of the device ID and `pkg/deviceproof` (item 11, R-13 to R-15) | the proof on Android (question Q-f) |

## 2. The facts of the code (2027-01-01)

- The proposer: `internal/fsm/proposer.go` (operations 90 and 91, `loadProposer`, `verifyProposerChangeSet`,
  `maxProposers = 32`, `MaxProposerLife`), `internal/server/proposer.go` (`proposerCaller`, `proposerProcedures` as an
  allow-list, `lookupProposer`, the rate limits), `internal/server/server.go` (`verifyRequest`: a key ID without a
  device is looked up in `proposers`), `internal/admin/proposer.go` (the token `MGP1:`, `ProposerToken` in
  `proto/magrathea/api/v1/config.proto`). The table `proposers` has `key_id` UNIQUE; `CreateProposer` refuses a key of
  a device or of another proposer.
- The consent restriction: the column `devices.consent_restricted_ms` (`internal/fsm/consent.go`: `consentGate`,
  `liftRestrictions`). `statemodel.Groups` gives `[mg:restricted]` when the column is set
  (`internal/statemodel/statemodel.go`). The blocklist (`internal/server/config.go`, `blocklist`) blocks each
  operational certificate of such a device that has another group than `mg:restricted`, also in
  `local_issued_certs`. `policy.restrictedHost` (`internal/policy/compile.go`) gives such a host only the server
  nodes. The metric of the restricted devices is in `internal/server/metrics.go`. The webhook event
  `consent.restricted` is in `internal/hookevent`.
- The time-based steps of the consent gate run in `COMMAND_TYPE_CONSENT_STEP` (54) with a freshness statement of the
  voters (`applyConsentStep`; `networks.consent_step_ms`).
- The SCIM brake: `scimDeactivate` (`internal/fsm/scim.go`): `scim_deactivations` in a window, `scim_held`, the event
  `alert.scim_held`, operation 69 `DecideScimHold` (high).
- The approver role owner: `neededApprovers` (`internal/fsm/approvals.go`, plan 44 §3.2, plan 50).
- The voters sign entitlements in `COMMAND_TYPE_SIGN_ENTITLEMENTS` (38, `SignEntitlements`,
  `internal/fsm/entitlements.go`).
- The device key: `devices.signing_pubkey` (32 bytes Ed25519 or 65 bytes P-256), `signing_key_id`, `key_epoch`. A
  rotation (`PurposeRotate`, `internal/agent/rotate.go`) keeps the device ID; a new join makes a new device ID.
- The presence: `device_presence` (`internal/fsm/presence.go`), `PresenceOn`, `presenceOf` (`internal/server`).
- `pkg/serviceid/signed` verifies a statement through a manifest chain from a pinned network fingerprint (the model
  for `pkg/deviceproof`).
- The last operation is 123, the last command type is 69, the last migration is 93, the last gate is
  `check/fixes-0.60`. Plan 77 takes migrations 94 to 96, the command type `START_IDENTITY_EPOCH` and the gate
  `services/identity-cert`. IDEA-0078 can take numbers too. Each step of this plan takes the next free numbers when it
  starts; the numbers below are the expected ones "after plan 77".

## 3. The requirements and the design

| Req. | Design | Code |
|------|--------|------|
| R-1 | The kind `gatekeeper` of the base of machine identities (§4.1): own key, expiry (at most 365 days), creation critical, revocation low. The allow-list: `SetVerdicts`, `ListVerdicts`, `ListScope`, `GetGatekeeper`, `GetChain`, and `ListPresence` with the right. | `internal/machine`, `internal/server/gatekeeper.go`, `internal/fsm/gatekeeper.go` |
| R-2 | The scope: one group or one profile. The state machine refuses each entry for a subject outside `devices`, outside the scope, without an agent, and the last active owner (§4.3). | `gatekeeperScope`, `lastOwnerCheck` |
| R-3 | The causes of a device (§4.4): the consent column and the rows of `device_restrictions`. `ok` deletes only the row of the same gatekeeper. | the view `restricted_devices` |
| R-4 | The brake (§4.5): `gatekeeper_restricts` in a window of one hour, `gatekeeper_held`, the event `alert.gatekeeper_brake`, the operation `DecideGatekeeperHold`. | `gatekeeperBrake` |
| R-5 | A verdict is a state with a reason code, a text, a time and an optional end; idempotent; `ListVerdicts`; a batch of at most 1000 entries. | `GatekeeperVerdictBatch` |
| R-6 | The batch is signed (purpose `gatekeeper-verdict`) with the network ID, the gatekeeper ID, the device IDs and a rising number; each node checks it in the state machine (§4.3). | `COMMAND_TYPE_GATEKEEPER_VERDICTS` |
| R-7 | A cause changes `statemodel.Groups`; the agent renews at once (`groupsMatch`); the blocklist and the configuration of each host change with the state. `ok` gives the groups back without a human and a join. | `statemodel.Groups`, `blocklist` |
| R-8 | The mode `required` (§4.6): a fresh `ok`, else a notice, a grace period, then the cause `missing`; the brake counts it; pause and resume. | the gatekeeper step in `applyConsentStep` |
| R-9 | `ListPresence` with the right `presence` and the presence view of the network on (§4.9). | `presenceOf` |
| R-10 | `ConfigBundle.restrictions`; `magrathea status`, the tray, Android, the web GUI of the user; the device list of the admins; webhook events; metrics (§4.10). | the device feature `device/restriction-causes` |
| R-11 | Audit lines for the creation, each change of a verdict, the brake, the held decision, the exemption, the pause, the end (§4.10). | `chainEvent` (`internal/fsm/audit.go`) |
| R-12 | `ExemptDevice`, `PauseGatekeeper`, `RevokeGatekeeper`; the end of the causes at the revocation and the expiry, with `alert.gatekeeper_ended` (question 659, §4.7). | operations 124 to 130 |
| R-13 | `magrathea device prove`; the sign purpose `device-proof`; the consent of the user for each audience (§4.11). | `internal/agent/prove.go` |
| R-14 | `pkg/deviceproof` (offline; the statements `device-key` of a majority of the voters); `ListScope` gives the key epoch and the state (§4.11). | `pkg/deviceproof` |
| R-15 | The device ID stays across a rotation, a new join gives a new ID: already true; a test and the docs. | `internal/agent/rotate.go` |
| R-16 | The destinations for the repair (§4.8): at most 8 for each gatekeeper; only for a device with only gatekeeper causes. | `policy.compile` |

## 4. The design of the parts

### 4.1 The base of machine identities (ADR-0105 item 1)

- A new package `internal/machine` has the common parts: the kinds (`proposer`, `gatekeeper`), the token codec (the
  prefix `MGP1:` or `MGK1:`, base64url of the token message; the token has the network ID, the network fingerprint,
  the targets with the pins, the ID and the Ed25519 seed), the key ID, and the checks of a new identity (a name that
  is a DNS label, a 32-byte key, the expiry after now and at most `MaxLife` = 365 days later, no key of a device or
  of another machine identity, at most 32 active identities of each kind).
- The state: migration 97 (after plan 77) makes the view `machine_identities (id, network_id, kind, name, key_id,
  public_key, expires_ms, revoked_ms)` as a UNION of `proposers` and `gatekeepers`. No data moves; the table
  `proposers` does not change. The check of a new key reads the view and `devices`.
- The server: `lookupMachine` replaces `lookupProposer` in `verifyRequest`. It reads the view and gives a
  `machineCaller` (the kind, the ID, the name). The middleware accepts a procedure only when it is in the allow-list of
  the kind (`proposerProcedures` and the new `gatekeeperProcedures`); each other procedure is refused (fail closed).
  The rate limits have a bucket for each kind and identity.
- The admin client: `internal/admin/machine.go` reads both tokens; `internal/admin/proposer.go` keeps its API.
- The token message of a gatekeeper: `GatekeeperToken` in the new `proto/magrathea/api/v1/gatekeeper.proto`, the same
  fields as `ProposerToken` with `gatekeeper_id`. The admin CLI generates the key on the machine of the admin and
  prints the token one time (as `admin proposer create`).
- The audit: each audit line of a machine identity names the kind and the ID (`proposer:<id>` or `gatekeeper:<id>`).

### 4.2 The state and the wire formats

Migration 97, "gatekeepers" (the next free number after plan 77):

- `gatekeepers (id, network_id, name, public_key, key_id UNIQUE, scope_kind ('group'|'profile'), scope_id, mode
  ('verdict'|'required'), fresh_ms, grace_ms, brake_count, brake_percent, presence INTEGER, help TEXT, created_by,
  created_ms, expires_ms, revoked_ms, paused_ms, braked_ms, last_seq INTEGER, required_from_ms, UNIQUE (network_id,
  name))`. The IDs have the new prefix `ids.Gatekeeper = "gtk"`.
- `gatekeeper_destinations (gatekeeper_id, target_kind ('device'|'k8s-service'), target_id, proto ('tcp'|'udp'),
  ports TEXT, PRIMARY KEY (gatekeeper_id, target_id, proto))`.
- `gatekeeper_verdicts (gatekeeper_id, device_id, state ('ok'|'restrict'), reason, text, time_ms, end_ms, seq,
  changed_ms, PRIMARY KEY (gatekeeper_id, device_id))`: the last verdict of each device (also `ok`: the required mode
  reads `time_ms`).
- `device_restrictions (device_id, gatekeeper_id, cause ('verdict'|'missing'), since_ms, end_ms, reason, text,
  PRIMARY KEY (device_id, gatekeeper_id))`: the causes of the gatekeepers. The consent cause stays the column
  `devices.consent_restricted_ms` (no data moves).
- `device_exemptions (device_id PRIMARY KEY, until_ms, by_user, reason)`.
- `gatekeeper_restricts (gatekeeper_id, device_id, at_ms)`: the window of the brake.
- `gatekeeper_held (gatekeeper_id, device_id, held_ms, reason, text, end_ms, PRIMARY KEY (gatekeeper_id,
  device_id))`.
- The view `restricted_devices (device_id)`: `consent_restricted_ms IS NOT NULL`, or a row in `device_restrictions`
  and no row in `device_exemptions`. The view compares no time: the step deletes an ended exemption or cause at the
  time of the voters. Thus each node gets the same result.

Migration 98, "device key statements" (step h): `device_key_signatures (device_id, voter_id, key_epoch,
valid_until_ms, signed BLOB, PRIMARY KEY (device_id, voter_id))`.

The Raft command (`proto/magrathea/raft/v1`): `COMMAND_TYPE_GATEKEEPER_VERDICTS` (the next free type after plan 77,
expected 71), node-signed, payload `GatekeeperVerdicts { magrathea.sign.v1.Signed batch = 1; }`. The body
`GatekeeperVerdictBatch { uint32 version = 1; string network_id = 2; string gatekeeper_id = 3; uint64 seq = 4; int64
time_ms = 5; repeated Verdict verdicts = 6; }` and `Verdict { string device_id = 1; string state = 2; string reason =
3; string text = 4; int64 end_ms = 5; }`. `SignEntitlements` gets `repeated magrathea.sign.v1.Signed device_keys = 2`
(the statements `DeviceKeyStatement`, §4.11); no new command type.

The operations (the next free numbers when step b starts; today 124 to 130): `CreateGatekeeper` (critical),
`SetGatekeeper` (by effect, §4.7), `PauseGatekeeper` (low), `ResumeGatekeeper` (high), `RevokeGatekeeper` (low),
`ExemptDevice` (medium; the end of an exemption: low), `DecideGatekeeperHold` (apply: high; drop: low).

The sign purposes (`internal/sign`): `gatekeeper-verdict` (the batch, signed by the gatekeeper key), `device-key`
(the statement of a voter), `device-proof` (the statement of the agent). The agent signs `device-proof` only for its
own code and for the local API of §4.11, never for a request of a server node.

The Connect service `GatekeeperService` (`proto/magrathea/api/v1/gatekeeper.proto`): `SetVerdicts`, `ListVerdicts`,
`ListScope`, `GetGatekeeper`, `GetChain`, `ListPresence`. The admin API (`admin.proto`): `Gatekeeper` (the settings,
the state: active, paused, braked, revoked, expired; the counts), `ListGatekeepers`, `ListHeldVerdicts`, and in
`DeviceInfo` the list `restrictions` (the same message `Restriction` as in the bundle). The bundle
(`enroll.proto`): `ConfigBundle.restrictions = 26` (the next free field), `Restriction { string cause = 1 (consent,
gatekeeper, missing); string gatekeeper = 2 (the name); int64 since_ms = 3; int64 end_ms = 4; string reason = 5;
string text = 6; string help = 7; int64 deadline_ms = 8 (a notice of the required mode); bool exempt = 9; }`.

The gate: `gatekeeper/verdicts` (in `otherFeatures`). Before it, each new operation and the new command are refused,
and no server node serves `GatekeeperService`. The device feature `device/restriction-causes` (`internal/devfeature`):
the agent shows the causes. It is not a condition of the restriction (ADR-0014).

### 4.3 The verdicts (R-2, R-3, R-5, R-6, R-7)

- The server (`SetVerdicts`): the request is signed by the gatekeeper (the request signature) and carries the signed
  batch. The server checks the size (at most 1000 entries, at most 256 KiB), the signer of the batch, and the
  syntax of each entry. It submits the command and waits for the apply (as a change set). The answer has a result for
  each entry, from the state after the apply.
- The state machine (`applyGatekeeperVerdicts`, `internal/fsm/gatekeeper.go`), in this order:
  1. The gate is enabled. The gatekeeper exists in the network of the envelope, is not revoked and is not expired at
     the time of the state (`a.hwm`).
  2. The signature of the batch with the key of the gatekeeper (purpose `gatekeeper-verdict`); the network ID and
     the gatekeeper ID of the body are the ones of the state.
  3. `seq` > `gatekeepers.last_seq`; then `last_seq = seq`. An old or repeated batch is refused as a whole.
  4. `time_ms` is not more than `timeToleranceMs` after `a.hwm` and not more than 10 minutes before it.
  5. For each entry: a device ID of `devices` in the network (else `unknown-device`; a server node is never in
     `devices`); in the scope (else `outside-scope`); a device with an agent: not a Kubernetes Service, a workload
     instance, an unmanaged device, a WireGuard peer (else `not-a-device`); the rule of Q-d (else `carries-traffic`);
     the state `ok` or `restrict`; the reason `[a-z0-9-]{1,32}`; the text plain text of at most 200 characters
     (`textsafe`); `end_ms` 0 or after `time_ms` and at most 365 days later. A refused entry gives its result and no
     change; the other entries apply.
  6. `restrict`: when the device is not active or operational (pending, quarantined, suspended, lapsed, revoked), the
     verdict is recorded and gives the cause when the device becomes active again. The rule of the last active owner:
     the entry is refused (`last-owner`) when the owner of the device is an active owner and no other active owner
     has an active, operational device that is not in `restricted_devices` after this entry. The brake (§4.5). Then
     the row in `device_restrictions` (cause `verdict`; a `missing` row of the same gatekeeper becomes `verdict`).
  7. `ok`: delete the row of this gatekeeper in `device_restrictions` and in `gatekeeper_held`. Nothing else.
  8. `gatekeeper_verdicts` gets the entry. An audit line and a webhook event only when the state of the device
     changed (idempotent).
- The effect: `statemodel.Groups` reads `restricted_devices` in place of the consent column. The blocklist, the local
  queue (S-111) and the metric use the view. `policy.restrictedHost` does not change (the groups are the same).
- A paused gatekeeper: its `restrict` entries are recorded in `gatekeeper_verdicts`, but they give no cause; its
  `ok` entries apply. `ResumeGatekeeper` applies the recorded `restrict` entries through the brake.

### 4.4 The causes (question 657)

- A device has the causes: `consent` (the column), and one row of `device_restrictions` for each gatekeeper
  (`verdict` or `missing`). Each cause ends alone: the acceptance ends `consent`; `ok` ends the row of its
  gatekeeper; the end of a verdict, the revocation and the expiry of a gatekeeper end its rows.
- An exemption (§4.7) holds all gatekeeper rows of the device until its end; it does not hold `consent`.
- A lapse, a suspension and a revocation are device states, not causes: no verdict changes them.
- The auto-restriction of release 0.17 (`mg:new-device`) comes first in `statemodel.Groups`, as today.

### 4.5 The brake (R-4)

- Each new cause of a gatekeeper (a `restrict` that adds a row, or a `missing` of the step) first deletes the rows of
  `gatekeeper_restricts` older than one hour (the time of the state), then counts them. When the count is at least
  max(`brake_count`, `brake_percent` × the devices in the scope / 100), the entry goes into `gatekeeper_held`,
  `braked_ms` is set, and the state machine writes the audit line and the event `alert.gatekeeper_brake` (one time
  until the decision). Else the row goes into `gatekeeper_restricts` too.
- While `braked_ms` is set, each new `restrict` and `missing` goes into `gatekeeper_held`; `ok` applies and deletes a
  held entry of the same device.
- `DecideGatekeeperHold` (the approver roles): apply (high) makes the causes of all held entries and ends the brake;
  drop (low) deletes them and ends the brake. The review of an apply shows the number of devices and the warning of
  the identity limit (plan 77, §4.12).
- The defaults: `brake_count` 10, `brake_percent` 2. The limits: `brake_count` 1 to 100, `brake_percent` 0 to 20.
  A higher count or percent is a weaker brake (§4.7).

### 4.6 The required verdict and the pause (R-8)

- The mode `required` has `fresh_ms` (default 24 h, 1 h to 30 days) and `grace_ms` (default 7 days, 1 day to 30
  days). `required_from_ms` is the time of the switch to the mode (the time of the state).
- The gatekeeper step (`gatekeeperStep`, in `applyConsentStep` after the gate, with the time of the voters) does, for
  each gatekeeper of the network:
  - the expiry: an expired gatekeeper ends as a revoked one (§4.7);
  - the end of the verdicts: a row of `device_restrictions` with `end_ms` ≤ now goes;
  - the end of the exemptions with `until_ms` ≤ now;
  - for the mode `required` and a gatekeeper that is not paused: each device of the scope (the devices of §4.3
    item 5) whose last `ok` (`gatekeeper_verdicts.time_ms`, else `required_from_ms`) is older than `fresh_ms` gets a
    notice (the deadline = that time + `fresh_ms` + `grace_ms`, in the bundle); after the deadline, the cause
    `missing`, through the brake and the rule of the last active owner.
- A fresh `ok` ends the cause `missing` at once.
- The pause: no new cause of the gatekeeper and no `missing`; the existing causes stay (question Q-b). The resume
  starts the required mode again with `required_from_ms` = the time of the resume, so a long pause does not restrict
  the whole scope at once.

### 4.7 The human keeps control (R-12)

- `CreateGatekeeper` (critical; only owners approve, question Q-g): the name, the public key, the scope, the mode and
  its times, the brake, `presence`, the help text (plain text, at most 200 characters), the destinations, the
  expiry. The admin CLI generates the key and prints the token `MGK1:` one time.
- `SetGatekeeper`: the class comes from the effect. Critical and only owners: a larger scope (another group or
  profile), a weaker brake, `presence` on, a new or larger destination, a later expiry, the mode `required` on.
  Medium: a smaller change in the other direction, the help text, the times of the required mode.
- `PauseGatekeeper` (low) and `ResumeGatekeeper` (high).
- `RevokeGatekeeper` (low): the key is refused at once; its rows of `device_restrictions`, `gatekeeper_held` and
  `gatekeeper_restricts` go; `alert.gatekeeper_ended` with the number of devices whose restriction ended (question
  659). The expiry in the step does the same.
- `ExemptDevice` (medium, an owner or an admin, the step-up): `until_ms` at most 7 days later (default 24 hours), a
  reason. The end of an exemption (low). The device gets the groups back at once; new verdicts are still recorded, and
  they apply after the end.

### 4.8 The destinations for the repair (R-16)

- A destination is a device or the device of a Kubernetes Service of the network, with a protocol and at most 8 ports.
  A server node is not a destination: a restricted device already reaches the API of the server nodes.
- The policy compiler (`internal/policy`): for each device whose causes are only gatekeeper causes that name
  destinations, the union of these destinations (question Q-c). The rules use the certificate name of the restricted
  device (`host:` rules), not a group: no new `mg:` group (ADR-0104 fact 1 stays). The device gets outbound rules to
  the destinations; each destination gets inbound rules from the names. A device with the cause `consent` gets no
  destination.
- The number of rules grows with the restricted devices; the brake limits the growth. The compile test measures 1000
  restricted devices with 8 destinations.

### 4.9 The presence (R-9)

- `ListPresence` needs `gatekeepers.presence` and `PresenceOn` of the network. It gives, for each device of the scope,
  the newest `seen_ms` of the server nodes (`presenceOf`), rounded as the admin view of plan 33. Else the answer is
  `PermissionDenied` with the reason.
- The privacy page (`doc/admin/privacy` and the generated privacy notice of plan 47) lists the verdicts, their texts
  and the presence for a gatekeeper.

### 4.10 The display, the events and the audit (R-10, R-11)

- The bundle: `ConfigBundle.restrictions` for the device (all causes, the exempt flag, the notices of the required
  mode). The help text and the text of the gatekeeper are plain text; a client never loads an address from them.
- The agent: `GetStatusResponse` (`proto/magrathea/local/v1/local.proto`) gets the list. `magrathea status` shows
  "restricted by <gatekeeper> since <time>: <text>. Help: <help>", and a notice with the deadline. The tray shows a
  notification at a new cause and an item in the menu. Android (`mobile/` and the status screen) and the web GUI of the
  user (the page of the device) show the same list.
- The admins: the device list and the device page show the causes (CLI, web GUI, TUI, MCP, Android admin through the
  web GUI of plan 46). The page of a gatekeeper shows its scope, its mode, its brake, the held entries and the counts.
- The webhook events (`internal/hookevent`): `gatekeeper.restricted`, `gatekeeper.released` (an `ok` ended the last
  cause of the gatekeeper on a device), `alert.gatekeeper_brake`, `alert.gatekeeper_ended`. At most
  `maxWebhookObjects` devices in one event, as `consent.restricted`.
- The metrics (`internal/server/metrics.go`): the existing gauge of the restricted devices gets the label `cause`
  (`consent`, `gatekeeper`); `magrathea_gatekeeper_verdicts_total{gatekeeper, result}` on each node;
  `magrathea_gatekeeper_braked{gatekeeper}`.
- The audit log: the operations as each change set; the state machine writes the lines of the command and the step
  (a change of a verdict, a new or ended cause, the brake, the expiry).

### 4.11 The proof of the device ID (R-13, R-14, R-15)

- The statement of the voters: each voter signs, in the job that signs the entitlements, `DeviceKeyStatement {
  version, network_id, device_id, signing_pubkey, key_epoch, voter_id, time_ms, valid_until_ms }` (purpose
  `device-key`, `valid_until_ms` as `SignedValidity`) for each active device in the scope of an active gatekeeper, at
  a new key epoch and before the end of its last statement. `applySignEntitlements` stores them in
  `device_key_signatures` (the newest for each voter). The majority rule (question Q-a) keeps a false node out.
- The device API: `GetOwnKeyStatements` (a signed request of the device) gives the statements of its device.
- The agent: `magrathea device prove -audience <name> -data <hex of SHA-256> -nonce <hex> [-yes]` calls the local API
  `ProveDevice`. The agent checks the audience (a DNS label), the data (32 bytes), the nonce (16 to 64 bytes). The
  first proof for an audience needs the consent of the user: the CLI shows the audience and asks (or `-yes` for a
  script of root), and the local API needs the new polkit action for the proof (as the action `grant`). The agent
  records the audience in its state; `magrathea device prove -forget <audience>` withdraws it. The agent signs
  `DeviceProofBody { version, network_id, device_id, key_epoch, audience, data, nonce, time_ms }` (purpose
  `device-proof`) and prints `MGD1:<base64url of DeviceProof { body, key_statements }>`. Linux, macOS, Windows, BSD
  (the same Go code); Android: question Q-f.
- `pkg/deviceproof` (public, API version 0, as `pkg/serviceid/signed`): `New(Policy{Pin, Chain, Audience, MaxAge,
  Nonces, Now})`, `Verify(proof, data) (Result, error)`. The checks, each with a `Reason`: the chain to the pin; a
  majority of the voters of the current manifest signed the same key and key epoch, not expired; the device signature
  with this key; the network ID; the audience; the data; the time (at most `MaxAge` old, default 5 minutes; at most 1
  minute in the future); the nonce was not used (`Nonces`, an interface; the default is a store in memory for
  `MaxAge`). No field is used before all checks pass. A fuzz target.
- A new key and a removed device: `ListScope` gives for each device of the scope the ID, the name, the state, the key
  epoch and the key ID. The other system keeps the device ID; a higher key epoch is a rotation (no new proof); a
  device that is not in the list left the scope or was removed. `GetChain` gives the chain file for the verifier.
- R-15: a test in `internal/agent` (a rotation keeps the ID, and the new key gets new statements) and in
  `internal/server` (a new join gives a new ID); the docs state it.

### 4.12 The interplay with ADR-0104 and plan 77

- A restriction is a reduction (question 651: "the restriction"). Each new cause of a gatekeeper makes one row in the
  list of each service with the identity until its end (approximately 3 days with the defaults). The end of a cause
  gives the groups back: no reduction.
- Plan 77 step b: the triggers of `identity_dirty` must also be on `device_restrictions`, `device_exemptions` and the
  consent column. The parity test of plan 77 §6 must include `COMMAND_TYPE_GATEKEEPER_VERDICTS`, the new operations and
  the gatekeeper step. The oracle test of plan 77 gets a restriction and an exemption of a gatekeeper.
- The brake limits the rows: with the defaults, a gatekeeper adds at most 10 rows in one hour (with a scope of at most
  500 devices), thus at most approximately 720 rows in 3 days. A larger scope or a weaker brake can go over the limit
  of 2000: then the list of a service is over the limit and the host waits (`waits: limit`, the alert of plan 77). The
  epoch of plan 77 can not replace a restriction (it is not a group reduction). Question Q-e.
- The order: step b of this plan comes after step b of plan 77 (the migrations and the triggers).

### 4.13 The client of a gatekeeper

- `magrathea gatekeeper` (the token from `-token-file` or `MAGRATHEA_GATEKEEPER_TOKEN`): `verdict -device <id>
  (-restrict | -ok) [-reason] [-text] [-end]`, `sync -file <json>` (a batch), `verdicts`, `scope`, `presence`,
  `chain`, `verify-proof -audience -data <proof>` (the package of §4.11). It keeps `seq` in a file beside the token
  (the time in milliseconds when no file exists), so the numbers rise also after a restart.
- The rate limits on each node: 120 calls in one hour, of which 60 `SetVerdicts`.

## 5. The steps

Each step ends with a working and tested state, with its documentation in the same commit. Each behaviour starts with
a test that fails. Before each commit: `go test` of each changed package and of `internal/mcp` (`TestParity`),
gofmt, the lint (also with `--build-tags magrathea_agent` for `cmd/magrathea`). The sizes are estimates of the new and
changed lines with the tests.

- [ ] **(a) The base of machine identities.** `internal/machine`; `lookupMachine` and the allow-list of each kind in
  `internal/server`; `internal/admin/machine.go`. The proposer moves to the base without a change of its behaviour.
  Tests: the existing proposer tests pass unchanged; a new test: a procedure outside the allow-list of the kind is
  refused; a key of a device can not be a machine identity. Docs: none (no behaviour change). Size: approximately
  400 lines.
- [ ] **(b) The state and the causes.** Migration 97; the gate `gatekeeper/verdicts`; `CreateGatekeeper`,
  `SetGatekeeper`, `PauseGatekeeper`, `ResumeGatekeeper`, `RevokeGatekeeper` with their classes and the owner rule;
  the view `restricted_devices` in `statemodel.Groups`, the blocklist, the local queue and the metric; the triggers of
  plan 77. Tests (first failing): a row in `device_restrictions` gives `[mg:restricted]`; a consent cause and a
  gatekeeper cause: the end of one keeps the restriction; the blocklist blocks the old certificates for a gatekeeper
  cause; each operation refused before the gate; the class of each change of `SetGatekeeper`; the owner rule; the
  revocation ends the causes with the alert; `FuzzApply` with the new operations; a snapshot and a replay give the
  same state (`agreement_test.go`). Docs: none yet (no way to make a verdict). Size: approximately 1,200 lines.
- [ ] **(c) The verdicts.** The proto of §4.2 (`gen-proto`); `COMMAND_TYPE_GATEKEEPER_VERDICTS`;
  `applyGatekeeperVerdicts` with the checks of §4.3; `GatekeeperService` (`SetVerdicts`, `ListVerdicts`, `ListScope`,
  `GetGatekeeper`, `GetChain`); the rate limits; the webhook events `gatekeeper.restricted` and
  `gatekeeper.released`; the audit lines; the client `magrathea gatekeeper`. Tests: each check of §4.3 (a table test:
  a false signature, another network, an old and a repeated `seq`, a time too old and in the future, a server node, a
  device outside the scope, a Kubernetes Service, the last active owner, an `ok` does not end a consent cause or a cause
  of another gatekeeper); idempotent (no audit line for a repeated state); a batch with refused and applied entries;
  the end of a verdict; `FuzzGatekeeperBatch`. Docs: `doc/admin/gatekeepers.md` (new: the concept, the scope, the
  verdicts, the causes, a sequence diagram from the verdict to the blocklist), `doc/admin/webhooks.md`,
  `CHANGELOG.md`. Size: approximately 1,400 lines.
- [ ] **(d) The brake, the required mode, the exemption.** §4.5 to §4.7: the window, the held entries,
  `DecideGatekeeperHold`, `alert.gatekeeper_brake`; the gatekeeper step (the expiry, the end of the verdicts and of
  the exemptions, the required mode with the notice and `missing`); `ExemptDevice`. Tests: the brake at the count and
  at the percent; `ok` during the brake; apply and drop; the brake also for `missing`; a fresh `ok` ends `missing`;
  the pause and the resume (no mass restriction at the resume); the expiry ends the causes with the alert; an
  exemption holds the gatekeeper causes and not the consent cause; the end of the exemption applies the verdicts of
  the time between; the step with the time of the voters (a fake freshness). Docs: `doc/admin/gatekeepers.md` (the
  brake, the required mode, a state diagram of the causes of a device), `doc/admin/runbooks.md` (a gatekeeper that
  restricts too many devices: pause, drop the held entries, revoke). Size: approximately 900 lines.
- [ ] **(e) The display.** `ConfigBundle.restrictions`; the device feature `device/restriction-causes`;
  `GetStatusResponse`; `magrathea status`; the tray; Android (the Go core and the status screen); the web GUI of the
  user; the device list and the device page of the admins (`DeviceInfo.restrictions`); the metrics. Tests: the bundle
  of a device with two causes and a notice; `magrathea status` (a golden test); the tray model; the web GUI pages (the
  gallery); the Android unit test of the model; the metric labels. Docs: `doc/user/problems.md` (a restricted device:
  the reason and the help), `doc/user/android.md`, `doc/admin/devices.md`, `doc/admin/monitoring.md`. Size:
  approximately 900 lines.
- [ ] **(f) The admin frontends.** `magrathea admin gatekeeper create|list|show|set|pause|resume|revoke|held|decide`,
  `magrathea admin device exempt|unexempt`; the web GUI (a page of the gatekeepers and the forms), the TUI (the
  palette), MCP (read and propose, question 515). Tests: `TestParity`; the CLI tests with a fake backend; the gallery
  of the web GUI; the TUI actions. Docs: `doc/admin/gatekeepers.md` (the commands), `doc/frontends.md`. Size:
  approximately 900 lines.
- [ ] **(g) The destinations and the presence.** §4.8 and §4.9; `gatekeeper_destinations` in the compiler;
  `ListPresence`. Tests: a device with only gatekeeper causes reaches its destinations and nothing else; a consent
  cause removes them; two gatekeepers: the union; a destination that is removed; the compile benchmark;
  `ListPresence` without the right and with the presence view off. Docs: `doc/admin/gatekeepers.md`, the privacy
  page. Size: approximately 600 lines.
- [ ] **(h) The proof of the device ID.** Migration 98; the purposes `device-key` and `device-proof`; the statements
  of the voters in `SignEntitlements`; `GetOwnKeyStatements`; `ProveDevice` in the agent with the consent and the
  polkit action; `magrathea device prove`; `pkg/deviceproof`; `magrathea gatekeeper verify-proof`. Tests: each reason
  of the verifier (another audience, another data hash, a used nonce, an old time, a key of a minority of the voters,
  another network, a false chain); a rotation keeps the ID and gets new statements (R-15); the consent for each
  audience and `-forget`; the polkit action; `FuzzVerifyProof`. Docs: `doc/admin/gatekeepers.md` (the link of the
  devices, the format of the proof), `doc/user/daily-use.md` (the consent for a proof), the package documentation.
  Size: approximately 1,400 lines.
- [ ] **(i) The VM test, plan 39 and the status.** The VM test `gatekeeper` (§6); plan 39 (§9); `README.md`; the
  review of all changed pages of `doc/` against the code. Size: approximately 600 lines.

Total: approximately 8,300 lines. The order is a to i; g and h can change their order. Steps a to d give the core
(R-1 to R-8, R-11, R-12); e is necessary for R-10 before a release.

## 6. Tests

- The unit tests and fuzz targets of each step (§5).
- The parity of plan 77 §6 and the oracle of plan 77 include the new command, the operations and the step (§4.12).
- **The VM test `gatekeeper`** (one at a time, `flock .cache/vm.lock`): a server node, the device `laptop` of the
  user alice (in the group `managed`), a second device `peer` with a service, the device `repair` with a port for the
  repair, and the client `magrathea gatekeeper` on the host of the test. The acceptance criteria of IDEA-0079:
  1. `restrict` stops the tunnel from `laptop` to `peer` (the old certificate is on the blocklist of `peer`), and
     `magrathea status` on `laptop` shows the gatekeeper, the time, the text and the help; `ok` gives the tunnel back
     without a join. The test prints the time from the verdict to the closed tunnel (the target: less than 60
     seconds).
  2. A repeated batch, a batch with an old `seq`, a batch with a false signature, a device outside the scope and the
     ID of the server node: no change (the answer and the state).
  3. A required document restricts `laptop`; an `ok` of the gatekeeper does not end this restriction.
  4. The brake: a scope of 12 devices (made with unmanaged join tokens of the test; only their rows count) and the
     count 3: the fourth `restrict` is held, the webhook receiver of the test gets `alert.gatekeeper_brake`, and
     `admin gatekeeper decide -drop` ends it.
  5. The mode `required` with short times (the options of the test): `laptop` gets the notice, then the restriction;
     `pause` stops a new restriction; a fresh `ok` ends it.
  6. The proof: `magrathea device prove` on `laptop`; `verify-proof` accepts it, and refuses another audience, a
     changed data hash and the same nonce a second time.
  7. During a restriction, `laptop` reaches the port of `repair` and not `peer`.
- **Not tested by a VM test:** a scope of thousands of devices (the unit tests and the benchmark of §4.8); the tray
  notification on a desktop (the tray model test; the guided test of the desktop is not changed); Android (the unit
  test of the model; the display on a phone is marked as not tested).

## 7. The migration and the compatibility

- The gate `gatekeeper/verdicts`: before it, no gatekeeper exists, and `restricted_devices` has only the consent
  cause, so each node gives the same result as 0.59. The gate waits for all server nodes.
- An agent without `device/restriction-causes`: the restriction works (the server nodes enforce it); the agent shows
  "restricted" without the reason, as today for the consent gate. The device list of the admins shows "the agent can
  not show the reason".
- The proposer: its token, its table, its API and its tests do not change (step a).
- The proof needs an agent of 0.60 and a voter of 0.60 (the statements). A network with an older voter gives no
  majority of statements; `prove` says which voters are old.

## 8. The documentation

`doc/admin/gatekeepers.md` (new: the concept, not MDM, the scope, the verdicts, the causes, the brake, the required
mode, the exemption, the destinations, the presence, the link of the devices, the API for an implementer, the limits
of ADR-0105; a sequence diagram of a verdict and a state diagram of the causes), `doc/admin/devices.md`,
`doc/admin/consent.md` (the consent cause is one of the causes), `doc/admin/webhooks.md`, `doc/admin/monitoring.md`,
`doc/admin/runbooks.md`, `doc/admin/service-identity.md` (a restriction is a reduction), the privacy page,
`doc/user/problems.md`, `doc/user/daily-use.md`, `doc/user/android.md`, `doc/frontends.md`, `doc/README.md`,
`CHANGELOG.md`, `README.md`, the package documentation of `pkg/deviceproof`.

## 9. The threat model (plan 39)

Step i adds the row "An external gatekeeper (release 0.60, plan 79, ADR-0105)" to plan 39 §4:

- Attackers: A1 with a stolen gatekeeper token, A9 (a false or broken device management system), A6, A5, A7, A3.
- Controls: the allow-list of the kind; the scope; never a server node, a device without an agent or the last active
  owner; only less access (each cause ends alone); the signed batch with the rising number and the time, checked by
  the state machine of each node; the brake; the revocation (low) ends the causes; the creation and each larger power
  critical with owners only; the exemption; the expiry; the statements of a majority of the voters for the proof.
- What stays: up to the brake of restrictions in one hour for each gatekeeper; the export of the scope (device IDs,
  names, key IDs) and, with the right, the presence; a verdict is only as good as the reports of the other system
  (ADR-0014); root on a device can run the agent of the other system on another machine and can sign a proof for each
  audience.
- A3 and A6 in plan 39 §3 get one sentence each (a device can not make a verdict; one node can not make or replay a
  verdict or a statement of a device key).

## 10. Risks

| Risk | Control |
|------|---------|
| The size of 0.60 with plan 77 (approximately 4,500 lines) and this plan (approximately 8,300 lines) | the steps a to e are the core; f to h can follow in a patch release if 0.60 is late (the owner decides) |
| A false gatekeeper restricts many devices | the brake in the state machine, the pause, the revocation ends all its causes |
| A gatekeeper locks out the owners | the rule of the last active owner in the command and in the step; the exemption |
| Many restrictions make the lists of plan 77 go over the limit | the brake defaults (§4.12); the warning of the review at a held apply; question Q-e |
| The view `restricted_devices` makes `statemodel.Groups` and the blocklist slower | indexes on `device_restrictions (device_id)` and `device_exemptions`; the existing benchmarks of the configuration |
| A text of a gatekeeper misleads the user (phishing) | plain text, at most 200 characters, the name of the gatekeeper beside it, the help text of the admins |
| A false node makes a false statement of a device key | a majority of the voters (question Q-a); the verifier checks the manifest chain |
| The required mode restricts the whole scope when the gatekeeper is down | the grace period (default 7 days), the notice, the brake, the pause |
| The rules of the destinations grow with the restricted devices | the brake; at most 8 destinations; the compile benchmark |

## 11. Open questions

- **Q-a. The statement of the device key for the proof (R-14).** The verifier must know that a key belongs to a device
  ID. One signer of one server node can make this statement fast, but a false node (A6) could then bind another key
  to a device ID. **Recommendation:** a majority of the voters signs a statement of the device key, in the existing
  job of the entitlements, only for the devices in the scope of an active gatekeeper (§4.11). Alternative: the
  statement of one signer, with the risk of A6 in plan 39.
- **Q-b. The pause of a gatekeeper (R-12).** ADR-0105 says "pause this gate", but not what happens with the causes
  that exist. **Recommendation:** the pause stops new causes and the required mode, and the existing causes stay; an
  exemption or the revocation ends them. Thus a pause is always less power for the machine (the class low).
  Alternative: the pause also holds the existing causes (as an exemption of the whole scope; then the pause gives more
  access and needs the class high).
- **Q-c. The destinations for the repair with more than one cause (R-16).** ADR-0105 says that the causes add up.
  **Recommendation:** a device with only gatekeeper causes reaches the union of the destinations of these gatekeepers
  (each list was approved by the owners, and each gatekeeper needs its own repair path); a device with the consent
  cause reaches none. Alternative: the intersection (with two gatekeepers, usually no destination, so no repair).
- **Q-d. Devices that carry traffic for other hosts.** A restriction of a gateway, an exit node or the host of a
  WireGuard bridge also stops the traffic of other hosts. **Recommendation:** such a device is outside each scope
  (the result `carries-traffic`); the admin removes the role first. Alternative: permitted, with a warning at the
  creation of the gatekeeper.
- **Q-e. The brake and the rows of plan 77.** Each restriction is a reduction with a row for approximately 3 days. A
  brake of 2 % of a scope of 10,000 devices permits 200 restrictions in one hour, thus more than 2000 rows in 10 hours.
  **Recommendation:** the brake limit is max(`brake_count`, `brake_percent` of the scope), but at most 100 in one
  hour for each gatekeeper; the review of a `DecideGatekeeperHold` apply and of a weaker brake warns when the rows can
  go over the limit; the rest is the alert of plan 77. Alternative: a fixed count only (no percent).
- **Q-f. The proof on Android (R-13).** The request names the agent; Wonko has no Android agent yet. An app-to-app
  interface on Android (an intent with a consent dialog) is new work. **Recommendation:** the proof on the agents of
  Linux, macOS, Windows and BSD in 0.60 (one Go code); Android later, as a new idea. Alternative: an exported activity
  of the app in 0.60 (approximately 400 more lines and a test on a phone).
- **Q-g. Who approves the creation and a larger power of a gatekeeper.** A gatekeeper acts without a human, so its
  creation gives power to a machine. **Recommendation:** critical, and only owners approve (the approver role owner of
  plan 44, as the debug grant documents). Alternative: critical with the approvers of today (owners and admins), as a
  proposer.
- **Q-h. The effect at once on a device without a server node.** A device that reaches no server node keeps its
  certificate until its end (approximately 32 hours); the other hosts refuse its old certificates only after their
  new blocklist. **Recommendation:** accept it and document it (the same limit as the consent gate and in the
  request). Alternative: a shorter lifetime for the devices of a scope (more renewals).
- **Q-i. The exemption (R-12).** The request says "an owner". **Recommendation:** an owner or an admin, medium with
  the step-up, at most 7 days, in the audit log; an admin is the usual person in an incident, and the exemption only
  removes a machine decision. Alternative: only owners.
