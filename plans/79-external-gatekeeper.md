# 79. An external gatekeeper restricts a device

Status: implemented (2027-01-02), release 0.60 (questions 655, 658, 662: completely; question 666: without the proof
on Android). The decision is ADR-0105 (Accepted). The owner decided questions 655 to 659 and, after the review of
2027-01-01 (Fable, G-01 to G-17), questions 663 to 669 (§11).
Related: IDEA-0079 (the request of the project Wonko, R-1 to R-16), IDEA-0081 (the proof on Android), ADR-0073 and
plan 43 §6 (the proposer), ADR-0077 and plan 47 §4.4 (the restriction of the consent gate), ADR-0014, ADR-0018,
ADR-0043 (the time of the voters), ADR-0052 (the entitlements), ADR-0053 (the brake of SCIM), ADR-0068 (webhooks),
ADR-0104 and plan 77 (a restriction is a reduction), plan 33 (the presence), plan 39 (the attackers).

## 1. The goal and the non-goals

A device management system (the gatekeeper) can restrict a device of its scope and end its own restriction, without a
human, with a signed verdict. The user sees the reason. A human can exempt a device, pause, rotate and revoke the
gatekeeper. The agent can prove the device ID to the other system, and a public Go package verifies the proof offline.

| In this plan | Not in this plan |
|--------------|------------------|
| one base of machine identities for the proposer and the gatekeeper (ADR-0105 item 1) | a change of the proposer token, the proposer table or the behaviour of a proposer |
| the verdicts, the scope, the causes of a restriction, the brake with two limits (items 2 to 5) | a posture check in Magrathea (ADR-0014): the verdict comes from outside |
| the required verdict, new devices, the pause (item 6, R-8) | settings, commands or software for a device (ADR-0018: no MDM) |
| the key rotation, the exemption, the revocation, the expiry with alerts (item 7, R-12) | a gatekeeper as an object of the network document (ADR-0073) or of the OpenTofu provider |
| the display for the user and the admins, webhooks, metrics, the audit (item 8, R-10, R-11) | a second kind of restriction effect (the effect is the one of plan 47 §4.4) |
| the destinations for the repair (item 9, R-16) and the presence (item 10, R-9) | a gatekeeper for an unmanaged device, a Kubernetes Service, a workload instance, a WireGuard peer, a gateway, an exit node or a bridge host |
| the proof of the device ID on Linux, macOS, Windows and BSD, and `pkg/deviceproof` (item 11, R-13 to R-15) | the proof on Android (question 666, IDEA-0081) |

## 2. The facts of the code (2027-01-01)

- The proposer: `internal/fsm/proposer.go` (operations 90 and 91, `loadProposer`, `verifyProposerChangeSet`,
  `maxProposers = 32`, `MaxProposerLife`; `createProposer` checks a new key against `devices` and `proposers` only,
  lines 102 to 110), `internal/server/proposer.go` (`proposerCaller`, `proposerProcedures` as an allow-list,
  `lookupProposer`, the rate limits), `internal/server/server.go` (`verifyRequest`: a key ID without a device is looked
  up in `proposers`), `internal/admin/proposer.go` (the token `MGP1:`, `ProposerToken` in
  `proto/magrathea/api/v1/config.proto`).
- The consent restriction: the column `devices.consent_restricted_ms` (`internal/fsm/consent.go`: `consentGate`,
  `liftRestrictions`; `internal/fsm/grant.go`). `statemodel.Groups` gives `[mg:new-device]` for an auto-restricted
  device first, then `[mg:restricted]` when the column is set (`internal/statemodel/statemodel.go` lines 73 to 90).
  The blocklist (`internal/server/config.go`, `blocklist`) blocks each operational certificate of such a device that
  has another group than `mg:restricted`, also in `local_issued_certs`. `policy.restrictedHost` gives such a host
  only the server nodes.
- The server nodes accept `mg:restricted` at the API port only when `model.Consent` is true, and `model.Consent` is
  true only when the network has a document (`internal/statemodel/statemodel.go` lines 160 to 165,
  `internal/policy/compile.go` lines 467 to 469).
- The readers of `consent_restricted_ms` (the decision for each one is in §4.4): `statemodel.Groups`,
  `statemodel/services.go` (`serviceHostRule`), `fsm/reporting.go` (`DeviceReporting`), `server/config.go` (the
  blocklist and the local queue), `server/metrics.go`, `server/consent.go` (the audit lines of the leader before and
  after a change), `fsm/consent.go` (the waiting documents, the summary), `fsm/grant.go`.
- The time-based steps of the consent gate run in `COMMAND_TYPE_CONSENT_STEP` (54) with a freshness statement of the
  voters (`applyConsentStep`; `networks.consent_step_ms`), one time in each hour for each network.
- The SCIM brake: `scimDeactivate` (`internal/fsm/scim.go`): `scim_deactivations` in a window, `scim_held`, the event
  `alert.scim_held`, operation 69 `DecideScimHold` (high).
- The owner rule: `ownerRule` (`internal/fsm/review.go`) asks for a second owner only with the gate
  `check/owner-approval` and two or more active owners. It does not make an owner necessary.
- The voters sign entitlements in `COMMAND_TYPE_SIGN_ENTITLEMENTS` (38, `SignEntitlements`,
  `internal/fsm/entitlements.go`).
- The device key: `devices.signing_pubkey` (32 bytes Ed25519 or 65 bytes P-256), `signing_key_id`, `key_epoch`. A
  rotation (`PurposeRotate`, `internal/agent/rotate.go`) keeps the device ID; a new join makes a new device ID.
- The presence: `device_presence` (`internal/fsm/presence.go`), `PresenceOn`, `presenceOf` (`internal/server`).
- `pkg/serviceid/signed` verifies a statement through a manifest chain from a pinned network fingerprint (the model
  for `pkg/deviceproof`).
- The last operation is 123, the last command type is 69, the last migration is 93, the last gate is
  `check/fixes-0.60`. Plan 77 takes migrations 94 to 96, the command type `START_IDENTITY_EPOCH` and the gate
  `services/identity-cert`. Plan 78 can take numbers too. Each step of this plan takes the next free numbers when it
  starts; the numbers below are the expected ones "after plan 77".

## 3. The requirements and the design

| Req. | Design | Code |
|------|--------|------|
| R-1 | The kind `gatekeeper` of the base of machine identities (§4.1): own key, expiry (at most 365 days), creation critical with an owner, a key rotation, the revocation by effect. The allow-list: `SetVerdicts`, `ListVerdicts`, `ListScope`, `GetGatekeeper`, `GetChain`, and `ListPresence` with the right. | `internal/machine`, `internal/server/gatekeeper.go`, `internal/fsm/gatekeeper.go` |
| R-2 | The scope: one group or one profile, without the devices of ADR-0105 item 2 (the view `gatekeeper_scope`, §4.2). The rule of the last active owner (§4.3). A device that leaves the scope loses the cause (§4.4). | `gatekeeper_scope`, `lastOwnerCheck` |
| R-3 | The causes of a device (§4.4): the consent column, the rows of `device_restrictions`, and the computed cause of a new device in a required scope. `ok` deletes only the row of the same gatekeeper. | the view `restricted_devices` |
| R-4 | The brake (§4.5): a limit of one hour and a limit of 72 hours; `gatekeeper_held`; the event `alert.gatekeeper_brake`; `DecideGatekeeperHold`. | `gatekeeperBrake` |
| R-5 | A verdict is a state with a reason code, a text and an optional end; idempotent; `ListVerdicts`; a batch of at most 1000 entries. | `GatekeeperVerdictBatch` |
| R-6 | The batch is signed (purpose `gatekeeper-verdict`) with the network ID, the gatekeeper ID, the device IDs and a time that rises; each node checks it in the state machine (§4.3). | `COMMAND_TYPE_GATEKEEPER_VERDICTS` |
| R-7 | A cause changes `statemodel.Groups`; the agent renews at once (`groupsMatch`); the blocklist and the configuration of each host change with the state. `ok` gives the groups back without a human and a join. | `statemodel.Groups`, `blocklist` |
| R-8 | The mode `required` (§4.6): a fresh `ok`, else a notice, a grace period, then the cause `missing`; a new device `missing` until its first `ok`; the brake stops the required mode; pause and resume. | the gatekeeper step in `applyConsentStep` |
| R-9 | `ListPresence` with the right `presence` and the presence view of the network on (§4.9). | `presenceOf` |
| R-10 | `ConfigBundle.restrictions`; `magrathea status`, the tray, Android, the web GUI of the user; the device list of the admins; webhook events; metrics (§4.10). | the device feature `device/restriction-causes` |
| R-11 | Audit lines for the creation, each change of a verdict, the brake, the held decision, the exemption, the rotation, the pause, the end (§4.10). | `chainEvent` (`internal/fsm/audit.go`) |
| R-12 | `ExemptDevice`, `PauseGatekeeper`, `RotateGatekeeperKey`, `RevokeGatekeeper`; the end of the causes at the revocation and the expiry, with `alert.gatekeeper_ended` (question 659); the alerts before the expiry (§4.7). | operations 124 to 131 |
| R-13 | `magrathea device prove`; the sign purpose `device-proof`; the consent of the user for each audience (§4.11). Not on Android (question 666). | `internal/agent/prove.go` |
| R-14 | `pkg/deviceproof` (offline; the statements `device-key` of a majority of the voters; the longest chain); `ListScope` gives the key epoch and the state (§4.11). | `pkg/deviceproof` |
| R-15 | The device ID stays across a rotation, a new join gives a new ID: already true; a test and the docs. | `internal/agent/rotate.go` |
| R-16 | The destinations for the repair (§4.8): at most 8 for each gatekeeper; the union for a device with only gatekeeper causes. | `policy.compile` |

## 4. The design of the parts

### 4.1 The base of machine identities (ADR-0105 item 1)

- A new package `internal/machine` has the common parts: the kinds (`proposer`, `gatekeeper`), the token codec (the
  prefix `MGP1:` or `MGK1:`, base64url of the token message; the token has the network ID, the network fingerprint,
  the targets with the pins, the ID and the Ed25519 seed), the key ID, and the checks of a new key (a name that is a
  DNS label, a 32-byte key, the expiry after now and at most `MaxLife` = 365 days later, no key of a device or of
  another machine identity). At most 32 active proposers (as today) and 8 active gatekeepers in a network.
- The state: migration 97 (after plan 77) makes the view `machine_identities (id, network_id, kind, name, key_id,
  public_key, expires_ms, revoked_ms)` as a UNION of `proposers` and `gatekeepers`. No data moves; the table
  `proposers` does not change. `createProposer`, `CreateGatekeeper` and `RotateGatekeeperKey` check a new key against
  the view and `devices` (G-17: today `createProposer` reads only `devices` and `proposers`).
- The server: `lookupMachine` replaces `lookupProposer` in `verifyRequest`. It reads the view and gives a
  `machineCaller` (the kind, the ID, the name). The middleware accepts a procedure only when it is in the allow-list of
  the kind (`proposerProcedures` and the new `gatekeeperProcedures`); each other procedure is refused (fail closed).
  The rate limits have a bucket for each kind and identity.
- The admin client: `internal/admin/machine.go` reads both tokens; `internal/admin/proposer.go` keeps its API.
- The token message of a gatekeeper: `GatekeeperToken` in the new `proto/magrathea/api/v1/gatekeeper.proto`, the same
  fields as `ProposerToken` with `gatekeeper_id`. The admin CLI generates the key on the machine of the admin and
  prints the token one time (as `admin proposer create`, and for a rotation).
- The audit: each audit line of a machine identity names the kind and the ID (`proposer:<id>` or `gatekeeper:<id>`).

### 4.2 The state and the wire formats

Migration 97, "gatekeepers" (the next free number after plan 77):

- `gatekeepers (id, network_id, name, public_key, key_id UNIQUE, scope_kind ('group'|'profile'), scope_id, mode
  ('verdict'|'required'), fresh_ms, grace_ms, join_grace_ms, brake_count, brake_percent, window_count,
  window_percent, presence INTEGER, help TEXT, created_by, created_ms, expires_ms, revoked_ms, paused_ms, braked_ms,
  required_stopped_ms, last_time_ms INTEGER, required_from_ms, expiry_alert_ms, UNIQUE (network_id, name))`. The IDs
  have the new prefix `ids.Gatekeeper = "gtk"`.
- `gatekeeper_destinations (gatekeeper_id, target_kind ('device'|'k8s-service'), target_id, proto ('tcp'|'udp'),
  ports TEXT, PRIMARY KEY (gatekeeper_id, target_id, proto))`.
- `gatekeeper_verdicts (gatekeeper_id, device_id, state ('ok'|'restrict'|'pending'), reason, text, time_ms, end_ms,
  result, changed_ms, PRIMARY KEY (gatekeeper_id, device_id))`: the last verdict of each device. `pending` is the
  row that the switch to the mode `required` writes for each device of the scope (§4.6).
- `device_restrictions (device_id, gatekeeper_id, cause ('verdict'|'missing'), since_ms, end_ms, reason, text,
  PRIMARY KEY (device_id, gatekeeper_id))`: the causes of the gatekeepers. The consent cause stays the column
  `devices.consent_restricted_ms` (no data moves).
- `device_exemptions (device_id PRIMARY KEY, until_ms, by_user, reason, count_30d)`.
- `gatekeeper_join_grace (gatekeeper_id, device_id, until_ms, PRIMARY KEY (gatekeeper_id, device_id))`.
- `gatekeeper_restricts (gatekeeper_id, device_id, at_ms)`: the causes that started in the last 72 hours (the brake).
- `gatekeeper_held (gatekeeper_id, device_id, held_ms, reason, text, end_ms, PRIMARY KEY (gatekeeper_id,
  device_id))`.
- The view `gatekeeper_scope (gatekeeper_id, device_id)`: the devices of the group or the profile of each gatekeeper
  that is not revoked, without the devices of ADR-0105 item 2 (no row in `k8s_proxies`, `workload_instances`,
  `unmanaged_devices`, `wireguard_peers`; not a gateway, an exit node, a bridge host or a destination for the repair).
- The view `gatekeeper_causes (gatekeeper_id, device_id, computed)`: the causes of the gatekeepers, also of a device
  with an exemption. Each rule about the causes reads this view (the review, the class of an operation, the display;
  S-667):
  - a row in `device_restrictions` whose device is in `gatekeeper_scope` of that gatekeeper (`computed` 0);
  - (the new device, question 664) the device is in the scope of a gatekeeper in the mode `required` that is not
    paused and not stopped, it has no row in `gatekeeper_join_grace`, and it has no row of this gatekeeper in
    `gatekeeper_verdicts`, or a row `restrict` that gave no cause yet (S-668; `computed` 1). Not computed: the results
    `last-owner`, `ended` and `dropped`, and a held verdict.
- The view `gatekeeper_deadlines (gatekeeper_id, device_id, deadline_ms)`: the devices of a required scope without a
  cause and without a held verdict that wait for a fresh `ok` (§4.6).
- The view `restricted_devices (device_id)`: a device with `consent_restricted_ms IS NOT NULL`, or a device in
  `gatekeeper_causes` without an exemption.
  "No exemption" is: no row in `device_exemptions` with `until_ms` > `networks.consent_step_ms` (G-11: the view
  compares only values of the state, so each node gets the same result; the step deletes the ended rows).

Migration 98, "device key statements" (step h): `device_key_signatures (device_id, voter_id, key_epoch,
valid_until_ms, signed BLOB, PRIMARY KEY (device_id, voter_id))`.

The Raft command (`proto/magrathea/raft/v1`): `COMMAND_TYPE_GATEKEEPER_VERDICTS` (the next free type after plan 77,
expected 71), node-signed, payload `GatekeeperVerdicts { magrathea.sign.v1.Signed batch = 1; }`. The body
`GatekeeperVerdictBatch { uint32 version = 1; string network_id = 2; string gatekeeper_id = 3; int64 time_ms = 4;
repeated Verdict verdicts = 5; }` and `Verdict { string device_id = 1; string state = 2; string reason = 3; string
text = 4; int64 end_ms = 5; }`. No sequence number (question 663). `SignEntitlements` gets `repeated
magrathea.sign.v1.Signed device_keys = 2` (the statements `DeviceKeyStatement`, §4.11); no new command type.

The operations (the next free numbers when step b starts; today 124 to 131): `CreateGatekeeper`, `SetGatekeeper`,
`RotateGatekeeperKey`, `PauseGatekeeper`, `ResumeGatekeeper`, `RevokeGatekeeper`, `ExemptDevice` (also its end),
`DecideGatekeeperHold`. The classes are in §4.7.

The sign purposes (`internal/sign`): `gatekeeper-verdict` (the batch, signed by the gatekeeper key), `device-key`
(the statement of a voter), `device-proof` (the statement of the agent). The agent signs `device-proof` only for its
own code and for the local API of §4.11, never for a request of a server node.

The Connect service `GatekeeperService` (`proto/magrathea/api/v1/gatekeeper.proto`): `SetVerdicts`, `ListVerdicts`,
`ListScope`, `GetGatekeeper`, `GetChain`, `ListPresence`. The admin API (`admin.proto`): `Gatekeeper` (the settings,
the state: active, paused, braked, required stopped, revoked, expired; the counts), `ListGatekeepers`,
`ListHeldVerdicts`, and in `DeviceInfo` the list `restrictions` (the same message `Restriction` as in the bundle).
The bundle (`enroll.proto`): `ConfigBundle.restrictions = 26` (the next free field), `Restriction { string cause = 1
(consent, gatekeeper, missing); string gatekeeper = 2 (the name); int64 since_ms = 3; int64 end_ms = 4; string reason
= 5; string text = 6; string help = 7; int64 deadline_ms = 8 (a notice of the required mode); bool exempt = 9; }`.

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
     the time of item 3.
  2. The signature of the batch with the current key of the gatekeeper (purpose `gatekeeper-verdict`); the network
     ID and the gatekeeper ID of the body are the ones of the state.
  3. The time (question 663): `time_ms` > `gatekeepers.last_time_ms`, not more than `timeToleranceMs` after the time of
     the check and not more than 10 minutes before it; then `last_time_ms = time_ms`. An old or repeated batch is
     refused as a whole. The answer of a refusal by the time has this time (G-16), so that the operator of the other
     system sees a clock that is wrong. The time of the check is `a.hwm`, or the seal of the entry when the seal is
     later: in a quiet network `a.hwm` can be some days old (a follower seals only its renewals). One node selects its
     seal, so the seal counts at most 3 hours after the later one of `a.hwm` and the last consent step
     (`consent_step_ms`: a majority of the voters signs this time each hour). Thus one false node with the key of the
     gatekeeper can move `last_time_ms` approximately 3 hours ahead, not more, and a rotation of the key sets it back
     (S-666). The window bounds only the time of the apply, not what a client signs: the client takes `last_time_ms`
     from a server node, so it refuses a time that is more than the tolerance after its own clock and signs nothing
     (§4.13).
  4. For each entry: a device ID of `devices` in the network (else `unknown-device`; a server node is never in
     `devices`); the state `ok` or `restrict`; the reason `[a-z0-9-]{1,32}`; the text plain text of at most 200
     characters (`textsafe`); `end_ms` 0 or after `time_ms` and at most 365 days later.
  5. `ok` (G-04): delete the row of this gatekeeper in `device_restrictions` and in `gatekeeper_held`, also when the
     device is not in the scope any more. Nothing else.
  6. `restrict`: the device must be in `gatekeeper_scope` (else `outside-scope`, or `carries-traffic` for a device of
     ADR-0105 item 2 with such a role). When the device is not active or operational (pending, quarantined,
     suspended, lapsed, revoked), the verdict is recorded and gives the cause when the device becomes active again.
     The rule of the last active owner: when the owner of the device is an active owner and no other active owner has
     an active device that can call the API (no unmanaged device, no Kubernetes Service, no workload; S-674) and that
     is not in `restricted_devices` after this entry, the verdict is recorded at
     once with the result `last-owner` and gives no cause yet; the step checks it again each hour and writes the cause
     when the rule permits. Then the brake (§4.5). Then the row in `device_restrictions` (cause `verdict`; a `missing`
     row of the same gatekeeper becomes `verdict`).
  7. `gatekeeper_verdicts` gets the entry. An audit line and a webhook event only when the state of the device
     changed (idempotent).
- A paused gatekeeper: its `restrict` entries are recorded in `gatekeeper_verdicts`, but they give no new cause; its
  `ok` entries apply. `ResumeGatekeeper` applies the recorded `restrict` entries through the brake.
- A false node can answer "applied" and not submit (A6, G-12): the client `magrathea gatekeeper sync` reads the
  results with `ListVerdicts` from another server node after each batch, and reports a difference.
- The rule of the last active owner is checked at the verdict and in the step, not in the view (G-09). The reason: a
  rule in the view must read the roles and the devices of all owners at each read of `statemodel.Groups` and of the
  blocklist, and the new-device cause of §4.4 can still restrict a new device of an owner. The way out is always
  there: a restricted device reaches the API of the server nodes (`mg:restricted`, G-01), so an owner exempts the
  device or pauses the gatekeeper from the restricted device. The VM test (§6, item 8) shows this.

### 4.4 The causes (question 657) and the readers of the restriction

- A device has the causes: `consent` (the column), one row of `device_restrictions` for each gatekeeper (`verdict` or
  `missing`), and the computed `missing` of a new device in a required scope (§4.2). Each cause ends alone: the
  acceptance ends `consent`; `ok` ends the row and the computed cause of its gatekeeper; the end of a verdict, the
  revocation and the expiry of a gatekeeper end its rows.
- A device that leaves the scope (G-04): the view ignores the row at once; the step deletes it with an audit line and
  the event `gatekeeper.released`. The review of a change set that takes a restricted device out of a scope (a group, a
  profile, the owner; also a device with the computed cause) shows the devices, and the change set has at least the
  class high. A restricted device of the author needs an approver who is not the author, as the exemption (G-11, S-667).
  A change that adds members to a scope is an ordinary change (also of a proposer); its review shows the number of
  devices that enter a required scope and become restricted.
- An exemption (§4.7) holds all gatekeeper causes of the device until its end; it does not hold `consent`.
- A lapse, a suspension and a revocation are device states, not causes: no verdict changes them.
- `statemodel.Groups` (G-06): a device in `restricted_devices` gets `[mg:restricted]` before the check of the
  auto-restriction (`mg:new-device`), so a cause wins. The blocklist then blocks a certificate with `mg:new-device` of
  a restricted device (its rule: each operational certificate with another group than `mg:restricted`).
- The server nodes accept `mg:restricted` at the API port when the network has a document or a gatekeeper that is not
  revoked (G-01: `model.Consent` after the gate `gatekeeper/verdicts`). Without this, a restricted device of a network
  without a document reaches no server node, and it can not renew or see the reason.
- The readers of `consent_restricted_ms` (G-05), each with its decision:

| Reader | Decision |
|--------|----------|
| `statemodel.Groups` (`statemodel.go`) | the view `restricted_devices` |
| `serviceHostRule` (`statemodel/services.go`) | the view: a restricted host serves no device service, and its service identities end (a test) |
| `DeviceReporting` (`fsm/reporting.go`) | the view: a restricted device does not report |
| the blocklist and the local queue (`server/config.go`) | the view |
| the metric (`server/metrics.go`) | the view, with the label `cause` |
| the audit lines of the leader (`server/consent.go`) | stays consent only: the state machine writes the lines of the gatekeepers |
| the waiting documents and the summary (`fsm/consent.go` lines 998, 1173, 1242) | stays consent only: they show the state of the documents |
| the grant (`fsm/grant.go`) | stays consent only: it sets and ends only the consent cause |
| `statemodel/wireguard.go` (the peers) | no change: a peer is never in a scope |

### 4.5 The brake (R-4; question 665)

- The limits of a gatekeeper with the scope size S (the devices in `gatekeeper_scope`):
  - one hour: L1 = max(`brake_count`, ⌊`brake_percent` × S / 100⌋);
  - 72 hours: L72 = min(500, max(1, ⌊S / 2⌋), max(`window_count`, ⌊`window_percent` × S / 100⌋)). The value 1 for a
    scope of one device is a small default of this plan: else a gatekeeper of one device could never restrict it.
  - the whole network (question 672): the rows of `gatekeeper_restricts` of all gatekeepers of the network in the
    last 72 hours are at most 1,000 (`LN`). Over `LN`, a new cause of each gatekeeper is held as over L72.
- Each new cause of a gatekeeper (a `restrict` that adds a row, or a `missing` of the step after a stale `ok`) first
  deletes the rows of `gatekeeper_restricts` older than 72 hours (the time of the state), then counts the rows of the
  last hour and of 72 hours, and the rows of all gatekeepers of the network. When a count is at least its limit, the
  entry goes into `gatekeeper_held`, `braked_ms` is set, and the state machine writes the audit line and the event
  `alert.gatekeeper_brake` (one time until the decision). Else the row goes into `gatekeeper_restricts` too.
- The computed cause of a new join (question 664) is not counted: the device never had the groups, so it is no
  reduction (ADR-0104) and no loss of access. A device that enters the scope with a change set is not counted: a person
  saw it in the review. Such a device had its groups, so its cause is a reduction.
- An automatic change of a scope (S-685): SCIM, the identity rules of a login and the refresh of the accounts change
  the members of a group without a change set (`internal/fsm/gatekeeper_auto.go`). Each device that gets a cause in this
  way is restricted until its first `ok` (ADR-0105 item 6), and it counts in the brake, with the audit line and the
  event `gatekeeper.restricted`. When the devices of one change go over L1, L72 or `LN`, the mode `required` stops as
  for a broken watcher (below): no device of the change stays restricted, and a person resumes the mode. The audit
  line `gatekeeper.brake` has the number of these devices (`entered`). After the resume, each device has the full
  deadline (§4.6). The device that joins with the login is a new join. A device that leaves the scope in this way loses
  its cause at once, with the audit line and the event `gatekeeper.released`, and without a review.
- While `braked_ms` is set, each new `restrict` and `missing` goes into `gatekeeper_held`; `ok` applies and deletes a
  held entry of the same device.
- A brake because of `missing` entries (G-08) also sets `required_stopped_ms`: the required mode stops (no new
  `missing`, no computed cause of new devices) until `ResumeGatekeeper` (high). Thus a broken watcher of the other
  system can not restrict 10 more devices each hour after each drop.
- `DecideGatekeeperHold` (the approver roles): apply (high) makes the causes of all held entries and ends the brake;
  drop (low) deletes them and ends the brake. An apply that goes over L72 needs an owner as the author or an
  approver. The review of an apply shows the number of devices and the warning of the identity limit (plan 77).
- The defaults: `brake_count` 10, `brake_percent` 2, `window_count` 30, `window_percent` 5. The limits of the
  settings: `brake_count` 1 to 100, `brake_percent` 0 to 20, `window_count` 1 to 500, `window_percent` 0 to 50. A
  higher value is a weaker brake (§4.7).

### 4.6 The required verdict, new devices and the pause (R-8; question 664)

- The mode `required` has `fresh_ms` (default 24 h, 1 h to 30 days), `grace_ms` (default 7 days, 1 day to 30 days)
  and `join_grace_ms` (default 0, at most 7 days). `required_from_ms` is the time of the switch to the mode (the time
  of the state).
- The switch to the mode (at the creation or with `SetGatekeeper`) writes a row `pending` with `time_ms` =
  `required_from_ms` in `gatekeeper_verdicts` for each device of the scope. These devices follow the step (a notice,
  then the grace period), so the switch does not restrict the whole scope at once.
- A new device (question 664): a device of the scope without a row of this gatekeeper (a new join, or a device that
  enters the scope later) has the computed cause `missing` until its first `ok` (§4.2). With `join_grace_ms`, the
  enrollment command writes a row in `gatekeeper_join_grace` with its end (after the identity rules of the login); the
  grace is only after a join, not after a change of the groups. The documentation says that the mode `verdict` alone
  does not stop a new join of a restricted user: the new device has a new ID.
- The gatekeeper step (`gatekeeperStep`, in `applyConsentStep` after the gate, with the time of the voters) does, for
  each gatekeeper of the network:
  - the expiry: the alerts `alert.gatekeeper_expiring` 30 and 7 days before the expiry (`expiry_alert_ms`); an
    expired gatekeeper ends as a revoked one (§4.7);
  - the alert `alert.gatekeeper_paused` one time each day while a gatekeeper is paused;
  - the end of the verdicts: a row of `device_restrictions` with `end_ms` ≤ now goes;
  - the rows of devices that left the scope (§4.4) and the ended rows of `gatekeeper_join_grace` and
    `device_exemptions`;
  - in both modes, the `restrict` verdicts of devices of the scope that gave no cause yet (S-668): `last-owner` (the
    rule permits it now), `outside-scope` and `carries-traffic` (the device entered the scope later), and a device that
    left the scope with its cause and came back. They go through the brake and the rule of the last active owner. In
    the mode `required`, a device with the computed cause is restricted already, so its cause is not counted. The
    resume and the switch to the mode `required` do the same at once, and there each cause is counted;
  - for the mode `required` and a gatekeeper that is not paused or stopped: each device of the scope without a fresh
    `ok` gets a notice `fresh_ms` after the start of its deadline (the deadline = the start + `fresh_ms` + `grace_ms`,
    in the bundle); after the deadline, the cause `missing`, through the brake and the rule of the last active owner.
    The start is the time of the last `ok` or `pending`, or, for a `restrict` that ended or that a person dropped, the
    time of the end or the drop (S-668); it is never before `required_from_ms` (S-669).
- A fresh `ok` ends the cause `missing` at once, also the computed cause: the result is `applied`, with the audit line
  and the event `gatekeeper.released`.
- The pause: no new cause of the gatekeeper, no `missing` and no computed cause; the existing rows stay (question 669).
  The resume sets `required_from_ms` to the time of the resume and writes `pending` for the devices without a row. The
  deadline of each device starts at `required_from_ms` or later, also with an old `ok` (S-669), so a long pause does not
  restrict the whole scope at once.

### 4.7 The human keeps control (R-12; questions 663, 669)

- `CreateGatekeeper` (critical): the name, the public key, the scope, the mode and its times, the two limits of the
  brake, `presence`, the help text (plain text, at most 200 characters), the destinations, the expiry. The change set
  needs an owner as the author or as an approver (G-10: a new rule in the review, in addition to `ownerRule`; it also
  applies with one owner). The review warns when the mode is `required` and the gatekeeper has no destination for the
  repair (G-08: a device in the cause can then not reach the other system, if that system is only in the overlay).
- `SetGatekeeper`: the class comes from the effect. Critical with an owner as the author or an approver: a larger scope
  (another group or profile), a weaker brake, `presence` on, a new or larger destination, a later expiry, the mode
  `required` on, a longer `join_grace_ms`. A change that ends or can end restrictions, or that holds the new ones, has
  the class of the operation with the same effect (S-665, S-667): high when the gatekeeper has an active cause or the
  mode `required`, as `RevokeGatekeeper` (an earlier expiry) and `PauseGatekeeper` (the mode `required` off, a lower
  limit of the brake; in the mode `required` a longer `fresh_ms` or `grace_ms`). Medium: all other changes (the help
  text, `presence` off, a removed destination, a shorter time of the mode `required`), and these changes without an
  active cause.
- `RotateGatekeeperKey` (critical with an owner; question 663): a new public key (checked as in §4.1); the old key is
  refused at once; the causes and the verdicts stay; `last_time_ms` becomes the time of the state (S-666). The admin CLI
  prints the new token.
- `PauseGatekeeper` and `RevokeGatekeeper` (question 663): high when the gatekeeper has an active cause (a row of
  `device_restrictions` or a computed cause) or the mode `required`, else low. `ResumeGatekeeper` is high.
- The revocation: the key is refused at once; its rows of `device_restrictions`, `gatekeeper_held`,
  `gatekeeper_restricts` and `gatekeeper_join_grace` go; `alert.gatekeeper_ended` with the number of devices whose
  restriction ended (question 659). The expiry in the step does the same.
- `ExemptDevice` (medium, an owner or an admin, the step-up; question 669): `until_ms` at most 7 days later (default
  24 hours), a reason. An exemption of a device of the author needs an approver who is not the author, also when the
  risk class alone does not need one (G-11). A second exemption of the same device in 30 days gives the alert
  `alert.gatekeeper_exemption_repeated`. The end of an exemption is low. The device gets the groups back at once; new
  verdicts are still recorded, and they apply after the end.

### 4.8 The destinations for the repair (R-16; question 669)

- A destination is a device or the device of a Kubernetes Service of the network, with a protocol and at most 8 ports.
  A server node is not a destination: a restricted device already reaches the API of the server nodes.
- A destination is never in a scope (G-14): `CreateGatekeeper` and `SetGatekeeper` refuse a destination in the scope
  of a gatekeeper of the network, and a change that adds a destination to a scope is refused (`carries-traffic`).
- The policy compiler (`internal/policy`): for each device whose causes are only gatekeeper causes that name
  destinations, the union of these destinations. The rules use the certificate name of the restricted device (`host:`
  rules), not a group: no new `mg:` group (ADR-0104 fact 1 stays). The device gets outbound rules to the
  destinations; each destination gets inbound rules from the names. A device with the cause `consent` gets no
  destination.
- The number of rules grows with the restricted devices; the limit of 72 hours limits the growth. The compile test
  measures 1000 restricted devices with 8 destinations.

### 4.9 The presence (R-9)

- `ListPresence` needs `gatekeepers.presence` and `PresenceOn` of the network. It gives, for each device of the scope,
  the newest `seen_ms` of the server nodes (`presenceOf`), rounded as the admin view of plan 33. Else the answer is
  `PermissionDenied` with the reason.
- The privacy page and the generated privacy notice of plan 47 list the verdicts, their texts and the presence for a
  gatekeeper.

### 4.10 The display, the events and the audit (R-10, R-11)

- The bundle: `ConfigBundle.restrictions` for the device (all causes, the exempt flag, the notices of the required
  mode). The help text and the text of the gatekeeper are plain text; a client never loads an address from them.
- The agent: `GetStatusResponse` (`proto/magrathea/local/v1/local.proto`) gets the list. `magrathea status` shows
  "restricted by <gatekeeper> since <time>", then "Message of <gatekeeper>, not verified: <text>" (G-15), then "Help:
  <help>", and a notice with the deadline. The tray shows a notification at a new cause and an item in the menu.
  Android (`mobile/` and the status screen) and the web GUI of the user (the page of the device) show the same list
  with the same label.
- The admins: the device list and the device page show the causes (CLI, web GUI, TUI, MCP, Android admin through the
  web GUI of plan 46). The page of a gatekeeper shows its scope, its mode, its brake with the counts of both limits,
  the held entries, the state (paused, braked, required stopped) and the expiry.
- The webhook events (`internal/hookevent`): `gatekeeper.restricted`, `gatekeeper.released` (the last cause of the
  gatekeeper on a device ended), `alert.gatekeeper_brake`, `alert.gatekeeper_ended`, `alert.gatekeeper_expiring`,
  `alert.gatekeeper_paused`, `alert.gatekeeper_exemption_repeated`. At most `maxWebhookObjects` devices in one event,
  as `consent.restricted`.
- The metrics (`internal/server/metrics.go`): the existing gauge of the restricted devices gets the label `cause`
  (`consent`, `gatekeeper`); `magrathea_gatekeeper_verdicts_total{gatekeeper, result}` on each node;
  `magrathea_gatekeeper_braked{gatekeeper}`.
- The audit log: the operations as each change set; the state machine writes the lines of the command and the step
  (a change of a verdict, a new or ended cause, the brake, the stop of the required mode, the expiry).

### 4.11 The proof of the device ID (R-13, R-14, R-15)

- The statement of the voters (question 669): each voter signs, in the job that signs the entitlements,
  `DeviceKeyStatement { version, network_id, device_id, signing_pubkey, key_epoch, voter_id, time_ms, valid_until_ms
  }` (purpose `device-key`, `valid_until_ms` as `SignedValidity`) for each active device in the scope of an active
  gatekeeper, at a new key epoch and before the end of its last statement. `applySignEntitlements` stores them in
  `device_key_signatures` (the newest for each voter). A majority keeps a false node out (A6).
- The device API: `GetOwnKeyStatements` (a signed request of the device) gives the statements of its device.
- The agent: `magrathea device prove -audience <name> -data <hex of SHA-256> -nonce <hex> [-yes]` calls the local API
  `ProveDevice`. The agent checks the audience (a DNS label), the data (32 bytes), the nonce (16 to 64 bytes). The
  first proof for an audience needs the consent of the user: the CLI shows the audience and asks (or `-yes` for a
  script of root), and the local API needs the new polkit action for the proof (as the action `grant`). The agent
  records the audience in its state; `magrathea device prove -forget <audience>` withdraws it. A user who did not join
  needs the action `prove-other` for each proof, also after the consent (S-675). The agent signs
  `DeviceProofBody { version, network_id, device_id, key_epoch, audience, data, nonce, time_ms }` (purpose
  `device-proof`) and prints `MGD1:<base64url of DeviceProof { body, key_statements }>`. Linux, macOS, Windows and
  BSD (the same Go code); not Android (question 666, IDEA-0081).
- `pkg/deviceproof` (public, API version 0, as `pkg/serviceid/signed`): `New(Policy{Pin, Chain, Audience, MaxAge,
  Nonces, Now})`, `Verify(proof, data) (Result, error)`, `VerifyNonce(proof, data, nonce)` (also the nonce of the
  own request; `verify-proof -nonce`). The checks, each with a `Reason`: the chain to the pin; a
  majority of the voters of the current manifest signed the same key and key epoch, not expired; the device signature
  with this key; the network ID; the audience; the data; the time (at most `MaxAge` old, default 5 minutes; at most 1
  minute in the future); the nonce was not used (`Nonces`, an interface; the default is a store in memory for
  `MaxAge`). The verifier keeps the longest chain that it saw and refuses a shorter one (G-13), so an old chain with
  old voters does not come back. No field is used before all checks pass. A fuzz target. The documentation says that a
  proof says "this device had this key", not "this device is active": the other system reads the state with
  `ListScope`.
- A new key and a removed device: `ListScope` gives for each device of the scope the ID, the name, the state, the key
  epoch, the key ID and whether this gatekeeper restricts the device (not the causes of the documents and of the other
  gatekeepers; S-677). The other system keeps the device ID; a higher key epoch is a rotation (no new proof); a
  device that is not in the list left the scope or was removed. `GetChain` gives the chain file for the verifier.
- R-15: a test in `internal/agent` (a rotation keeps the ID, and the new key gets new statements) and in
  `internal/server` (a new join gives a new ID); the docs state it.

### 4.12 The interplay with ADR-0104 and plan 77

- A restriction is a reduction (question 651: "the restriction"). Each new cause of a gatekeeper on a device that had
  its groups makes one row in the list of each service with the identity until its end (approximately 3 days with the
  defaults). The end of a cause gives the groups back: no reduction. The computed cause of a new join is no reduction
  (the device never had the groups). The computed cause of a device that enters a required scope later is a reduction:
  the device had its groups. SCIM and the identity rules can move at most as many devices as the brake permits (§4.5);
  a change set has the review and the limit of plan 77.
- The limit of 72 hours (question 665) keeps the rows of one gatekeeper at most 500, and the limit of the network
  (question 672) keeps the rows of all gatekeepers at most 1,000, far below the limit of 2000.
  The epoch of plan 77 can not replace a restriction (it is not a group reduction; IDEA-0080).
- Plan 77 step b: the triggers of `identity_dirty` must also be on `device_restrictions`, `device_exemptions`,
  `gatekeeper_verdicts`, `gatekeeper_held`, `gatekeepers` (the scope, the mode, the pause) and the consent column. The
  parity test of plan 77 §6 must include `COMMAND_TYPE_GATEKEEPER_VERDICTS`, the new operations and the gatekeeper step.
  The oracle test of plan 77 gets a restriction, an exemption and a device that leaves a scope.
- The order: plan 77 and this plan change `statemodel.Groups`, `SignEntitlements` and the triggers. Step b of this
  plan comes after step b of plan 77, and step h after the changes of plan 77 to `SignEntitlements`.

### 4.13 The client of a gatekeeper

- `magrathea gatekeeper` (the token from `-token-file` or `MAGRATHEA_GATEKEEPER_TOKEN`): `verdict -device <id>
  (-restrict | -ok) [-reason] [-text] [-end]`, `sync -file <json>` (a batch, then the check of the results on another
  node, §4.3), `verdicts`, `scope`, `presence`, `chain`, `verify-proof -audience -data <proof>` (the package of
  §4.11). The time of a batch is the clock of the client, at least 1 ms after the time of its last batch; a refusal by
  the time shows the time of the state.
- The rate limits on each node: 120 calls at once, then one each 30 seconds; of these 60 `SetVerdicts` at once, then one
  each minute.

## 5. The steps

Each step ends with a working and tested state, with its documentation in the same commit. Each behaviour starts with
a test that fails. Before each commit: `go test` of each changed package and of `internal/mcp` (`TestParity`),
gofmt, the lint (also with `--build-tags magrathea_agent` for `cmd/magrathea`). The sizes are estimates of the new and
changed lines with the tests. All steps are in 0.60 (question 662).

- [x] **(a) The base of machine identities.** `internal/machine`; the view `machine_identities` (the first part of
  migration 97); `lookupMachine` and the allow-list of each kind in `internal/server`; `internal/admin/machine.go`;
  the key check of `createProposer` reads the view (G-17). The proposer moves to the base without a change of its
  behaviour. Tests: the existing proposer tests pass unchanged; a procedure outside the allow-list of the kind is
  refused; a key of a device or of a gatekeeper can not be a proposer, and the reverse. Docs: none (no behaviour
  change). Size: approximately 450 lines.
  Done (2027-01-02). Deviations: the test "a key of a gatekeeper can not be a proposer, and the reverse" is in step
  b (no gatekeeper exists in step a); the token message `GatekeeperToken` and the ID prefix `gtk` are in step a (the
  admin client reads both tokens); the audit lines of the proposer do not change (no behaviour change; the kind in
  the audit line comes with the audit lines of the gatekeeper, step c); the rate limits of the proposer keep their
  buckets (the IDs of the kinds have different prefixes, so each identity has its own bucket). A device can still
  enroll with the key of a machine identity: the server finds the device first, so only the holder of the seed can
  block its own identity (no change of the enrollment).
- [x] **(b) The state and the causes.** Migration 97; the gate `gatekeeper/verdicts`; `CreateGatekeeper`,
  `SetGatekeeper`, `RotateGatekeeperKey`, `PauseGatekeeper`, `ResumeGatekeeper`, `RevokeGatekeeper` with their classes
  and the rule "an owner as the author or an approver"; the views `gatekeeper_scope` and `restricted_devices`; the
  readers of §4.4 (the table); `model.Consent` with a gatekeeper (G-01); the cause before `mg:new-device` (G-06); the
  refusal of a traffic role for a device in a scope; the triggers of plan 77. Tests (first failing): a row in
  `device_restrictions` gives `[mg:restricted]`; a cause wins over the auto-restriction, and the blocklist blocks the
  certificate with `mg:new-device`; a network with a gatekeeper and no document: a restricted device reaches the API
  port; a consent cause and a gatekeeper cause: the end of one keeps the restriction; a restricted host serves no
  device service; `DeviceReporting` refuses a restricted device; a device that leaves the scope loses the cause; the
  review of such a change is high; each operation refused before the gate; the class of each change of
  `SetGatekeeper`, of the pause and of the revocation (by effect); the owner rule with one and with two owners; the
  rotation (the old key refused, the causes stay); the revocation ends the causes with the alert; `FuzzApply` with the
  new operations; a snapshot and a replay give the same state (`agreement_test.go`). Docs: none yet (no way to make a
  verdict). Size: approximately 1,700 lines.
  Done (2027-01-02). Deviations and small defaults: migration 97 has all tables and views of §4.2 (the view
  `machine_identities` of step a changes in the same migration: no release has it), and two more views:
  `gatekeeper_members` (the devices of a scope) and `device_exempt` (an exemption until the next consent step). A
  destination for the repair is refused until step g. In the operation, a count or a time of 0 gets its default; a
  percent of 0 stays 0 (the defaults 2 and 5 come from the CLI, step f1). `SetGatekeeper` replaces all settings. The
  mode required: the switch to it and `ResumeGatekeeper` write the rows "pending" of the scope; the switch back deletes
  them; the view has the computed cause too. The owner rule: an active owner is the author or an approver; the
  break-glass path passes; a change set of version 1 with such an operation needs an active owner among the approvers
  too. The review also warns for a device that becomes restricted and for the mode required without a destination;
  a device that leaves the scope with its cause makes the review high. The readers of the gatekeeper tables read them
  only after the gate (a node before the gate has the order of 0.59). The identity triggers also cover the traffic
  roles and the unmanaged devices (they leave a scope); a change of a gatekeeper marks all devices of its network. A
  traffic role is refused only when it is new (an existing gateway, exit node or bridge stays). The alert
  `alert.gatekeeper_ended` has the gatekeeper and at most 20 devices with their names (no count). MCP: the create and
  the rotation are refused by the guard rail (the token is a secret), the other four are proposals that a person
  approves. The metric of the restricted devices does not change until step e. The replay and snapshot test is in
  `gatekeeper_test.go`, not in `agreement_test.go`; the tests write rows of `device_restrictions` directly (no verdict
  yet). Docs: the alert in `doc/admin/webhooks.md` and `CHANGELOG.md`.
- [x] **(c) The verdicts and the client CLI.** The proto of §4.2 (`gen-proto`); `COMMAND_TYPE_GATEKEEPER_VERDICTS`;
  `applyGatekeeperVerdicts` with the checks of §4.3; `GatekeeperService` (`SetVerdicts`, `ListVerdicts`, `ListScope`,
  `GetGatekeeper`, `GetChain`); the rate limits; the webhook events `gatekeeper.restricted` and `gatekeeper.released`;
  the audit lines; the client `magrathea gatekeeper` with the check on another node. Tests: each check of §4.3 (a
  table test: a false signature, the old key after a rotation, another network, an old and a repeated time, a time too
  old and in the future with the time of the state in the answer, a server node, a device outside the scope, a
  Kubernetes Service, a gateway, the last active owner and its later cause in the step, an `ok` for a device outside
  the scope, an `ok` does not end a consent cause or a cause of another gatekeeper); idempotent (no audit line for a
  repeated state); a batch with refused and applied entries; the end of a verdict; `FuzzGatekeeperBatch`; the client
  reports a difference of a false "applied". Docs: `doc/admin/gatekeepers.md` (new: the concept, the scope, the
  verdicts, the causes, a sequence diagram from the verdict to the blocklist), `doc/admin/webhooks.md`,
  `CHANGELOG.md`. Size: approximately 1,500 lines.
  Done (2027-01-02). Deviations and small defaults: the signed body is in `sign.proto` (`GatekeeperVerdictBatch`,
  `GatekeeperVerdict`, the purpose `gatekeeper-verdict`); the limits and the check of the form are in
  `internal/machine` (the client uses them too, and `internal/admin` does not import `fsm`). The reason is necessary
  only for `restrict`. An invalid entry (`invalid-state`, `invalid-reason`, `invalid-text`, `invalid-end`) and an
  unknown device (also a server node) get a result and no row; a device two times in a batch refuses the whole batch.
  The results: `applied`, `unchanged`, `recorded` (a paused gatekeeper), `last-owner`, `outside-scope`,
  `carries-traffic`, `unknown-device`, `ended`. A `restrict` of an inactive device writes the cause at once. Step c
  has a minimal `gatekeeperStep` in the hourly consent step: the end of a verdict (at the next step, not at the exact
  time) and the retry of the `last-owner` entries; step d adds the rest. The state machine writes the audit lines
  (the actor is the gatekeeper ID; the details have `kind` and the name of the gatekeeper), only when the state of
  the device changes; the audit lines of a proposer get `"kind":"proposer"` in the details (no new actor). The last
  owner rule follows the words of ADR-0105. The time window uses the time of the state (`hwm`); a refusal of the
  time has the header `Magrathea-State-Time-Ms`. Before the gate, `GatekeeperService` answers `Unimplemented`. The
  client is only in the full build (like `config`) and has two more commands: `show` and `chain -out`; `presence`
  and `verify-proof` come with steps g and h. The identity oracle does not change (the causes were there in step b;
  the parity hook covers command 71). A known limit: `SetVerdicts` reads the result of each entry from the row with
  the time of the batch; a later batch of the same gatekeeper at the same moment can make it `unknown-device` (the
  client check on another node shows it). No metrics (step e); no admin command that makes a gatekeeper (step f1):
  `doc/admin/gatekeepers.md` says this.
- [x] **(d) The brake, the required mode, the exemption, the alerts.** §4.5 to §4.7: both limits, the held entries,
  `DecideGatekeeperHold`, the stop of the required mode; the gatekeeper step (the expiry with the alerts, the pause
  alert, the end of the verdicts, of the grace and of the exemptions, the rows outside the scope, the required mode
  with `pending`, the notice and `missing`); the computed cause of a new device and the join grace; `ExemptDevice`
  with the rule of the own device and the alert of a repeated exemption. Tests: the limit of one hour at the count and
  at the percent; the limit of 72 hours (a slow drain of 10 each hour stops at L72; a scope of 10 stops at 5; a scope
  of 1 permits 1; the cap of 500); `ok` during the brake; apply and drop; an apply over L72 needs an owner; a brake by
  `missing` stops the required mode until the resume; a new device is restricted until its first `ok` and is not
  counted; the join grace; a device that enters the scope by a group change; the switch to the mode writes `pending`
  and restricts nobody at once; a fresh `ok` ends `missing`; the pause and the resume; the alerts 30 and 7 days before
  the expiry and while paused; the expiry ends the causes with the alert; an exemption holds the gatekeeper causes and
  not the consent cause; the exemption ends by `consent_step_ms`; the own device needs a second person; the step with
  the time of the voters (a fake freshness). Docs: `doc/admin/gatekeepers.md` (the brake, the required mode, new
  devices, "the mode `verdict` alone does not stop a new join", a state diagram of the causes of a device),
  `doc/admin/runbooks.md` (a gatekeeper that restricts too many devices: pause, drop the held entries, rotate, revoke;
  a stolen token: rotate at once). Size: approximately 1,600 lines.
  Done (2027-01-02). First the finding of step c: a replaced entry of a batch gets the result `superseded` (a row
  with a later time), not `unknown-device`; the client check treats it as recorded. Operations 130 `ExemptDevice` and
  131 `DecideGatekeeperHold`; no migration. Deviations and small defaults: the brake is in `startCause` after the rule
  of the last owner (the new result `held`; a drop gives `dropped`); the limit of the network holds as L72. A held
  missing verdict has an empty reason in `gatekeeper_held` (a `restrict` always has one), and a `missing` row has an
  empty reason and text. A `restrict` of a device with the computed cause (a new device) is no new cause: the computed
  cause becomes a row and the restrict changes it (not held, not counted). The apply of the held entries skips a device
  outside the scope and an ended verdict; the last owner gets `last-owner` (the step tries again); the stop of the mode
  required stays until the resume. No separate warning for an apply: the review names the devices that become
  restricted, and the identity limit review of plan 77 applies to each change set. `ResumeGatekeeper` now applies the
  recorded `restrict` entries of the pause (§4.3; step c did not). The expiry in the step sets `revoked_ms` to the time
  of the step (so "expired" is `revoked_ms >= expires_ms` for the display) with the audit line `gatekeeper.expired`.
  The pause alert comes one time for each full day from `paused_ms`, computed with the time of the step before (no
  column). The expiry alerts come at the first step at or after 30 and 7 days before the expiry. The notice of the
  mode required has no state: step e computes the deadline from the verdict row. The join grace comes from the
  enrollment with the time of the state. An ended exemption stays 30 days after its end (the alert of a repeated
  exemption needs it; the view ignores it); the end of an exemption sets `until_ms` to `consent_step_ms`. An exemption
  is for each device of the network (not only in a scope), its reason is plain text of at most 200 characters, and a
  proposer can not give one. The own device: `Review.OtherApprover`, an approval of another active owner or admin
  (also in a change set of version 1; break-glass passes). The step deletes the held entries of devices outside the
  scope and of ended verdicts without an audit line. The new audit actions `gatekeeper.brake`,
  `gatekeeper.required_stopped`, `gatekeeper.expired`; the webhook events `alert.gatekeeper_brake`,
  `alert.gatekeeper_expiring`, `alert.gatekeeper_paused`, `alert.gatekeeper_exemption_repeated` (no Prometheus alert:
  the metrics come with step e). The runbooks name the operations (no command yet: step f1 changes them). Two tests of
  step c start the count of the brake again (a scope of two devices permits one cause in 72 hours).
- [x] **(e) The display.** `ConfigBundle.restrictions`; the device feature `device/restriction-causes`;
  `GetStatusResponse`; `magrathea status` with the label of G-15; the tray; Android (the Go core and the status
  screen); the web GUI of the user; the device list and the device page of the admins (`DeviceInfo.restrictions`); the
  metrics. Tests: the bundle of a device with two causes and a notice; `magrathea status` (a golden test with the
  label); the tray model; the web GUI pages (the gallery); the Android unit test of the model; the metric labels. Docs:
  `doc/user/problems.md` (a restricted device: the reason, the label, the help), `doc/user/android.md`,
  `doc/admin/devices.md`, `doc/admin/monitoring.md`. Size: approximately 950 lines.
  Done (2027-01-02). No migration. Deviations and small defaults: the list comes from `statemodel.Restrictions` (the
  same rules as the view `restricted_devices`), only after the gate (before it, the bundle and its hash do not change;
  a test). `Restriction.cause` has a fourth value `notice`: a notice is not a cause, but it needs an entry. The notice
  compares the time of the verdict row (`ok` or `pending`) + `fresh_ms` with `networks.consent_step_ms` (the time of
  the last hourly step), not with the clock, so each node gives the same bundle; it shows after the step, and
  `deadline_ms` = time + `fresh_ms` + `grace_ms`. The computed cause of a new device has `since_ms` 0 (no state has
  the time). A held entry and a recorded verdict of a paused gatekeeper are not in the list; an exempt cause is in it
  with `exempt`. The admin API has no `DeviceInfo`: the fields are `Device.restrictions` (41) and
  `Device.restriction_not_shown` (42: a cause with an effect, and the last report lacks the capability).
  `device/restriction-causes` is a capability of the host (`IsHostCapability`), not a feature of the gate: no ratchet,
  an older agent does not have to update (§7). The lines of the user are in `devclient.RestrictionNotices` (the
  status, the TUI, the web GUI, the Go core of Android): the consent cause has a line only when the documents do not
  say it; the texts go through `textsafe`. The tray has the event `restricted` (only the names of the gatekeepers, the
  lock screen; again each day; also for a notice). The web GUI has the card "Restricted" on "This device"; the device
  list of the admins has the short text (`admin.RestrictionText`) in the state and all fields in the details; the TUI
  has the lines on "This device" and the fields "Restricted" and "Message" in the preview of a device; MCP has
  `restrictions` (the text as `text_not_verified`) in the status and in `list_devices`; the Android Admin tab does not
  change (the admin functions of Android are in the web GUI). The metric: `magrathea_consent_restricted_devices{cause}`
  (a device with both causes counts in both; exempt causes do not count), `magrathea_gatekeeper_braked{gatekeeper}`
  for each gatekeeper that is not revoked, `magrathea_gatekeeper_verdicts_total{gatekeeper, result}` (the name, each
  entry of a batch on the node that took it); the Prometheus alert `MagratheaGatekeeperBraked` (5 minutes) with the
  runbook of step d. The gallery has the variant `/device?gallery-access=restricted` and a restricted host in the
  device list. The gallery ran (`nix build .#gui-gallery`): the new finding is the narrow `span.state-note` of the
  restricted host in the device list at 1024 px, the same kind as the existing finding "IdP account lapsed" of the
  user list (the note is cut; the full text is on the device page). Not tested: the Kotlin card "Restricted" (no
  Gradle test in Nix; the Go core has a unit test).
- [x] **(f1) The admin CLI (core).** `magrathea admin gatekeeper` with the subcommands `create`, `list`, `show`,
  `set`, `rotate`, `pause`, `resume`, `revoke`, `held` and `decide`; `magrathea admin device exempt|unexempt`.
  Without it, no admin can make a gatekeeper. Tests: the CLI tests with a fake backend.
  Docs: `doc/admin/gatekeepers.md` (the commands). Size: approximately 450 lines.
  Done (2027-01-02). Deviations and small defaults: one admin read `ListGatekeepers` has the gatekeepers (with the
  settings, the name of the scope, the state times, the count of the devices of the scope, the causes, the brake
  counts and limits of `fsm.GatekeeperBrakeOf`, and the held causes), the exemptions of the last 30 days (with the
  count of the exemptions of the device in 30 days), the gate and the state time; there is no separate read of the
  held causes. The default life of a gatekeeper is 90 days (as a proposer). The flag of the help text is `-help-text`
  (`-help` is the help of the command); the time of an exemption is `-for` (default 24h). `held [<name>]` shows the
  held causes of all gatekeepers or of one. `set` changes only the flags that the admin gives. The flags of the
  presence and of the destinations come in step g (the server refuses destinations until then). The runbooks use the
  commands; the TUI reads `held` as a read.
- [x] **(f2) The other admin frontends.** The web GUI (a page of the gatekeepers and the forms), the TUI (the
  palette), MCP (read and propose, question 515). Tests: `TestParity`; the gallery of the web GUI; the TUI actions.
  Docs: `doc/frontends.md`. Size: approximately 750 lines.
  Done (2027-01-02). Deviations and small defaults: the web GUI has the page Gatekeepers in the group Security (the
  gatekeepers, the held causes as rows "held by", the exemptions of the last 30 days; the forms "Add a gatekeeper" and
  "Exempt a device"; the actions of a row: Change, Pause, Resume, New key, Revoke, and Apply or Drop the held causes
  while the brake holds; End the exemption). The token of create and of the new key is a download of the result, as
  the token of a proposer. The TUI needs no code (the palette comes from the commands); a test checks the commands
  and their reads. MCP: `list_gatekeepers` and the proposals `propose_gatekeeper_set|pause|resume|revoke|decide`,
  `propose_device_exempt|unexempt`; the reason and the text of a held cause are `text_not_verified`; no tool for the
  create and the key rotation (the guard rail, a secret). The destinations and the presence are not in the forms
  and in MCP yet (step g). The finding of the gallery of step e (a narrow `span.state-note` of 160 px at 1024 px, for
  a restricted device and for "IdP account lapsed") has one cause: the minimum width of the note. The fix is CSS only
  (a note takes its own width up to 17rem; the full width in the stacked rows of a phone), with the gallery as the
  test (no finding). Because of it, the device list at 1024 px scrolls in its box (the actions column stays in view).
  The test `TestRestrictionDetails` of the TUI depended on the spaces of protojson and failed after the new messages;
  it is fixed.
- [x] **(g) The destinations and the presence.** §4.8 and §4.9; `gatekeeper_destinations` in the compiler; the
  refusal of a destination in a scope; `ListPresence`. Tests: a device with only gatekeeper causes reaches its
  destinations and nothing else; a consent cause removes them; two gatekeepers: the union; a destination in a scope is
  refused; a destination that is removed; the compile benchmark; `ListPresence` without the right and with the
  presence view off. Docs: `doc/admin/gatekeepers.md`, the privacy page. Size: approximately 650 lines.
  Done (2027-01-02). No migration (migration 97 has the table). Deviations and small defaults:
  - The compiler gets the destinations as `Host.Repairs` (from `statemodel.Repairs`, only after the gate): a host
    with only `mg:restricted` and a repair gets an inbound rule `host: <its certificate name>` on the destination for
    each port. The compiler skips a destination that is not operational, a server node, a bridge, a service identity
    or a restricted host. `validateModel` refuses repairs on another host and a wrong protocol or port. The
    benchmark (1,000 restricted devices with 8 destinations in 2,000 hosts) takes approximately 30 ms.
  - A device with a cause of the documents or with an exemption gets no destination. The ports of two gatekeepers
    for the same destination and protocol are merged (the union).
  - A destination device can not be the device of a Kubernetes Service or an instance of a workload class: the admin
    names the Service (`k8s-service`, its replica 0). An unmanaged device can be a destination.
  - The refusal of a destination in a scope is a check after the operations of each change set (v1 and v2): it
    refuses only new pairs of a device and a gatekeeper. A change from outside a change set (SCIM) is not blocked;
    the view `gatekeeper_scope` excludes the destination then. A new destination, port or protocol is critical.
  - `ListPresence` gives the newest `seen_ms` of the scope, rounded down to `PresenceInterval` (5 minutes), and 0
    for a revoked device. The privacy notice names the gatekeepers and the ones with the presence; the generator
    version stays (the text without gatekeepers does not change, and gatekeepers exist only after the gate).
  - The frontends: `-presence` and `-destination` (repeated; `none` removes all) of `admin gatekeeper create|set`,
    the check box and the field of the web GUI (the field has the destinations separated by spaces; empty: none), the
    inputs `presence` and `destinations` of `propose_gatekeeper_set` (an empty list keeps; `["none"]` removes all).
    `ListGatekeepers` loads the destinations and gives `destination_names` (field 22): the device name or
    `<cluster>/<namespace>/<service>`, empty for a gone target (a revoked device, a removed Service). Before this
    step `ListGatekeepers` did not load the destinations; `set` would then remove them. A change of the settings
    removes the gone targets (else the state machine refuses the change); `show` marks them `(gone)`.
  - The test of the identity oracle (plan 77) changes the destinations at random; the compiler tests check the
    negative cases (another gatekeeper, two gatekeepers, the end of the cause, a device that is not restricted).
- [x] **(h) The proof of the device ID.** Migration 98; the purposes `device-key` and `device-proof`; the statements
  of the voters in `SignEntitlements`; `GetOwnKeyStatements`; `ProveDevice` in the agent with the consent and the
  polkit action; `magrathea device prove`; `pkg/deviceproof` with the longest chain; `magrathea gatekeeper
  verify-proof`. Independent of the steps b to g, except the scope for the statements (step b). Tests: each reason of
  the verifier (another audience, another data hash, a used nonce, an old time, a key of a minority of the voters,
  another network, a false chain, a shorter chain after a longer one); a rotation keeps the ID and gets new statements
  (R-15); the consent for each audience and `-forget`; the polkit action; `FuzzVerifyProof`. Docs:
  `doc/admin/gatekeepers.md` (the link of the devices, the format of the proof, "a proof does not say active"),
  `doc/user/daily-use.md` (the consent for a proof), the package documentation. Size: approximately 1,500 lines.
  Done (2027-01-02). Deviations and small defaults:
  - The state machine ignores `device_keys` before the gate (as a node of 0.59), and `statemodel.DeviceKey` gives no
    key before the gate; a batch with only statements is refused then. A removal of the check of the gate is not
    caught by a test (the second check hides it).
  - A statement of a key or key epoch that is not the current one, or of a device outside the scope, is skipped, not
    refused (a normal race with a rotation). The state machine also refuses a time after the seal (`notAhead`). A
    statement of a new key epoch replaces the old one also with the same time. The validity is
    `SignedValidity(EntitlementValidity)` of the device.
  - `GetOwnKeyStatements` gives the names of the voters without a valid statement (`missing_voters`); the CLI prints
    them as a note. The agent reads the statements at each proof (no cache: a proof needs a server node).
  - The local API: `ProveDevice` and `ForgetProofAudience`, with the call action `use`; the handler asks
    `org.magrathea.agent.prove` (auth_self, as `grant`) for a new consent and for `-forget`, and `prove-other`
    (auth_admin) for a user who did not join, also in the socket group. On Windows the user who joined gets `prove`.
    The agent keeps at most 64 audiences in `agent.json` (`proof_audiences`). The proof time is the clock of the
    device with the offset to the server nodes.
  - `pkg/deviceproof` also has `Make`, `Encode`, `Decode`, `CheckRequest`, `CheckAudience`, `SetChain`,
    `ChainVersion`, `MemoryNonces` (at most 2^20 nonces; full: refused) and `ReasonOf`. The reasons: `bad-format`,
    `old-reader`, `bad-chain`, `shorter-chain`, `no-majority`, `bad-signature`, `wrong-network`, `wrong-audience`,
    `wrong-data`, `old`, `future`, `replay`. A proof has at most 64 KiB and 64 statements. A statement counts only
    when its `voter_id` is the node of its vote key.
  - `magrathea gatekeeper verify-proof` has `-chain <file>` and `-nonce-file <file>` (the used nonces with their end;
    without it, no replay check between calls). The CLI does not keep the longest chain between calls.
  - A proof with the old key and its old statements stays valid until the end of the statements, also after a
    rotation or a revocation (the docs say so: the other system compares the key epoch with `ListScope`).
  - Not tested: the graphical dialog of polkit (the VM test `polkit` has the text agent), the proof on macOS, Windows
    and the BSDs at run time (only `go vet`).
- [x] **(i) The VM test, plan 39 and the status.** The VM test `gatekeeper` (§6); plan 39 (§9); `README.md`; the
  review of all changed pages of `doc/` against the code. Size: approximately 700 lines.
  **Done (2027-01-02).** All 9 criteria of §6 pass. Measured from the start of the verdict command (the target: less
  than 60 s): the peer refuses a new connection after 2.8 to 8.0 s (three runs), and the last data of an open
  connection comes after 0.1 to 5.1 s (two runs).
  The faults of the product that the test found, each with its own fix and a test that failed before:
  - An open connection did not stop: Nebula checked a conntrack entry again only after a change of the rules, not after
    a new certificate of the peer. New connections were refused. The fix is the Nebula patch 0004
    (`third_party/README.md`, ADR-0040). It also applies to each other change of the groups of a device. The report to
    upstream waits for the review of the owner (as question 130).
  - In a network without an accepted Raft entry for more than 10 minutes, each batch was refused, and a refused entry
    did not move the time of the state. The expiry and the time window of a batch now use the later one of the time of
    the state and the time of the entry (with the bound of §4.3 item 3). Stays: the brake, `since` and the join grace
    use the time of the state, which can be old after a quiet time. The restrictions of the first batch then leave the
    count of one hour too early, so one more batch of this size can pass; the limit of 72 hours still counts them. The
    header with the time of the state has the old time too.
  - The client did not compare the result `held` on another server node, so a false node could answer `held` without a
    batch.

  Deviations and notes:
  - No option has a short time for the test. The mode `required` uses the minimum of the product (`-fresh 1h`,
    `-grace 1d`), and the test moves the clocks of all hosts forward (2, 12 and 12 hours). The real hourly step runs.
  - The 12 devices of criterion 4 join with a token of a profile and have no agent. Unmanaged devices are never in a
    scope (§4.1), so they can not be used.
  - Criteria 5 and 8 use a second device of the owner (`spare`). The exemption of the own device needs a second person
    (§4.7): the admin alice approves it. The owner thus can not exempt the own device alone.
  - The test has one server node. The comparison of the client on another node has only unit tests (`internal/admin`).
    The server refuses a false signature before the state machine; the check of the state machine is a unit test
    (`TestGatekeeperVerdictChecks`).
  - After two changes of its groups in one minute, the agent renews up to two minutes later (`unsafeRetry` and the rest
    of the long-poll). The other hosts refuse the old certificate at once, so only the way back is slower.
  - Not tested: a real device management system, and the items of §6.

Total: approximately 10,250 lines. The order is a, b, c, d, f1, e, f2, g, h, i; h can start after b, in parallel with
c to g. The core (R-1 to R-8, R-11, R-12 and an admin can use it) is a to d and f1; e is necessary for R-10.

## 6. Tests

- The unit tests and fuzz targets of each step (§5).
- The parity of plan 77 §6 and the oracle of plan 77 include the new command, the operations and the step (§4.12).
- **The VM test `gatekeeper`** (one at a time, `flock .cache/vm.lock`): a server node, the device `laptop` of the
  user alice (in the group `managed`), a second device `peer` with a service, the device `repair` with a port for the
  repair, the device `owner` of the only owner (also in `managed`), and the client `magrathea gatekeeper` on the host
  of the test. The network has no document (G-01). The acceptance criteria of IDEA-0079 and of the review:
  1. `restrict` stops the tunnel from `laptop` to `peer` (the old certificate is on the blocklist of `peer`), and
     `magrathea status` on `laptop` shows the gatekeeper, the time, the labelled text and the help; `laptop` still
     renews through the API of the server node; `ok` gives the tunnel back without a join. The test prints the time
     from the verdict to the closed tunnel (the target: less than 60 seconds).
  2. A repeated batch, a batch with an old time, a batch with a false signature, a device outside the scope and the ID
     of the server node: no change (the answer and the state).
  3. A required document restricts `laptop`; an `ok` of the gatekeeper does not end this restriction.
  4. The brake: a scope of 12 devices (made with unmanaged join tokens of the test; only their rows count) and the
     count 3: the fourth `restrict` is held, the webhook receiver of the test gets `alert.gatekeeper_brake`, and
     `admin gatekeeper decide -drop` ends it.
  5. The mode `required` with short times (the options of the test): `laptop` gets the notice, then the restriction;
     `pause` stops a new restriction; a fresh `ok` ends it; a new join in the scope is restricted until its first
     `ok`.
  6. The proof: `magrathea device prove` on `laptop`; `verify-proof` accepts it, and refuses another audience, a
     changed data hash and the same nonce a second time.
  7. During a restriction, `laptop` reaches the port of `repair` and not `peer`.
  8. The way out (G-09): the device `owner` becomes restricted (a new join in the required scope); from `owner`, the
     owner exempts the device through the API, and `owner` gets its groups back.
  9. `rotate`: the old token is refused, the restriction of `laptop` stays, the new token can send `ok`.
- **Not tested by a VM test:** a scope of thousands of devices (the unit tests and the benchmark of §4.8); the limit
  of 72 hours (the unit tests with a fake time); the tray notification on a desktop (the tray model test; the guided
  test of the desktop is not changed); Android (the unit test of the model; the display on a phone is marked as not
  tested).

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

`doc/admin/gatekeepers.md` (new: the concept, not MDM, the scope and the devices that are never in it, the verdicts,
the causes, the brake with both limits, the required mode and new devices, the pause, the rotation, the exemption,
the expiry and its alerts, the destinations, the presence, the link of the devices, the API for an implementer, the
limits of ADR-0105; a sequence diagram of a verdict and a state diagram of the causes), `doc/admin/devices.md`,
`doc/admin/consent.md` (the consent cause is one of the causes), `doc/admin/webhooks.md`, `doc/admin/monitoring.md`,
`doc/admin/runbooks.md`, `doc/admin/service-identity.md` (a restriction is a reduction), the privacy page,
`doc/user/problems.md`, `doc/user/daily-use.md`, `doc/user/android.md`, `doc/frontends.md`, `doc/README.md`,
`CHANGELOG.md`, `README.md`, the package documentation of `pkg/deviceproof`. The pages say that a device without a
server node keeps its certificate until its end, and the other hosts refuse its old certificates with their new
blocklist (question 669).

## 9. The threat model (plan 39)

Step i adds the row "An external gatekeeper (release 0.60, plan 79, ADR-0105)" to plan 39 §4:

- Attackers: A1 with a stolen gatekeeper token, A9 (a false or broken device management system), A6, A5, A7, A3.
- Controls: the allow-list of the kind; the scope without the devices that carry traffic or have no agent; never a
  server node or the last active owner (and the way out through the API); only less access (each cause ends alone);
  the signed batch with a time that rises, checked by the state machine of each node; the brake with the limits of
  one hour and 72 hours; the stop of the required mode; the rotation (critical) and the revocation; the creation and
  each larger power critical with an owner; the exemption without the own device; the alerts before the expiry; the
  statements of a majority of the voters for the proof; the client checks the result on another node.
- What stays: up to the brake of restrictions for each gatekeeper; a thief of the token can end each restriction of
  this gatekeeper until the rotation or the revocation; the export of the scope (device IDs, names, key IDs) and, with
  the right, the presence; a verdict is only as good as the reports of the other system (ADR-0014); root on a device
  can run the agent of the other system on another machine and can sign a proof for each audience; the mode `verdict`
  does not stop a new join.
- A3 and A6 in plan 39 §3 get one sentence each (a device can not make a verdict; one node can not make or replay a
  verdict or a statement of a device key, and a false "applied" shows in the check of the client).

## 10. Risks

| Risk | Control |
|------|---------|
| The size of 0.60: plan 77 (approximately 7,000 to 9,000 lines), plan 78 (approximately 2,750) and this plan (approximately 10,250); plans 77 and 79 change the same code | all in 0.60 (question 662); the order of §4.12; step h in parallel |
| A false gatekeeper restricts many devices | the two limits of the brake, the stop of the required mode, the pause, the rotation, the revocation ends all its causes |
| A stolen token ends all restrictions of its gatekeeper | the rotation (critical); the runbook; the events `gatekeeper.released` show it |
| A gatekeeper locks out the owners | the rule of the last active owner at the verdict and in the step; the way out through the API (VM test item 8); the exemption |
| A required scope restricts each new device (also of a user who joins for the first time) | the join grace option; the notice in the guided onboarding; the docs |
| Many restrictions make the lists of plan 77 go over the limit | the limit of 72 hours (at most 500 for each gatekeeper, at most 1,000 in the network, question 672); the warning of the review at a held apply |
| The views make `statemodel.Groups` and the blocklist slower | indexes on `device_restrictions (device_id)`, `gatekeeper_verdicts (device_id)` and `device_exemptions`; a benchmark of `statemodel.Groups` with 10,000 devices and 8 gatekeepers |
| A reader of the consent column is missed | the table of §4.4; a test for each reader; a grep check in the review of step b |
| A text of a gatekeeper misleads the user (phishing) | plain text, at most 200 characters, the label "not verified", the help text of the admins |
| A false node makes a false statement of a device key | a majority of the voters; the verifier checks the manifest chain and keeps the longest one |
| The required mode restricts the whole scope when the gatekeeper is down | the grace period (default 7 days), the notice, the brake, the stop of the required mode |
| The rules of the destinations grow with the restricted devices | the limit of 72 hours; at most 8 destinations; the compile benchmark |

## 11. Decisions

The owner decided these questions (`plans/06-open-questions.md`); this plan follows them.

- 655, 662: the whole plan in 0.60. 666: without the proof on Android (IDEA-0081).
- 656: a machine identity acts without a human, with the limits of ADR-0105; one base with the proposer.
- 657: the same `mg:restricted`, a list of causes; each cause ends alone.
- 658: all requirements, also R-8, R-9 and R-16.
- 659: the causes of a revoked or expired gatekeeper end, with an alert.
- 663 (G-02): `RotateGatekeeperKey` (critical; the causes stay); the order by the time of the batch, no sequence
  number; the revocation and the pause high when the gatekeeper has an active cause or the mode `required`, else low;
  the alerts 30 and 7 days before the expiry and while paused.
- 664 (G-03): a new device in a required scope has the cause `missing` until its first `ok`, not counted by the brake;
  an option gives a grace period after the join; the docs say that the mode `verdict` alone does not stop a new join.
- 672: the limit of the network: at most 1,000 causes of all gatekeepers in 72 hours.
- 665 (G-07, in place of Q-e): the second limit of 72 hours: at most max(count, percent of the scope), never more than
  half of the scope, at most 500.
- 669 (Q-a, Q-b, Q-c, Q-d, Q-g, Q-h, Q-i, with the additions of the review):
  - Q-a: a majority of the voters signs the statement of a device key; the verifier keeps the longest chain (G-13).
  - Q-b: a pause keeps the causes; the class by effect (663).
  - Q-c: the destinations for the repair are the union of the gatekeepers; none with a consent cause.
  - Q-d: gateways, exit nodes, bridge hosts and destinations for the repair are never in a scope (G-14).
  - Q-g: the creation and each larger power are critical and need an owner as the author or an approver (G-10).
  - Q-h: a device without a server node keeps its certificate until its end; documented.
  - Q-i: an owner or an admin gives an exemption of at most 7 days, not for the own device without a second person
    (G-11).

Small technical defaults of this plan (not questions): at most 8 active gatekeepers in a network; L72 is at least 1
for a scope of one device; the defaults of the two limits (§4.5); the join grace only after a join, not after a
change of the groups; the rule of the last active owner at the verdict and in the step, not in the view (G-09, §4.3).

Open for the owner: none.
