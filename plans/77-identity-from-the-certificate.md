# 77. The identity of the caller from the certificate, with rows only for changed callers

Status: implemented (2027-01-02, all steps), for release 0.60 (question 662). The decision is ADR-0104 (Accepted).
This plan does not change a decision of ADR-0104. Questions 651 to 654 and 660 to 662 are decided; the review of
2027-01-01 (§12) changed the plan.
Related: ADR-0095 (item 3 superseded), ADR-0097, ADR-0101, ADR-0102, ADR-0052 (the entitlements), plan 64 (the table
of the callers), plan 66, plan 71, plan 73, plan 74 step f (the limit of 2000), plan 39 (A3, A6), IDEA-0057,
IDEA-0077 (question 648), IDEA-0080 (an epoch for the whole network).

## 1. The goal and the non-goals

Today the server nodes put one row for each caller into the configuration of the host, and at most 2000 rows
(`fsm.MaxIdentityCallers`). Over the limit, each caller is `unknown`. The growth of the network alone causes this.
This plan removes the limit for the normal case: the proxy takes the identity from the certificate of the tunnel, and
the configuration has rows only for the callers whose entitlement became smaller, for the server nodes and for the
unmanaged devices (ADR-0104).

| In this plan | Not in this plan |
|--------------|------------------|
| the two paths on the proxy: a row, or the certificate (ADR-0104 items 1, 2) | a change of the wire format to the backend, of `pkg/serviceid` or of the signed identity of ADR-0101 |
| the reductions in the state machine, with their end (item 3) | a block of the old certificate at a removal of a group (IDEA-0077, question 648) |
| the option `identity: strict` (item 4) | a key check on the path of the certificate (question 647) |
| the identity epoch for a mass change of one group (item 5) | an epoch for a mass reduction of whole devices (IDEA-0080, question 661) |
| the gate, the capability and the state of each service (items 6, 7, 9) | a source that only a rule with a CIDR admits (it stays `unknown`, question 650) |
| the close of open connections after a change (item 8, as today) | Android, macOS, Windows and BSD as a proxy (they are only callers) |
| the certificates of a token and of a lease stay `unknown` (question 660) | the removal of the table code (it stays until the oldest supported host has the capability) |

## 2. The facts of the code (2027-01-01)

- `callertable.Lookup` (`internal/callertable/callertable.go`) scans the rows linearly; the first row of the address
  wins. It checks only that the name of the certificate starts with `<device>.<login>.`: the zone is not in the
  configuration. `PeerCert` has the name, the key and the groups, not the networks of the certificate.
- `statemodel.CallerKeys.ServiceCallers` (`internal/statemodel/callers.go`) makes the rows. It puts only the groups
  without `u:` and `mg:` into the audience. Four places use it: `serviceConfigs` (`internal/server/services.go`),
  `k8sIdentities` (`internal/server/k8sidentity.go`), `workloadIdentities` (`internal/server/workload_identity.go`)
  and the review (`internal/fsm/identitylimit.go`, `internal/fsm/k8sidentity.go`).
- Three proxies read the rows: the device services (`internal/devservice/identity.go`, the file `identities.json` of
  the generation), the Kubernetes proxy (`internal/k8sproxy/identity.go`) and an instance of `libmagrathea-embed`
  (`internal/embed/listen.go`). All three use `overlayproxy.CallerOf`. The agent of 0.59 and the Android core read
  the list `callers` of `identities.json`.
- `overlayproxy.Forwarder.Recheck` compares the identity of each open connection again only after a new
  configuration, not after a new certificate of the tunnel.
- The Kubernetes proxy writes its bundle into `state.pb` without the rows (`withoutRows`, plan 66 §4). With an empty
  list it returns the answer unchanged. After a restart without a server node, it has the identity with an empty
  table: each caller is `unknown`.
- `entitlement_signatures` (migration 33) keeps the newest signature of each voter for each subject. Only
  `applySignEntitlements` (`internal/fsm/entitlements.go`) writes it, with an upsert. No command deletes a row. A voter
  signs the content of its own replica (`internal/server/entitlements.go`); a batch that the state machine refuses
  stays in the Raft log with its valid signatures. A stored signature has 5/6 to 1 × `SignedValidity` left.
- `statemodel.Entitlement` takes approximately 183 µs for one device (3.7 s for 20,000). There is no benchmark in
  `internal/fsm`, `internal/statemodel` or `internal/server`.
- The periodic steps write the table `networks` (for example `device_expiry_step_ms`, `idle_start_ms`,
  `consent_step_ms`, `backup_step_ms`, `device_feature_step_ms`) and the table `devices` (`confirmed_ms`,
  `login_confirmed_ms`, `debug_until_ms`).
- `tokenEntitlement` gives an `auto` token of a profile the groups of the profile with `mg:member`. The signer
  (`checkQueued`, `internal/signer/guard.go`) issues the certificate of a queued device with the name
  `<name of the enroller>.<zone>`, the groups of the token, any key and any host number of the IP pool lease of the
  node. `applyEnrollDevice` deletes the host number from `ip_leases` when the device commits. A lease has at most 256
  host numbers for each node (`maxLease`, `internal/fsm/ipalloc.go`).
- `FSM.Apply` (`internal/fsm/fsm.go`) runs each handler in the savepoint `command`. An error of a handler that is not
  a halt is a rejection of the command. `a.hwm` is the time of the state before the entry (`StateTime`,
  `internal/fsm/seal.go`); `timeToleranceMs` is the time tolerance.
- The gate writes a feature into `enabled_features` at two places (`internal/fsm/features.go`): the enable of a
  feature and `recordEnabled` after a report. The state hash (`internal/fsm/statehash.go`) covers all tables.
  `applyRestoreCluster` and `RecoverCluster` (`internal/fsm/restore.go`) give a state from a backup.
- `pki.CheckGroupName` refuses `mg:` in a group of an admin. `policy.Check` accepts other `mg:` groups on a device.
  The web GUI and the TUI hide `mg:` groups in the group editors (`internal/gui/admin.go`, `internal/tui/actions.go`).
- The signer guard (`matches`) requires the groups of the request to be the groups of the entitlement. A system group
  that `statemodel.Groups` gives is in the entitlement, so the guard needs no change.
- The agent renews at once when `cert_groups` of the bundle changes (`groupsMatch`, `internal/agent/loop.go`), without
  a random delay.
- `recordAnomaly` (`internal/fsm/issued.go`) compares the groups of an issued certificate with the state at the time
  of the log line.
- The last migration is 93 (`internal/store/schema_state.go`). The last gate is `check/fixes-0.60`.
- `libmagrathea-embed` reports only `devfeature.Features` (`internal/embed/run.go`), no host capability.
  `workloadIdentities` checks no capability.

## 3. The decisions of ADR-0104 and the changes in the code

| ADR-0104 | Change |
|----------|--------|
| item 1, two paths | `callertable.IdentityTable` gets `Mode` (`table` or `certificate`) and `Cert` (the data of the path of the certificate). In memory, an index of the rows by address (IPv4 and IPv6 after `Unmap`); on the wire and in `identities.json` the rows stay a list. A row for the source: the rule of today. Two rows for one address: `unknown`. No row and the mode `certificate`: the path of item 2. |
| item 2, the path of the certificate | new `callertable.FromCert`: `mg:member`, no other `mg:` group except one `mg:epoch-<n>`; the name exactly `<label>.<login>.<zone>` with exactly one `u:<login>`, or `<label>.<zone>` without `u:`; the source address is the address of a network of the certificate (not of an unsafe network) and not a host number of the list `no_cert_hosts` (question 660); a rule of the service admits the certificate; the login for the audience `own`; the groups = certificate ∩ audience, minus each epoch entry that the certificate does not satisfy (item 5). `PeerCert` gets `Networks` and `UnsafeNetworks` (`overlayproxy.Nebula.Peer`). |
| item 3, the reductions | migration 94: `identity_reductions`, `identity_dirty`, `identity_shadow`, `networks.identity_cert_from_ms`; column-scoped triggers. `recordReductions` in `FSM.Apply` after each handler, and in `applySignEntitlements` before the upsert. The subjects are the devices, the tokens and the leases (question 660). The builder `statemodel.IdentityRows`. |
| item 4, `identity: strict` | migration 95: the column `identity_strict` of `services`, `service_offers`, `workload_classes`; `identity_strict` of `k8s_namespaces` (names or patterns, as `identity`). A strict service gets the table of today. The review refuses a strict service over the limit. |
| item 5, the identity epoch | migration 96: `identity_epochs` and the column `devices.identity_epoch`. The command `COMMAND_TYPE_START_IDENTITY_EPOCH` of the leader. `statemodel.Groups` adds `mg:epoch-<n>`. The configuration gets the epoch entries. |
| item 6, no list never means no rows | the mode is an explicit field. The Kubernetes proxy writes the mode `table` into `state.pb`, also with no rows. |
| item 7, the migration | the gate `services/identity-cert` (in `otherFeatures`); the capability `device/service-identity-cert` (`internal/devfeature`) of the agent, the Kubernetes proxy and the library; the warm-up; the field `identity_mode` in the state of each service, with the reason and the end of the warm-up. |
| item 8, open connections | no change: `Recheck` of the three proxies compares the identity again. The tests add the path of the certificate. |
| item 9, the signals | the metric, the alert, `alert.identity_limit` and the warning of the review stay for the mode `table`, for `identity: strict` and for a list over the limit. |
| item 10 | done in commit 7cf553d4 (ADR-0095 item 3). |

### 3.1 The new wire fields (`proto/magrathea/api/v1/enroll.proto`)

- `ServiceConfig`: `string identity_mode = 26` (`table` or `certificate`; empty: `table`, a server node of an older
  release); `IdentityCertPath cert_path = 27`.
- `K8sIdentityConfig`: `string mode = 3`; `IdentityCertPath cert_path = 4`.
- New `IdentityCertPath`: `string zone = 1`; `repeated string audience = 2` (the groups of the audience, sorted);
  `repeated string admit_groups = 3`; `repeated string admit_hosts = 4` (certificate names); `bool admit_any = 5`;
  `string only_login = 6` (the audience `own` without the option); `repeated EpochEntry epochs = 7`;
  `repeated HostRange no_cert_hosts = 8` (question 660).
- New `EpochEntry`: `string group = 1`; `uint64 epoch = 2` (the group only from a row, or from a certificate with
  `mg:epoch-<m>`, m ≥ epoch).
- New `HostRange`: `uint32 first = 1`; `uint32 last = 2` (host numbers of the network, sorted, not overlapping). A
  source with such a host number gets no identity from a certificate.
- `ServiceCaller` does not change. A row with only the addresses has no `cert_name` and no key: `Lookup` gives
  `unknown` for it already.
- The admin API (`admin.proto`, `k8s.proto`): `identity_mode` in `ServiceIdentityInfo` (17), `WorkloadClassInfo` (9)
  and the Kubernetes publication (10): `table`, `certificate` or `strict`; the reason of the mode `table` (no
  capability, the gate, the warm-up, the limit) and the end of the warm-up (`identity_cert_from_ms`); the option
  `identity_strict` in the specs of a service, an offer and a workload class.

### 3.2 The state (`proto/magrathea/raft/v1`, `internal/store/schema_state.go`)

The numbers of the migrations are the next free numbers on 2027-01-01. A step takes the next free number when it
starts.

- Migration 94:
  - `identity_reductions (subject_id, group_name, since_ms, end_ms)`, primary key `(subject_id, group_name)`.
    `group_name` is empty for a reduction of the whole subject; a group name for a removed group; `host:<n>` for a host
    number that left the lease of a node (the subject `lease:<node>`). `since_ms` is the time of the state of the last
    record (question 661 counts with it). A new record of the same key sets `since_ms` to the time of the state and
    keeps the larger end.
  - `identity_dirty (subject_id)`: the subjects that the current entry changed; the triggers of §4.2 write it.
    `FSM.Apply` empties it before and after each entry, also before the gate. Thus it is empty between two entries,
    in each snapshot and in each state hash.
  - `identity_shadow (subject_id PRIMARY KEY, fields BLOB, lifetime_ms)`: the identity fields of the last compare of
    each subject (a `raftv1.IdentityFields` with a deterministic encoding: operational with `mg:member`, the name,
    the key, the networks, the groups, the host numbers of a lease) and the largest lifetime of that content. Only
    the state machine writes it, after the gate.
  - `networks.identity_cert_from_ms`: the end of the warm-up (question 654, §4.5). NULL before the gate.
  - The triggers of §4.2.
- Migration 95: the columns of `identity: strict`.
- Migration 96: `identity_epochs (network_id, epoch, group_name, started_ms, end_ms)`; `devices.identity_epoch`
  (NULL: none). The raft command `StartIdentityEpoch { string group = 1; int64 time_ms = 2; }`.

## 4. The design of the parts

### 4.1 The proxy

- `IdentityTable.Lookup(remote, cert)`: the row of the address when there is one (the rule of today); two rows for
  the address: `unknown`; else in the mode `certificate` `FromCert`; else `unknown`. The result goes through `nameRE`
  as today.
- `FromCert` refuses (the kind `unknown`): no certificate, no `mg:member`, another `mg:` group, two epoch groups, two
  `u:` groups, a name that is not exactly one of the two forms with the zone of the configuration, a label with a
  dot, a node ID as the name, a source address that is not the address of a network of the certificate, a host
  number of the source in `no_cert_hosts`, no rule that admits the certificate, another login for `only_login`.
- The groups: each group of the certificate that is in `audience`. An `EpochEntry` for the group G removes G when the
  certificate has no `mg:epoch-<m>` with m ≥ the epoch of the entry.
- The proxy never compares a time. It does not compare the key (question 647).
- The agent: a change of `cert_groups` that adds or changes only an `mg:epoch-` group renews after a random delay of
  up to 10 minutes (`internal/agent/loop.go`; the Android core uses the same loop). Each other change renews at once,
  as today. The delay is in step a, so that the agents of 0.60 have it before a server node starts an epoch.

### 4.2 The reductions (the state machine)

**The subjects.** The devices (`dev_`), the tokens (`tok_`) and the leases (`lease:<node>`) (question 660). The other
kinds have no entitlement with `mg:member` and are never on the path of the certificate: a server node (its name is
the node ID, and it always has a row), a publication, a cluster, a bridge, a service identity and a workload class.
The parity test lists them as exceptions, with this reason.

**The identity fields.** The compare uses only the fields of question 651, as a `raftv1.IdentityFields`:

- operational with `mg:member` (a bool);
- the name (thus the login and the zone), the Nebula key, the networks;
- the groups without `mg:epoch-<n>`;
- for a lease: its host numbers. For a token: the name is empty, the groups are the groups of the token.

The lifetimes, the unsafe networks, the signing key and the Kubernetes fields are not identity fields.

**The rule of a reduction.** A difference between an old content O and the current content C is a reduction only
when O is operational with `mg:member`. Then:

| The difference | The record |
|----------------|------------|
| C does not exist, is not operational, or has no `mg:member` (the removal, the revocation, the suspension, the lapse, the restriction, `auto-restricted`, the consent restriction) | the whole subject (`group_name` empty) |
| another name, another key, other networks | the whole subject |
| a removed `u:` group or a removed `mg:` group (not `mg:epoch-<n>`) | the whole subject: the audience filter of `ServiceCallers` drops `u:` and `mg:` groups, so a group record would be lost |
| a removed other group G | the group G |
| a host number that left a lease | `host:<n>` |
| an added group, an added host number, a change of an `mg:epoch-<n>` group | none |

Thus these are not reductions: `pending` → `active`, `lapsed` → `active`, the promotion of an `auto-restricted`
device, the end of a consent restriction (the old content has no `mg:member` or is not operational).

**The compares.** `recordReductions(ctx, a)` compares, for each subject in `identity_dirty`:

1. each stored signature in `entitlement_signatures` (its content, as identity fields) with the current fields;
2. the shadow (`identity_shadow`) with the current fields. This finds a change for which no signature is stored
   (a signature in a refused batch of the Raft log, a signature that a voter overwrote). Then it writes the current
   fields into the shadow.

`applySignEntitlements` compares the signature that it overwrites with the current fields, before the upsert.

**The current fields come from set queries.** `recordReductions` reads the identity fields of all dirty subjects with
a few set queries (one query for each source table, joined with `identity_dirty`), not with one
`statemodel.Entitlement` for each subject. An oracle test proves that the set queries give the same fields as the
projection of `statemodel.Entitlement` (§6).

**An error of one subject.** When the fields of one subject can not be computed from the state (for example a group
name that `pki.CheckGroupName` refuses, a content that does not decode), `recordReductions` records a reduction of the
whole subject with the longest end (the end below with `EntitlementLimit` as the validity and the largest lifetime of
the network), and the command continues. The compare never rejects a command of an admin. An error of the database is
a halt, as today.

**The end.** T is the time for the ends (`boundedSealTime`, S-692): the seal of the entry when it is later than the time
of the state (`a.hwm`), at most `sealAheadMs` (3 hours) after a time that a majority gave (the time of the state, or the
last consent step, which the voters sign each hour). In a quiet network the time of the state can be hours behind; one
node with a false seal makes an end later only by this limit. The start (`since_ms`), the removal and the epochs use the
time of the state. For an old content O of the subject:

end = max(the largest `valid_until_ms` of the stored signatures on O, T + `timeToleranceMs` +
`SignedValidity(EntitlementValidity(subject))`) + the largest lifetime that O permits (`max_lifetime_ms`; 0:
`statemodel.EntitlementLimit`; for a lease: the largest operational lifetime of a profile of the network) +
`pki.ClockTolerance` + `timeToleranceMs`.

The second term covers a signature on O that never reached the table (a refused batch) or that a voter overwrote. For
the shadow compare, the lifetime is `identity_shadow.lifetime_ms`. The state machine never makes an end shorter.

**A time ahead (S-691).** A stored `valid_until_ms` counts at most as T + `timeToleranceMs` + `EntitlementLimit`: a
voter with a clock that is ahead, or a false one, can not make an end or the warm-up years long. After the gate
`check/fixes-0.60`, the state machine refuses a signature with a time of more than the tolerance after the seal of its
entry. The opening of this gate deletes the stored signatures with a time ahead of T, and the removal of a node
deletes its signatures. The new code has the bound itself, so the order of the two gates is not important.

**The queued devices (question 660).** `applyEnrollDevice` of a device of the local queue of a node (its host number
was in the lease of the signer) records a reduction of the whole new device. Its end is the end above for the token
of the enrollment (the signatures on the token, its record in `identity_reductions`, its lifetime). The builder gives
the device its row of today, with its key: the certificate of the queue has the name of the enroller and the groups
of the token, and it meets the row. The host number that left the lease records `host:<n>` of the lease, too.

**The removal.** `recordReductions` deletes each reduction with `end_ms` before the time of the state. The builder compares no
time: it uses each reduction in the state.

**The triggers.** Migration 94 adds column-scoped triggers. An `UPDATE` trigger is `AFTER UPDATE OF <columns>` with
`WHEN OLD.<c> IS NOT NEW.<c>` for one of the columns. A trigger only inserts subject IDs into `identity_dirty`
(`INSERT OR IGNORE`). A periodic step that writes other columns fires no trigger.

| Table | Events and columns | The dirty subjects |
|-------|--------------------|--------------------|
| `devices` | `INSERT`, `DELETE`; `UPDATE OF state, name, ip4, ip6, owner_user_id, owner_profile_id, nebula_pubkey, restricted_until_ms, consent_restricted_ms` (for the two restriction columns only the change between NULL and not NULL); migration 96 adds `identity_epoch` | the device |
| `users` | `UPDATE OF login` | the devices of the user |
| `groups` | `UPDATE OF name, deleted_ms` | the devices with the group in `device_groups`, in `user_groups` of the owner or in `profile_groups` of the profile; the tokens of the profiles with the group |
| `device_groups` | `INSERT`, `DELETE`, `UPDATE` | the device |
| `user_groups` | `INSERT`, `DELETE`, `UPDATE` | the devices of the user |
| `profile_groups` | `INSERT`, `DELETE`, `UPDATE` | the devices and the tokens of the profile |
| `networks` | `UPDATE OF cidr4, cidr6, dns_zone` | each device, token and lease of the network |
| `tokens` | `INSERT`, `DELETE`; `UPDATE OF kind, approval_mode, profile_id, revoked_ms, host_number, proof_pubkey` | the token |
| `ip_leases` | `INSERT`, `DELETE`, `UPDATE OF node_id` | `lease:<node>` (the old and the new node) |
| `nodes` | `DELETE`; `UPDATE OF state` | `lease:<node>` |
| `k8s_proxies`, `workload_instances` | `INSERT`, `DELETE` | the device |

Not in the triggers, with the reason in the exceptions of the parity test: `node_groups` and the other columns of
`nodes` (a server node always has a row, and its name is never accepted by `FromCert`), `workload_classes` (its
instances have `mg:service`, not `mg:member`), `profiles` (only lifetimes), `unmanaged_devices` (only lifetimes; an
unmanaged device always has a row), the unsafe networks of gateways and exit nodes (question 651). Step b checks the
list against the queries of `statemodel.Entitlement`; the parity test (§6) finds a missing trigger.

**The determinism (F2).** The triggers exist on a node of 0.60 also before the gate, and the nodes migrate at
different indexes. Thus `FSM.Apply` empties `identity_dirty` before and after each entry (also a rejected entry and
an entry before the gate), and `recordReductions` runs only after the gate. The other new tables change only after
the gate.

**The start at the gate.** At both places that insert `services/identity-cert` into `enabled_features` (the enable
and `recordEnabled`), the function `startIdentityCert` runs once (as `startIdle`): it compares each stored signature
of each subject with the current fields, writes the shadow of each subject, and sets the end of the warm-up (§4.5).

**The cost.** The triggers only insert IDs, and only for the columns above. The set queries read the fields of all
dirty subjects together. The benchmarks of step b: a lifecycle step with 20,000 devices (no dirty subject, no measurable
change), the removal of a group from a profile with 20,000 devices (the limit is 2 seconds on the test host), and
one enrollment.

### 4.3 The rows and the mode (the server nodes)

- `statemodel.IdentityRows(model, hc, self, only, reductions, epochs)` gives the rows of item 3: each device with a
  reduction (filtered by the groups of the audience: a reduction of a group is only in the list of a service that
  has the group in its audience), each server node, each unmanaged device (also after it left the audience, until
  its end). The row is the row of `ServiceCallers` for the subject; without such a row, a row with only the
  addresses. One row for each address: the current holder of a reused address, else only the addresses.
- A reduction `host:<n>` of a lease: the address of host number n gets the row of its current holder (with its key);
  without a holder, n goes into `no_cert_hosts`. A reduction of a token has no row: it keeps the end of the old
  signatures of the token for the queued devices of §4.2.
- `no_cert_hosts` (question 660): the host numbers of all leases of the network (`ip_leases`, at most 256 for each
  node) and the host numbers of the `host:<n>` reductions without a holder, as sorted ranges. A certificate of the
  local queue of a node (the name of the enroller, the groups of the token) thus stays `unknown`, as today.
- The mode `certificate`: the gate `services/identity-cert` is enabled, the time of the state is after
  `identity_cert_from_ms`, the host reports `device/service-identity-cert`, and the service is not strict. Else the
  table of today, with the limit, and the state of the service gives the reason (`waits: warm-up` with the end, no
  capability, strict).
- The rows over the limit: the epoch entries replace the rows of the reductions of their groups (§4.4). Still over
  the limit: `waits: limit`, no identity, as today.
- `serviceConfigs`, `k8sIdentities` and `workloadIdentities` use one function for the three kinds. The review
  (`identityLimitReview`, `k8sIdentityReview`) uses the same count.

### 4.4 The identity epoch

- The leader computes the rows of each service in its snapshot of the configuration (as `IdentityLimitStep`). When
  a list is over the limit, it submits `START_IDENTITY_EPOCH` for the group with the most counted reductions in the
  list (then by name).
- The condition of the state machine (questions 652, 661), with the state, not with the data of the leader:
  - The state machine counts only the reductions of G with `since_ms` after `started_ms` of the last epoch of G
    (all of them when G has no epoch). It accepts G when the count is at least 500, or when G has the largest count
    of all groups of the network (then by name) and the state has more than 1,000 subjects with a reduction that did
    not end (technical default: half of the limit; groups just under 500 each can not keep a service over the limit
    for days).
  - No epoch of G started in the last hour.
  - The time is the time of the state: `started_ms` is T, and the hour compares with T. `time_ms` of the command must
    be in the bounds of the other commands (not older than T minus the tolerance, not ahead).
- The state machine sets the next epoch N of the network and writes N into `devices.identity_epoch` of each device
  with an agent that keeps G (question 653: not an unmanaged device, a server node, a device of a Kubernetes Service
  or a workload instance). `statemodel.Groups` adds `mg:epoch-<N>` for a device with an epoch. A device that gets G
  while the entry is active gets N too (the triggers of §4.2 mark it; `recordReductions` sets it). A device keeps the
  largest epoch: the entry rule is m ≥ epoch.
- `devices.identity_epoch` is not cleared when an entry ends: a clear changes `cert_groups` of each keeper and gives
  one more renewal of each device, and a lower or missing epoch is never more access. The value goes with the
  device.
- A token entitlement has no epoch (`Groups` with an empty device ID): a certificate of the queue is in
  `no_cert_hosts`, and a committed queued device has its row (§4.2).
- The entry replaces only the reductions of G with `since_ms` up to `started_ms` (question 653). It ends with the
  last of these reductions (`identity_epochs.end_ms`). The state machine removes it at the time of the state, as a
  reduction.
- A mass reduction of whole devices (for example a deadline of a document, the idle limit) has no entry: the list
  stays `waits: limit` with the alert until the reductions end (question 661). The runbook of the limit says it.
  An epoch for the whole network is IDEA-0080.
- The consumers of `statemodel.Groups` accept `mg:epoch-<n>`: `issued.go`, `unmanagedBlocked` (an unmanaged device
  gets no epoch; a test proves that an epoch group does not block), `policy.Check` and the compiler (no rule can name
  it: `pki.CheckGroupName`), the compare of the reductions (question 651), the frontends (they show the groups without
  `mg:epoch-` in the group editors, as the other `mg:` groups).
- `recordAnomaly` (`issued.go`) compares with the state at the time of the log line: a missing or lower epoch group
  in the certificate is not an anomaly (the device got the epoch after the issue). A higher epoch than the state, or
  an epoch for a device without one, is an anomaly.
- The open connections at the start of an epoch: the new configuration has the entry, and `Recheck` closes each open
  connection of a keeper whose certificate has no `mg:epoch-<N>` (its identity loses G). A new connection before the
  renewal of the keeper gets no G, and it keeps "no G" after the renewal, because `Recheck` runs only after a new
  configuration. The documentation says both. Step e examines a recheck after a new certificate of the peer (a
  handshake with a new certificate); it goes into step e when Nebula gives the event at a low cost, else the gap stays
  documented.

### 4.5 The warm-up and the restore (question 654)

- `startIdentityCert` (§4.2) sets `identity_cert_from_ms` = T + B, with
  B = `timeToleranceMs` + V + L + `pki.ClockTolerance` + `timeToleranceMs`:
  - V is the largest `SignedValidity` of the current settings when the state shows that no setting of the validity
    (`max_replica_staleness_ms` of the network, `outage_budget_ms` of a profile) became smaller in the
    `EntitlementLimit` before T. Step b examines whether `audit_events` show each such change for that time. When the
    state can not show it, V is `EntitlementLimit`.
  - L is the largest operational lifetime of a device with an agent (the profiles of the network).
  - With the defaults and the proof this is approximately 3 days; else approximately 31 days + L.
- Each `RecoverCluster` and each restore (`applyRestoreCluster`) starts a new warm-up: the state is from a backup, and
  the signatures and the changes after the backup are lost. It runs `startIdentityCert` again with V =
  `EntitlementLimit`. L is then also the largest lifetime of an unmanaged device (`unmanaged_max_lifetime_ms`, when it is
  on; S-693): the state does not have an unmanaged device that an admin authorized after the backup, so this device has
  no row. The state can not show a setting that an admin turned on or made longer after the backup (the runbook of a
  restore says what to do).
- T is the time for the ends of §4.2 (the seal of the entry with its limit; after a restore, the seal without a limit).
  The comparison with the end of the warm-up uses the time of the state, never the clock of a node.
- Until the end, each host gets the table of today; the state of each service says `waits: warm-up` with the end
  time. A network over the limit thus stays `unknown` for 3 to 31 days after the gate. A network that came from the
  migration of a plain Nebula network with only unmanaged devices gets no gain: an unmanaged device always has a row.

### 4.6 `identity: strict`

- The option of a service, an offer, a workload class and a namespace entry of a cluster (technical default: the
  same form as the option `identity` of each kind). A strict service always gets the table of today, with the key
  and the limit, also on a host with the capability.
- The review refuses a change set that gives a strict service more than `fsm.MaxIdentityCallers` callers, for each
  kind (today only Kubernetes). In the mode `certificate`, the review of Kubernetes does not refuse any more: it warns
  at 80 % of the rows, as the other kinds (technical default: the refusal of plan 66 §4 protected the table).
- The review text of `identity: strict` says "the host learns the logins, the devices and the keys of each source".

### 4.7 The Kubernetes proxy and the library

- The Kubernetes proxy reports `device/service-identity-cert` in its posture (`k8sproxy.posture`).
  `withoutRows` always writes the mode `table` and no `cert_path` into `state.pb`, also when the list is empty
  (today it returns the answer unchanged then): after a restart without a server node, each caller stays `unknown`,
  as today (item 6). Without this, an empty list in the mode `certificate` would give each reduced caller the
  identity of its old certificate.
- `libmagrathea-embed` reports the capability (`internal/embed/run.go`). `workloadIdentities` gives the mode
  `certificate` only to an instance whose posture has it.
- The device services: `identities.json` gets the mode and the path of the certificate; `callers` stays a list. An
  agent of 0.59 reads the list and ignores the mode: each caller without a row is `unknown`. The supervisor keeps the
  stored table after a restart (plan 74 step f): the stored file has its rows, so the rule "no list never means no
  rows" holds.

## 5. The steps

All steps are in release 0.60 (question 662). Each step ends with a working and tested state, with its documentation
in the same commit. Each behavior starts with a test that fails. Before each commit: `go test` of each changed package
and of `internal/mcp` (`TestParity`), gofmt, the lint (also with `--build-tags magrathea_agent` for `cmd/magrathea`).
The sizes are estimates of the new and changed lines with the tests.

- [x] **(a) The proxy and the agent delay.** The proto fields of §3.1 (`gen-proto`); `callertable`: the index by
  address (IPv4 and IPv6 after `Unmap`), two rows for one address give `unknown`, `Mode`, `Cert`, `FromCert`, the
  epoch entries, `no_cert_hosts`; `PeerCert.Networks` and `UnsafeNetworks` in `overlayproxy.Nebula.Peer`; the JSON of
  `identities.json` (`callers` stays a list); the random delay of the agent for an `mg:epoch-` change (§4.1). No
  server node writes the mode yet, so no host changes its behavior.
  Tests: each refusal of §4.1 (a table test); a row wins over the certificate; two rows for one address; a row with
  only the addresses gives `unknown`; a source in an unsafe network; a source in `no_cert_hosts`; a zone of another
  network; `only_login`; an epoch entry (below, equal, above); a future `mg:` group; an IPv4-mapped IPv6 source; the
  close after a change on the path of the certificate (`Recheck` of the three proxies); a reader of 0.59 (the JSON
  decoder of the old struct) of a file of 0.60 gives `unknown` for a caller without a row; the agent delay (a fake
  clock: only an epoch change waits); `FuzzFromCert` (random certificates: the result is `unknown` or has only groups
  of the certificate and of the audience) with a differential check (the result of `FromCert` ⊆ the result of
  `Lookup` with the full row of the same subject). Docs: none (no behavior yet). Size: approximately 900 lines.
  Done (2027-01-01): the fields of `enroll.proto` (`ServiceConfig` 26, 27; `K8sIdentityConfig` 3, 4;
  `IdentityCertPath`, `EpochEntry`, `HostRange`); `callertable` (the index, `Mode`, `Cert`, `WithCert`, `FromCert`);
  `PeerCert` with the networks; the three proxies pass the mode of their bundle; the agent delay
  (`internal/agent/loop.go`, `pki.GroupEpochPrefix`); `FuzzFromCert` in the check `fuzz` and in `fuzz-long`. The
  differences from the text above:
  - The admin API fields of §3.1 (`identity_mode` in `ServiceIdentityInfo`, `WorkloadClassInfo`, the publication;
    `identity_strict`) are not in step a: no server node fills them yet, and `TestParity` needs them in MCP. Steps c
    and f add them.
  - The source address: `FromCert` refuses a source in an unsafe network of the certificate also when it is the own
    address of the certificate. Thus an exit node (the unsafe networks `0.0.0.0/0` and `::/0`) gets no identity on
    the path of the certificate (the secure reading of ADR-0104 item 2). Decision (the agent, a small technical
    default, 2027-01-01): the check stays strict, because a gateway forwards the packets of other hosts; step c gives
    each device with an unsafe network, in the audience, a row (as the table of today: the name and the key pinned).
  - The host number of the source is the address minus the address of the network of the certificate (the prefix of
    the certificate; the low bits of IPv6). A number that does not fit into 32 bits gives `unknown`.
  - `admit_groups` is compared with each group of the certificate, also `u:` and `mg:member` (as
    `policy.HostConfig.Admits`). The audience never gives a `u:` or an `mg:` group.
  - An address of a row that does not parse is in no entry of the index. Before, the text `invalid IP` of a row
    without an IPv6 address matched a zero source address.
- [x] **(b) The reductions in the state machine.** Migration 94; the gate `services/identity-cert`; the triggers of
  §4.2; the empty `identity_dirty` before and after each entry; `recordReductions` in `FSM.Apply` and in
  `applySignEntitlements`; the set queries; the shadow; the rule and the end of §4.2; the subjects token and lease and
  the queued devices (question 660); an error of one subject; the removal by the time of the state;
  `startIdentityCert` at both places of the gate; the warm-up and the restore of §4.5. Tests:
  - a failing test for each reduction of the table of §4.2 (a removed group, a removed `u:` group, a rename, another
    login, a rotated key, another address, the removal, the revocation, the suspension, the lapse, `auto-restricted`,
    the consent restriction, a revoked token, a group removed from the profile of a token, a host number that left a
    lease, the commit of a queued device);
  - for each change that is not one, in both directions: an added group, a lifetime, an unsafe network, `pending` →
    `active`, `lapsed` → `active`, the promotion of `auto-restricted`, the end of a consent restriction, a change of
    an epoch group;
  - the end: with `max_replica_staleness` on and off, without a stored signature (the shadow compare), with a
    signature that only a refused batch has, for a token and for a lease; a later change of a setting does not make
    an end shorter; the removal at the time of the state;
  - an invalid group name in the state: a reduction of the whole subject with the longest end, and the command is
    not rejected;
  - the gate: two nodes that migrate at different indexes have the same state hash before and after the gate;
    `startIdentityCert` at the enable and at `recordEnabled`;
  - the warm-up: B with a stored signature with a time ahead (no change, S-691), with V from the settings and with
    `EntitlementLimit`; a restore and a `RecoverCluster` start a new warm-up;
  - the oracle of the set queries: for random states, the fields of the set queries = the projection of
    `statemodel.Entitlement` for each subject;
  - the parity test (§6); the same state on a node that replays the log and on a node from a snapshot
    (`agreement_test.go`); `FuzzApply` with the new command types;
  - the benchmarks of §4.2 (a lifecycle step, a group of a profile with 20,000 devices, one enrollment).
  Docs: none (the state only). Size: approximately 2,000 lines.
  Done (2027-01-01): migration 94 (`internal/store/schema_state.go`), the gate `services/identity-cert`
  (`fsm.FeatureIdentityCert`), `raftv1.IdentityFields`, `statemodel.IdentityFieldsOf` and
  `statemodel.IdentityReductions` (the rule), `internal/fsm/identity.go` (the set queries `identityCurrent`,
  `recordReductions`, `startIdentityCert`, the bounds), the compare of an overwritten signature in
  `applySignEntitlements`, the queued devices in `enrollRows`, the new warm-up in `applyRestoreCluster` and
  `applyRecoverCluster`. The numbers of the code fit the plan: the last migration was 93, the last gate
  `check/fixes-0.60`. The benchmarks (20,000 devices, the test host): a lifecycle step 7 ms, the removal of a group of
  a profile 0.43 s (with the change set; the limit is 2 s), one enrollment 23 ms. The differences from the text above:
  - The end of a lost signature (the second term of the end) uses the largest bound of the network, not the one of
    the subject: the largest `SignedValidity` plus the largest operational lifetime of the profiles and of a device
    without a profile (a second bound with the lifetime of an unmanaged device). Reason: a signature that a voter
    overwrote, or a signature of a refused batch, has the settings of its time. `SignedValidity` of the subject now
    is too short when a setting became smaller in the last `EntitlementLimit`, or when the device changed its profile.
    Migration 94 thus also has the table `identity_bounds` (the bound at the last check and `lost_end_ms`, the latest
    end of a certificate from a signature with the old bound). The triggers on `profiles` (insert, delete,
    `outage_budget_ms`) and on `networks` (`max_replica_staleness_ms`, `unmanaged_max_lifetime_ms`) mark
    `net:<network>` in `identity_dirty`; when the bound becomes smaller, the old bound stays in `lost_end_ms`. A stored
    signature keeps its exact end (its `valid_until_ms` and the lifetime of its content). The cost: in a network with
    profiles of different outage budgets, the reductions of the short profiles end later (more rows in step c).
  - The warm-up: V is always `EntitlementLimit`. The state can not show that no setting of the validity became smaller
    in the last `EntitlementLimit`: the nodes write `audit_events` (RECORD_AUDIT_EVENTS, and PruneAudit removes
    them), and the change sets do not keep the old values in a form that the state machine reads. Thus the warm-up
    after the gate is approximately 31 days + L (question 670: "else"). The start also sets `lost_end_ms` to the same
    bound, so the reductions of the first approximately 31 days have the long end too (they end with the warm-up).
  - An error in `recordReductions` that is not of the database and not of one subject (a bug) rejects the command
    ("internal error"); it does not halt the node. `recordReductions` runs in the savepoint of the handler, so the
    command then changes nothing and no reduction is missed (F15, the state machine is total).
  - The restore: T is the larger of the time of the state and the seal time of the restore entry (the state is from
    an older backup; after the entry, the state time is the seal time of the new node).
  - No command changes the address of a device, or removes a `u:` group without a change of the name. The test of
    these rules is `statemodel.TestIdentityReductions`; the tests through `FSM.Apply` are the other rows of §4.2
    (`TestIdentityReductions`, `TestIdentityTokenAndLease`). The lapse, the consent restriction and the idle limit:
    their existing tests run with the gate, and the parity hook checks each entry.
  - The parity hook does not write signatures of all voters before each command (the fixture has one voter, and a
    write outside an entry changes the results of the other tests). It takes the entitlements before each entry and
    checks the records and their ends after it: this is the path of the shadow, which needs each trigger. The path of
    the signatures has its own tests (`TestIdentityOverwrittenSignature`, `TestIdentityEnds`,
    `TestIdentityTokenAndLease`). A subject that a test changed with a direct SQL write between two entries is not
    checked. The exceptions of the command types write no table of a subject (`identityParityExceptions`).
  - More triggers than the table of §4.2: `k8s_proxies` `UPDATE OF device_id`, `ip_leases` `UPDATE OF host_number,
    network_id`. The identity fields of a content without `mg:member` are only `member` (false).
  - `FuzzApply`: step b has no new command type (`START_IDENTITY_EPOCH` is step e). For the test of the migration at
    different indexes: `store.OpenAt` and the test switch `before94` in `internal/fsm`.
  - For steps c to e: `IdentityCertFrom` gives the end of the warm-up; `identity_reductions` has the reductions (the
    builder compares no time); a reduction of a token has no row (§4.3); the queued device has a reduction of the whole
    device with the end of its token.
- [x] **(c) The rows and the mode for the device services.** `statemodel.IdentityRows` with the rows of the leases
  and `no_cert_hosts`; a row for each device with an unsafe network in the audience (gateways and exit nodes;
  `FromCert` refuses them, step a); the capability `device/service-identity-cert` of the agent (`devfeature`,
  `IsHostCapability`); `serviceConfigs` with the mode; migration 95 and `identity: strict` in the state, the admin API
  and the review; `identity_mode` in the state of each service, with the reason and the end of the warm-up; the metric
  and the alert only for the cases of item 9. Tests: the oracle (§6) for the device services, with the cases of
  question 660; the rows of item 3 (a server node outside the audience, an unmanaged device that left the audience, a
  reused address, a reduction of a group outside the audience, a removed `u:` group; an exit node of the audience
  gets its row); `no_cert_hosts` (the ranges of
  two leases, a released host number without a holder); a host without the capability gets the table; the warm-up
  gives the table with the reason and the end; a strict service gets the table, and the review refuses it over the
  limit; two server nodes give the same bundle (the agreement hash). Docs: `doc/admin/service-identity.md` (the two
  paths, the rows, the mode, the warm-up with its duration and the reason in the state, `identity: strict`, the
  queued devices stay `unknown`, a diagram of the two paths), `doc/admin/services.md`, `doc/admin/runbooks.md` (the
  runbook of the limit: the mode first, the warm-up), `CHANGELOG.md` (the warm-up of 3 to 31 days after the gate; no
  gain for a network with only unmanaged devices). Size: approximately 1,400 lines.
  Done (2027-01-01): `statemodel.IdentityData` (`LoadIdentityData`: the keys, the reductions with the addresses of
  their devices, the unmanaged devices, the host numbers of the leases), `IdentityRows`, `IdentityCertPath`,
  `IdentityModeOf` (`internal/statemodel/identityrows.go`); the capability `devfeature.ServiceIdentityCert` of the
  agent; `serviceConfigs` with the mode; migration 95; `identity_strict` of `PutService` (8) and `PutServiceOffer`
  (11); the admin API (`ServiceIdentityInfo` 17 to 19, `DeviceServiceInfo` and `ServiceOfferInfo` 21) and MCP; the
  review (`identityLimitReview` counts the rows in the mode certificate and refuses a strict service over the limit);
  the new page `doc/admin/service-identity-modes.md` (`service-identity.md` would have more than 700 lines, S9). The
  differences from the text above:
  - The function is a method of `IdentityData`, `IdentityRows(model, hc, self, only)`: one read of the state for all
    services of a configuration. No epochs yet (step e).
  - Each device with an unsafe network, each server node and each unmanaged device gets a row in each list, also
    outside the audience (then a row with only the addresses). Reason: few rows, and no check of the audience can be
    wrong.
  - The builder never has a reduction that it can not place: a reduction of a whole lease (only from the error path of
    step b) or of a device without addresses closes the path of the certificate for the list (`no_cert_hosts` is
    0 to 2^32−1). A `host:<n>` reduction gives the row of each holder; n goes into `no_cert_hosts` when one of its
    addresses has no holder. Two hosts of the model with one address give one row with only the address for each
    address (`oneRowEach`).
  - Migration 95 has all four columns of §3.2 (also `workload_classes.identity_strict` and
    `k8s_namespaces.identity_strict`); step c writes only the columns of `services` and `service_offers`. Step d adds
    the commands of the workload class and the namespace.
  - `identity_strict` needs the gate `services/identity-cert` (a node of 0.59 ignores the field: the state would
    differ) and the option `identity` (an offer: `identity` or `own`). A service of a device is strict when one offer
    of its host (the offer of its profile, or an offer of a group of its user) is strict (`ServiceIdentityStrictSQL`).
  - The bundle has `identity_mode` only after the gate (before it, the bundle of 0.59: the same agreement hash); after
    it always explicit (`table` or `certificate`). The reasons of the mode `table` are `gate`, `warm-up` and
    `capability`; the limit stays the reason of `waits` (`identity_waits`). `identity_cert_from_ms` 0 after the gate is
    the warm-up.
  - The metric `magrathea_identity_callers` has the number of the rows in the mode certificate (the count of the
    limit), so the alerts of the limit stay correct for each mode.
  - The review compares the end of the warm-up with `StateTime` of the state (as the server nodes), in the preview and
    in the entry.
  - The frontends are step f. `admin.PutServiceOp` and `admin.ServiceOfferOp` keep the current value of
    `identity_strict`, so that an edit in the CLI, the web GUI or the TUI does not turn it off. The network document
    (`internal/netdoc`, the export of `internal/fsm`) does not know the field yet: a plan of a document that changes a
    service or an offer writes it without the option. Step f must add it.
  - The oracle (`TestIdentityOracle`, `internal/server`) has one service (a group audience, then a rule to `any`), the
    current and the old certificates of the devices and the nodes, and the certificates of the local queue from the
    host numbers of the lease; the changes: a removed group of a user, a group removed from the profile, a rename, a
    revocation, a suspension, a rule to `any`, a new device. Not in it: the audience `own`, a rotated key, a lapse, a
    restriction, a revoked token, the commit of a queued device, a reused host number (they need the agent API or the
    local queue in the test server; `TestIdentityRows*` test the builder for them, and step b tests the records).
    `FuzzIdentityOracle` is not done: it needs a generator of random sequences through the test server (step g).
  - The agreement test builds the configuration of the same state two times (the unit tests have one server).
  - For steps d and e: `identityState` has the mode, the reason and the end; `identityModes.count` in
    `internal/fsm/identitylimit.go` is the count of the review (the workload classes still count the table);
    `IdentityData` loads the reductions without `since_ms` (step e needs it for the epoch entries).
- [x] **(d) The Kubernetes proxy and the library.** §4.7; `k8sIdentities` and `workloadIdentities` with the mode; the
  review of Kubernetes (§4.6). Tests: `withoutRows` gives the mode `table`, also with zero rows (a test with a restart
  from `state.pb` and a reduced caller: `unknown`); a proxy and an instance without the capability get the table; the
  oracle for the two kinds. Docs: `doc/admin/kubernetes-caller-identity.md`, `doc/admin/workloads.md`,
  `doc/admin/workload-library.md`. Size: approximately 450 lines.
  Done (2027-01-01): `k8sproxy.posture` and `embed.Capabilities` report `device/service-identity-cert`; `withoutRows`
  always writes the mode `table` without `cert_path` and without rows (`TestWithoutRowsMode`, `TestCertModeRestart`);
  `k8sIdentities`, `workloadIdentities` and `serviceConfigs` use the same helpers (`loadIdentityCert`,
  `identityCert.mode` with `statemodel.IdentityModeOf`, `identityRows`, `bundleMode`; `internal/server/k8sidentity.go`);
  `PutWorkloadClass.identity_strict` (12) and `K8sNamespace.identity_strict` (8) with the gate
  `services/identity-cert`, the option identity, the review text and the undo; the admin API
  (`WorkloadClassInfo` 9 to 11, `K8sPublication` 10 to 12) and MCP; the review of both kinds in their modes
  (`identityModes.countMode`). Tests: `TestK8sWorkloadIdentityCertMode`, `TestIdentityCertKindsBeforeGate`,
  `TestIdentityOracleKinds` (`internal/server`), `TestIdentityStrictWorkload`, `TestIdentityStrictK8s`
  (`internal/fsm`). No migration (migration 95 had the columns). The differences from the text above:
  - The entry syntax of a namespace gets the option `identity-strict=<service>,…` (`admin.ParseK8sNamespace`,
    `K8sNamespaceText`, the CLI help, the label of the web GUI, the schema of MCP). Reason: S-439 needs each field of
    an entry in its text (`TestK8sNamespaceRoundTrip` of MCP), else a proposal from the list turns the option off. An
    entry without the option keeps the value of the state (only with `identity=`); `identity-strict=` without a
    Service removes it. This is the rule "nil keeps the value" of `admin.PutServiceOp`. The other frontends (the TUI,
    the flag of the workload class) are step f.
  - `admin.PutWorkloadClassOp` keeps `identity_strict` of the class; `-identity off` turns it off. `PutWorkloadClass`
    has no `keep` of the field: the op copies the value of the state (as `admin.PutServiceOp`).
  - The mode of a workload class in the admin list: `certificate` only when each instance has it, else the mode and the
    reason of an instance; a class without instances shows the mode of an instance with the capability.
  - The review of Kubernetes (§4.6): in the mode `certificate` it counts the rows and warns over the limit (no
    refusal); in the mode `table` it refuses as before; a strict publication is refused over the limit when it becomes
    strict or gets more callers (`identityBefore.strict` has the strict publications before the operations).
  - The count of the callers of a Kubernetes proxy reads the features of all proxies with one query (S-530:
    `TestK8sIdentityCallersQueries`).
  - The library needs no change of its stored state: `persist` removed the table already (`WorkloadIdentity` is not in
    the key directory).
  - For steps e and f: the network document (`internal/netdoc`: `K8sNamespace`, `WorkloadClass`) does not know
    `identity_strict`; a plan of a document writes a class or an entry without it (as for the services, step c).
    `admin.IdentityText` and the CLI, the web GUI and the TUI do not show the mode of a publication or a class yet.
- [x] **(e) The identity epoch.** Migration 96; `START_IDENTITY_EPOCH` and its step of the leader; the condition of
  §4.4 (questions 652, 661); the epoch in `statemodel.Groups`; the entries in the configuration; the consumers of
  §4.4; `recordAnomaly` with an epoch group; the examination of a recheck after a new certificate of the peer.
  Tests: the condition (a false leader is refused; a second epoch of G in the same hour is refused; only reductions
  after the last epoch of G count; the group with the most reductions when more than 1,000 subjects have one; the
  time of the state, a command with a time ahead is refused); the devices of question 653; a device that gets G
  during the entry; a later reduction of G during the entry (question 653); a device keeps its largest epoch, and no
  clear at the end of the entry; a token entitlement has no epoch; the end of the entry; `recordAnomaly` without a
  false anomaly for a missing or lower epoch, and with an anomaly for a higher epoch; `unmanagedBlocked` with an
  epoch group; the signer guard with an epoch group; the close of the open connections of a keeper at the start; a
  mass reduction of whole devices stays `waits: limit`; the oracle with a mass change of 3,000 devices. Docs:
  `doc/admin/service-identity.md` (the epoch, the renewals, the close of the connections and the gap until the
  renewal), `doc/admin/runbooks.md` (the epoch; a mass reduction of whole devices waits until the ends). Size:
  approximately 1,200 lines.
  Done (2027-01-01): migration 96 (`identity_epochs`, `devices.identity_epoch`, `networks.identity_epoch_last`, the
  trigger on `devices.identity_epoch`); `COMMAND_TYPE_START_IDENTITY_EPOCH` (70) with `applyStartIdentityEpoch` and
  `IdentityEpochRefusal` (`internal/fsm/identityepoch.go`); the join of a device that gets the group
  (`identityEpochJoin` in `recordReductions`); `statemodel.Groups` with `mg:epoch-<n>` after the gate;
  `statemodel.IdentityList` (the entries over the limit, `EpochGroups`); the leader step in `IdentityLimitStep`
  (`identityEpochStep`); `recordAnomaly` (`epochAnomaly`). Tests: `TestIdentityEpochCondition`,
  `TestIdentityEpochLargestGroup`, `TestIdentityEpochBeforeGate`, `TestIdentityEpochDevices`,
  `TestIdentityEpochAnomaly`, `TestIdentityEpochEndAfterAnHour` (`internal/fsm`), `TestIdentityListEpoch`
  (`internal/statemodel`), `TestIdentityEpochOracle` (3,000 devices through the real change, the leader step, the
  oracle) and `TestIdentityEpochUnmanaged` (`internal/server`), `TestGuard` with an epoch group (`internal/signer`),
  `TestRecheckEpoch` (`internal/overlayproxy`). The docs are in `doc/admin/service-identity-modes.md` (the page of the
  modes; `service-identity.md` has a short paragraph in the limit) and `doc/admin/runbooks-backups-and-services.md`
  (the runbooks were split). The differences from the text above:
  - A bug of step a, fixed first (with a failing test): `FromCert` removed the group of an epoch entry from the
    groups, but the rule check (`admits`) still used it. A certificate without the epoch, admitted only by the rule of
    the group, got the kind device with the login; the table of today has no row for it. Now the group of an epoch
    entry admits only a certificate that satisfies the entry.
  - The order of a reduction and the start: the entry replaces the reductions with `since_ms` strictly before
    `started_ms`, and the state machine counts the reductions with `since_ms` from `started_ms` of the last epoch of
    the group and before T. Reason: `since_ms` is the time of the state before an entry, and two entries can have
    the same time of the state; a reduction in a later entry with the same time must get its own row (question 653).
  - The count has only the group reductions of devices (`dev_`): a reduction of a token has no row (§4.3). The number
    of the subjects with a reduction (the 1,000) counts all kinds. The state has one network, so the count is of the
    state.
  - The entry ends with the last replaced reduction, and not before one hour after its start: the rule of one hour
    reads the entries. An entry without a reduction to replace is never in a configuration.
  - The epoch number comes from `networks.identity_epoch_last` (new column; technical default): the entries go at
    their end, and a number used two times would let an old certificate satisfy a new entry.
  - The builder uses an entry only when the list is over the limit without it (ADR-0104 item 5: "in place of the
    rows"), in the fixed order of the most replaced reductions, then the name, and only until the list is at the
    limit. Under the limit the rows stay: a keeper before its renewal keeps the group.
  - The leader submits at most one epoch in each round, for the first group of a waiting list (sorted by the kind and
    the ID) that `IdentityEpochRefusal` accepts on its replica; the state machine checks it again.
  - The keepers: each device that has the group through `device_groups`, `user_groups` or `profile_groups`, in each
    state (a device that becomes active again keeps the epoch), except the unmanaged devices, the devices of a
    Kubernetes proxy and the workload instances.
  - The compiler model has no epoch group (`statemodel.WithoutEpochGroups`; the effects hash and the checks of the
    compiler do not change), and the texts of the review neither. `cert_groups` of the bundle has it
    (`statemodel.WithEpochGroup`), else the agent would renew in a loop.
  - `statemodel.Groups` reads the epoch only after the gate (also the schema of the test switch `before94`).
  - The recheck after a new certificate of a peer: Nebula has no event of a handshake with a new certificate (the
    control API has only queries, `GetCertByVpnIp`), so the gap until the renewal of a keeper stays, and the
    documentation says it.
  - For step f: the admin API and MCP do not show the epoch of a device or the entries (§3.1 has no field); the
    frontends hide `mg:epoch-` groups already with the other `mg:` groups. For step g: the VM test `device-services`
    can add an epoch (it needs 500 reductions; the unit tests measure it).
- [x] **(f) The frontends.** `identity: strict` and the mode in the CLI (`-identity-strict`, a pointer as
  `ServiceSpec.Identity`), the web GUI, the TUI (through its palette), MCP (it reads both, question 515), the network
  document (`internal/netdoc`); `admin.IdentityText` with the mode, the reason and the end of the warm-up. Tests:
  `TestParity`, the tests of the network document (export, plan, propose), the gallery of the web GUI (the state of a
  service, also `waits: warm-up`). Docs: `doc/frontends.md` if a command changes, the help texts. Size:
  approximately 700 lines.
  Done (2027-01-02): the key `identityStrict` of the network document (a service, an offer, a workload class: a bool;
  a namespace entry: the Services) in the export, the plan and the proposal (`internal/netdoc`,
  `internal/fsm/netdoc.go`), with `Document.UsesIdentityStrict` and the gate `services/identity-cert` in
  `useDocument`; the flag `-identity-strict` of `admin service put` and `offer` and `-identity-strict on|off` of
  `admin workload class put`;
  `admin.IdentityStatus`, `IdentityText(kind, status)` and `IdentityModeText`; the option in the lists of the CLI and
  the web GUI (`admin.StrictText`) and in the forms of the web GUI; the gallery data (an offer with the option, an
  identity in the warm-up, a class in the mode certificate, a strict publication). Tests: `TestIdentityStrictDocument`,
  `TestIdentityStrictDocumentGate` (`internal/fsm`), `TestUsesIdentityStrict` and the round trip (`internal/netdoc`),
  `TestServiceStrictOps`, `TestIdentityText`, `TestIdentityStatusOf`, `TestIdentityStrictLines`, `TestWorkloadClasses`
  (`internal/admin`), `TestServiceOfferKeepsFields`, `TestTUIIdentityStrictFlags` (`cmd/magrathea`), `TestServicesPage`,
  `TestKubernetesPage` (`internal/gui`). The differences from the text above:
  - A bug of steps c and d, fixed first (with a failing test): the network document did not know `identity_strict`, so
    the plan of a document that changed a strict object wrote it without the option and turned it off. The rule of a
    missing key (technical default): off, as the key `identity` and each other default of the document. The document
    describes the whole object; a plan of a document without the key shows the change (`~ service <name>`) and turns
    the option off. `doc/admin/config.md` says it. A document with the key needs the gate `services/identity-cert`
    (a node of 0.59 does not know the key; the same rule as the keys of `k8s/names`).
  - The flag of a workload class is `-identity-strict on|off` (a string, not a bool pointer): the same form as the
    flag `-identity on|off` of the same command. The empty value keeps the value of the class.
  - `identity: strict` with the option `identity` off (an offer: also without `own`) is an error of the frontend
    when the person gives it; without it, the option `identity` off turns `identity: strict` off (as before). The web
    GUI sends the value of the check box of the form (the form shows the current value).
  - The text of the mode: `on (<state>; mode certificate)`, `mode strict: only the table of the callers`, and
    `mode table: waits for <the gate services/identity-cert | the warm-up until <RFC 3339 time> | the capability
    device/service-identity-cert of <the agent of the host | the proxy version | each instance>>`. The text has no
    comma: the web GUI shows the part of a state before the first comma as its badge. MCP keeps `identity_state`
    without the mode: it has the fields `identity_mode`, `identity_mode_reason` and `identity_cert_from` (step c).
  - MCP reads the option and the mode, and it does not set `identity: strict` (the same rule as the option
    `identity`, plan 64 §7, question 515): `propose_service_put`, `propose_service_offer` and
    `propose_workload_class_put` keep the value of the object. Only the entry of a namespace in
    `propose_k8s_cluster_put` has the option, because the entry text has each option (step d, S-439).
  - The TUI has no own form: the palette has the flags of the CLI, and the reads of the palette show the mode. The
    device list of the TUI shows the identities of the services without the identity of the caller (as before).
  - No field of the admin API or MCP for the identity epoch of a device or the epoch entries: §3.1 has no field, and
    step f does not ask for one (the step e note). The frontends hide `mg:epoch-` groups with the other `mg:` groups.
  - The gallery did not shoot the pages Services, Workloads and Kubernetes; `nix/gallery/gallery.py` now has them.
    Their first screens showed a defect of the state column: a state without a comma and with notes (`active; it has a
    signing key; …`, `stale: …; identity of the caller …`) was one long badge that the table cut, and the column of
    the details became narrow. Fixed with a failing test first (`TestServicesPage`, `TestKubernetesPage`): a service
    identity has the signing key and the identity of the caller in the column of the details (a long note of the
    state made that column narrow at 1024 px); a waiting service has the state `pending, waits for an approver` (the
    badge `pending`); `withStateNote` puts the first note of a Kubernetes Service after a comma, so the badge has only
    the state; the text of the gate in the list is shorter. One finding of the gallery stays: at 1024 px the column
    of the details of the page Services is 197 px, and the offer of the group `dev` (its text is from plan 61, without
    an option of this step) is a "narrow text box". The page has five columns and long details; a fix is a change of
    the layout of the list, for the next review of the web GUI (the skill gui-review), not of this step.
  - `TestIdentityFieldsOracle` (`internal/fsm`, plan 79) failed in some runs (1 of 7 runs here; all other runs and
    the full run of `internal/fsm` passed): its check "no round with a device that a gatekeeper restricts" depends on
    the order of the device IDs, which have random bits. This step does not change the test or its code. An open
    point for the owner (plan 79).
- [x] **(g) The VM tests, plan 39 and the status.** The VM tests of §6; plan 39 (the text of ADR-0104 becomes
  "implemented in 0.60"); `README.md` (the status: no limit of the callers in the normal case, after the warm-up);
  the review of all changed pages of `doc/` against the code. Size: approximately 500 lines.
  Done (2027-01-02): the four VM tests of §6 and the round trip of `identityStrict` through the network document (in
  `device-services`: export, plan, propose, approve); `TestIdentityOracle` and `FuzzIdentityOracle`
  (`internal/server/identityoracle_test.go`); plan 39, `README.md`; corrections in `doc/admin/` (the lists of the CLI
  and the web GUI show the mode, not only MCP; the metric counts the rows; a workload instance gets the mode only
  after the warm-up). The differences from the text above:
  - The warm-up is always approximately 31 days plus the longest lifetime, and no setting makes it shorter. The VM
    tests do not weaken it: the clocks of the network start 33 days in the past, and after the joins the hosts are
    off two times (20 and 13 days) and come back (`nix/tests/lib/warm-up.nix`). Two times, because a user device
    without a renewal for 30 days needs a login at the device (the default idle limit).
  - The host without the capability is a device with the agent of release 0.59, not a test option. Thus
    `device-services` needs the flake input of v0.59.0 also after the next rotation of the upgrade test
    (`release/README.md`).
  - `k8s-services`: the restart without a server node needs the proxy keys in Secrets; the test changes the cluster to
    `-proxy-keys secret` for this part. Only the server process stops; the Nebula of the node is the relay.
  - A bug of step b found by the VM test `signed-identity`, in its own commit with a failing test
    (`TestIdentityGateStartNewNetwork`): in a new network, the time of the state is 0 until the first sealed entry.
    When the version report was this entry, the warm-up ended in 1970. `identityTime` now uses the seal time of the
    entry then. An updated network had its correct warm-up.
  - A bug of `magrathea up` found by the VM test `k8s-services`, in its own commit (`TestUpCertEnded`): after a time off
    longer than the operational certificate, `up` ended, because Nebula refuses an ended certificate. Now the agent
    starts first and takes the bootstrap certificate.
  - The tests `embed` and `dns` stopped only `magrathea-server.service`; its path unit started it again at once, so the
    part "without the server process" did not test it. They now stop the path unit too.
  - In `device-services`, the host without the capability gets its service from an offer: an admin can put a service
    only on a device of a profile.
  - A bug found by the seeds of the fuzz target, in its own commit: a data directory with `#`, `?` or `%` in its path
    gave the state and the local database the same file (`store.URI`, `TestOpenSpecialPath`).
  - `FuzzIdentityOracle` is only in `fuzz-long`, not in the check `fuzz`: one input takes some seconds (18 inputs in
    150 seconds on a busy host). `go-test` runs its seeds.
  - Cases that the oracle does not have: another login of a user (no command changes a login; the unit test
    `TestIdentityReductions` has it). The restriction is the one of a gatekeeper; the restriction of a document is in
    the parity hook of step a. The oracle sets the time of the release of a host number with SQL, because a number is
    free again only after a long time.

Total: approximately 7,000 to 9,000 lines (the sum of the steps is approximately 7,150; the review expects more in
steps b and c). The order is a, b, c, d, e, f, g; d and e can change their order.

## 6. Tests

- **The oracle (ADR-0104, task 1).** `TestIdentityOracle` in `internal/server`: the builder of the table of today
  (`ServiceCallers` and `Lookup`) stays in the tests. A test network with users, groups, a profile, a token of the
  profile, server nodes with leases, unmanaged devices and three services (a group audience, `own`, a rule to `any`).
  A sequence of changes, and after each change each certificate that is not expired: the current certificates, and
  the certificates that a node with an old replica issues from each old entitlement with valid signatures (a removed
  group, a removed `u:` group, a rotated key, a revoked device, a reused address, a rename, another login, a lapse, a
  restriction). The cases of question 660: a certificate of the queue (the groups of the token, the name of the
  enroller equal to the label of a device of the profile) from a host number of a lease; the same after the commit
  of the queued device (with its key) and after a group removal from the profile; the same host number after a
  release and the enrollment of another device; a certificate from the signature of a revoked token. For each
  certificate and each service: the identity of the new model ⊆ the identity of the old model (the same kind, device
  and login, or `unknown`; the groups a subset). A fuzz target `FuzzIdentityOracle` runs random sequences
  (`fuzz-long`).
- **The oracle of the set queries.** `TestIdentityFieldsOracle` in `internal/fsm`: for random states, the identity
  fields of the set queries of §4.2 = the projection of `statemodel.Entitlement`, for devices, tokens and leases.
- **The parity of the command types (ADR-0104 item 3).** In the tests of `internal/fsm`, a hook after each applied
  command writes signatures of all voters on the entitlements before the command, and after it checks the invariant:
  each stored signature that is a reduction of the current entitlement (the rule of §4.2) has a record with a correct
  end, and `identity_dirty` is empty. `TestMain` fails when a command type of `commands` (`internal/fsm/fsm.go`) did
  not run through the hook; a list of exceptions gives a reason for each type (for example a command that changes no
  subject) and for each table of §4.2 without a trigger.
- **The determinism.** Two nodes that migrate at different indexes have the same state hash before and after the
  gate; a node from a snapshot and a node that replays the log have the same state.
- **The agreement.** Two server nodes make the same list and the same mode (the hash of the bundle).
- **The benchmarks** of §4.2 (`BenchmarkLifecycleStep`, `BenchmarkRemoveProfileGroup20000`, `BenchmarkEnroll`).
- **VM tests** (one at a time, `flock .cache/vm.lock`):
  - `device-services`: the host `other` gets the mode `certificate` after the warm-up (the network starts 33 days
    in the past, `nix/tests/lib/warm-up.nix`; no setting makes the warm-up shorter); a caller of a group gets
    its identity with no row in `identities.json`;
    after the removal of a group, the row of the caller is in the file, and its open connection closes;
    `identity: strict` gives the table; an agent without the capability (a device with the agent of
    release 0.59) gets the table.
  - `k8s-services`: the proxy gets the mode `certificate`; a restart without a server node gives `unknown`.
  - `embed`: an instance gets the mode `certificate` and the identity of a caller without a row.
  - `signed-identity`: the signed header has the same values on the path of the certificate (no change of the format).
- **Not tested by a VM test:** the mass change of 10,000 devices (the unit test with 3,000 devices and the benchmark
  measure it).

## 7. The migration and the compatibility

- The gate `services/identity-cert`: before it, no node records reductions, and each host gets the table of today.
  A node of 0.59 does not know the triggers and the command; the gate waits for all server nodes. The triggers of a
  node of 0.60 fire before the gate, but `identity_dirty` is empty after each entry (§4.2).
- The warm-up (§4.5): after the gate, the hosts keep the table until the state has seen each old entitlement that can
  still give a certificate. A restore starts a new warm-up.
- The capability: a host without `device/service-identity-cert` (an agent, a Kubernetes proxy or an application with
  the library of 0.59 or older) gets the table of today, with the limit. A downgraded agent gets a configuration in
  the mode `certificate` until its next report: it ignores the mode and uses the rows as a table, so each caller
  without a row is `unknown` (the safe direction).
- The table code (`ServiceCallers`, the mode `table`) stays until the oldest supported host reports the capability
  (IDEA-0072 gets the point).
- The wire format to the backend, `pkg/serviceid`, `libmagrathea-serviceid` and the signed identity of ADR-0101 do
  not change.

## 8. The documentation

`doc/admin/service-identity.md`, `doc/admin/services.md`, `doc/admin/kubernetes-caller-identity.md`,
`doc/admin/workloads.md`, `doc/admin/workload-library.md`, `doc/admin/runbooks.md` (the limit, the warm-up, the epoch,
a mass reduction of whole devices), `doc/admin/webhooks.md` (`alert.identity_limit`: only for the cases of item 9),
`doc/admin/service-identity-format.md` (one sentence: the format does not change; the values come from the
certificate or a row), `CHANGELOG.md`, `README.md`. The page of the two paths gets a flowchart (the row, the
certificate, `unknown`; where each check is).

## 9. The threat model (plan 39)

Step g changes the text of ADR-0104 in plan 39 from "not implemented yet" to "implemented in 0.60", with these points:

- A3: a certificate from an old entitlement meets the row of the subject until the old entitlement and its
  certificates can not exist any more (the end of §4.2, also for a signature that only the Raft log has). The oracle
  test is the proof in the code.
- A3 with a queued device: a certificate of the local queue of a node gets no identity (`no_cert_hosts`), and after
  the commit it meets the row with the key (question 660).
- A6 without a CA key: the same result as today, except a false leader that keeps another voter behind (S-692, the note
  in ADR-0104). The configuration agreement compares the list; one node can not leave out a row. One false leader can
  start an epoch only under the condition of §4.4; the effect is a renewal of the devices, not a group.
- A6 with the key of a signer: a certificate for each login and each audience group (question 647); `identity: strict`
  is the control for a service with a high damage.
- A new risk that stays: a keeper of a group is `unknown` for that group from the start of an epoch until its renewal
  (at most 10 minutes for a new agent), and a connection that it opened in that time keeps "no G" until it closes.

## 10. Risks

| Risk | Control |
|------|---------|
| A command changes a subject and the triggers miss it: a reduction without a row | the parity test over all command types; the oracle test; the shadow compare |
| A signature on an old content is not in the table (a refused batch, an overwritten signature) | the second term of the end (§4.2); the shadow compare |
| The state differs between the nodes before the gate (the triggers, the migration at different indexes) | `identity_dirty` empty before and after each entry; the test of the state hash |
| `recordReductions` is slow for a large change (20,000 subjects in one command) | the set queries; the benchmarks of step b |
| The triggers make each write of the state slower | column-scoped triggers; the benchmark of a lifecycle step |
| An error of one subject rejects a command of an admin | a reduction of the whole subject with the longest end; the test with an invalid group name |
| A mass change makes 20,000 renewals; old agents renew at once | the delay in the new agent (step a); the renewal limits of each device; the entry ends with the last reduction |
| A mass reduction of whole devices (a deadline of a document, the idle limit) keeps a service over the limit | no remedy in this plan: `waits: limit`, the alert, the runbook; IDEA-0080 (question 661) |
| A network over the limit stays `unknown` during the warm-up (3 to 31 days) | the state of each service shows the reason and the end; the CHANGELOG and the runbook say it |
| An error in `FromCert` gives a false identity | the oracle test (new ⊆ old), the fuzz targets with the differential check, the review of step a |
| The Kubernetes proxy after a restart without a server node | the mode `table` in `state.pb` also with zero rows (§4.7) and its test |
| The size of 0.60 (plan 77 approximately 7,000 to 9,000 lines, with plans 78 and 79) | the owner decided all of it in 0.60 (question 662); the steps are in order, each step is tested alone |

## 11. Decided questions

- 651: which differences of an entitlement are a reduction (only the identity fields).
- 652: the condition of the state machine for a new identity epoch (the leader proposes, the state machine checks).
- 653: which devices get the epoch (only the devices with an agent), and a later reduction of the group during the
  entry (its own row).
- 654: the start of the mode `certificate` after the gate (the warm-up).
- 660: the certificates of a token and of a lease (a queued device stays `unknown`).
- 661: the gaps of the identity epoch (§4.4; an epoch for the whole network is IDEA-0080).
- 662: all of plan 77 in 0.60.

## 12. The review of 2027-01-01

A review by an agent (Fable) found F1 to F14. The place of each fix:

| Finding | Where the plan handles it |
|---------|---------------------------|
| F1 (high): the certificates of a token and of a lease | question 660; §4.2 (the subjects, the queued devices, the trigger table), §4.3 (`no_cert_hosts`, the rows of a lease), §3.1 (`HostRange`); steps a, b, c; the oracle cases of §6 |
| F2 (high): `identity_dirty` and the triggers are not deterministic before the gate | §3.2, §4.2 (the determinism, the start at the gate); step b; §6 (the determinism) |
| F3: the exact rule of a reduction | §4.2 (the rule table); step b (the tests in both directions) |
| F4: signatures that never reach the table | §4.2 (the end, the shadow compare); step b |
| F5: the cost | §4.2 (the column-scoped triggers, the set queries, the benchmarks); `node_groups` in the exceptions; step b |
| F6: the bound of the warm-up and the restore | §4.5; step b |
| F7: the gaps of the epoch | question 661; §4.4 (the condition, the time, the mass reduction of whole devices); step e; §10 |
| F8: the epoch closes connections | §4.1 (the delay in step a), §4.4 (the close and the gap, the recheck after a new certificate, no clear of `devices.identity_epoch`, no epoch for a token); step e; §9 |
| F9: `withoutRows` with zero rows | §4.7; step d |
| F10: the list on the wire, two rows for one address, the index, the fuzz target | §3, §4.1, §4.7; step a |
| F11: an error of `statemodel.Entitlement` rejects the command | §4.2 (an error of one subject); step b |
| F12: the display of the warm-up | §3.1, §4.3, §4.5; steps c, f |
| F13: `recordAnomaly` with an epoch group | §4.4; step e |
| F14: the sizes | §5 (the sizes of the steps, the total); question 662 |
