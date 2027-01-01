# 77. The identity of the caller from the certificate, with rows only for changed callers

Status: draft (2027-01-01), for release 0.60. The decision is ADR-0104 (Accepted). This plan
does not change a decision of ADR-0104. Questions 651 to 654 are open: they are points where the text of the ADR and
the code do not agree, or where the ADR gives no rule.
Related: ADR-0095 (item 3 superseded), ADR-0097, ADR-0101, ADR-0102, ADR-0052 (the entitlements), plan 64 (the table
of the callers), plan 66, plan 71, plan 73, plan 74 step f (the limit of 2000), plan 39 (A3, A6), IDEA-0057,
IDEA-0077 (question 648).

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
| the identity epoch for a mass change (item 5) | the removal of the table code (it stays until the oldest supported host has the capability) |
| the gate, the capability and the state of each service (items 6, 7, 9) | a source that only a rule with a CIDR admits (it stays `unknown`, question 650) |
| the close of open connections after a change (item 8, as today) | Android, macOS, Windows and BSD as a proxy (they are only callers) |

## 2. The facts of the code (2027-01-01)

- `callertable.Lookup` (`internal/callertable/callertable.go`) scans the rows linearly. It checks only that the name of
  the certificate starts with `<device>.<login>.`: the zone is not in the configuration. `PeerCert` has the name, the
  key and the groups, not the networks of the certificate.
- `statemodel.CallerKeys.ServiceCallers` (`internal/statemodel/callers.go`) makes the rows. Four places use it:
  `serviceConfigs` (`internal/server/services.go`), `k8sIdentities` (`internal/server/k8sidentity.go`),
  `workloadIdentities` (`internal/server/workload_identity.go`) and the review (`internal/fsm/identitylimit.go`,
  `internal/fsm/k8sidentity.go`).
- Three proxies read the rows: the device services (`internal/devservice/identity.go`, the file `identities.json` of
  the generation), the Kubernetes proxy (`internal/k8sproxy/identity.go`) and an instance of `libmagrathea-embed`
  (`internal/embed/listen.go`). All three use `overlayproxy.CallerOf`.
- The Kubernetes proxy writes its bundle into `state.pb` without the rows (`withoutRows`, plan 66 §4). After a restart
  without a server node, it has the identity with an empty table: each caller is `unknown`.
- `entitlement_signatures` (migration 33) keeps the newest signature of each voter for each subject. Only
  `applySignEntitlements` (`internal/fsm/entitlements.go`) writes it, with an upsert. No command deletes a row.
- `FSM.Apply` (`internal/fsm/fsm.go`) runs each handler in the savepoint `command`. This is the one place after each
  command. `a.hwm` is the time of the state; `timeToleranceMs` (`internal/fsm/seal.go`) is the time tolerance.
- The signer guard (`internal/signer/guard.go`, `matches`) requires the groups of the request to be the groups of the
  entitlement. A system group that `statemodel.Groups` gives is in the entitlement, so the guard needs no change.
- `pki.CheckGroupName` refuses `mg:` in a group of an admin. `policy.Check` accepts other `mg:` groups on a device.
  The web GUI and the TUI hide `mg:` groups in the group editors (`internal/gui/admin.go`, `internal/tui/actions.go`).
- The agent renews at once when `cert_groups` of the bundle changes (`groupsMatch`, `internal/agent/loop.go`), without
  a random delay.
- The last migration is 93 (`internal/store/schema_state.go`). The last gate is `check/fixes-0.60`.
- `libmagrathea-embed` reports only `devfeature.Features` (`internal/embed/run.go`), no host capability.
  `workloadIdentities` checks no capability.

## 3. The decisions of ADR-0104 and the changes in the code

| ADR-0104 | Change |
|----------|--------|
| item 1, two paths | `callertable.IdentityTable` gets `Mode` (`table` or `certificate`) and `Cert` (the data of the path of the certificate). The rows become a map by address (IPv4 and IPv6). A row for the source: the rule of today. No row and the mode `certificate`: the path of item 2. |
| item 2, the path of the certificate | new `callertable.FromCert`: `mg:member`, no other `mg:` group except one `mg:epoch-<n>`; the name exactly `<label>.<login>.<zone>` with exactly one `u:<login>`, or `<label>.<zone>` without `u:`; the source address is the address of a network of the certificate (not of an unsafe network); a rule of the service admits the certificate; the login for the audience `own`; the groups = certificate ∩ audience, minus each epoch entry that the certificate does not satisfy (item 5). `PeerCert` gets `Networks` and `UnsafeNetworks` (`overlayproxy.Nebula.Peer`). |
| item 3, the reductions | migration 94: the table `identity_reductions` and the table `identity_dirty`. `recordReductions` in `FSM.Apply` after each handler, and in `applySignEntitlements` before the upsert. The builder `statemodel.IdentityRows`. |
| item 4, `identity: strict` | migration 95: the column `identity_strict` of `services`, `service_offers`, `workload_classes`; `identity_strict` of `k8s_namespaces` (names or patterns, as `identity`). A strict service gets the table of today. The review refuses a strict service over the limit. |
| item 5, the identity epoch | migration 96: `identity_epochs` and the column `devices.identity_epoch`. The command `COMMAND_TYPE_START_IDENTITY_EPOCH` of the leader. `statemodel.Groups` adds `mg:epoch-<n>`. The configuration gets the epoch entries. |
| item 6, no list never means no rows | the mode is an explicit field. The Kubernetes proxy writes the mode `table` without rows into `state.pb`. |
| item 7, the migration | the gate `services/identity-cert` (in `otherFeatures`); the capability `device/service-identity-cert` (`internal/devfeature`) of the agent, the Kubernetes proxy and the library; the field `identity_mode` in the state of each service. |
| item 8, open connections | no change: `Recheck` of the three proxies compares the identity again. The tests add the path of the certificate. |
| item 9, the signals | the metric, the alert, `alert.identity_limit` and the warning of the review stay for the mode `table`, for `identity: strict` and for a list over the limit. |
| item 10 | done in commit 7cf553d4 (ADR-0095 item 3). |

### 3.1 The new wire fields (`proto/magrathea/api/v1/enroll.proto`)

- `ServiceConfig`: `string identity_mode = 26` (`table` or `certificate`; empty: `table`, a server node of an older
  release); `IdentityCertPath cert_path = 27`.
- `K8sIdentityConfig`: `string mode = 3`; `IdentityCertPath cert_path = 4`.
- New `IdentityCertPath`: `string zone = 1`; `repeated string audience = 2` (the groups of the audience, sorted);
  `repeated string admit_groups = 3`; `repeated string admit_hosts = 4` (certificate names); `bool admit_any = 5`;
  `string only_login = 6` (the audience `own` without the option); `repeated EpochEntry epochs = 7`.
- New `EpochEntry`: `string group = 1`; `uint64 epoch = 2` (the group only from a row, or from a certificate with
  `mg:epoch-<m>`, m ≥ epoch).
- `ServiceCaller` does not change. A row with only the addresses has no `cert_name` and no key: `Lookup` gives
  `unknown` for it already.
- The admin API (`admin.proto`, `k8s.proto`): `identity_mode` in `ServiceIdentityInfo` (17), `WorkloadClassInfo` (9)
  and the Kubernetes publication (10): `table`, `certificate` or `strict`; the option `identity_strict` in the specs
  of a service, an offer and a workload class.

### 3.2 The state (`proto/magrathea/raft/v1`, `internal/store/schema_state.go`)

The numbers of the migrations are the next free numbers on 2027-01-01. A step takes the next free number when it
starts.

- Migration 94, `identity_reductions (subject_id, group_name, end_ms)`, primary key `(subject_id, group_name)`.
  `group_name` is empty for a reduction that is not a group (the name, the login, the key, the networks, the removal,
  the revocation, the suspension, the lapse, the restriction). A new record of the same key keeps the larger end.
  `identity_dirty (subject_id)`: the subjects that the command changed; triggers on the tables of the entitlement
  write it (§4.2). The table is empty after each command, also in a snapshot. `networks.identity_cert_from_ms`: the
  end of the warm-up (question 654).
- Migration 95: the columns of `identity: strict`.
- Migration 96: `identity_epochs (network_id, epoch, group_name, started_ms, end_ms)`; `devices.identity_epoch`
  (NULL: none). The raft command `StartIdentityEpoch { string group = 1; int64 time_ms = 2; }`.

## 4. The design of the parts

### 4.1 The proxy

- `IdentityTable.Lookup(remote, cert)`: the row of the address when there is one (the rule of today); else in the
  mode `certificate` `FromCert`; else `unknown`. The result goes through `nameRE` as today.
- `FromCert` refuses (the kind `unknown`): no certificate, no `mg:member`, another `mg:` group, two epoch groups, two
  `u:` groups, a name that is not exactly one of the two forms with the zone of the configuration, a label with a
  dot, a node ID as the name, a source address that is not the address of a network of the certificate, no rule that
  admits the certificate, another login for `only_login`.
- The groups: each group of the certificate that is in `audience`. An `EpochEntry` for the group G removes G when the
  certificate has no `mg:epoch-<m>` with m ≥ the epoch of the entry.
- The proxy never compares a time. It does not compare the key (question 647).

### 4.2 The reductions (the state machine)

- **The one place.** `recordReductions(ctx, a)` runs in `FSM.Apply` after a handler that did not fail, in the same
  savepoint, only after the gate. It reads `identity_dirty`, empties it, and for each subject (a device or a server
  node) compares each stored signature in `entitlement_signatures` with `statemodel.Entitlement`. It records each
  reduction (question 651). `applySignEntitlements` calls the same compare for the signature that it overwrites.
- **The dirty subjects.** SQL triggers of migration 94 on `devices`, `users`, `device_groups`, `user_groups`,
  `profile_groups`, `groups`, `networks`, the unsafe networks of gateways and exit nodes, `unmanaged_devices`,
  `workload_instances`, `workload_classes` and `nodes` insert the IDs of the subjects that the row touches (a group:
  all its members). A trigger finds each path of each command; a hook in each command would miss one. The parity
  test checks it (§6).
- **The end.** end = the largest `valid_until_ms` of the signatures on an old entitlement that differs + the largest
  lifetime that the old entitlement permits (`max_lifetime_ms`; 0: `statemodel.EntitlementLimit`) +
  `pki.ClockTolerance` + `timeToleranceMs`. The state machine never makes an end shorter.
- **The removal.** `recordReductions` deletes each reduction with `end_ms < a.hwm` (the time of the state, not the
  clock of a node). The builder compares no time: it uses each reduction in the state.
- **The cost.** A change of a group of a profile with 20,000 devices computes 20,000 entitlements in one command. A
  benchmark of step b measures it; the limit is 2 seconds on the test host. Above it, the compare reads only the
  fields of §4.2 with set queries, not `statemodel.Entitlement` (the same result; the oracle test of §6 checks it).

### 4.3 The rows and the mode (the server nodes)

- `statemodel.IdentityRows(model, hc, self, only, reductions, epochs)` gives the rows of item 3: each subject with a
  reduction (filtered by the groups of the audience: a reduction of a group is only in the list of a service that
  has the group in its audience), each server node, each unmanaged device (also after it left the audience, until
  its end). The row is the row of `ServiceCallers` for the subject; without such a row, a row with only the
  addresses. One row for each address: the current holder of a reused address, else only the addresses.
- The mode `certificate`: the gate `services/identity-cert` is enabled, the warm-up is over (question 654), the host
  reports `device/service-identity-cert`, and the service is not strict. Else the table of today, with the limit.
- The rows over the limit: the epoch entries replace the rows of the reductions of their groups (§4.4). Still over
  the limit: `waits: limit`, no identity, as today.
- `serviceConfigs`, `k8sIdentities` and `workloadIdentities` use one function for the three kinds. The review
  (`identityLimitReview`, `k8sIdentityReview`) uses the same count.

### 4.4 The identity epoch

- The leader computes the rows of each service in its snapshot of the configuration (as `IdentityLimitStep`). When
  a list is over the limit, it submits `START_IDENTITY_EPOCH` for the group with the most reductions in the list
  (then by name). The state machine checks the condition of question 652 with the state, not with the data of the
  leader.
- The state machine sets the next epoch N of the network and writes N into `devices.identity_epoch` of each device
  that keeps G (question 653). `statemodel.Groups` adds `mg:epoch-<N>` for a device with an epoch. A device that gets
  G while the entry is active gets N too (the triggers of §4.2 mark it; `recordReductions` sets it).
- The entry ends with the last reduction of G that it replaces (`identity_epochs.end_ms`). The state machine removes it
  at the time of the state, as a reduction.
- The consumers of `statemodel.Groups` accept `mg:epoch-<n>`: `issued.go` (the compare of the issue log: the group
  comes from the same function, a test proves it), `unmanagedBlocked` (an unmanaged device gets no epoch, question
  653; a test proves that an epoch group does not block), `policy.Check` and the compiler (no rule can name it:
  `pki.CheckGroupName`), the compare of the reductions (question 651), the frontends (they show the groups without
  `mg:epoch-` in the group editors, as the other `mg:` groups).
- The agent: a change of `cert_groups` that adds or changes only an `mg:epoch-` group renews after a random delay of
  up to 10 minutes (`internal/agent/loop.go`; the Android core uses the same loop). An agent of an older release
  renews at once; the renewal limits of each device stay.

### 4.5 `identity: strict`

- The option of a service, an offer, a workload class and a namespace entry of a cluster (technical default: the
  same form as the option `identity` of each kind). A strict service always gets the table of today, with the key
  and the limit, also on a host with the capability.
- The review refuses a change set that gives a strict service more than `fsm.MaxIdentityCallers` callers, for each
  kind (today only Kubernetes). In the mode `certificate`, the review of Kubernetes does not refuse any more: it warns
  at 80 % of the rows, as the other kinds (technical default: the refusal of plan 66 §4 protected the table).
- The review text of `identity: strict` says "the host learns the logins, the devices and the keys of each source".

### 4.6 The Kubernetes proxy and the library

- The Kubernetes proxy reports `device/service-identity-cert` in its posture (`k8sproxy.posture`).
  `withoutRows` writes the mode `table` and no `cert_path` into `state.pb`: after a restart without a server node,
  each caller stays `unknown`, as today (item 6). Without this, an empty list in the mode `certificate` would give
  each reduced caller the identity of its old certificate.
- `libmagrathea-embed` reports the capability (`internal/embed/run.go`). `workloadIdentities` gives the mode
  `certificate` only to an instance whose posture has it.
- The device services: `identities.json` gets the mode and the path of the certificate. The supervisor keeps the
  stored table after a restart (plan 74 step f): the stored file has its rows, so the rule "no list never means no
  rows" holds.

## 5. The steps

Each step ends with a working and tested state, with its documentation in the same commit. Each behavior starts with
a test that fails. Before each commit: `go test` of each changed package and of `internal/mcp` (`TestParity`),
gofmt, the lint (also with `--build-tags magrathea_agent` for `cmd/magrathea`). The sizes are estimates of the new and
changed lines with the tests.

- [ ] **(a) The proxy.** The proto fields of §3.1 (`gen-proto`); `callertable`: the map by address, `Mode`, `Cert`,
  `FromCert`, the epoch entries; `PeerCert.Networks` and `UnsafeNetworks` in `overlayproxy.Nebula.Peer`; the JSON
  of `identities.json`. No server node writes the mode yet, so no host changes its behavior.
  Tests: each refusal of §4.1 (a table test); a row wins over the certificate; a row with only the addresses gives
  `unknown`; a source in an unsafe network; a zone of another network; `only_login`; an epoch entry (below, equal,
  above); a future `mg:` group; the close after a change on the path of the certificate (`Recheck` of the three
  proxies); a fuzz target `FuzzFromCert` (random certificates: the result is `unknown` or has only groups of the
  certificate and of the audience). Docs: none (no behavior yet). Size: approximately 600 lines.
- [ ] **(b) The reductions in the state machine.** Migration 94; the gate `services/identity-cert`; the triggers;
  `recordReductions` in `FSM.Apply` and in `applySignEntitlements`; the end; the removal by the time of the state;
  the warm-up (question 654). Tests: a failing test for each kind of reduction of question 651 (a removed group, a
  rename, another login, a rotated key, another address, the removal, the revocation, the suspension, the lapse, the
  restriction of a device, the removal of a server node) and for each change that is not one (an added group, a
  lifetime, an unsafe network); the end with `max_replica_staleness` on, off and for an unmanaged device; a later
  change of a setting does not make an end shorter; the removal at the time of the state; the parity test (§6); the
  same state on a node that replays the log and on a node from a snapshot (`agreement_test.go`); `FuzzApply` with the
  new command types; a benchmark with 20,000 devices. Docs: none (the state only). Size: approximately 1,000 lines.
- [ ] **(c) The rows and the mode for the device services.** `statemodel.IdentityRows`; the capability
  `device/service-identity-cert` of the agent (`devfeature`, `IsHostCapability`); `serviceConfigs` with the mode;
  migration 95 and `identity: strict` in the state, the admin API and the review; `identity_mode` in the state of each
  service; the metric and the alert only for the cases of item 9. Tests: the oracle (§6) for the device services;
  the rows of item 3 (a server node outside the audience, an unmanaged device that left the audience, a reused
  address, a reduction of a group outside the audience); a host without the capability gets the table; a strict
  service gets the table, and the review refuses it over the limit; two server nodes give the same bundle (the
  agreement hash). Docs: `doc/admin/service-identity.md` (the two paths, the rows, the mode, `identity: strict`, a
  diagram of the two paths), `doc/admin/services.md`, `doc/admin/runbooks.md` (the runbook of the limit: the mode
  first), `CHANGELOG.md`. Size: approximately 900 lines.
- [ ] **(d) The Kubernetes proxy and the library.** §4.6; `k8sIdentities` and `workloadIdentities` with the mode; the
  review of Kubernetes (§4.5). Tests: `withoutRows` gives the mode `table` (a test with a restart from `state.pb`
  and a reduced caller: `unknown`); a proxy and an instance without the capability get the table; the oracle for the
  two kinds. Docs: `doc/admin/kubernetes-caller-identity.md`, `doc/admin/workloads.md`,
  `doc/admin/workload-library.md`. Size: approximately 350 lines.
- [ ] **(e) The identity epoch.** Migration 96; `START_IDENTITY_EPOCH` and its step of the leader; the epoch in
  `statemodel.Groups`; the entries in the configuration; the consumers of §4.4; the delay in the agent. Tests: the
  condition of question 652 (a false leader is refused); the devices of question 653; a device that gets G during
  the entry; a later reduction of G during the entry (question 653); the end of the entry; the compare of the issue
  log without a false anomaly; `unmanagedBlocked` with an epoch group; the signer guard with an epoch group; the
  agent delay (a fake clock); the oracle with a mass change of 3,000 devices. Docs: `doc/admin/service-identity.md`
  (the epoch, the renewals), `doc/admin/runbooks.md`. Size: approximately 800 lines.
- [ ] **(f) The frontends.** `identity: strict` and the mode in the CLI (`-identity-strict`, a pointer as
  `ServiceSpec.Identity`), the web GUI, the TUI (through its palette), MCP (it reads both, question 515), the network
  document (`internal/netdoc`); `admin.IdentityText` with the mode. Tests: `TestParity`, the tests of the network
  document (export, plan, propose), the gallery of the web GUI (the state of a service). Docs: `doc/frontends.md` if a
  command changes, the help texts. Size: approximately 500 lines.
- [ ] **(g) The VM tests, plan 39 and the status.** The VM tests of §6; plan 39 (the text of ADR-0104 becomes
  "implemented in 0.60"); `README.md` (the status: no limit of the callers in the normal case); the review of all
  changed pages of `doc/` against the code. Size: approximately 400 lines.

Total: approximately 4,500 lines. The order is a, b, c, d, e, f, g; d and e can change their order. Steps a to d
alone already remove the limit for the normal case; step e is necessary only for a mass change.

## 6. Tests

- **The oracle (ADR-0104, task 1).** `TestIdentityOracle` in `internal/server`: the builder of the table of today
  (`ServiceCallers` and `Lookup`) stays in the tests. A test network with users, groups, a profile, server nodes,
  unmanaged devices and three services (a group audience, `own`, a rule to `any`). A sequence of changes, and after
  each change each certificate that is not expired: the current certificates, and the certificates that a node with
  an old replica issues from each old entitlement with valid signatures (a removed group, a rotated key, a revoked
  device, a reused address, a rename, another login, a lapse, a restriction). For each certificate and each service:
  the identity of the new model ⊆ the identity of the old model (the same kind, device and login, or `unknown`; the
  groups a subset). A fuzz target `FuzzIdentityOracle` runs random sequences (`fuzz-long`).
- **The parity of the command types (ADR-0104 item 3).** In the tests of `internal/fsm`, a hook after each applied
  command writes signatures of all voters on the entitlements before the command, and after it checks the invariant:
  each stored signature that is a reduction of the current entitlement has a record with a correct end. `TestMain`
  fails when a command type of `commands` (`internal/fsm/fsm.go`) did not run through the hook; a list of exceptions
  gives a reason for each type (for example a command that changes no subject).
- **The agreement.** Two server nodes make the same list and the same mode (the hash of the bundle).
- **VM tests** (one at a time, `flock .cache/vm.lock`):
  - `device-services`: the host `other` gets the mode `certificate`; a caller of a group gets its identity with no row
    in `identities.json`; after the removal of a group, the row of the caller is in the file, and its open
    connection closes; `identity: strict` gives the table; an agent without the capability (the option of the test
    that removes it from the report) gets the table.
  - `k8s-services`: the proxy gets the mode `certificate`; a restart without a server node gives `unknown`.
  - `embed`: an instance gets the mode `certificate` and the identity of a caller without a row.
  - `signed-identity`: the signed header has the same values on the path of the certificate (no change of the format).
- **Not tested by a VM test:** the mass change of 10,000 devices (the unit test with 3,000 devices and the benchmark
  measure it).

## 7. The migration and the compatibility

- The gate `services/identity-cert`: before it, no node records reductions, and each host gets the table of today.
  A node of 0.59 does not know the triggers and the command; the gate waits for all server nodes.
- The warm-up (question 654): after the gate, the hosts keep the table until the state has seen each old entitlement
  that can still give a certificate.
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
`doc/admin/workloads.md`, `doc/admin/workload-library.md`, `doc/admin/runbooks.md` (the limit), `doc/admin/webhooks.md`
(`alert.identity_limit`: only for the cases of item 9), `doc/admin/service-identity-format.md` (one sentence: the
format does not change; the values come from the certificate or a row), `CHANGELOG.md`, `README.md`. The page of the
two paths gets a flowchart (the row, the certificate, `unknown`; where each check is).

## 9. The threat model (plan 39)

Step g changes the text of ADR-0104 in plan 39 from "not implemented yet" to "implemented in 0.60", with these points:

- A3: a certificate from an old entitlement meets the row of the subject until the old entitlement and its
  certificates can not exist any more (the end of §4.2). The oracle test is the proof in the code.
- A6 without a CA key: the same result as today. The configuration agreement compares the list; one node can not
  leave out a row. One false leader can start an epoch only under the condition of question 652; the effect is a
  renewal of the devices, not a group.
- A6 with the key of a signer: a certificate for each login and each audience group (question 647); `identity: strict`
  is the control for a service with a high damage.
- A new risk that stays: a keeper of a group is `unknown` for that group from the start of an epoch until its renewal
  (at most 10 minutes for a new agent).

## 10. Risks

| Risk | Control |
|------|---------|
| A command changes a subject and the triggers miss it: a reduction without a row | the parity test over all command types; the oracle test |
| `recordReductions` is slow for a large change (20,000 entitlements in one command) | the benchmark of step b; the set queries of §4.2 |
| The triggers make each write of the state slower | the benchmark of the existing fuzz and Apply tests; the triggers only insert IDs |
| A mass change makes 20,000 renewals; old agents renew at once | the delay in the new agent; the renewal limits of each device; the entry ends with the last reduction |
| An error in `FromCert` gives a false identity | the oracle test (new ⊆ old), the fuzz targets, the review of step a |
| The Kubernetes proxy after a restart without a server node | the mode `table` in `state.pb` (§4.6) and its test |
| The size of 0.60: the steps are large | the steps a to d are sufficient for the normal case; e can follow in a patch release if 0.60 is late (the owner decides) |

## 11. Open questions

- 651: which differences of an entitlement are a reduction.
- 652: the condition of the state machine for a new identity epoch.
- 653: which devices get the epoch, and a later reduction of the group during the entry.
- 654: the start of the mode `certificate` after the gate (the warm-up).
