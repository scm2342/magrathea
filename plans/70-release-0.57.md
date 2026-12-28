# 70. Release 0.57: the fixes of the external assessment of 2026-12-27, and the signed identity on a device

Status: implemented (2026-12-28); questions 616 to 622 are decided. The security round of the release:
SR-2026-12-28 (plan 30, S-608 to S-619).
Related: plan 30 (the section EA-2026-12-27, S-589 to S-606), ADR-0042 (the checkpoints), ADR-0049 (the signer),
ADR-0057 (no local key), ADR-0064 (the peers of the edge), plan 13 (passkeys), plan 23 (the feature gate), plan 39
(the threat model), `release/README.md` (the rotation), ADR-0002, ADR-0003.

## 1. The scope

| Part | What | Findings |
|------|------|----------|
| A | The limits of the API listener before the authentication, and the log of refused requests | S-589 (high), S-590 |
| B | The staleness after a clock that goes back | S-591 |
| C | The size of the state: the removal of old rows of `issued_certs`, the disk metrics, the runbook | S-592 |
| D | The duration of the checkpoint: a benchmark, a metric, the hash outside the goroutine, the limit of the scale | S-593 (question 618) |
| E | The signer keeps and verifies the manifest chain | S-595 |
| F | The operations: the checkpoint metric, the snapshot refusal, the end of the node certificate | S-596, S-601, S-602 |
| G | Small hardening: `/readyz`, clean texts in MCP and the TUI, the Nebula unit of a node, the agent socket log, the devshell link | S-597, S-598, S-599, S-600, S-604 |
| H | The text: the restore, the signer deadlines, the peer port of the edge, the code comments | S-594, S-596, S-603, S-605 |
| S | The signed identity of the caller for a TCP backend of a device service, as an option (the owner, 2026-12-27) | plan 71, ADR-0101 (questions 619, 620) |
| T | A limit of the number of devices of a user (§10a) | S-606 (questions 617, 621) |
| R | The rotation after v0.56.0: `VERSION`, the Helm charts, the flake input and the upgrade test from v0.56.0, the frozen schemas, `doc/installation.md`, plan 14, `CHANGELOG.md` | `release/README.md` step 4 |

There is no patch release 0.56.1 (question 616): part A, with the high finding S-589, is the first part of the work.

## 2. The decisions

| Question | Decision |
|----------|----------|
| 616 The releases | All in 0.57; no 0.56.1 (the owner, 2026-12-27). |
| 617 A device limit for each user | In 0.57 (the owner, 2026-12-27), §10a. |
| 618 The checkpoint | Measured: 2.0 s at 5000 devices (§6). The hash from the copy, outside the goroutine (option A; the owner, 2026-12-27). Option B, also the copy outside, is IDEA-0069. |
| 619 The signing key of a service identity | An own key for each identity, only for the purpose `serviceid` (the owner, 2026-12-27). |
| 620 The permission of the signed TCP backend | The option `identity` that is there (the owner, 2026-12-27). |
| 621 The default and the exceptions of the device limit | `devices.max_per_user`: 20, also for a network that is there now, and an own value for one user (the owner, 2026-12-27). |

The defaults that the agent decided (the owner can change each one):

- **The body deadline** (S-589): 30 s for the body of each request, set by the handler (`internal/server/body.go`).
  Not `ReadTimeout` of `http.Server`: with HTTP/1.1, that deadline also ends a long-poll.
- **The budget before the authentication** (S-589): 64 MiB for all requests before the signature check, and 2 MiB of
  it for one source: else one client could use the budget and stop all others. A request reserves only the bytes that
  came, not the length that it claims, and 8 KiB with its headers. A source above its part gets HTTP 503 at once; at
  the limit of all sources, at most 256 requests wait at most 5 s. The sources in the overlay have their own budget
  of the same size. The open procedures (enrollment, Kubernetes) use the same budgets.
- **The connection limits** (S-589): 256 for each source as now, but the source of an IPv6 address is its /64
  (`ratelimit.SourceKey`); 4096 for all sources. The peers of the cluster (Raft, the forward, by ALPN after TLS)
  are not known at accept: 256 more connections are only for a handshake that shows a node of the manifest, and a
  node does not count after its handshake. S-608: the overlay has its own 4096, a full reserve closes a connection of
  the source that has the most of them, and 2 MiB of the body budget for one source (it was 8 MiB). HTTP/2: 64 streams
  and a receive window of 64 KiB on each connection.
- **The log of refused requests** (S-590): the first 256 bytes of the path; `MaxHeaderBytes`
  64 KiB on the API listener; one log line each 10 s for each source, and the counter
  `magrathea_api_refused_total{reason}`.
- **The staleness** (S-591): a clock more than 10 s before `freshAt` gives a staleness above each limit (100 years in
  the metric), and a Warn line for each refused renewal. The 10 s are for a correction of the time server, and for a
  confirmation between two reads of the clock.
- **The removal of rows** (S-592): rows of `issued_certs` (and their groups) whose `not_after_ms` is more than 7
  days before the time of the state; the newest row of each device and of each node stays. The removal runs in the
  entry of the issue-log batch, so each node does it at the same index. The feature gate `check/fixes-0.57`. The
  audit table keeps its rule (the age and the statement of a voter majority); no size limit.
- **The disk metrics** (S-592): `magrathea_state_bytes` (the database, the checkpoints, the snapshots, the Raft log)
  and `magrathea_state_free_bytes` (the file system of the state folder); an example alert at 10 % free.
- **The kept chain of the signer** (S-595): the file `manifest-chain.pb` (all signed manifests from the first);
  `manifest.pb` of an older release stays only as a lower limit of the version until the first verified chain, then
  the signer removes it. When the chain of the server is one version behind, the old manifest is its next link and must
  verify as this link; so an update of a node that is behind does not stop its signer.

## 3. Part A: the API listener (S-589, S-590)

1. The failing tests first (`internal/cluster`, `internal/server`, `internal/servernode`): a body that comes slowly
   ends at the deadline; the budget refuses above its limit; 257 connections from two addresses of one /64 fail; a
   path of 64 KiB gives a short log line.
2. `internal/cluster/limits.go`: the /64 key, the total limit, the corrected comment.
3. `internal/servernode/servernode.go`: `ReadTimeout`, `MaxHeaderBytes`, the HTTP/2 stream limit (`http.Server.HTTP2`
   or `golang.org/x/net/http2.ConfigureServer`, whichever the Go version of the module supports).
4. `internal/server/server.go`: the budget around `io.ReadAll` in `authenticate` and for the open procedures; the
   short log line with its rate limit; the counter.
5. The docs: `doc/admin/server-nodes.md` (the limits of the API port), `doc/admin/monitoring.md` (the counter).
6. Tests: the unit tests above; the VM tests `cluster` and `getting-started` (the long-poll and the enrollment still
   work).

## 4. Part B: the staleness (S-591)

`staleness()` in `internal/server/agent.go`. Test: a clock before `freshAt` refuses the renewal (fails first); a
clock after it works as before. The docs (`server-nodes.md`, the staleness limit) get one sentence.

## 5. Part C: the size of the state (S-592)

1. The failing test in `internal/fsm`: after a batch at a time T, no row ends before T minus 7 days, except the newest
   of each device and node; two state machines give the same state hash.
2. The removal in the batch handler, behind `check/fixes-0.57`; the cascade removes `issued_cert_groups`.
3. Check each reader of `issued_certs` (`lifecycle.go`, `ops.go`, `services.go`, `issued.go` the observation check,
   the blocklist): each reads the newest row or rows that did not end. Write the result into this plan.
4. The metrics in `internal/servernode`; the alert example and the runbook "The disk of a server node is full"
   (`doc/admin/runbooks.md`: the stop of the state machine is correct; make space, restart; the order on several
   voters).
5. Tests: the unit tests; the upgrade test from v0.56.0 (the gate); the frozen schema has no change.

**The result (2026-12-28).** The time is the time of the state (S-177: a majority of the nodes reached it), not the
time of the sender: one node with a time ahead must not remove certificates that the blocklist needs. One batch
removes at most 2000 rows, the oldest first. The readers of `issued_certs`:

| Reader | Reads | Result |
|--------|-------|--------|
| `lifecycle.go`, `ops.go` (the hold of an address) | the last end for each device | the row with the last end stays |
| `services.go` (the hold of an identity) | the last end for each identity | the row with the last end of each `subject_id` stays |
| `idle.go` (the last contact) | the last start for each device, without bridges and identities | the row with the last start stays; the bridges are their own class |
| `admin.go`, `metrics.go` (views, fleet) | the last end for each device or node and kind | the row with the last end stays |
| `config.go` (the blocklists) | only certificates that did not end | no change |
| `issued.go`, `nodes.go` (the observation check) | the fingerprint of a live tunnel | Nebula closes a tunnel with an ended certificate |
| `issued.go` (a batch that comes again) | the fingerprint | a line whose number came before is ignored, else it is a false anomaly |

Measured with 300,000 rows: 0.2 to 0.8 s for each of the first entries that remove 2000 rows, then approximately 10 ms
for an entry (a development host).

## 6. Part D: the checkpoint (S-593, question 618)

1. A benchmark in `internal/raftnode` with a generated state: 5000 devices, the rows of one year after part C, the
   audit of one year. Write the result (size, duration of the hash, of the copy) into this section.
2. The metric `magrathea_raft_checkpoint_seconds`.
3. The docs: the limit of the scale in `doc/admin/server-nodes.md`.
4. The hash from the copy, outside the goroutine. A checkpoint is complete only with
   its hash; the next checkpoint waits for the hash before it; a snapshot uses the last complete checkpoint.
   **Note, option B:** the copy still stops the state machine (0.5 s at 5000 devices, 1.2 s with 1,000,000 audit
   events). To move also the copy is IDEA-0069: more risk in the core of the replication. Examine it when the metric
   of point 2 or the benchmark shows a copy above 1 s.

A first measurement (2026-12-27; a throwaway test with `StateHash` and `VACUUM INTO`, only the tables `issued_certs`,
`issued_cert_groups` and `audit_events` filled; a development host with 20 CPU threads; a small server is slower):

| State | Size | Hash | Copy | Sum |
|-------|------|------|------|-----|
| 50 devices, with the removal of S-592, 20,000 audit events | 12 MiB | 0.09 s | 0.06 s | 0.15 s |
| 500 devices, with the removal, 50,000 audit events | 35 MiB | 0.28 s | 0.13 s | 0.4 s |
| 5000 devices, with the removal, 200,000 audit events | 189 MiB | 1.51 s | 0.47 s | 2.0 s |
| 5000 devices, with the removal, 1,000,000 audit events | 598 MiB | 5.26 s | 1.22 s | 6.5 s |
| 5000 devices, 60 days without the removal, 200,000 audit events | 718 MiB | 5.78 s | 2.49 s | 8.3 s |

The numbers of audit events are assumptions, not data of a network.

**The result (2026-12-28).** `BenchmarkCheckpoint` in `internal/raftnode` generates the state (three certificates a day
for each device, 14 days, and the audit events) and measures the code of the release on the same host:

| State | Size | Copy (entries wait) | Hash (entries apply) |
|-------|------|---------------------|----------------------|
| 50 devices, 20,000 audit events | 8 MiB | 0.04 s | 0.07 s |
| 500 devices, 100,000 audit events | 42 MiB | 0.14 s | 0.45 s |
| 5000 devices, 1,000,000 audit events | 414 MiB | 1.1 s | 5.2 s |

- The largest state is at the limit of 1 s for the examination of option B (IDEA-0069). The owner knew this size of the
  number at the decision of question 618; the metric shows it in a network.
- A backup and a restore wait for the hash that runs. A backup asks for a new checkpoint directly before.
- The start removes a copy without its hash (the node stopped in that time).
- Raft keeps at least three checkpoint distances of entries (before: two), because the newest complete checkpoint can
  be older. The default of Raft (10240) is more.

## 7. Part E: the kept chain of the signer (S-595)

`internal/signer/guard.go`: `kept` verifies the chain from `fp` (as `newest` does for a chain of a request); the write
keeps the full chain; the old file as a lower limit. Tests: a kept chain with a good format and a wrong signature is
refused (fails first); the old file; a chain of a different network. The docs: none (the signer folder is internal);
ADR-0049 gets a note.

## 8. Part F: the operations (S-596, S-601, S-602)

- S-601: `magrathea_raft_checkpoint_index`, `magrathea_raft_checkpoint_timestamp_seconds`,
  `magrathea_raft_checkpoint_failures_total`; the alert example; `monitoring.md`.
- S-602: the text of the refused snapshot says "this node is older than the leader: upgrade it";
  `magrathea_raft_snapshot_refused_total`.
- S-596: `magrathea_node_cert_expiry_seconds`; the runbook "The signer of a node does not run" with the deadlines.

## 9. Part G: small hardening

- S-597: a fixed text on `/readyz` of the API port; the cause in the log (at most each minute).
- S-598: `textsafe.Clean` in `internal/mcp` (users, groups, documents, attachments); the test of the MCP texts. The
  TUI cleans each cell and each field already (`field`, `views.go`): this part of the finding was wrong.
- S-599: the databases (`state.db`, `local.db`, and their `-wal` and `-shm` files) get the mode 0600 at each open
  (`internal/store`). This replaces `InaccessiblePaths=` of the first plan: SQLite makes the `-wal` file again, and a
  new file is outside of the mask of a unit; the mode also protects OpenBSD and FreeBSD. The other state (`raft/`) has
  the mode 0700 already. The Nebula of the node reads only `nebula/` and the file of its key.
- S-600: a log line for a refused call on the agent socket, at most one each 10 s for each user.
- S-604: `android/build-core.sh` puts a mark into its copy; the devshell replaces a folder with the mark and warns
  about a folder without it.

## 10. Part H: the text

- S-594: `doc/admin/server-nodes.md` (the restore) and `doc/admin/runbooks.md`: the actions after the time of the
  backup are not in the restored state; do them again from the audit export. `server recover -from-backup` shows the
  warning with the time of the backup.
- S-596: the deadlines in `server-nodes.md` (with part F).
- S-603: `doc/admin/edge.md`: outside Kubernetes, close the peer port with a firewall or set its address.
- S-605: the four comments.

## 10a. Part T: the limit of the devices of a user (S-606)

- The state machine checks the limit at each new device of a user (a token, OIDC, an access request, an unmanaged
  device): the server nodes enforce it, not the client. It counts all devices of the user that are not revoked, also
  the pending ones. A device that replaces a revoked one counts as each other device.
- S-609: the address of a revoked device stays held until its last certificate ends. The state machine also refuses a
  new device when the user has 40 revoked devices (or two times the limit, when that is more) with a certificate that
  did not end; else a loop of "enroll, forget" fills the pool. No limit (0) is also no limit here.
- The devices of a profile have no limit here: the uses of the token limit them.
- The refusal says the limit and what the user can do: "Forget network" on an old device, or ask an admin. (A user can
  not revoke another own device: `SetDeviceState` needs the role admin.)
- The setting `devices.max_per_user` (default 20; 0: no limit) and the own value of a user (question 621) are in all
  frontends and in the network document (plans 43, 55); the user list shows the count and the limit. The own page of a
  user shows a notice from 80 % of the limit.
- The gate `check/device-limit`: before it, no node refuses.
- An offline enrollment (a queue of a node without quorum) can go above the limit; the state machine refuses it when the
  quorum is back, as each other refused entry of the queue.
- Tests first: the device after the last permitted one is refused, for each way; two nodes give the same result; a
  revoked device frees a place; the devices above a new lower limit stay; before the gate, no refusal.
- The docs: `doc/admin/` (the setting) and `doc/user/` (the message).

**The result (2026-12-28).** The operation `SetDeviceLimit` (118) sets the default (an empty user) or the own value of a
user; at most 10000. More devices than before, or than the default, or no limit: high; else low. The columns
`networks.device_limit` and `users.device_limit` (schema version 91). An OIDC device with an owner user and a profile
counts as a device of the user. The key `maxDevicesPerUser` of the network document has the same gate, because a node of
an older release refuses an unknown key; the export leaves the key out before the gate.

## 11. The steps

| Step | Content |
|------|---------|
| a | R: the rotation after v0.56.0 is public. |
| b | A: the high finding first. |
| c | B, C. |
| d | D, E, F. |
| e | G, H, T. |
| f | S: the steps a to f of plan 71 (its step a, the design review, can start before b). |
| g | The security round of 0.57; the full check, `check-bsd`, `check-windows`, `check-darwin`; the status commit; the release. |
