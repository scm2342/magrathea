# 15 – Data model and Raft commands

This document defines the replicated data, the IDs, the IP allocation, the network defaults and the Raft
commands for Phase 1. It is the base for the database schema and for `proto/magrathea/raft/v1`. Refer to 01
(domain model), 07 (storage) and 16 (wire formats and signatures).

## Rules

- **Each row belongs to one network** (`network_id`), also when v1 manages only one network (question 6).
- **IDs** have a type prefix and 128 bits: 48 bits of time (milliseconds) and 80 random bits, in Crockford
  base32. Example: `dev_01JD8Z4K6Q3M9X2V7T5R8N1B0C`. IDs sort by the time of creation. The **leader** makes the ID
  before the command goes into the log (07).
- **Time** is Unix time in milliseconds (`int64`). The leader sets it in the command. `FSM.Apply` never reads the
  clock and never makes random values (07).
- **Names** (devices, users, groups, profiles) are DNS labels: `[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?`. They are
  unique in their scope. Display names are separate and free text.
- **Reserved group prefixes**: `mg:` (Magrathea system groups, for example `mg:bootstrap`, `mg:gateway`,
  `mg:new-device`, `mg:monitoring`, and `mg:member` on each operational certificate) and `u:` (per-user groups,
  `u:<login>`). Admins cannot make or change them.
- **Reserved name `any`** (release 0.13, F19 of plan 30; feature gate `check/reserved-any`): Nebula reads the
  group `any` as each host. Thus `any` is not a group name and not a login (a login is the group `u:<login>`).
- **Secrets in the state** (07): credential records are encrypted with the credential key. Token values are not
  stored; only SHA-256 hashes.
- **Deleted rows** stay as tombstones when other data refers to them (audit, issue log, IP reuse).

## Entities (Phase 1)

| Entity | Main fields | Notes |
|--------|-------------|-------|
| **Network** | id, name, cidr4, cidr6, dns_zone, cert_version (2), permitted authentication methods (`auth.methods`, 13), created | Created by `server init`. |
| **Node** | id, name, role (voter, nonvoter), overlay IPs, underlay endpoints, api_pubkey (Ed25519), tls_spki, credentials (bool), state | Phase 1: one voter. |
| **NodeCA** | fingerprint, node_id, certificate (public part), not_after, state (active, retiring, removed, compromised) | The private key is only on the node (07). |
| **Manifest** | version, body (bytes), signatures | Refer to 16. The newest version is the current manifest. |
| **User** | id, login, display_name, email (optional), roles, kind (local, oidc), state (invited, active, disabled) | Invariant: at least one active local `owner`. |
| **Credential** | id, user_id, type (password, totp, webauthn, recovery), data (encrypted), created, last_totp_step | `last_totp_step` replicates asynchronously (13). |
| **Group** | id, name, description | Membership: `user_groups`, `device_groups`. |
| **Profile** | id, name, outage_budget, bootstrap_lifetime, approval_mode, groups, flags (lighthouse, relay, gateway), key_rotation, max_replica_staleness, strict_outbound, enroll_without_quorum | Defaults from 08 and 02. |
| **Device** | id, name, owner (user_id or profile_id), state, nebula_pubkey (X25519), signing_pubkey (Ed25519, 32 bytes, or P-256, 65 bytes; migration 12), key_epoch, ip4, ip6, groups, created | States: pending, quarantined, active, suspended, revoked (01). |
| **Token** | id, hash, kind (user, profile), user_id or profile_id, approval_mode, max_uses, uses, expires, created_by | The value is only in the descriptor (03). |
| **Policy** | network_id, text, revision | One `.mgpolicy` text for each network (17). |
| **ChangeSet** | id, base_revision, operations, author, state, effects_hash, signatures, created, expires | Refer to 11 and 16. |
| **Revision** | number, change_set_id, hash, prev_hash, applied_at | Hash chain (11). |
| **IssuedCert** | fingerprint, device_id, node_id, kind (bootstrap, operational), groups, not_before, not_after | Issue log. Replicated asynchronously in batches (02). |
| **AuditEvent** | id, time, node_id, actor, action, target, details | Node-local first, then replicated in batches. |
| **SessionRevocation** | session_id, revoked_at, expires | Sessions are signed tokens (13); only revocations are state. |

| **Route** | id, name, cidrs, gateways (device, weight), routed, site_connections | Release 0.7 (24). The CIDRs do not overlap the overlay or other routes. |

| **ExitNode** | id, name, device | Release 0.7 (24). |
| **ExitOffer** | target (profile or group), mode, exit nodes, kill_switch, block_local_network, priority | Release 0.7 (24, question 104); the priority from release 0.8 (question 107). |
| **Setting** | layer (network, profile, group, device), target, key, value (JSON), rule (simple, advanced, locked), priority | Release 0.8 (24, ADR-0017). The catalogue of the keys is in 24. |
| **DevicePosture** | device, node, reported_at, custom_settings, posture | Release 0.8 (24, question 109): the last report of each device; informational only (ADR-0014). |

Later phases add: IPLease and token counters (Phase 3), DNS records and settings (Phase 2 and 4),
OIDC rules (Phase 7).

Phase 7 (refer to 32): the IdPs with their clients (`browser`, `device`, `web`) and settings; for each OIDC user the
IdP proof (`account_at`, `seen_at`, `auth_at`, the session, the lapse) and the refresh token (encrypted with the
credential key); the refresher lease; the new device state `lapsed` (as quarantined; a mark for the resume, as
`suspended_with_owner`); groups of the kind `idp` with the value of the IdP (`idp_value`); the identity rules; the
attachments of the edge. A device of a user with a profile has two fields: the user stays the owner, the profile
gives the settings and its groups (question 195).

The number of devices of a user (70 §10a): `device_limit` on the network (default 20; 0: no limit) and on a user (NULL:
inherit).

The signing key of a service identity (71 §3): `signing_pubkey` of `service_identities` (Ed25519; NULL: none). It signs
only the purpose `serviceid`, and it ends with the Nebula key of the identity.

The limits of devices (35, 68): `idle_ms` and `confirm_ms` on the network (one pair for user devices, one for
service devices), the users, the profiles, the devices and (plan 68, migration 90) the groups; for each device the
times of the last confirmation (`confirmed_ms`), the floor of the transition (`confirm_floor_ms`), the first login of
the owner on the device (`login_confirmed_ms`) and the start of the network access of an IdP enrollment
(`access_from_ms`); for each IdP proof the `auth_time` of the last login (`auth_time_ms`). The effective limits are
computed (`statemodel.DeviceIdle`), not stored: a change of a group or a limit needs no write of the devices, except
the floor.

## IP allocation

- `cidr4` and `cidr6` are set at `server init` (see *Network defaults*).
- Each device gets one IPv4 address and one IPv6 address. The IPv6 address has the same host number as the IPv4
  address (`cidr6` prefix + host number). Thus, the two addresses are easy to relate.
- Host numbers 1–15 are for Magrathea nodes and lighthouses. Devices get the lowest free host number from 16.
- The leader selects the address and puts it into the command. `Apply` refuses the command if the address is not
  free. Thus, all nodes get the same result.
- **No early reuse**: an address becomes free only when all certificates with this address have expired
  (`reuse_after` = the latest `not_after` in the issue log, plus the clock tolerance of 08).

## Network defaults

| Setting | Default | Notes |
|---------|---------|-------|
| `cidr4` | a random /16 in 10.0.0.0/8 (for example, 10.87.0.0/16) | Skip 10.0–10.15 (frequent LANs), 10.23 and 10.42 (frequent in hacker spaces). `server init` also skips networks in the routes of the host. The admin can set another network. |
| `cidr6` | a random ULA /64 (RFC 4193: `fd` + 40 random bits + subnet 0) | Collisions are very improbable. |
| `dns_zone` | `<network>.internal` | Question 20. |
| Certificate version | v2 only | Spike v1-v2. |
| Curve | Curve25519 | Nebula default. P-256 only with a PKCS#11 key (later). |

## Raft commands

Each log entry is one envelope (protobuf, `proto/magrathea/raft/v1`):

```
Envelope { version, type, payload (bytes), signer, signatures[] }
```

- `version` is the version of the command type. A node that does not know a version stops at this entry (08).
- `signatures` are over the exact `payload` bytes (16). `FSM.Apply` verifies them first.
- `Apply` either applies the command completely or rejects it with a reason. A rejection is recorded (no state
  change), so all nodes have the same result.

Rules of `Apply` (Phase 1 step 4b, `internal/fsm`):
- **Stop or reject.** The node stops only at an unknown command type or version (also a type that this binary
  does not implement yet) and at a database failure. The applied index then does not change, so the node applies
  the entry again after the restart or the upgrade. All other problems are rejections: a malformed envelope, a
  bad signature, invalid content, and also a constraint violation of the schema. A stop at a bad entry would stop
  all nodes at the same entry.
- An entry with an index at or below the applied index is skipped.
- **Trust anchor of `InitNetwork`**: the FSM has the network fingerprint in its configuration (the first node
  calculates it at `server init`; other nodes get it from the join descriptor or the invitation). Manifest
  version 1 in the payload must match it. The payload must have exactly one node, a voter. That node is the
  signer, and its API key signs the payload (purpose `raft-command`).
- `InitNetwork` makes: the network with the authentication methods `password`, `totp`, `recovery` (13), the first
  node with host number 1, its NodeCA (a self-signed v2 Curve25519 CA that is valid at `time_ms`), manifest
  version 1, the owner (state `invited`), the owner invitation (a single-use user token for the owner), the empty
  policy (default deny, 17) and revision 0.
- Network prefixes: `cidr4` is a masked IPv4 prefix from /8 to /24; `cidr6` is a masked IPv6 /64.
- Roles that the FSM knows: `owner`, `admin`, `approver`, `viewer` (11, 13), and `monitor` (12, release 0.6: only
  the telemetry of the nodes, `magrathea monitor`).
- **Revision hash**: SHA-256 of `"magrathea/v1/revision" 0x00 network_id 0x00 uint64be(number) uint8(len(prev))
  prev SHA-256(content)`. `content` is the payload of the command as it is in the log: `ApplyChangeSet` (signed
  change set, approvals, time), or `InitNetwork` for revision 0.
- **`EnrollDevice`** (step 4c): the signer is an active node, and its API key signs the payload. The node checked
  the proof of possession and the rate limits before. The FSM checks the token (known by its hash, not revoked,
  `expires_ms` after `time_ms`, uses left; then `uses` + 1), the owner (a user that is not disabled, or a profile
  that is not deleted), the name and the keys (not used by a device that is not revoked), and the address.
- The approval mode of the token gives the device state: `auto` → `active`, `holding` → `quarantined`,
  `approval` → `pending`. Version 1 rejects `auto-restricted` (Phase 6). **A change of the meaning of a command
  is always a new command version**, else old and new nodes get different states.
- Address check: the leader selects the address (normally the lowest free host number, `NextDeviceAddrs`).
  `Apply` does not require the lowest number (IP pool leases in Phase 3), but it requires host number 16 or
  higher, the same host number in `ip6`, and a free address: never used, or released with `reuse_after_ms` at or
  before `time_ms`. The state has the canonical text of the addresses.
- **`ApplyChangeSet` version 1** (step 4d; Phase 1 scope: only self-approval, refer to 05):
  - The envelope signer is the author. The leader sets `time_ms` (expiry check, revision time). `created_ms` of the
    author's device can be up to 5 minutes after `time_ms` (clock difference, 16).
  - The author signs the change set, and each approver signs the approval, with the signing key of an active
    device that the user owns. The user is not disabled. (An `invited` user can act: the first owner sets the
    credentials later, and the session check is in the API, not in the log.)
  - **Rebase rule**: `base_revision` must be the current revision. Each approval must have the hash of the change
    set body and the same base revision. A change set on an older base must be rebased; the author signs it
    again and the approvers approve it again (16, question 70). A change set ID can be applied only once.
  - The author must approve (self-approval). Other approvals must also be valid, and are recorded.
  - Version 1 does not check `effects_hash`. The effects come with the compiler; Phase 2 makes version 2.
  - The operations apply in order, and each sees the result of the operations before it. One rejected
    operation rejects the whole change set. An unknown operation (from a newer binary) also rejects it.
  - Roles (Phase 1; risk classes and four-eyes come in Phase 2): RBAC (`SetUserRoles`, a new user with roles, a
    state change of an owner) needs `owner`. All other operations need `owner` or `admin`, with two exceptions:
    `approver` can approve a pending or quarantined device without a profile and without groups, and the user
    that owns a device can rename it.
  - Invariant after each change set: at least one local user with the role `owner` that is not disabled (13).
  - `ApproveDevice` with a profile makes the profile the owner of the device (a service device).
  - `SetDeviceState`: `active` ↔ `suspended`; each state except `revoked` → `revoked`; `revoked` is final.
  - `SetUserState` `disabled` (release 0.13, F34 of plan 30; feature gate `check/disable-suspends`) suspends each
    `active` device of the user and marks it (`suspended_with_owner`); `active` again makes active only the marked
    devices. A device of a disabled user can not become active (`SetDeviceState`, `ApproveDevice` without a
    profile). The certificates of a suspended device go on the blocklist.
    Pending and quarantined devices become active only through `ApproveDevice`. At revocation, the address is
    released with `reuse_after_ms` = max(the latest known `not_after` of the device, `time_ms`) + the clock
    tolerance. `RecordIssuedCerts` must make `reuse_after_ms` later when a node reports a certificate of the
    device that expires later (issue logs replicate asynchronously, 02).
  - `CreateToken` accepts only the modes that `EnrollDevice` version 1 supports (`auto`, `holding`, `approval`).
  - `SetPolicy`: after all operations of the change set, the policy must parse, and its references must exist
    (17). This check came with the compiler (step 5), before the first release. After the first release, a
    change of a command version is not permitted.
- **`ApplyChangeSet` version 2** (release 0.2, plan 19): the checks of version 1, plus the effects hash in each
  approval, the risk class, the step-up session in each approval of a class medium or higher, and four-eyes for
  high and critical. After the first version 2, the network refuses version 1 (`networks.min_change_set_version`,
  state migration 2).
- **`SetOwnCredential`**, **`RevokeSession`** (step 8a): the envelope signer is the user; the signature of an
  active device of the user is in the payload (purposes `credential`, `logout`), with the time of the leader.
  `SetOwnCredential` must be fresh (±5 minutes), has 1 to 3 records (`password`, `totp`, `recovery`, each type
  once; a record replaces the record of the same type), and needs a session with a valid step-up, except for
  the first credentials of a user without credentials (password and TOTP; the user becomes `active`). A new
  command type `REVOKE_SESSION` (13) was added for the logout; it is signed by the user's device, not by a node.
- **`RecordTOTPSteps`** (node-signed): the last TOTP step of a credential only increases; `used_recovery_code`
  sets a bit in `credentials.used_recovery_codes`. Unknown credentials are ignored (the batch is asynchronous).
- **Undo operations** (step 8c): `revisions.undo` has the inverse operations of the change set (`OperationList`),
  calculated deterministically in `Apply` from the state before each operation; NULL if an operation has no
  inverse (11).
- **IDs** (`internal/ids`): prefixes `net`, `nod`, `usr`, `dev`, `grp`, `prf`, `tok`, `chg`, `crd`, `aud`, `ses`.
  The 128 bits are encoded as 26 Crockford base32 digits in upper case (as ULID).

| Command | Signed by | Effect |
|---------|-----------|--------|
| `InitNetwork` | the first node (key in the first manifest) | First entry: network, first node, first NodeCA, first manifest, first `owner` invitation. |
| `ApplyChangeSet` | author + approvers (device signing keys of users) | All domain changes: users, roles, groups, profiles, policy, tokens, device approval, suspension, revocation, renames. One revision. |
| `ProposeChangeSet` / `ApproveChangeSet` / `RejectChangeSet` | user device keys | Workflow of change sets that wait for review (11). |
| `SetOwnCredential` | the user (device key) + step-up proof | Password, TOTP, passkey, recovery codes of the own user. |
| `EnrollDevice` | the node that handled the enrollment | Checks the token (hash, expiry, uses) and the approval mode; makes the device; uses the IP. |
| `RotateDeviceKeys` | the device (old and new signing key), forwarded by a node | New keys, same device and IP; the old certificates go to the blocklist (02). |
| `RecordIssuedCerts` | a node | Batch of the issue log of that node. |
| `RecordAuditEvents` | a node | Batch of the local audit log. |
| `RecordTOTPSteps` | a node | Batch of the last used TOTP steps. |
| `PublishManifest` | the offline root, or a majority of the voters of the previous manifest (16) | New cluster manifest. |

Commands signed by a node are limited to these types (ADR-0027). A node signature never authorizes a change set.

Release 0.40 (plan 43 §8.4): the tables `config_documents` (the last document of each object type: the revision, the
hash, the origin), `proposers` (the ID, the name, the public key and its key ID, the types, the maker, the expiry, the
revocation) and `managed_scopes` (the type and the proposers of `-only`); `change_sets.author_user_id` can be empty
(a proposer, migration 68).

Release 0.54 (plan 66 §4, §5): the namespace entry `K8sNamespace` of `PutK8sCluster` has the field `identity` (field
7, the column `identity` of `k8s_namespaces`, migration 89): Service names or patterns, as the short names. After the
gate `k8s/identity`, the entitlement of a Kubernetes proxy has `signing_pubkey`, `k8s_service` and
`k8s_publication_id`, and the entitlement of a publication has `k8s_service` (the content of an entitlement is part
of the FSM: the comparison of the signatures). The field `service` is the device name of the proxy,
`<service>.<namespace>.<cluster>`: three names of the rule above, joined with dots.

## Database

- SQLite with one table for each entity and the membership tables. Migrations are Go code with a schema version.
  The binary contains all migrations. A node applies them at the start, before it applies log entries.
- Indexes for the frequent queries of the UIs: devices by state, by owner and by group; certificates by expiry.
- Node-local data (07) is in a separate SQLite file: local queue, local audit log before replication, rate-limit
  data is in memory.

Technical defaults (Phase 1 step 4a, `internal/store`):
- Driver `modernc.org/sqlite` (no cgo, spike cross-sqlite). Connection settings: foreign keys on, WAL journal,
  `synchronous=NORMAL`, write transactions with `BEGIN IMMEDIATE`.
- The schema version is `PRAGMA user_version` (the number of applied migrations). Each migration runs in one
  transaction with the change of the version. A node refuses a file with a version that it does not know (08).
- `PRAGMA application_id` identifies the kind of file (state or local). A node refuses the wrong kind of file and
  SQLite files of other programs.
- All tables are `STRICT`. The schema has no defaults from the clock or from random values. Booleans are
  `INTEGER` 0 or 1.
- The table `fsm_state` has the last applied Raft index and term. `Apply` changes it in the same transaction as
  the data. Thus, `synchronous=NORMAL` is safe: after a power loss, the node applies the lost entries again from
  the Raft log.
- Rejected commands go into `command_rejections` (Raft index, type, signer, reason).
- `RecordIssuedCerts` (Phase 1 step 9c): a batch of 1 to 1000 certificates of the signing node (`node_id` must be
  the signer). A known fingerprint is ignored (the first record stays). An unknown device rejects the batch. If the
  device is revoked and its address is still released, `reuse_after_ms` becomes at least `not_after_ms` + the
  clock tolerance. The node sends its local issue log 2 s after a new certificate (so that a batch has more
  entries), and each minute. Without quorum, the entries stay in the local log. If the FSM rejects a batch, the
  node sends the entries one at a time, and marks a rejected entry as done with an error in the log and in the
  metric `magrathea_issue_log_replicated_total{result="rejected"}`. Replicated entries stay 7 days in the local
  log. The retention in the replicated state (59) comes later.
- `RecordAuditEvents` (Phase 1 step 9g): a batch of 1 to 1000 events of the signing node (`node_id` must be the
  signer). The ID must be a valid `aud` ID, the time must be positive, the action must not be empty. Action,
  actor and target have a maximum of 256 bytes, the details a maximum of 4096 bytes of JSON. A known ID is
  ignored (the first record stays). The node writes an event into its local audit log without quorum and sends
  the log in the same way as the issue log (2 s after an event, each minute, one at a time after a rejection,
  7 days of replicated entries in the local log). The retention in the replicated state (59) comes later.
- IP allocation: the table `ip_allocations` has one row for each host number that was used. A row without a
  holder has `reuse_after_ms`.
- The schema also checks the closed sets of values and the references (`CHECK`, foreign keys). This is a second
  barrier behind the checks of the FSM.
- A golden file of the schema (`internal/store/testdata/`) makes sure that a released migration does not change.
  A schema change is always a new migration.

