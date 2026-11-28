# 07 – Storage

## Requirements

| # | Requirement | Reason |
|---|-------------|--------|
| R1 | Strongly consistent writes | Each IP must be unique. Each single-use join token must be used only one time. Policy changes must not conflict. |
| R2 | **Local reads without quorum** (old data is permitted) | Each node must renew certificates and supply configurations alone (refer to 08). |
| R3 | Embedded in the `magrathea` binary, no other daemon | A lighthouse must run only one binary. |
| R4 | No cgo; cross-compilation to all lighthouse targets (Linux on all architectures, FreeBSD …) | Magrathea must run on the same platforms as Nebula. Verified exceptions: no server on the mips family and on NetBSD arm64 (no modernc.org/sqlite; spike cross-sqlite). |
| R5 | Dynamic membership (add and remove nodes) | Nodes come and go with the lighthouses. |
| R6 | Change notifications | Magrathea tells the agents about new configuration versions. |
| R7 | Small data set (≤ approximately 100,000 devices), low write rate | Only admins write. Traffic does not write. |
| R8 | Snapshots, backup and restore | disaster recovery |
| R9 | Recovery from a permanent loss of quorum | refer to 08, G8 |

## Options

| Option | Advantages | Problems |
|--------|------------|----------|
| **dqlite** (Canonical, LXD uses it) | SQL, Raft, embedded | cgo + C (libraft, libuv, sqlite): R4 fails, mostly only Linux. Reads go through the leader: without quorum, no reads (R2 fails) |
| **rqlite** | SQL on hashicorp/raft, Go, local reads with `level=none` | It is a separate server process with an HTTP API, not a library (R3 fails). **We copy its architecture.** |
| **OrbitDB** (IPFS, CRDT) | tolerates partitions | Only eventually consistent. It cannot make sure that IPs are unique or that single-use tokens are used one time (R1 fails). Large IPFS stack, mostly JavaScript |
| **embedded etcd** (`etcd/server/v3/embed`) | mature Raft KV, serializable local reads, very good watch | Large dependency. Only KV: we must write indexes and queries. Membership management is difficult. **Second choice.** |
| **NATS JetStream KV** (embedded) | KV + watch + pub/sub for the agents | The rules for quorum and direct reads are not clear. A message bus is not a database. |
| **hashicorp/raft + SQLite state machine** (our own) | satisfies all requirements, full control | We must write the state machine, the leader forwarding and the membership code (approximately 1–2k LOC). Consul, Nomad and rqlite use this method. |

## Decision: hashicorp/raft with SQLite as the state machine (ADR-0008)

```
 admin write ──► any node ──forward──► leader ──raft log──► all nodes
                                                          │
                                         FSM.Apply(cmd) ──► local SQLite (modernc.org/sqlite, no cgo)
 renewal / config read ──► any node ──► local SQLite (no quorum necessary)
```

- **The Raft log contains typed domain commands** (protobuf). Examples: `EnrollDevice{…}`, `AllocateIP{…}`,
  `ConsumeToken{…}`, `SetPolicy{…}`. The log does not contain SQL.
- `Apply` is deterministic: it does not use `now()` or random values. The leader sets timestamps and IDs before
  the command goes into the log. Thus, all nodes have the same data. Schema migrations are part of the code.
- **SQLite as the state store** gives real queries and indexes for the GUI and the TUI. Examples: filter devices,
  join users and groups. `VACUUM INTO` makes snapshots and backups.
- **Raft storage**: `hashicorp/raft-wal` (only Go) for the log and the stable store. `raft-boltdb` does not build
  on riscv64 and loong64 (spike cross-sqlite). File snapshots come from the
  SQLite backup.
- **One node is a cluster with one voter.** There is no separate "single-node mode". All installations use the
  same code from the start. To add a node, use `raft.AddVoter`.
- **Non-voters**: Some nodes join as read-only replicas (Raft non-voters). They renew certificates, but they do
  not change the quorum. Use them for many small lighthouses. A non-voter has its own CA only while the bundle
  has space (refer to 02).
- **Change notifications**: `Apply` increments a configuration revision for each affected host. The long-poll or
  stream of the agent operates on all nodes. All nodes have the same revision.
- **Change sets and revisions** (refer to 11): Change sets are replicated state. The application of an approved
  change set is one Raft command. It makes a revision with a hash of the previous revision.
- **Write forwarding**: Followers send writes to the leader through the internal API (Nebula). rqlite and Consul
  use the same method.

### Implementation (Phase 1 step 4e, `internal/raftnode`)

- Data directory: `raft/wal` (raft-wal: log and stable store), `raft/snapshots` (file snapshots, 2 are kept),
  `raft/tmp`. The state database is a separate file (15).
- **Snapshot** (release 0.13, ADR-0042): the last checkpoint of the state and the command entries after it. A
  checkpoint is the first entry of the state machine at or after each multiple of 1024 of the Raft index: the
  node copies the state (`VACUUM INTO raft/checkpoints/`), calculates the canonical state hash (all tables except
  `fsm_state`, the rows sorted by their content), keeps two copies, and signs an attestation. Before release 0.13,
  the snapshot was a copy of the state database.
- **Restore** of the snapshot of another node: the checkpoint state (the kind is checked; an older schema is
  migrated), the manifest chain from the fingerprint that extends the local chain, the attestations of more than
  half of the voters for the state hash, then the entries through `FSM.Apply` in a temporary database; only then
  all tables are copied into the live database in one transaction. A snapshot in the older format is refused from
  another node.
- **Start**: the state database is persistent. Thus raft does not restore a snapshot at the start
  (`NoSnapshotRestoreOnStart`), and the FSM skips the entries that it applied before. Exception: if the database
  is older than the newest snapshot (a power loss with `synchronous=NORMAL`), the node restores that snapshot
  before raft starts: its own snapshot, without the attestations (also in the older format).
- **Stop**: after a fatal error of the FSM (unknown command, database failure; 15), the node applies no later
  entry and takes no snapshot, and it signals the server to stop. After the restart (or the upgrade), raft
  applies the entry again.
- **Bootstrap** only at `server init`. A start without Raft state and without bootstrap is an error.
- **Transport**: Phase 1 has one voter and an in-memory transport. The Raft server address is the node ID. The
  network transport of Phase 3 resolves node IDs to addresses; thus the stored configuration stays valid.

## Operation without quorum

### IP pool leases

Enrollment of a device needs an IP. Without quorum, the cluster cannot allocate an IP. Thus, each node holds a
**lease on a small IP pool** (default: 64 addresses, configurable).

- The node gets the lease through Raft when quorum is available.
- Without quorum, the node allocates IPs only from its own pool. Thus, two nodes cannot allocate the same IP.
- When quorum is available again, the node sends the allocations to the cluster as normal Raft commands.
- The node then gets a new lease.
- Release 0.16 (question 175): the lease of a node is at most 1/8 of the free device addresses of the network
  (1 to 64; with the configured size as the upper limit), so that a small network keeps most addresses for the
  normal allocation.
- Release 0.16 (question 175): a token with a fixed address (`token create -ip4`) in the lease of node N is made in
  two steps through the state. The change set records a release request for the address. N reads the requests in
  its lease loop (each 10 s): when the address is not in its local queue (an offline enrollment), N submits the
  node command `ReleaseLeaseHost`, and the state machine removes the address from the lease of N, and the token
  can be used; else N refuses the request with the reason. Technical defaults (2026-11-28): the token exists at once and
  reserves the address; "the request" is the token itself (a valid token with an address in a lease), so no new
  table and no new operation. A join with the token is refused while the address is in a lease (also on N: only
  its lease loop knows its queue). A refusal of N revokes the token; a queued offline join of N from its lease
  wins over a token that reserved the address later (the token is revoked). The offline allocation of N skips
  the addresses that tokens reserve. The join descriptor names N (`waits_for_node`), and `token create` tells it;
  the CLI does not wait (each join descriptor is an audit event), and a join before the release is refused with
  the reason. The lease loop tops up the lease below the half, as before; a rejected answer to the tokens does not
  stop the top-up (it comes again at the next tick). A lease above its limit (the 64 of release 0.15 in a small
  network, or a smaller configured size) gives the surplus back with the same command: the lowest addresses that
  the queue does not use and no token reserves. The offline allocation skips only the addresses of valid tokens
  (not revoked, not expired, uses left). The gates: `check/lease-release`, `check/lease-size` and the command 33
  (plans/23).

### Token counters

- Profile tokens and OIDC rules have a rate limit or a device limit. Without quorum, each node counts locally.
  Each node uses only its part of the limit. After the cluster recovers, it adds the counts together.
- Single-use user tokens require quorum. Refer to [03-onboarding.md](03-onboarding.md).

### Local revocation

`magrathea admin revoke --local` operates without quorum. The node adds the certificate to the blocklist that
it supplies to the agents. It also adds the revocation to its local queue. When quorum is available, the node
sends the revocation to the cluster as a Raft command.

The command needs an admin session with step-up (refer to 11), or root access on the node. The node records it
in the local audit log. A local revocation can only remove access. Thus, it does not need four-eyes.

### Recovery from loss of quorum

`magrathea server recover --from-local` makes a new cluster with one voter from the local replica of a node.
Voters and non-voters can do this. The other nodes then join the new cluster. Test this procedure in CI
(refer to 08).

## Data that is not in the replicated database

| Data | Location | Reason |
|------|----------|--------|
| Private key of the node CA | local file (0600), at a later time TPM/HSM | Magrathea must never replicate it (refer to 02). |
| Nebula key and certificate of the node | local file | They are specific to the node. |
| Renewal events, audit log, local queue | **local** SQLite, append-only. The node sends them to the cluster later (batched Raft command) | Renewals must not need quorum. |
| Rate-limit counters, session cache | memory | temporary data. Session tokens are signed, so each node can verify them (refer to 13). |

The replicated database contains secrets: argon2id hashes, **TOTP seeds** (a TOTP seed is a shared secret, not a
hash), the hashes of tokens, and the OIDC client secret. Each node, also each non-voter, has a full copy. Snapshots
and backups (`VACUUM INTO`) contain the same secrets. Thus:
- Encrypt backups. Keep them with the same protection as a node CA key.
- Use the highest protection level for each node (refer to 02, *What a compromised node can do*).
- **Credential nodes**: Each node has the setting `credentials: yes | no`. Default: `yes` for voters, `no` for
  non-voters. The FSM encrypts the credential records (hashes, TOTP seeds, OIDC client secret) with a credential
  key. Only nodes with `credentials: yes` have this key. Other nodes store the encrypted records, but they cannot
  read them. They forward logins to a credential node. A login thus needs one reachable credential node, not
  quorum. When a node loses the setting, Magrathea makes a new credential key. A change of the setting is a
  critical change set. (23, step 0.6d5: the key goes to each credential node in a share sealed to its own key;
  the "forward" is a retry of the client at the next node.)

The device identity keys are only on the devices: in the local state directory of the agent, or in the
Android Keystore.

## Fallback

If our own state machine is too much work, use **embedded etcd**. It satisfies all requirements. We then use
KV and watch instead of SQL queries. The storage layer has a `Store` interface (commands in, queries out).
Thus, a change of the storage is possible.
