# ADR-0042: Raft snapshots are checkpoints that a majority of the voters attests

- Status: Accepted
- Date: 2026-11-27

## Context

The security review of release 0.11.0 (finding F16, high) showed: a Raft snapshot is the whole state database (a
copy with `VACUUM INTO`, plan 07), and a node restores a snapshot from another node without a check. Each server
node of the manifest (also a non-voter) can send `InstallSnapshot`: the Raft transport accepts each node key of
the manifest, and Raft trusts the leader field of the request. Thus one compromised node can replace the users,
the roles, the devices, the policy and the manifests of all other nodes. This bypasses the checks of `FSM.Apply`
(the signatures of the users and the nodes) that ADR-0027 (item 1) relies on.

A snapshot alone can not be checked: its tables are the result of many signed entries, not the entries. A check
of the manifest chain protects only the list of the nodes. A node key of the sender proves only its origin; the
sender is the attacker.

## Decision

- **Checkpoints.** The FSM marks a checkpoint after each 1024 applied entries (the counter is in the state: the
  same index on each node). At a checkpoint, each node copies its state (`VACUUM INTO`) and calculates the
  **state hash**: SHA-256 of all replicated tables in a canonical form (the tables by name, the rows sorted by
  their content, each value with its type), independent of the SQLite file.
- **Attestations.** Each voter signs `(network, checkpoint index, state hash)` with its node key (purpose
  `state-attestation`) and gives it to the other nodes on request (the cluster connection of the nodes).
- **Snapshot.** A Raft snapshot is the last checkpoint (its state) and the log entries after it, up to the index of
  the snapshot. Before the first checkpoint, the checkpoint is the empty state.
- **Restore.** A node restores a snapshot of another node only when:
  1. the manifest chain of the checkpoint state is valid from the network fingerprint and extends the local chain;
  2. more than half of the voters of that manifest attest the state hash of the checkpoint (the node asks them;
     the sender counts as one voter); a single compromised voter is a minority, and an honest voter attests only
     its own hash;
  3. the entries after the checkpoint apply through `FSM.Apply`, with all its checks;
  4. the result is not older than the local state.
  Else the node refuses the snapshot and stays as it is.
- **Transport.** A node accepts Raft connections only from the voters of its manifest: a non-voter is never a
  leader, thus it never sends entries or snapshots.
- The local restore at the start of a node (its own snapshot after a power loss, plan 07) needs no attestations:
  the file is its own.

## Consequences

- One compromised node (voter or non-voter) can not change the state of the other nodes with a snapshot. A
  majority of compromised voters can (as with all Raft decisions).
- A node that falls behind by more than the retained log needs a majority of the voters online and reachable, else
  it waits. This is a cost in availability for a security property (ADR-0002: security first; the admin can not
  turn it off).
- Each checkpoint costs a copy and a hash of the state (small: thousands of rows) on each node; the node keeps its
  last two checkpoints.
- Different state hashes of two voters for the same checkpoint show a divergence of the state (a bug, or a
  manipulated node); the node logs an alert.
- Plan 07 (snapshots), plan 23 (cluster) and plan 30 (F16) follow.

## Related ideas

- IDEA-0046 (hosted server nodes for other organizations): easier; a provider with a minority of the nodes is
  contained.
- IDEA-0047 (one cluster for many tenants): easier; no single operator of a shared cluster controls the state.
