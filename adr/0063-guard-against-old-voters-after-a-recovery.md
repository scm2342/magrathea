# ADR-0063: A guard against old voters after a recovery

- Status: Proposed
- Date: 2026-12-02

## Context

After `magrathea server recover`, an old voter that starts again with its old data (without `magrathea server
rejoin`) still has the old Raft configuration. Two old voters can then elect a leader of the old cluster, and that
cluster can change the configuration of the devices that it reaches (split brain). Release 0.6 only documents the
rule "run rejoin on each old node, or keep it stopped" (plan 23). The recovery with an offline root publishes a new
manifest (ADR-0027).

## Decision

- Before its Raft starts, a server node asks the other nodes of its manifest for their newest manifest (their API,
  with the pins of its manifest, at most 10 seconds). When a newer manifest that the offline root signed makes this
  node a non-voter or removes it, the node does not start Raft and tells the admin to run `magrathea server rejoin`.
- When the node reaches no other node, it starts as before. This is a conflict between security and resilience
  (ADR-0002): a node that does not start without the others can not start a cluster after a power failure of all
  nodes. Resilience wins here, because the guard does not protect against a node that can not see the recovered
  cluster in any case.
- An agent refuses the configuration of a node that is a non-voter or removed in the newest manifest that the agent
  has, when that node serves an older manifest.

Details: plan 38 §2.3.

## Consequences

- A mistake of the admin after a recovery does not make a second cluster, when the old node can reach the new one.
- Without an offline root, the recovery does not change the manifest, and the guard does nothing.
- The start of a server node waits for the answers of the other nodes (at most 10 seconds).

## Related ideas

- IDEA-0011 (a guard against old voters after a recovery): promoted by this ADR.
