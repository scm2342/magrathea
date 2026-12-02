# IDEA-0011: Guard against old voters after a recovery

- Status: Promoted to ADR-0063 / plan 38 (release 0.31)
- Date: 2026-11-24
- Related ADRs: ADR-0063 (promotes this idea),
  ADR-0027 (the recovery publishes a new manifest; this idea uses it to stop the old voters)

## Idea

After `magrathea server recover`, an old voter that starts again with its old data (without `server rejoin`)
still has the old Raft configuration. Two old voters can then elect a leader of the old cluster. Before its Raft
starts, a node could get the manifest from the other nodes (their API, with the pins of its manifest). When a
newer manifest, signed by the offline root, makes this node a non-voter, the node does not start Raft and tells
the admin to run `magrathea server rejoin`.

## Reason

Release 0.6 (plan 23, step 0.6f) only documents the rule "run rejoin on each old node, or keep it stopped". A
mistake of the admin can make a second cluster with an old state (split brain), which changes the configuration
of the devices that it reaches.

## Notes

- It works only with an offline root: without a root, the recovery does not change the manifest.
- A node that can not reach the recovered cluster at its start can not see the newer manifest. The guard reduces
  the risk; it does not remove it.
- Possible addition: the agents refuse the configuration of a node that is a non-voter in their newest manifest
  and that serves an older manifest.
