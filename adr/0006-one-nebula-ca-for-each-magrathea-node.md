# ADR-0006: One Nebula CA for each Magrathea node

- Status: Accepted
- Date: 2026-11-22

## Context

Each Magrathea node must issue certificates without the other nodes (resilience). A shared CA key on many nodes
increases the risk (security). Nebula has no intermediate CAs, but it can trust more than one CA.

## Decision

- Each node has its own Nebula CA. The CA key never leaves the node.
- The CA bundle of the network contains the CAs of all nodes. Magrathea sends it to all hosts.
- An offline root key signs the cluster manifest (CA bundle and members). Agents verify this signature. The
  root is on by default. The admin can opt out (`server init --no-offline-root`). Without the root, agents use
  trust on first use of the network fingerprint (ADR-0027).
- Policies use groups, not `ca_name`.

## Consequences

- Each node can issue certificates alone. No quorum is necessary.
- If an attacker gets access to one node, we remove only that CA.
- The CA bundle becomes larger with each node.
- The admin must keep the offline root key safe. It is necessary only to add or remove nodes.
- A network without the root cannot stop a rogue node through the manifest. It depends on the user check of the
  fingerprint at the join.
- Phase 0 must verify the multi-CA behavior of Nebula.
- Verified by the spike pki-reload (2026-11-22, `plans/spikes/pki-reload.md`): hosts of different CAs communicate,
  and a removal of one CA closes only its tunnels.
