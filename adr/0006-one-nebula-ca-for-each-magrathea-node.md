# ADR-0006: One Nebula CA for each Magrathea node

- Status: Proposed
- Date: 2026-11-22

## Context

Each Magrathea node must issue certificates without the other nodes (resilience). A shared CA key on many nodes
increases the risk (security). Nebula has no intermediate CAs, but it can trust more than one CA.

## Decision

- Each node has its own Nebula CA. The CA key never leaves the node.
- The CA bundle of the network contains the CAs of all nodes. Magrathea sends it to all hosts.
- A mandatory offline root key signs the list of cluster members. Agents verify this signature.
- Policies use groups, not `ca_name`.

## Consequences

- Each node can issue certificates alone. No quorum is necessary.
- If an attacker gets access to one node, we remove only that CA.
- The CA bundle becomes larger with each node.
- The admin must keep the offline root key safe. It is necessary only to add or remove nodes.
- Phase 0 must verify the multi-CA behavior of Nebula.
