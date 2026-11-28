# ADR-0051: Relays on the server nodes that the admin selects

- Status: Accepted
- Date: 2026-11-28

## Context

Two devices behind NAT that can not punch a hole (for example a phone behind CGNAT and a host behind a home router)
can not connect directly. Nebula relays forward the encrypted packets for them. Magrathea configures no relays: the
agent refuses unknown keys of the configuration (F28, ADR-0043), and question 105 put the relay use later.
Question 166 decided it; the user does not want each server node to be a relay.

## Decision

- A switch for each server node: `magrathea admin node relay <node> on|off` (off by default; risk high: the node
  carries more traffic and sees the metadata of who talks to whom). Only the nodes with the switch have `am_relay`.
- The devices get `relay.relays` (the overlay addresses of these nodes) and `use_relays` when there is at least one
  relay. These are new keys of the allowlist of `nebulacfg`; the agent accepts only the addresses of server nodes
  that are relays in the state (a node can not put another relay into the configuration of a device).
- The client setting `relay.use` (rule `advanced`) turns the use of the relays off on a device.
- Later: devices with the profile flag `relay` as relays.

## Consequences

- Devices that can not connect directly connect through a relay; a relay sees only encrypted packets (ADR-0014
  holds) and the metadata.
- More load on the selected nodes; the admin selects them with this in mind.
- IDEA-0003 (the group check of lighthouse queries upstream) probably applies to relays too.
- Plans 10, 24 and 31 follow.

## Related ideas

IDEA-0003 (a group check upstream) is related: a relay forwards for each device that asks.
