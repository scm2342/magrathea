# ADR-0089: Standard WireGuard clients through a bridge

- Status: Proposed
- Date: 2026-12-18

## Context

Users ask to connect to a network of Magrathea with WireGuard. Magrathea has no client for iOS, iPadOS, ChromeOS and
routers, and some users can not install software on their device. Standard WireGuard clients are on all these
platforms. WireGuard is not Nebula: it has no certificates, no lighthouse and no hole punching. Thus a WireGuard
client can only reach the overlay through a host that speaks both protocols.

The spike `wireguard-bridge` (2026-12-18) showed that Nebula 1.12 supports this without a patch: an unsafe network in
the certificate of a bridge carries the addresses of the WireGuard peers, the destination matches each peer with a
`cidr` rule, the bridge controls each peer with `local_cidr` rules, and WireGuard drops a peer that sends from another
address. A pool inside the overlay network does not operate (Nebula drops it).

## Decision

- A **WireGuard bridge** is a named object, as an exit node: a managed Linux device, or a server node behind the gate
  of ADR-0038 (question 491). It has a public WireGuard port and pools (an IPv4 `/24`, an IPv6 `/64`) from the
  WireGuard ranges of the network. The ranges are outside the overlay networks (question 487). The certificate of the
  bridge has its pools as unsafe networks.
- An **offer** gives a group or a profile the right to add peers on some bridges. The offer sets the groups of the
  peers (question 494): `none` (default; only the group `wireguard:<bridge>`) or `inherit` (also the groups of the
  owner; the review warns).
- A **WireGuard peer** is a device of the kind `wireguard`, with an owner, the groups of its offer, names in the zone
  and an IPv4 and an IPv6 address from the pools of its bridge (dual stack, question 492). Its client is a standard
  `wg-quick` configuration, as a file and a QR code. Magrathea does not ship software for the client.
- **The controls** are on the bridge and on the destination, not on the client (ADR-0014): WireGuard on the bridge
  (the address of each peer), the Nebula firewall of the bridge (rules with `local_cidr` for each peer), the Nebula
  firewall of the destination (rules with `cidr` for each peer). The compiler never permits a peer through the groups
  of the bridge.
- **The key:** the client makes it and the user gives the public key, or the frontend makes it and shows it once
  (question 488; the same conflict as in ADR-0036). The server nodes never see a private key; MCP never makes one.
- **The gate:** the network setting `wireguard_max_lifetime` (off by default; to turn it on is critical; at most 90
  days). A user adds peers for themselves up to a quota; an admin also for others (question 489). A new peer or key
  is high with step-up; a new bridge is critical; an offer is high. The owner extends a peer with a confirmation
  (ADR-0059).
- The design is in plan 58. No release (question 490).

## Consequences

- WireGuard devices reach the overlay without software of Magrathea, with the policy of a device for each peer.
- The guarantees are weaker than for a device with the agent, and the documentation and the review say so: the bridge
  decrypts the traffic of its peers (not end to end); the bridge is a single entry point with a public port (on a server
  node: on the host with the CA keys, behind the gate of ADR-0038); the peer has no managed settings, no kill switch, no
  posture report and no key protection.
- Attackers of plan 39: A3 with root on a bridge can read the traffic of the peers of that bridge and send as them, only
  inside its pool; A1 reaches the WireGuard port (it answers only to known keys); A4 and A5 are limited by the quota and
  the risk classes. Plan 39 gets the bridge as a component when this ADR is Accepted.
- New parts: a device kind, the ranges, the pools and the offers in the state, rules with `local_cidr` and `cidr` in the
  compiler, WireGuard through netlink in the agent (pure Go, ADR-0004), DNS on the bridge for its peers, a VM test.
- The range must not overlap the overlay networks or the routes; the FSM checks it.

## Related ideas

- IDEA-0050 (WireGuard clients through a bridge): promoted to this decision.
- IDEA-0016 (the agent on routers): a router with WireGuard can use a bridge without the agent; the agent on routers
  stays the better way for a managed router.
