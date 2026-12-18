# ADR-0038: Subnet gateways and exit nodes on server nodes behind a gate

- Status: Accepted
- Date: 2026-11-26

## Context

ADR-0037 made the server nodes participants of the network, but it kept them out of the routing: no subnet
gateway and no exit node on a server node. In a small network, the host of the server node is often the only host
with a public address and a site network next to it. It is the obvious exit node and gateway (IDEA-0014).

A gateway or an exit node forwards the traffic of other hosts, with NAT and nftables rules on its host. On a server
node, this host has a CA key. This is a conflict of ease of use and security (ADR-0002).

## Decision

- This decision supersedes the part of ADR-0037 that keeps the server nodes out of the routing. The other parts
  of ADR-0037 stay.
- A server node can be a gateway of a route and an exit node, as a device can (plan 24), when a **gate** of the
  network is on (question 120). The gate is off by default. To turn it on is a critical change.
- A route that gets a server node as a gateway, and an exit node on a server node, have the risk class
  **critical** (question 122), one class above a device.
- Constrained node CAs (IDEA-0004) are not a condition (question 121).
- Release 0.9.5, before Phase 5 (question 123).

## Consequences

- The admin can use the public host of a lighthouse as an exit node and as a gateway to its site network.
- An attack through the forwarded traffic or the NAT rules can reach a host with a CA key. The gate and the risk
  class make this choice explicit; with a second admin, four-eyes is necessary.
- The node Nebula applies the routing of the node (`routing.json`, plan 24), as the Nebula of an agent does. The
  certificate of the node gets the networks of its routes.

## Related ideas

- IDEA-0014 (gateways and exit nodes on server nodes): promoted to this decision.
- IDEA-0004 (constrained node CAs): not a condition; it stays an idea and limits a compromised node.
- IDEA-0006 (Kubernetes network integration): easier; a gateway in a cluster uses the same routes and rules.
- IDEA-0050 (WireGuard clients through a bridge): a bridge on a server node only behind this gate.
