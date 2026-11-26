# IDEA-0014: Subnet gateways and exit nodes on server nodes

- Status: Promoted to ADR-0038 (release 0.9.5)
- Date: 2026-11-26
- Related ADRs: ADR-0038 (the decision), ADR-0037 (kept them out until ADR-0038), ADR-0016, ADR-0027, ADR-0002

## Idea

A server node can also be a subnet gateway or an exit node. The routes and the exit nodes then select a node as
well as a device.

## Reason

In a small network, the lighthouse is often the only host with a public address. It is the obvious exit node, and
it can be the gateway to a site network next to it.

## Notes

- The host of a server node has a CA key. A gateway or an exit node forwards the traffic of other hosts, with NAT
  and nftables rules on the host. This makes the attack surface of the CA much larger (ADR-0002).
- The agent applies the routing of a gateway (`routing.json`, plan 24). The server node has no agent: the server
  Nebula must get the same Keeper.
- Before a decision: constrained node CAs (IDEA-0004), and a gate of the network as for unmanaged clients
  (ADR-0036).
