# ADR-0037: Server nodes are participants of the network

- Status: Accepted; the part on subnet gateways and exit nodes is superseded by ADR-0038
- Date: 2026-11-26

## Context

In a small network, the host of a server node (a lighthouse) often also runs services for the users, for example
a web server or a backup target. Until release 0.9, Magrathea treated a server node only as infrastructure: its
certificate has only the group `mg:member`, the policy can select it only with `any`, its host gets no overlay
DNS, and the views of the devices do not show it. Thus the admin can not control the reachability of these
services. Release 0.9.1 added the selector `node:<name>` (question 116).

A server node has a CA key. Each port that the policy opens on a node gives the members of the overlay access to
a host that can issue certificates for the network. This is a conflict of ease of use and security (ADR-0002).

## Decision

- A server node is a **participant** of the network, as a device is, for its reachability:
  - the admin can give it groups; they go into its operational certificate (question 117);
  - the policy selects it with `node:<name>`, `group:` and `any`;
  - its host gets the overlay DNS: the zone view of the node (question 118);
  - the device list, the TUI and MCP show it as a host of the kind "node"; it can have strict outbound rules
    (question 119).
- A server node stays special in these parts: the lighthouse, the API port invariant (08 G7), its lifecycle (join
  and removal as a node, no revocation as a device), and no subnet gateway, exit node or client settings.
- **Guards** (ADR-0002): each grant on a server node has the risk class high, and the review says that the node is
  a CA host. The default stays: a server node accepts only the API port.
- Names: a device name can not be a node name, and the reverse, because both are `<name>.<zone>` in the DNS.
- Magrathea never requires containers or virtual machines. The documentation can show a service in a container as
  a device as one option with a smaller attack surface.

## Consequences

- The admin configures the services on a server node with the same policy as on each other host.
- An attack on a service of a server node can give access to its CA key. The review shows each grant that makes
  this attack surface larger, and with a second admin a four-eyes approval is necessary.
- A change of the groups of a node gives it a new operational certificate.
- The constrained node CAs (IDEA-0004) become more important: they limit the damage of a compromised node.

## Related ideas

- IDEA-0004 (constrained node CAs): more important with this decision; it limits a compromised node.
- IDEA-0014 (subnet gateways and exit nodes on server nodes): this decision keeps them out; the idea describes the
  conditions for a later decision.
