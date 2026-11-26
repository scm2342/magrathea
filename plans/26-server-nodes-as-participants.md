# 26 – Server nodes as participants (releases 0.9.1 to 0.9.3)

The host of a server node can run services for the users. ADR-0037 makes a server node a participant of the
network for its reachability. The guards come from ADR-0002: a server node has a CA key.

## Decisions

- 116: the selector `node:<name>` (17), release 0.9.1. Done.
- 117: the admin gives groups to server nodes, as to devices; also the commands for the groups of users.
- 118: the host of a server node gets the overlay DNS (its zone view, as on a device).
- 119: the device list, the TUI and MCP show the server nodes as hosts of the kind "node"; strict outbound for a
  node. No subnet gateway, exit node or client settings on a node (IDEA-0014).

## Design

- **Names**: device names and node names are one namespace, because both can be `<name>.<zone>` in the DNS (21).
  The FSM rejects a device name that an active node has, and a node name that a device has (not revoked).
- **Groups of users**: the operation `SetGroupMembers` exists (15). The CLI gets `magrathea admin group members
  <group> [<login> …]` (the complete list; the device members stay), `group list` shows the members. MCP:
  `list_groups` with the users and devices, `propose_group_users`. The TUI shows the members in the details of a
  group; `u` sets the users (release 0.9.4).
- **Groups of nodes**: a new operation `SetNodeGroups` (node, groups), risk class from the effects, plus high when
  a node gets a grant (116). The groups go into the operational certificate of the node; the node renews it at once
  when its groups change. Feature-gated. The groups of a node are `mg:member` and its groups; no `u:`.
- **Review**: each grant on a server node has the risk class high and a warning (116). This includes grants from
  a group of the node.
- **DNS on the node**: the server node writes `dns.json` next to the Nebula configuration of its lighthouse
  Nebula; `magrathea nebula` sets the link DNS of systemd-resolved, and the node runs the stub resolver, as the
  agent does (21). Without systemd-resolved: no change.
- **Views**: the device list gets the server nodes as rows with the kind "node" (state, overlay addresses, groups,
  end of the certificate); the TUI and MCP `list_devices` too. The commands that change devices (approve, revoke)
  refuse a node and name the node command.
- **Strict outbound**: a node setting `strict_outbound` (as the profile flag, 02), off by default.
- **Documentation**: a service on a server node is permitted. A service in a container or a virtual machine that
  joins as a device has a smaller attack surface; this is an option, never a requirement.

## Steps

- 0.9.1: `node:` (question 116). Done.
- 0.9.2: the name clash (a bug fix, failing test first); the groups of users (CLI, TUI, MCP); `SetNodeGroups` and
  the node certificate with groups; the VM test. Done: operation 35 `SetNodeGroups` (feature-gated, undo), state
  migration 9 (`node_groups`), `magrathea admin node groups`, the groups in `node list`, `group list` and MCP
  `list_groups`; the node renews its certificate when its groups change; the name check is the feature
  `check/host-names`; the VM test `dns` (a group of the node in its certificate).
- 0.9.2 also: a warning in `magrathea admin node list` for a device and a node with the same name from before the
  feature `check/host-names`, and `magrathea admin device rename` (the CLI had no rename).
- 0.9.3: the overlay DNS on the node host (done: `dns.json` in the generation of the node Nebula, the stub resolver
  in `server run`, `-dns`/`-dns-port`, the NixOS option `server.dns`, `CAP_NET_BIND_SERVICE` and the polkit rule
  also for a server node; the VM test `dns`); the nodes in the views (done: `ListDevicesRequest.include_nodes`
  and `Device.server_node`; `device list`, the TUI device tab and MCP `list_devices` and `list_certificate_expiry`
  show the nodes last, with their groups and the end of their certificate; the lookups of the device commands do
  not find a node, and the TUI refuses its device actions); strict outbound (done: operation 36
  `SetNodeStrictOutbound`, feature-gated, undo; state migration 10; `magrathea admin node strict-outbound`; `node
  list` shows it; the API port of the other nodes stays an outbound rule, because it is an inbound invariant of the
  nodes). the nodes in the views; strict outbound for nodes; the documentation.
- 0.9.4: the gaps of the TUI and MCP: in the TUI, `m` (groups) and `o` (strict outbound) on a server node, `u`
  (users) on a group; in MCP, `propose_node_groups` and `propose_node_strict_outbound`, and `list_server_nodes` with
  the groups and strict outbound.
