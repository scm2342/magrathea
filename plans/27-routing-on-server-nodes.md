# 27 – Subnet gateways and exit nodes on server nodes (release 0.9.5)

ADR-0038 permits a server node to be a gateway of a route and an exit node, behind a gate of the network. The
routing is the routing of plan 24; this plan only adds the server nodes.

## Decisions (questions 120 to 123)

- 120: a gate of the network, off by default; to turn it on is critical.
- 121: constrained node CAs (IDEA-0004) are not a condition.
- 122: the risk class critical for a route with a server node as a gateway and for an exit node on a server node.
- 123: release 0.9.5; Phase 5 stays at 0.10.

## Design

- **Gate**: the network column `node_routing` (0 or 1). The operation `SetNodeRouting` turns it on or off: risk
  class critical when on, low when off. When it goes off, the routes and exit nodes on server nodes stay in the
  state, but the FSM refuses new ones, and the compiler ignores them (as a gateway without an operational
  certificate, plan 24) and warns.
- **Data**: `RouteGateway` and `PutExitNode` get a `node_id` as an alternative to the `device_id` (exactly one).
  The table `route_gateways` and the table `exit_nodes` get a column `node_id` (state migration). The model of the
  compiler already uses the host IDs; a node is a host.
- **Operations**: `PutRoute` with a gateway on a node and `PutExitNode` on a node need the gate and a feature of all
  nodes (an older node does not know `node_id`, and would apply the route without the gateway). Risk class
  critical.
- **Certificate of the node**: the networks of its routes are in its operational certificate (as for a device
  gateway, plan 24); the node renews it at once when they change (as for its groups, plan 26).
- **Node Nebula**: the node writes `routing.json` into the generation of its Nebula (as the agent, plan 24);
  `magrathea nebula` applies it with the gateway Keeper (forwarding, NAT, the site block, the exit rules). The
  units of the server Nebula have `nft` and `ip` already.
- **CLI**: `magrathea admin node routing on|off`; `magrathea admin route put -gateway <device or node>` and `exit put
  -device <device or node>` find a node by its name (one namespace, plan 26). TUI and MCP: the lists show a node
  gateway; MCP `propose_route` and `propose_exit_node` accept a node name.
- **Test**: the VM test `routing` gets a server node as a gateway and as an exit node (with the gate; without the
  gate the FSM refuses it).

## Steps

- 0.9.5a: the gate, the data, the operations, the risk class, the compiler, the node certificate. Done: operation
  37 `SetNodeRouting` (critical when on; undo), state migration 11 (`networks.node_routing`, the table
  `route_node_gateways`, `exit_nodes` with `device_id` or `node_id`), `RouteGateway.node_id` and
  `PutExitNode.node_id` (they need the gate and the operation 37 on all nodes, because an older node would see a
  gateway without a device), the review warnings, the model (only with the gate on), the unsafe networks in the
  certificate of the node (it renews when they change), `routing.json` in the generation of the node Nebula.
- 0.9.5b: `routing.json` on the node, the CLI, TUI and MCP, the VM test, the documentation, release 0.9.5. Done:
  `magrathea admin node routing on|off` (`node list` shows the gate); `route put -gateway` and `exit put -device`
  take a server node by its name; `route list`, `exit list` and MCP `list_routes` and `list_exit_nodes` mark
  server nodes; MCP `propose_route` and `propose_exit_node` take a server node; the VM test `node-routing`. The TUI
  has no views of routes and exit nodes, so it has no change.
