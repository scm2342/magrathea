# IDEA-0008: Network topology view in the TUI and the GUI

- Status: Promoted to plan 34 (release 0.24; the editor in the graph stays an idea)
- Date: 2026-11-22
- Related ADRs: ADR-0021 (makes management in the view possible: each edit is a change set with a review),
  ADR-0025 (the view goes into the local web GUI and the TUI through the client library), ADR-0020 (the MCP
  resource "network map" and the analyze tools use the same data), ADR-0014 (live data from clients is not
  trusted; the view must mark it), ADR-0022 (live data of user devices is available only in debug mode),
  ADR-0023 (monitoring data can show the health of the paths)

## Idea

A view of the network in the TUI and the local web GUI:
- **Topology**: server nodes, lighthouses, relays, gateways with their routes, exit nodes, devices by group.
- **Path between two machines**: "how does A reach B?" The view shows the path (direct, through a relay, through
  a gateway into a route, through an exit node), the policy rules that permit the traffic, and the ports.
  If the traffic is blocked, the view shows why, and which change would permit it.
- **Intended and actual**: the intended state comes from the compiler (always available). The actual state
  (tunnels, relays, handshake errors, NAT type) comes from the nodes, from service devices that export
  telemetry, and from user devices only in debug mode. The view marks client data as not verified.
- **Layers**: overlay (groups, rules), underlay (addresses, NAT; hidden by default like in MCP), health.

TUI: a tree or a matrix, and a path explanation as text. GUI: a graph (for example, Svelte with Cytoscape.js).

### Management in the view

Yes, but only through change sets (ADR-0021). The view is one more editor, not a shortcut:
- draw an edge from a group to a group or a route → a proposed `allow` rule, with a form for the ports;
- move a device into a group, give a route a new gateway, select an exit node for a group;
- each edit shows the reachability diff at once, and the normal review and risk classes apply.

## Reason

Admins understand a network faster as a picture. "Why can A not reach B?" is the most frequent support question.
The data exists already (compiler, analyze tools, debug mode), but there is no view.

## Notes

- Today, the plans have the parts but not the view: the MCP resource "network map" and the analyze tool "can A
  reach B" (plan 11), the reachability diff in the review (plan 11), the TUI admin views (plan 05, Phase 2).
- A graph editor can make wide rules easily (for example, one edge between two large groups). Show the number of
  affected hosts on each edge, and use the risk classes.
- Large networks need grouping and filters. A graph with thousands of devices is not readable.
- Possible order: path explanation in the CLI and the TUI first (from the analyze tool), the graph later with the
  local web GUI (Phase 6).
