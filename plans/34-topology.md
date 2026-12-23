# 34 – The topology view: the paths between the hosts, live (release 0.25)

The user asked for a better view of the network (2026-12-01): the topology, preferably live, in the web GUI, later in
the Android app and in a desktop app, and the same data in MCP. An example: "does my machine reach another machine
directly or through a relay?". This plan promotes IDEA-0008 (the network topology view). The desktop app stays
IDEA-0017; its first content is the view of level 1.

## 1. What the data is, and where it is

| Level | Content | Source | Trust and privacy |
|-------|---------|--------|-------------------|
| 1. This device | The tunnels of this device: each peer, direct or through a relay (which one), the underlay address of the peer, the overlay addresses | The hostmap of the own Nebula (`list-hostmap`; the agent reads it already) | Only the own data of the user: no new question |
| 2. The intended topology | The server nodes (voters, relays, lighthouses), the gateways with their routes, the exit nodes, the groups, the devices by group; "can A reach B, and by which rule" | The state and the compiler (the analyze tools of plan 11) | Admin data: the roles of today |
| 3. The actual topology, live | The tunnels between the hosts: direct or through which relay, stale | (a) The server nodes: a relay knows the pairs that it carries (`currentRelaysThroughMe`), a lighthouse knows the underlay addresses. (b) The devices: their own hostmap, reported to the cluster | (a) is data that the nodes have today. (b) says who talks to whom: a new decision (§4) |

The hostmap of Nebula (`ControlHostInfo`) has for each tunnel: `currentRemote` (the underlay address of a direct
path; empty without one), `remoteAddrs` (the known underlay addresses), `currentRelaysToMe` (the relays of this
tunnel) and `currentRelaysThroughMe` (the peers that use this host as a relay). A tunnel with a `currentRemote` is
direct; a tunnel without it and with relays goes through a relay. The hostmap has no time of the last handshake and
no round-trip time: a later step can measure them (§3).

## 2. Frontends

- **Level 1**: `magrathea status` (a table of the peers with direct or "via n1"), the TUI (tab "This device"), the web
  GUI (page "This device"), the MCP tool `get_connections` (the own device), and later the Android app and the desktop
  app (IDEA-0017).
- **Level 2**: a graph in the web GUI (page "Topology"): the server nodes in the center, the gateways and exit nodes,
  the groups as boxes (open a box to see its devices; a filter by name and group), the routes as edges to the
  networks. A click on two hosts shows the path explanation ("A reaches B directly; rule 12 permits TCP 5432"). The
  MCP resource `network_map` and the analyze tool give the same data. The TUI gets the path explanation as text.
- **Level 3**: the same graph with the live edges (green direct, yellow through a relay, grey stale), updated each
  10 s by a poll of the local web GUI. The Android app later. MCP: the tool `get_paths`.
- The graph is a library in the embedded web GUI without a CDN (the CSP of the GUI): a small library (for example
  Cytoscape.js, about 400 KB), vendored and pinned. No editing in the graph in the first step: IDEA-0008 keeps the
  editor with change sets for later.

## 3. Steps (technical defaults of level 1 and 2, decided by the agent, 2026-12-01)

- (a) Level 1: `nebulactl.Tunnel` keeps the relay fields; the agent socket gets `ListConnections` (the peers, the path,
  the names from the certificates and the state); `magrathea status`, the TUI, the web GUI and an MCP tool show them.
  A device without a running Nebula shows that. Done (2026-12-01; default by the agent: no new RPC, the tunnels of
  `GetStatus` get `path`, `relays` (by the names of the server nodes) and `relayed_peers`; `magrathea status -peers`;
  MCP `device_status` instead of a new tool `get_connections`).
- (b) Level 2: the admin API `GetTopology` (the server nodes, the routes, the exit nodes, the groups with their
  devices and nodes, from the state); the page "Topology" with the graph; the path explanation from the analyze tool;
  the MCP resource. Large networks: the groups stay closed by default, and at most 500 nodes of the graph are open.
  Done (2026-12-01; defaults by the agent): no new API: the package `internal/topology` builds the map from the read
  APIs (ListNodes, ListDevices, ListGroups, ListRoutes, ListExitNodes); the server draws it as SVG (no script library:
  the CSP of the GUI, nothing to vendor); a group is a box with its numbers and a link to its hosts below the drawing;
  the CLI `admin topology` and `admin path` (the TUI has no form: the CLI and the GUI have the explanation); the MCP
  tool `get_topology` (a tool, not a resource: the client calls it as the other read tools).
- (c) Level 3 (ADR-0056): the reports of the devices (the agent sends its paths with the status report), the
  relay data of the server nodes, the setting and the history, the live edges in the graph, the MCP tool.
  Done (2026-12-01; defaults by the agent): the command ReportPaths (node-signed; the node submits its own paths
  and the reports of its devices each minute, an unchanged path every 4 minutes), operation 72 SetPathReports, state
  migration 53 (`host_paths`); the agent sends its paths with the long-poll when the answer asks for them; the live
  paths are a list on the page Topology (updated each 5 s), not coloured edges in the drawing (the groups are
  boxes); `admin paths`, `admin paths reports`; MCP `get_paths`.
- The security review of 0.25 (2026-12-01, release 0.25.1, gate `check/fixes-0.25.1`): the state machine accepts
  only known hosts and no time long before the entry; with a history, an unchanged path moves the time of its row
  (no new row each resend); at most 200000 rows; the switch of the reports is in the bundle (the agreement covers
  it); the node drops the reports of the devices while the setting is off and keeps their time; ListPaths reads the
  names at once and filters before its limit. Accepted: a compromised node can report false paths (only a picture).
- (d) Level 4 (release 0.27, questions 234 to 236): the live paths as a graph. The package `internal/topology` draws
  the live paths as SVG: the server nodes in the center, the hosts on a ring (a fixed order: by group, then by name,
  so that the update each 5 s does not move them). A direct path is a solid line between the two hosts; a relayed path
  is a dashed line through its relay node (release 0.28: one dashed curve between the two hosts that bends toward its
  relay, else it lies on the direct lines to the relay; the relay shows "relays N"); a stale path is grey; a path that
  only a device reported (not verified) is a thin line. A pair that a server node and a device report is one line (the
  report of the node has priority). Each line and each host has a title (the details). The filters `focus=<host>`
  (only the paths of the host) and `group=<name>` (only the paths of hosts in the group); above a limit of hosts, the
  page asks for a filter. The list stays below the drawing. `admin paths -dot` writes the same graph for Graphviz,
  with the same filters (`-host`, `-group`); the TUI gets a view of all live paths as a table; MCP `get_paths` is not
  changed (the same data). The hostmap read of the nodes stays at each minute (question 236).
- Later: the round-trip time and the time of the last handshake (a test packet of the agent; not in the hostmap), the
  Android app, the desktop app.

## 4. Decisions (questions 222 to 225, 2026-12-01; ADR-0056)

- The reports of the devices: a network setting, off by default (risk high to turn on; off deletes them). The relay
  data of the server nodes shows always.
- Visibility: as presence: `owner`, `admin` and `viewer` see all paths; each user sees the own devices.
- History: configurable; the default is the current state only; an owner or an admin can set up to 7 days (risk
  high).
- The reporting grant (plan 65, release 0.53) uses the path reports: its class `peers` needs them on, with a history
  of at least the retention of `peers` (7 days at most). While a version of the grant has `peers`, the path reports
  can not go off and the history can not be shorter. `peers` has the readers of this plan (`owner`, `admin`,
  `viewer`); each user sees the own reads (plan 65 §4).
- Order: all three levels in one release (web GUI, TUI for the text parts, CLI, MCP): 0.25, after the security fixes
  (question 227). The Android app and the desktop app (IDEA-0017) later. Phase 8 comes after release 0.25.
