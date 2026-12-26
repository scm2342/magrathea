# 24 – Routing and client settings (Phase 4)

The design of Phase 4. The rules come from 10 (network services and client settings), ADR-0016 (subnet gateways
and exit nodes), ADR-0017 (client settings with user overrides), ADR-0014 (security does not depend on the client)
and ADR-0027 (the groups of a gateway, the local networks of an exit node). The spike routing (`plans/spikes/
routing.md`) verified the method on Linux.

## Scope

- Subnet gateways: a route (a CIDR) with one or more gateways; the CIDR in the certificate of each gateway
  (`unsafe_networks`); `tun.unsafe_routes` on each device that can use the route; policy rules to `route:<name>`
  with `local_cidr` on the gateway; IP forwarding and NAT (masquerade) on the gateway; new connections from the site
  into the overlay are blocked by default.
- Exit nodes on Linux: `0.0.0.0/0` and `::/0` on the exit node; the modes `off`, `optional`, `default-on`,
  `required`; "allow local network"; the kill switch; the full tunnel of the spike (route table, `so_mark`, the
  mark rule); policy rules to `exit:<name>` with `local_cidr` for the public ranges only; the agent on the exit node
  blocks forwarded traffic to its private networks.
- Settings with layers and override rules (simple, advanced, locked); simple mode and advanced mode in the CLI and
  the TUI; the posture report.
- The DNS mode `full`.
- Exit: traffic to an office LAN and through an exit node operates; the reachability tests agree with the policy.

## Decisions

- Question 101: two releases. **0.7**: subnet gateways and exit nodes. **0.8**: the settings with layers and
  override rules, simple and advanced mode in the CLI and the TUI, the posture report, the DNS mode `full`.
- Question 102: an admin can assign each device as a gateway or an exit node, also a device of a user. A gateway
  sends the traffic of the hosts behind it with its own certificate: these hosts act with the groups of the
  gateway (ADR-0027). On a device of a user, these are the groups of the user. The agent blocks new connections from
  the site into the overlay by default, but on a device of a user, the user controls the agent (ADR-0014): this
  block is not a security control there. Thus the review of an assignment shows the groups that the site gets, and
  names a device of a user as such. The admin can give a gateway a profile with only `mg:gateway` (service device).
- Question 103: the risk class high for a route, an exit node, the assignment of a gateway or an exit node, and the
  permission of new connections from a site (with a warning). The policy rules with `route:` and `exit:` get the
  normal review with the reachability diff.
- Question 104: in 0.7, the admin sets the exit mode (`off`, `optional`, `default-on`, `required`) and the offered
  exit nodes for each profile or group; the user selects with `magrathea exit use <name>|off` (stored on the
  device, also in the TUI). The kill switch and "allow local network" have the defaults of 10.

## Technical defaults

- NAT (masquerade) and IP forwarding on gateways and exit nodes (spike routing). The agent must never install the
  default route of an exit node without the mark rule (the spike: the full overlay stops).

## Design of 0.7a (subnet gateways)

- **State** (migration 5): `routes` (name, CIDRs, `routed`, `site_connections`) and `route_gateways` (device,
  weight 1 to 100). The operations `PutRoute` (field 26; add or change, with all gateways) and `DeleteRoute` (27),
  risk class high, with undo operations. Owners and admins.
- **Checks**: 1 to 16 networks for each route, in canonical form, unicast (not the default route, loopback,
  link-local, multicast), without overlaps among them, with the overlay networks or with another route; 0 to 8
  gateways, devices that are not revoked. A revoked gateway stays in the route, but the model ignores it.
- **Feature gate**: `PutRoute` and `DeleteRoute` are features of release 0.7. A policy with `route:` needs the same
  feature on all nodes: a node of release 0.6 does not parse it and rejects the change set, thus each node rejects
  it while such a node is active.
- **Compiler** (17): rules with `local_cidr` on the gateways, `tun.unsafe_routes` on the sources, the network in the
  grants of the effects. The certificate of a gateway changes with its networks (`Certs` of the effects).
- **Certificate**: the server node puts the networks of all routes of the device into its operational certificate
  (`unsafe_networks`). The bundle of a gateway has its routes (`gateway_routes`). The agent compares them with its
  certificate and renews at once when they differ (at most once each minute). A Nebula certificate with an IPv6
  unsafe network needs an IPv6 address; each device has one.
- **Data plane**: the agent writes `routing.json` into each generation (the interface, the overlay networks, the
  routes). `magrathea nebula` (it has `CAP_NET_ADMIN`) applies it each 10 seconds: one nftables transaction
  replaces the table `inet magrathea`, with a forward chain (replies pass; from the overlay only to the networks of
  the routes; new connections from the site are blocked, except for routes with `site_connections`) and a NAT
  chain (masquerade from the overlay networks to the networks of the routes without `routed`). It turns on IP
  forwarding for the IP versions of the routes. An empty chain `forwarding_v4` or `forwarding_v6` in the table
  records that Magrathea turned it on; Magrathea turns it off again when the routes of that version are gone. When
  another program removes the table, the next step sets it again.
- **Known limits of 0.7a**:
  - The issue log does not record the unsafe networks of a certificate: the comparison with the state (question
    99) does not see a certificate with wrong unsafe networks. This needs a new version of `RecordIssuedCerts`.
  - When a route or a gateway is removed, the old certificate of the gateway stays valid until it expires, as after
    the removal of a group. The other hosts stop at once to send traffic of the route to it (their configuration).
  - `nft` must be installed on the gateway, and `ip` (iproute2) on a device with a full tunnel (the NixOS module
    adds both to the unit of Nebula).
  - When a gateway is added to a route, the devices use it at once; Nebula gives some flows to it, and these fail
    until the gateway has renewed its certificate with the networks of the route (some seconds; VM test
    `routing`). The server can not send the new gateway only after its renewal, because the issue log does not
    record the unsafe networks (the first limit above).

## Design of 0.7b (exit nodes)

- **State** (migration 6): `exit_nodes` (name, device) and `exit_offers` (for a profile or a group: the mode, the
  offered exit nodes, the kill switch `default`, `on` or `off`, and `block_local_network`). The operations
  `PutExitNode` (28), `DeleteExitNode` (29; the offers lose the exit node) and `SetExitOffer` (30; `clear` removes
  the offer), risk class high, with undo operations. A policy with `exit:` needs these features on all nodes.
- **Certificate**: an exit node gets `0.0.0.0/0` and `::/0` as unsafe networks (with the networks of its routes).
- **Compiler** (17): `exit:<name>` gives the rules on the exit node with `local_cidr` for each public range: all of
  IPv4 without `0.0.0.0/8`, the RFC 1918 networks, `100.64.0.0/10`, loopback, link-local (with the metadata
  service of the cloud) and `224.0.0.0/3` (51 ranges), and `2000::/3`. The output has the exit nodes that the
  policy lets each host use (`ExitUses`); the compiler does not make their unsafe routes: the device selects one.
- **Offer**: a device gets the offers of its profile and of its groups. The offer with the strongest mode (`off` <
  `optional` < `default-on` < `required`) gives the settings; the exit nodes are the offered exit nodes of all
  these offers that the policy lets the device use. Without such an exit node, the mode is `off`, with the reason.
  The kill switch `default` is on for `required` and off for the other modes (10). The local network does not go
  through the exit node unless `block_local_network` (10: "allow local network", default on).
- **Exit node**: its bundle has `exit_node`; `magrathea nebula` forwards the traffic from the overlay, except to
  its private networks (the ranges above, and IPv6 outside `2000::/3`; a route of the same device can permit one),
  with NAT to all other interfaces, and blocks new connections into the overlay. Forwarding for IPv4 and IPv6.
- **CLI**: `magrathea admin exit list|put|remove|offer`.
- **Device** (0.7b2): `magrathea exit use <name>|off|default` and `magrathea exit` through the agent socket; the
  selection is in `agent.json`. `off` is refused for `required`; a selection that is not offered any more falls
  back to the default of the mode (`optional`: none; `default-on`, `required`: the first offered exit node). The
  agent adds the unsafe routes `0.0.0.0/0` and `::/0` through the exit node (`install: false`) and
  `listen.so_mark` (`0x4d47`) to the Nebula configuration, and the full tunnel to `routing.json`.
- **Full tunnel** (`magrathea nebula`, with `ip`): route table 4647 with the default route through the Nebula
  interface; the rules `table main suppress_prefixlength 0` (pref 5208) and `not fwmark 0x4d47 table 4647` (pref
  5209, installed last and removed first: spike routing, E0). With `block_local_network`, the private networks
  (RFC 1918, `100.64.0.0/10`, ULA) also go to the table (pref 5207); link-local stays local. At the start,
  `magrathea nebula` removes old rules of a full tunnel.
- **Kill switch**: an output chain in the table `inet magrathea` drops all traffic that does not go to the Nebula
  interface, except the marked packets of Nebula, loopback, DHCP, the neighbor discovery and (unless blocked) the
  local network. The rules stay when the exit node is not reachable. Without the kill switch, `magrathea nebula`
  removes the rules when Nebula has no tunnel to the exit node for 30 seconds (and starts a handshake each step),
  and installs them again when the tunnel is there. The DNS of the exit node (the mode full of `exit.dns`) falls back
  with the rules (question 421): `dns.json` marks it (`exit_full`), and the DNS keeper of `magrathea nebula` gives the
  link only the zone while the gateway keeper reports the fall back; the other names go to the resolver of the local
  network. A network that blocks other resolvers (a captive portal) then still answers. With the kill switch, both
  stay.

## Steps of 0.7

- 0.7a: routes and gateways in the state (operations, risk high), the CIDR in the certificate of each gateway,
  `tun.unsafe_routes` on the devices that the policy lets use it, `route:<name>` in the policy language with
  `local_cidr` rules on the gateway; the agent on the gateway: IP forwarding, NAT, the block of new connections from
  the site.
- 0.7b: exit nodes: `exit:<name>`, the public `local_cidr` rules, the block of the private networks on the exit
  node; the exit mode and the offered exit nodes of a profile or group; `magrathea exit use|off`; the full tunnel of
  the spike (route table, `so_mark`, mark rule), "allow local network", the kill switch.
- 0.7c: the review texts (the groups of the site, devices of users), the TUI, the MCP tools. Done: the review has
  warnings (not in the effects hash): a gateway or an exit node that is a device of a user, `-site-connections`
  with the groups that the site gets, `required` as a compliance setting, and the compiler warnings that the change
  adds. The MCP tools `list_routes`, `list_exit_nodes`, `propose_route`, `propose_route_remove`,
  `propose_exit_node`, `propose_exit_offer`. The TUI shows the exit node of the device; `x` selects it.
- 0.7d: the VM test `routing` (an office LAN through two gateways, an exit node, the reachability matrix agrees with
  the policy), documentation, release 0.7.0. Done: the VM test `routing` has 9 subtests (NAT, the site block,
  site connections, removal, the exit node with default-on, the selection, required with the kill switch, the
  fallback, two gateways with the matrix and the move of the flows).

## Release 0.8: client settings

The rules come from 10 (client settings and user overrides) and ADR-0017. Decisions (questions 105 to 110):

- 105: the settings of 0.8: the exit node (selection, mode, kill switch, local network), the DNS mode with the DNS
  servers and the search domains, the use of a subnet route, the additional and excluded routes, MTU, log level.
- 106: the exit node offers of 0.7 are the profile/group layer of the exit node settings (one model).
- 107: an explicit priority for each group setting; on the same priority the profile before the groups, then the
  group name. The review warns about the conflict.
- 108: no automatic policy rule for the DNS servers of the mode `full`; the review warns when a device in this mode
  can not reach its DNS server.
- 109: the posture report is replicated (asynchronously in batches; only the last report of each device).
- 110: advanced mode is a setting of the device; each user of the agent socket can turn it on after the warning.

- **Layers**: network defaults → profile or group → device → the user override on the device. A layer replaces
  the value of the layer before it.
- **Override rule** for each setting and layer: `simple`, `advanced` or `locked` (defaults in 10). The rule of the
  last layer that sets one decides. `locked` is a compliance setting, not a security control (ADR-0014).
- **Never overridable**: certificates, the CA bundle, the blocklist, the lighthouses, the Magrathea endpoints, the
  inbound firewall (ADR-0017), and the routes to the server nodes and lighthouses (08 G7).
- **Risk classes** (11): a setting with `locked` and the DNS servers of the mode `full`: high; other settings:
  medium.
- **Device**: the agent keeps the overrides in a separate file; a new configuration does not delete them; a rule
  that becomes `locked` removes the override. Advanced mode is off by default and needs the confirmation of a
  warning. `magrathea status`, the TUI and the device list show "custom settings".
- **Posture report**: the effective settings and the overrides, informational only (ADR-0014).
- **DNS mode `full`**: systemd-resolved sends all names (`~.`) to the stub resolver of the agent on the Nebula
  interface (one link has one list of DNS servers); the stub resolver answers the overlay zone and sends the other
  queries to the DNS servers of the admin (10: "it sends all other queries to the configured resolvers").

### Settings of 0.8

| Key | Value | Default | Default rule | Effect on Linux |
|-----|-------|---------|--------------|-----------------|
| `exit.mode` | `off`, `optional`, `default-on`, `required` | `off` | `locked` | the exit node offer (0.7) |
| `exit.nodes` | names of exit nodes | none | `locked` | the offered exit nodes |
| `exit.selection` | `default`, `off` or a name | `default` | `simple` | `magrathea exit use` (an override) |
| `exit.kill_switch` | `default`, `on`, `off` | `default` | `advanced` | the output chain |
| `exit.local_network` | `allow`, `block` | `allow` | `simple` | the rules of `block_local_network` |
| `dns.mode` | `split`, `full`, `off` | `split` | `advanced` | dns.json, the stub resolver, resolved |
| `dns.servers` | IP addresses | none | `advanced` | the servers of the mode `full` |
| `dns.search` | DNS names | none | `advanced` | the search domains of the link |
| `routes.unused` | names of routes | none | `advanced` | the agent removes their unsafe routes |
| `routes.excluded` | CIDRs | none | `advanced` | not through the exit node (ip rule before the tunnel) |
| `routes.additional` | CIDRs | none | `advanced` | through the exit node in use, also without the full tunnel |
| `tun.mtu` | 1280 to 9000 | Nebula default (1300) | `advanced` | Nebula `tun.mtu` |
| `log.level` | `error`, `warning`, `info`, `debug` | `info` | `simple` | Nebula `logging.level` |

- `exit.mode` and `exit.nodes` come only from the admin: a user override for them is not possible (the rule of
  these keys can not be `simple` or `advanced`). The user selects with `exit.selection`.

### Design of 0.8

- **State** (migration 7): `settings` (layer `network`, `profile`, `group` or `device`, the target, the key, the
  value as JSON, the rule, the priority of a group setting). `exit_offers` gets a priority (question 107). The
  operation `SetSetting` (31): set or clear one value and/or rule; risk class high for `locked`, `dns.mode` `full`
  and `dns.servers`, else medium (11). An offer of 0.7 is the profile/group layer of `exit.mode`, `exit.nodes`,
  `exit.kill_switch` and `exit.local_network`.
- **Resolution** (server): for each key, the last layer with a value gives the value, and the last layer with a rule
  gives the rule; in the profile/group layer, the highest priority wins, then the profile, then the group name. The
  bundle has the effective settings with their rules and sources. The review warns about a conflict (the same
  priority, different values), and about a device in the mode `full` without a policy rule to a DNS server.
  Changed from 0.7: the exit nodes of a device come from the offer that wins, not from the union of all offers.
  The group layer of the idle limit and the confirmation limit (plan 68 §4.1) has another rule: the shortest value
  of the groups of the user, without a priority. The key `connection.end_session` (plan 68 §4.6) is a setting of this
  catalogue with the gate `setting/end-session`.
- **Device**: `overrides.json` next to `agent.json` (the advanced mode and the values). The agent uses an override
  when the rule is `simple`, or `advanced` with the advanced mode; it removes the overrides of `locked` keys.
  `exit.selection` is the selection of 0.7. `magrathea settings` shows the effective settings, `magrathea settings
  set|reset|advanced on|off` changes them (the local API).
- **Posture report**: with the status report of the agent (each new configuration and each hour); the node keeps it
  locally and sends it in batches (`RecordPostures`, a new command type, feature-gated); the state keeps the last
  report of each device. The device list and the TUI show "custom settings".

### Steps of 0.8

- 0.8a: the state, `SetSetting`, the resolution, the bundle, `magrathea admin setting`, the review. Done: the
  bundle has only the settings that differ from the catalogue (a network without settings keeps its bundles);
  `exit offer -priority`; a priority of an exit offer needs release 0.8 on all nodes.
- 0.8b: the overrides and advanced mode on the device, `magrathea settings`, MTU, log level, the unused, excluded
  and additional routes, the exit node settings through the resolution. Done: the bundle has the usable routes
  with their networks (for `routes.unused`); `routes.excluded` is an ip rule (pref 5206) to the main table before
  the tunnel; `routes.additional` goes through the first offered exit node when the full tunnel is off; the
  selection of 0.7 in `agent.json` moves to `overrides.json`.
- 0.8c: the DNS mode `full` (the forwarder in the stub resolver, resolved with `~.`), the search domains. Done: the
  stub resolver sends the names outside the zone to the servers in order (UDP, TCP for a truncated answer;
  SERVFAIL when no server answers; release 0.40.1: the query goes again to a server after 0.7 s, the next server
  starts 0.3 s after the one before it, the first answer wins, SERVFAIL after 3 s); a server that is an address of
  the stub itself is ignored; without servers,
  the device stays in the mode `split` with the reason; in `split`, a search domain outside the zone is ignored (it
  would go to the stub resolver and fail). The polkit rule needs no new action (`~.` is a domain).
- 0.8d: the posture report, "custom settings" in the device list and the TUI, the MCP tools. Done: the agent sends
  the posture (the advanced mode, the overrides in use, the settings that differ from the catalogue) in
  `ReportStatus`, with each configuration, each hour and soon after an override; the node keeps the last report of
  each device in `local_postures` and sends it with `RecordPostures` (command type 25, feature-gated; the newer
  report wins); `device_postures` in the state. MCP: `list_settings`, `propose_setting`, `custom_settings` in
  `list_devices`.
- 0.8e: the VM test `settings`, the documentation, release 0.8.0. Done: the VM test `settings` has 5 subtests (a
  locked setting, an advanced setting with the advanced mode and the posture report, the DNS mode full for a group
  with the review warning, a lock that removes a value of the user). It found that `magrathea join` did not accept
  `-dns=false` of the NixOS module (fixed).

