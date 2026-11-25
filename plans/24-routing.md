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
  - `nft` must be installed on the gateway (the NixOS module adds it to the unit of Nebula).

## Steps of 0.7

- 0.7a: routes and gateways in the state (operations, risk high), the CIDR in the certificate of each gateway,
  `tun.unsafe_routes` on the devices that the policy lets use it, `route:<name>` in the policy language with
  `local_cidr` rules on the gateway; the agent on the gateway: IP forwarding, NAT, the block of new connections from
  the site.
- 0.7b: exit nodes: `exit:<name>`, the public `local_cidr` rules, the block of the private networks on the exit
  node; the exit mode and the offered exit nodes of a profile or group; `magrathea exit use|off`; the full tunnel of
  the spike (route table, `so_mark`, mark rule), "allow local network", the kill switch.
- 0.7c: the review texts (the groups of the site, devices of users), the TUI, the MCP tools.
- 0.7d: the VM test `routing` (an office LAN through two gateways, an exit node, the reachability matrix agrees with
  the policy), documentation, release 0.7.0.
