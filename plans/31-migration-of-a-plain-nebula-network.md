# 31 – The migration of a plain Nebula network (release 0.15)

A plain Nebula network (made by hand, for example with NixOS) must change to Magrathea without a loss of function.
An assessment of such a network (2026-11-28, not in git) found the gaps below. Questions 166 to 173 decided them.
Release 0.15 closes them; the admin functions in the web GUI move to 0.16, the functions of plan 29 to 0.17
(question 173).

## Decisions

- 166 (ADR-0051): relays on the server nodes that the admin selects: `magrathea admin node relay <node> on|off`
  (off by default; risk high). Only these nodes have `am_relay`. The devices get `relay.relays` (the overlay
  addresses of these nodes) and `use_relays` when there is one relay; the values are checked against the relays of
  the state. The client setting `relay.use` (rule `advanced`) turns the use off on a device. Later: devices with
  the profile flag `relay`.
- 167: a fixed listen port of a device behind a port forward: the client setting `listen.port` and an optional
  advertised endpoint (`lighthouse.advertise_addrs`), set by an admin only (risk medium). Check the exit node
  (`so_mark`) and the kill switch (the allowed Nebula traffic).
- 168: stable overlay addresses, both ways: (a) "replace a device": a token that replaces a revoked device; the new
  device gets its name, groups, owner and address (the old certificates are on the blocklist first); (b) an
  address in the token (`token create -ip4`), checked against the pool, the leases of the nodes and the reuse time.
- 169: a route network that is also the network of a local interface: the agent prefers the local network (a higher
  metric or an `ip rule`, as `routes.excluded`), shows it in `magrathea status`, and a setting forces the route.
  First a VM test that shows the problem.
- 170: while an exit node is in use, all names go to `dns.servers` (the setting `exit.dns`: `servers`, the default
  when `dns.servers` is set, or `keep`); without `dns.servers`, `magrathea status` warns. The same in the Android
  app. Check the kill switch (DNS to the local resolver is "local network").
- 171: a declarative join on NixOS: `services.magrathea.agent.joinFile` (a path, for example a sops secret),
  `joinName` and a required `networkFingerprint`; a oneshot unit joins once when the device has no state; the join
  refuses a descriptor of another network. `magrathea install` gets the same with flags (`contrib/`).
- 172: a change of the endpoints of a server node: a change set (risk critical; the root signs the manifest when
  there is one), with a time where the old and the new endpoints are both in `static_host_map`; the join
  descriptors of the node get the new endpoints.

## Small decisions (not questions)

- A VM test: one host is the gateway of a route to its own uplink network and an exit node; a client with the route
  reaches the network, a client with only the exit node does not, and the full tunnel and the route work at the
  same time on one client.
- Documentation: services that bind to an overlay address order after `magrathea-nebula.service` (it signals
  `READY=1` after the start of the interface) or use `net.ipv4.ip_nonlocal_bind`; a guide "from a plain Nebula
  network to Magrathea" (`doc/admin/`): the parallel operation, the translation of the Nebula firewalls into a
  policy, `unsafe_routes` into routes, a full tunnel into an exit node, the removal of the old CA (not tested
  parts marked); the Prometheus scrape over the overlay in `doc/admin/monitoring.md`.

## Steps

- [x] 166 relays (ADR-0051): the operation, `nebulacfg` (the new keys, the checks), the configuration of the nodes
  and the devices, the client setting; a VM test where two clients behind NAT without hole punching reach each
  other only through the relay, and a test that a node can not put another relay into the configuration of a
  device. Done: operation 48 `SetNodeRelay` (on: high; off: medium, devices behind NAT can lose their connection),
  migration 25 (`nodes.relay`), `admin node relay <node> on|off` and "relay" in `node list`; the compiler gives
  `am_relay` to the relays and `relay.relays` with `use_relays` to the devices (no section without a relay); the
  agent accepts only relays that are its lighthouses (the server nodes; TestRelays) and no `am_relay`; the client
  setting `relay.use` (`on`/`off`, rule `advanced`); the VM test `relay` (two NAT routers pass UDP only to the node:
  no tunnel without the relay, a relayed tunnel with it). The web GUI, the TUI and MCP get the switch with the admin
  functions of the web GUI (0.16).
- [x] The VM test of a gateway and an exit node on one host. Done: the VM test `gateway-exit` (gwx is the gateway
  of a route to its uplink network and an exit node; the laptop has both at once, the phone only the exit node and
  does not reach the home network). It found a bug: after a renewal that adds networks to the certificate of a
  gateway, the peers keep the old certificate of the tunnel and do not send to the new networks, and Nebula
  handshakes again only on incoming traffic. The agent of a gateway now closes its tunnels to the devices after
  such a renewal (not to the server nodes).
- [x] 168 stable addresses (both ways). Done: (b) `CreateToken.ip4` (feature gate `check/token-address`,
  migration 26), `token create -ip4` (only single-use; the checks of the address; the allocation keeps it for the
  token; the enrollment gets only it; not in the queue without quorum); (a) `CreateToken.replaces_device_id`
  (migration 27, risk high, the role admin), `token create -replace <device>` (revokes an active device in the
  same change set): the new device gets the name, the owner, the groups and the address of the old one, also in
  the reuse time of the address (the old certificates are on the blocklist).
- [x] 169 the route that is a local network (first the VM test). Done: the VM test `local-route` showed that
  Nebula replaced the route of the local link (the same prefix, metric 0): the laptop in the home network reached
  its own network only through the gateway. The agent now gives the installed unsafe routes the metric 30000
  (`generation.RouteMetric`; not the routes of the exit node, which are not installed), so that the route of the
  local link stays and wins; without the link, the overlay route applies. `magrathea status` shows the routes and
  a local network with the same prefix. The client setting `routes.forced` (route names, rule `advanced`) leaves
  a route without the metric (Nebula replaces the local route). Small decisions: the metric 30000 (above dhcpcd
  and NetworkManager), the name `routes.forced`. Not done: the Android app (its VPN service has the routes).
- [x] 167 the listen port. Done: the client settings `listen.port` (0 to 65535) and `listen.advertise` (up to 4
  `host:port`, Nebula `lighthouse.advertise_addrs`), both admin only (the rule `locked`); the agent puts them into
  the local part of `nebula.yml`. Nebula applies `listen.port` only at its start: `magrathea nebula` stops after a
  reload that changes it, and systemd (`Restart=always`) or `magrathea up` starts it again; on Android, at the next
  start of the VPN. The kill switch allows the Nebula traffic by its mark, not by its port; the VM test
  `gateway-exit` has a device with a fixed port, the kill switch and the full tunnel. Small decision: the name
  `listen.advertise`.
- [x] 170 the DNS with an exit node (Linux and Android). Done: the client setting `exit.dns` (`default`, `servers`,
  `keep`; rule `advanced`); while an exit node is in use, `servers` (and `default` with `dns.servers`) gives the
  mode `full` of the stub resolver with `dns.servers`; without servers, the reason of dns.json tells it, and
  `magrathea status`, the TUI and the web GUI show it. Android reads the same dns.json. Found on the way: the TUI
  and the web GUI showed the mode `full` as "off" (TestStatusDNSFull, TestDevicePageDNSFull). Not tested: an
  exit node with systemd-resolved in a VM test, and a phone; the kill switch lets the stub resolver reach the
  servers through the full tunnel.
- [x] 171 the declarative join (NixOS module, `magrathea install`). Done: `magrathea join -fingerprint <hex>`
  (refuses another network, confirms the right one without a question); the NixOS options `joinFile`, `joinName`
  and `networkFingerprint` (an assertion) and the oneshot unit `magrathea-agent-join` (only without `agent.json`
  and with the file; `LoadCredential`, so a root-only secret works; `Restart=on-failure`); `magrathea install
  -join-file <file> -fingerprint <hex> [-join-name]` with `contrib/systemd/magrathea-agent-join.service`
  (`/etc/magrathea/join.mgjoin` and `join.env`; `uninstall` removes them). VM tests `declarative-join` and
  `plain-systemd`.
- [x] 172 the change of the endpoints of a server node. Done: operation 49 `SetNodeEndpoints` (a manifest
  operation, critical; not reversible), migration 28 (`node_endpoints.retired_until_ms`): the old endpoints stay in
  the static host maps until the end of the overlap, measured with the time of the state (the newest seal,
  `envelope_seen`), so that each node compiles the same configuration; `admin node endpoints -endpoint <hosts>
  [-overlap 168h] <node>` (the ports from the current endpoints); the join descriptors take the API endpoints of
  the node from the current manifest, not from `node.json`. Small decisions: the overlap 7 days by default, at
  most 90; without the seal (a network before release 0.14), the old endpoints stay until the next change.
- [x] The documentation. Done: `doc/admin/migration.md` (the two ways: a new range in parallel, or the same
  addresses host by host; the server nodes, relays, the hosts with their addresses and ports, the declarative join,
  services on overlay addresses, the firewall as a policy, routes, exit nodes, DNS, monitoring, the removal of the
  old network; the parts without a test are marked).
