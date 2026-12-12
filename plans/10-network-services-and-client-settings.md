# 10 – Network services and client settings

This document describes DNS, routing (subnet gateways and exit nodes) and the client settings. It also describes
which settings a user can override.

## Principle: security does not depend on the client (ADR-0014)

Magrathea assumes that a client can be malicious. A malicious client can change its own Nebula configuration and
ignore all settings. Thus, Magrathea puts each security control at a location that the client does not control:

| Control | Location of enforcement |
|---------|-------------------------|
| Groups, IPs, unsafe networks of a device | certificate, signed by a node CA |
| Access to a host | inbound firewall of **that** host (from Magrathea) |
| Access to a subnet or to the internet through a gateway | inbound firewall of the **gateway** (with `local_cidr`) and the `unsafe_networks` in the certificate of the gateway |
| Revocation | expiry; blocklist on **all other** hosts |
| Access to the Magrathea API | the server node checks the certificate and the request signature |

Settings on the client (DNS, routes, outbound firewall, locked settings) give **protection and convenience for
that device only**. They are never a security control for other hosts. A user override can thus make the device
of the user less convenient or less protected. It cannot give access that the admin did not give.

## DNS

### Overlay DNS zone

- Each network has an overlay DNS zone. Examples: `acme.internal` or `n.example.org`. `server init` proposes
  `<network>.internal`. The admin can change it.
  - `.internal` is reserved for private use. Thus, it does not conflict with public names.
  - A subdomain of a domain that the organization owns is also correct.
- Magrathea makes the records from the replicated state:
  - `<device>.<zone>` and `<device>.<user>.<zone>` → the Nebula IPs of the device (A and AAAA).
  - `<user>.<zone>` → the primary device of the user, if the user selects one.
  - Records that the admin adds (A, AAAA, CNAME, SRV, TXT). Examples: hosts in an unsafe network, services.
- The admin can add more zones. Example: `office.example.org`, with the hosts of the office LAN.
- **Names and squatting** (ADR-0027): Users select the names of their devices. A short name `<device>.<zone>`
  could thus take a name that a service needs (for example, `gitlab.<zone>`). Thus:
  - Devices of users get only `<device>.<user>.<zone>`. Only service devices and names that an admin assigns
    get `<device>.<zone>`.
  - Admin records always have priority over device records.
  - The admin can reserve names. Each name is unique in its zone. The server refuses a name that already exists.
- **Zone view for each host**: The zone cache on a client contains only the records of the hosts that the
  client can reach under the policy, plus the admin records. Thus, a device cannot list all users and devices of
  the organization. This is the default. The admin can turn on the full zone for each network (for example, for
  troubleshooting).
- Magrathea does not use the lighthouse DNS of Nebula (`lighthouse.serve_dns`). That DNS knows only the hosts
  that the lighthouse knows, and it has no admin records.

### Who answers

| Component | Function |
|-----------|----------|
| `magrathea server` (each node) | authoritative DNS for the overlay zones, from the local replica. No quorum is necessary. |
| DNS hosts that the admin selects | optional. Admins can make any device a DNS server for the network (for example, a resolver with a filter). Magrathea sends its IP to the clients. |
| Agent stub resolver | runs on each client. It answers the overlay zones from a **local cache of the zone**. It sends all other queries to the configured resolvers. |

Release 0.4 has only the agent stub resolver (question 88; 21). Release 0.8 adds the mode `full` through the stub
resolver: it sends the names outside the overlay zone to the DNS servers of the admin (24).

The stub resolver gives the same resilience as the rest of Magrathea (refer to 08). The names in the overlay
zone continue to resolve when no Magrathea node is reachable.

### DNS modes (admin setting for each profile or group)

| Mode | Effect on the client |
|------|----------------------|
| `split` (default) | Only the overlay zones go to Magrathea. All other queries use the normal resolver of the device. |
| `full` | All queries go to the DNS servers that the admin sets (in the overlay or through an exit node). |
| `off` | Magrathea does not change the DNS of the device. |

The agent configures the operating system:
- Linux: systemd-resolved with per-link domains. Phase 2 supports only this (question 82). Without
  systemd-resolved, `magrathea status` says that DNS is off and why. A fallback through `resolvconf` or
  `/etc/resolv.conf` comes later if necessary (`resolv.conf` has no per-domain rules: the stub resolver then gets
  all queries).
- Android: `VpnService.Builder.addDnsServer` and `addSearchDomain`. The stub resolver answers in the tunnel.
- At a later time: macOS (`/etc/resolver/<zone>`, or the NetworkExtension DNS settings), Windows (NRPT),
  FreeBSD (`local-unbound` or `resolvconf`).

### DNS security

- The client accepts DNS answers from the overlay only from the Nebula IPs of known DNS hosts. Nebula makes sure
  that a source IP belongs to a valid certificate. Thus, other hosts cannot send false answers.
- The admin controls who can query a DNS host, through a policy rule (for example,
  `allow from any to group:dns-servers udp/53,tcp/53`). The compiler adds this rule for the Magrathea DNS
  as an invariant.
- DNS is not a security control. A user with an override can use a different resolver. The firewall rules do not
  change.

## Routing

Nebula has `unsafe_routes`. A host sends traffic for a CIDR through a gateway host. The certificate of the gateway
must contain this CIDR (`unsafe_networks`, in v1 `subnets`). Magrathea uses this for two functions.

### Subnet gateways (sites)

- The admin defines a **route**. Examples: `office-lan = 192.168.10.0/24`, gateways `gw-office-1`,
  `gw-office-2`.
- Magrathea puts the CIDR into the certificate of each gateway.
- Magrathea puts `tun.unsafe_routes` into the configuration of each device that can use the route.
- Policies can use the route as a destination: `allow from group:developers to route:office-lan tcp/443`. The
  compiler makes the inbound rules **on the gateway**, with `local_cidr`. Thus, the gateway enforces the access.
- More than one gateway for each route gives high availability (`via` as a list with weights). Nebula
  distributes the flows. When a gateway fails, its flows move to the other gateways in approximately 7 seconds
  (spike routing).
- On the gateway, the agent turns on IP forwarding. The admin selects NAT (masquerade) or real routing in the
  site network.
- **Groups of a gateway** (ADR-0027): With real routing, hosts in the site network can send traffic into the
  overlay through the gateway. Other Nebula hosts see this traffic with the certificate of the gateway. Thus,
  each host in the site network gets the groups of the gateway. The default profile for gateways has only the
  group `mg:gateway`. By default, the agent on the gateway blocks new connections from the site network into the
  overlay. Replies to connections from the overlay always pass. The admin can permit new connections for each
  route (high-risk change set). The review screen then shows that the hosts of the site network act with the
  groups of the gateway. Hosts that need their own access must run their own agent.

### Exit nodes (default route)

- An exit node is a gateway for `0.0.0.0/0` and `::/0`.
- The admin offers exit nodes to groups. The mode for each profile or group:

| Mode | Effect |
|------|--------|
| `off` | no exit node |
| `optional` (default if exit nodes are offered) | the user selects an exit node or none |
| `default-on` | the device uses the exit node; the user can turn it off |
| `required` | the device uses the exit node; the user cannot turn it off in the UI. This is a **compliance setting, not a security control** (ADR-0014). |

- **Routing loops**: The encrypted Nebula packets must not go into the tunnel. The agent must keep the underlay
  traffic on the physical interface:
  - Linux (verified, spike routing): Nebula gets `unsafe_routes` 0.0.0.0/0 and ::/0 with `install: false` and
    `listen.so_mark`. The agent makes a route table with the default route through the tunnel, and the rules
    `table main suppress_prefixlength 0` and `not fwmark <mark> lookup <table>`. Without the mark rule, the
    traffic of Nebula goes into the tunnel, and the full overlay stops.
  - Android (verified, spike exit-node): app exclusion (`addDisallowedApplication` of the own package). Nebula
    has no hook for `VpnService.protect()` on its UDP socket.
  - Phase 0 must verify a method for each platform.
- **LAN access**: Setting "allow local network" (default: on). The local network does not go through the exit
  node. Thus, printers and similar devices continue to operate.
- **Kill switch**: Setting for `required` and `default-on`. If no exit node is reachable, the device blocks the
  internet traffic. Default: off for `default-on` (ease of use), on for `required` (no leak of traffic). The admin
  can change both.
- The admin must permit access to the exit node with a policy rule (for example,
  `allow from group:remote-workers to exit:eu-1 any`). The compiler puts this rule on the exit node.
- **Local networks of the exit node** (ADR-0027): `0.0.0.0/0` also contains the LAN of the exit node, its
  private networks (RFC 1918, ULA), link-local addresses and the metadata service of the cloud
  (`169.254.169.254`). An `exit:` rule does not give access to these networks. The compiler makes the
  `local_cidr` rules for the public address ranges only. The agent on the exit node also blocks forwarded
  traffic to these networks. To permit them, the admin uses a `route:` rule.
- From release 0.14 (F27 of plan 30): the agent also blocks the networks of the routes of the host (its routing
  table at run time, each 10 s: also a global IPv6 network on its LAN, and the network on its uplink), and an input
  chain blocks the traffic from the overlay to the addresses of the host that are not its overlay addresses (its
  services on a public address), except the networks of its routes. This applies to gateways too.

## Client settings and user overrides (ADR-0017)

### Layers

```
network defaults  →  profile / group  →  device  →  user override (local, on the device)
```

The value of a layer replaces the value of the layer before it. Each setting also has an **override rule** that
the admin sets:

| Override rule | Meaning |
|---------------|---------|
| `simple` | The user can change the setting in the normal UI. Example: select an exit node. |
| `advanced` | The user can change the setting only in **advanced mode**. |
| `locked` | The UI does not let the user change the setting. This is not a security control (ADR-0014). |

### Settings

| Setting | Default override rule | Can be `simple`/`advanced`? | Notes |
|---------|-----------------------|-----------------------------|-------|
| Exit node: selection, on/off | `simple` | yes | depends on the exit node mode |
| Allow local network | `simple` | yes | |
| DNS mode, DNS servers, search domains | `advanced` | yes | |
| Additional local routes, excluded routes | `advanced` | yes | changes only what the device sends |
| Use of a subnet route (on/off) | `advanced` | yes | |
| Kill switch | `advanced` | yes | |
| MTU, listen port, preferred underlay ranges | `advanced` | yes | |
| Log level, local diagnostics | `simple` | yes | |
| Relay use | `advanced` | yes | |
| Certificates, CA bundle, blocklist, lighthouses, Magrathea endpoints | — | **no, never** | Magrathea manages them. An override breaks only the device. |
| Inbound firewall | — | **no, never** | the admin controls the access to the device |

Notes:
- The admin can set each overridable setting to `simple`, `advanced` or `locked`, also the DNS settings. The
  table shows the defaults.
- Advanced mode is off by default. To turn it on, the user must confirm a warning. The UI shows a mark
  ("custom settings") on the device. The UI also shows a button to remove all overrides.
- The agent keeps the overrides locally, separately from the managed configuration. A new configuration from
  Magrathea does not delete the overrides. But Magrathea removes an override when the admin changes its rule to
  `locked`.
- **Posture report**: The agent reports its effective settings and its overrides to Magrathea. The admin sees
  them in the UI. This information is only informational, because a malicious client can send false data
  (ADR-0014).
- The invariants (refer to 08, G7) always apply. An override cannot remove the route to the Magrathea nodes or to
  the lighthouses.

## MDM (later investigation, not in v1; ADR-0018)

Many platforms have a management system for devices. Magrathea will support these systems at a later time. A
later investigation must examine:

| Platform | Mechanism |
|----------|-----------|
| Android | Managed configurations (app restrictions) through an EMM; Android Enterprise "always-on VPN" |
| Apple (macOS, iOS) | configuration profiles (VPN payload, managed app configuration) |
| Windows | Intune / CSP, registry policies, ADMX |
| Linux | no standard. Use configuration management (NixOS module, Ansible) and the join file |

Possible functions:
- Zero-touch enrollment: The MDM supplies the join descriptor (refer to 03).
- The MDM sets the override rules (for example, it locks the exit node).
- Always-on VPN at the level of the operating system.

The architecture must not prevent this. Thus, the agent reads its settings through one interface. The MDM is
then one more source of settings.
