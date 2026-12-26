# 58 – The WireGuard bridge: standard WireGuard clients in the overlay

Status: release 0.50 (question 493); the design is done (2026-12-18), changed after the review of the design
(2026-12-18, questions 495 to 498, ADR-0090). It promotes IDEA-0050. The spike `wireguard-bridge`
(`plans/spikes/wireguard-bridge.md`) passed, also with IPv6. The owner decided questions 487 to 498.
Related: ADR-0090 (Accepted; it supersedes ADR-0089), plan 24 (routes and gateways), plan 25 (unmanaged devices: the
model of the gate), plan 56 (a host that represents devices without Nebula; the proxies), plan 54 (the firewall mode
of a host), plan 35 (the confirmation limit), plan 39 (threat model).

## 1. The use

A device with a standard WireGuard client gets access to the overlay: the official WireGuard app or `wg-quick` on
Linux, Windows, macOS, iOS, iPadOS, Android, ChromeOS and OpenWrt. The device has no software of Magrathea. The use:

- platforms without a client of Magrathea (iOS, iPadOS, ChromeOS, routers);
- devices where the user can not install software (a laptop of a company);
- a guest, or a phone of a user without the app.

The access has weaker guarantees than a device with the agent (§8). The function is off by default.

## 2. The model

- **The ranges.** The network has one WireGuard range for each address family (question 487), for example
  `10.99.0.0/16` and `fd99::/48`. The FSM refuses a range that overlaps the overlay networks (`cidr4`, `cidr6`), a
  route of plan 24 (and `PutRoute` refuses a route that overlaps a range), or a public range (`policy.PublicRanges`;
  question 496: the exit nodes have the public ranges). The ranges change only when no bridge has a pool. The spike
  showed why the range is outside the overlay: a receiver drops a source address of an unsafe network inside its own
  overlay network (`ErrUnsafeVPNOverlap`).
- **Dual stack** (question 492): each peer has an IPv4 and an IPv6 address with the same host number, and each bridge
  has an IPv4 pool (`/24`) and an IPv6 pool (`/64`). The DNS of the bridge answers A and AAAA records; each rule and
  each route of §3 exists for both families (the spike, W8).
- **The bridge** is a named object, as an exit node (`admin exit put`): a name, its host (a managed Linux device or a
  server node, question 491), its endpoint (a host name or an address, and the UDP port). The FSM gives each bridge
  its pools from the ranges.
- **The bridge identity** (question 495, ADR-0090): each bridge has its own Nebula identity, as the proxies of plan 56:
  an entry of the new table of bridge identities (not a device of a user), with its overlay addresses (from the
  addresses of the devices, "no early reuse" of plan 15), its certificate, and only the system group
  `mg:wireguard-bridge`. The policy can not select this group; `any` (`mg:member`) does not include it. The
  certificate has the pools of the bridge as unsafe networks, and nothing else. The certificate of the host does not
  change. The host runs a second Nebula instance for the bridge identity (§9).
- **The offers** (as `admin exit offer`): an offer gives a group or a profile the right to add peers on some bridges,
  with two settings:
  - the groups of the peers (question 494): `-groups none` (default; a peer has only the group `wireguard:<bridge>`,
    and the policy names it on purpose: `allow from wireguard:home to host:nas tcp 445`) or `-groups inherit` (also
    the groups of the owner, as a device of the owner; the review warns);
  - the approval (question 498): `-approval admin` (default; a new peer is pending until an approver approves it, as
    the approval mode `approval` of plan 03) or `-approval none` (the user adds peers up to the quota alone; the review
    warns, more with `-groups inherit`).
- **The groups of a peer** with `-groups inherit` are the groups of the owner that a device of the owner gets: the
  groups of the user and of its profile, and `u:<login>`. Not the system groups (`mg:member`, `mg:service`,
  `mg:new-device`, `mg:wireguard-bridge`). `any` never selects a peer, as a source or as a destination (decided by the
  agent, step c: the same rule in both directions is easier to read); a policy line for peers names
  `wireguard:<bridge>`, a group or `u:<login>`. The groups follow the current offers: the compiler reads them each
  time, so a change of an offer changes the rights of the existing peers of users.
- **The peer.** An entry of the new table of peers (not a device of the table `devices`: else the state model makes it
  a Nebula host). It has an owner (a user, or a profile when an admin adds it), a name, its offer, its addresses from
  the pools of its bridge, the WireGuard public key, the state (pending, active, ended), the end of its validity. Its
  names are in the overlay zone as the names of devices (`<device>.<login>.<zone>`); a name of a peer and a name of a
  device of the same owner are unique together. A peer belongs to exactly one bridge.
- **The key** (question 488). Two ways, as for unmanaged devices (ADR-0036):
  - The client makes the key; the user gives the public key to the frontend (recommended; the WireGuard apps make
    keys).
  - The frontend makes the key pair on the computer of the user (the CLI, the TUI, the local web GUI) and shows the
    complete configuration once (a file and a QR code; the web GUI with `Cache-Control: no-store`). The audit event
    records that the frontend made the key. MCP never makes a private key (an AI client would see it).
  - The server nodes never make or see a private key. No preshared key: it would go through the state to the bridge.
  - The FSM refuses a public key that is not 32 bytes in base64, that is all zero, or that a peer or a bridge already
    has (also an ended peer in its quarantine, §6). A new key of a peer (`wireguard rekey`) gets the same check.

## 3. The data path and the controls

The spike `wireguard-bridge` showed the Nebula part with Nebula 1.12 (no patch). The review of the design (ADR-0090)
added the parts outside Nebula:

- **WireGuard on the bridge** accepts a packet of a peer only from the addresses of the peer (cryptokey routing,
  `AllowedIPs` = the `/32` and the `/128` of the peer). A peer can not send as another peer.
- **The drops on `wg0`** (question 497): the bridge process adds nftables rules (the table `inet magrathea_wg` in the
  network namespace of the bridge, §9): a packet from the WireGuard interface goes only to the Nebula device of the
  bridge identity (forward), or to the DNS addresses of the pools (input: UDP and TCP port 53, and ICMP echo); all else
  from `wg0` is dropped (to the host, to its local network, to the internet, to another peer of the same bridge). Into
  `wg0` only from the Nebula device of the bridge identity, and the answers of the DNS. The namespace has no other
  link: a packet of a peer can not reach the host or its networks. The bridges do not start in the firewall modes
  `protect` and `off` of plan 54 (the unit `magrathea-wgbridge` reads the mode in the status of `magrathea nebula`);
  the log says why.
- **The Nebula firewall of the bridge identity** is the control for each peer on the bridge:
  - outbound: for each policy rule with the peer as the source, a rule with `local_cidr` = the address of the peer and
    the destination of the policy rule (host, groups, `cidr`);
  - inbound: for each policy rule with the peer as the destination, a rule with `local_cidr` = the address of the peer
    and the source of the policy rule.
  The bridge identity has no other rules: no rule without `local_cidr`, never `local_cidr: any`, no Nebula default
  outbound rule. A unit test of the compiler checks it.
- **The Nebula firewall of the destination** permits a peer with a rule `cidr` = the address of the peer (for a
  source `wireguard:<bridge>` with `-groups none`: one rule with the pool). Nebula checks the source address against the
  certificate of the sender before the rules; only the bridge identity has the pool (§2). The compiler never uses
  the bridge identity or its group for a peer.
- **The routes.** Each host that the policy permits to reach a peer, or that a peer can reach, gets
  `tun.unsafe_routes` for the pools of the bridge through the bridge identity, with `mtu: 1280`. The bridge forwards
  between WireGuard and Nebula without NAT, so the address of the peer stays visible.
- **The routes of plan 24 for a peer.** A peer can reach a site of a route when the policy permits it: the gateway
  gets the rule with `cidr` = the peer and `local_cidr` = the route, and the masquerade of the gateway also covers the
  pools (it covers only the overlay networks now).
- **`strict_outbound`** (plan 26): a host with it gets outbound rules to the peers that it can reach.
- **Between two peers:** not in the first release (§7).
- **The device feature `firewall-cidr`** (plan 23): `cidr` rules and rules without a host and a group are new in the
  configuration of a host. Agents up to release 0.49 refuse such a configuration, and then they keep the old one. The
  compiler gives the rules and the routes of peers only to hosts whose agent reports the feature; a host without it
  can not reach peers and is not reachable for peers, and the review of the policy names the hosts. Unmanaged Nebula
  devices (plan 25) never get them. The bridge host must report the feature `wireguard-bridge`. This feature is a
  capability of the host, not a feature of the gate: only the agent on Linux (not Android) and a server node on Linux
  report it, and the other platforms never get it. The server nodes give a bridge only to a host that reports it.

Two controls apply to each packet between a peer and the overlay, and the client controls neither (ADR-0014): the
bridge identity and the destination. The traffic that does not go through Nebula has the drops on `wg0`.

## 4. The configuration of a peer

A standard `wg-quick` file. The frontends show it as a file and as a QR code (no scripts, question 488):

```
[Interface]
PrivateKey = <the key of the peer, only when the frontend made it>
Address = 10.99.3.7/32, fd99:0:0:3::7/128
DNS = 10.99.3.1, fd99:0:0:3::1, <zone>
MTU = 1280

[Peer]
PublicKey = <the key of the bridge>
Endpoint = wg.example.org:51820
AllowedIPs = 10.99.3.1/32, fd99:0:0:3::1/128, <the overlay networks>, <the routes that the policy permits>
PersistentKeepalive = 25
```

Technical defaults (decided by the agent): MTU 1280 (WireGuard inside the MTU 1300 of the Nebula device of the
bridge); keepalive 25 s; `AllowedIPs` has the DNS addresses of the pools, the overlay networks and the routes of plan
24 that the policy gives to the peer, not `0.0.0.0/0` (no exit node in the first release, §7). The DNS search domain
is the zone.

**No injection** (the review, M6): `wg-quick` runs `PostUp` and other keys as root. The frontends make the file only
from parsed values: addresses and prefixes as `netip` values, the key as 32 bytes, the port as a number, the host name
of the endpoint and the zone as DNS names (letters, digits, `-`, `.`). The FSM has the same limits for the values in
the state. A fuzz target checks that each file has only the keys above.

## 5. DNS

The bridge answers DNS on the first address of each pool, only on `wg0` (the filter of S-291 with the WireGuard
interface). It answers from the overlay zone, filtered by the policy of the peer that asks (the source address is
the peer), as the stub resolver of a device; this is new code (the stub has one view now). Other names: the bridge
refuses them by default; the option of the bridge `-dns forward` sends them to the resolver of the bridge host
(ADR-0002: the secure default). At most 50 queries a second for each peer.

Technical design (decided by the agent, step d, 2026-12-18): the bridge configuration in the bundle has one zone view
for all its peers (the names that at least one peer can reach: a host that admits the bridge identity at the address
of the peer, the names of the peers, the admin records) and, for each peer, the indexes of its records in this view
(a short list instead of a copy of the view for each peer). The bridge process listens on the DNS addresses of the
pools with sockets of its namespace (the filter of S-291 with `wg0`) and selects the view by the source address of
the query; a source that is not a peer gets no answer. A name outside the zone gets REFUSED, or with `-dns forward`
the answer of the resolvers of the host (the query leaves from the namespace of the host).

## 6. Lifecycle, rights and risk classes

- **The gate** (as `unmanaged_max_lifetime`, plan 25): the network setting `wireguard_max_lifetime` (0: off; else 1 to
  90 days). To turn it on is critical. The gate of question 496 (the exit nodes with the public ranges) must be on
  first; the review says that older certificates of exit nodes have `0.0.0.0/0` until their end.
- **A bridge** (`admin wireguard bridge put`): critical. Its host is a service device (a device of a profile), a
  device of a user with an admin role, or a server node: root on the host can read the traffic of all peers (§8). An
  offer: high; with `-groups inherit` or `-approval none` the review warns. To delete a bridge or to change an offer to
  `inherit` or `none`: critical. To set the ranges: critical, and only possible when no bridge has a pool.
- **A bridge on a server node** (question 491): only when the gate of ADR-0038 is on (`admin node routing on`), class
  critical; the review warns as for an exit node on a server node. A separate device stays the better place; in a
  small network with one server node, the node is the only host with a public address.
- **The key of the bridge** (`admin wireguard bridge rekey`): the agent makes a new WireGuard key; the peers need a new
  configuration, and the frontends show their configuration as "outdated" until the owner gets it again.
  Technical design (decided by the agent, step e, 2026-12-18): the operation `RekeyWireGuardBridge` (risk class high,
  only for a bridge with keys) sets a request in the state; the bundle of the host has the flag `rekey`. The host makes
  new keys (both keys) only while the bundle has its current keys, so that a step before the record does not make
  other keys again; the record of new keys ends the request. The state machine keeps the time of the last new
  WireGuard key after the first one: a peer is "outdated" when this time is after its creation and after its last
  confirmation (the renewal shows the configuration again).
- **Who adds a peer** (question 489): a user with an offer for themselves, on a bridge of the offer, up to a quota
  (the network setting `wireguard_peers_per_user`, default 3, for all bridges together); an admin also for another
  user or a profile. Each new peer and each new key: risk class high with step-up. With `-approval admin` the peer is
  pending (not on the bridge) until an approver approves it; a pending peer ends after 30 days as a pending device.
  A revocation: low.
- **Validity.** A peer is valid until its end: at most `wireguard_max_lifetime` after the last confirmation. The
  owner extends it with a login in a frontend (the confirmation of ADR-0059; a step-up as for a new key). The end is in
  the state; the bridge removes a peer at its end itself, also when no server node is reachable, and the FSM sets it
  to ended with the next change.
- **The addresses** (the review, M11): an ended or revoked peer keeps its addresses for 30 days (the quarantine); then
  the FSM gives them again, the address that was free for the longest time first. A full pool: the FSM refuses the new
  peer.
- **Revocation.** The bridge removes the peer at the next configuration (seconds). The keys of revoked peers go on a
  blocklist with the same path as the blocklist of certificates (it also operates without quorum, plan 07).
- **Other ends** (the review, S5): when the owner is removed (also through SCIM) or the bridge is deleted, the FSM
  ends the peers at once (the quarantine of the addresses starts). When the owner is disabled, or when no offer covers
  the peer of a user any more (the column `by_offer`: a user added it, not an admin), the compiler stops the peer (as
  the devices of a disabled user); it ends at its normal end. When the gate goes off, all peers stop. A lower quota
  stops no peer.
- **Presence.** The bridge reports the last handshake of each peer as its last contact (`last_seen`, `online_via` =
  the bridge). The idle limit of ADR-0059 applies as to a device. Technical defaults (decided by the agent,
  2026-12-18): the agent of the host sends the handshakes with `ReportWireGuardContacts`; the node accepts them only
  from the host of the bridge and only for its peers, and submits the node command `REPORT_PEER_CONTACT` when a contact
  is 4 minutes newer than the state (a day, with the view of the connected devices off). The state keeps
  `wireguard_peers.seen_ms`: the time, or only the day when the view is off (also the FSM cuts it). The idle limit
  is the limit of the owner (the user or the profile, then the network; at least 7 days) after the day of the last
  contact, the last confirmation or the start of the limits (the latest). The bundle gives the bridge the earlier
  of the end and this idle time as the end of the peer: the bridge removes an idle peer itself, and a renewal by the
  owner (the confirmation) brings it back. The day, not the time, so the configuration of the bridge changes at most
  once a day for each peer. The frontends show an idle peer as idle (step e).
- **The network access** (plan 68 §4.7, ADR-0099, after the gate `check/session-limit`): the idle limit of a peer of
  a user also has the group layer (the user, the groups, the network). The confirmation limit of the owner gives each
  peer of a user a network access from its last confirmation (`confirmed_ms`: the creation, the approval, a renewal);
  the bundle gives the bridge the earliest of the end, the idle time and the end of the network access. The end of the
  network access does not end the peer (the state stays `active`, the view `access-ended`); a renewal starts a new
  one. With a short limit the configuration of the bridge changes at each renewal of a peer. "Renew all my peers"
  renews all own peers with one step-up.
- **Documents** (plan 47): the owner accepts them in a frontend for the peer; a peer with a missing acceptance is
  stopped as a restricted device.
- **The audit log and the webhooks:** each operation; the network document (plan 43) has the type `wireguard` (the
  ranges, the bridges, the offers; not the peers) with its gate; `policy effects`, `policy explain` and the topology
  show the peers.

## 7. Not in the first release

- An exit node through the bridge (`0.0.0.0/0` in `AllowedIPs`).
- Traffic between two peers of the same bridge, or of two bridges (question 497).
- A second bridge for a peer (a fallback).
- A bridge on another system than Linux.

## 8. Security

The weaker guarantees go into the documentation, the review of each peer, and the device lists ("WireGuard through
`<bridge>`"):

- The bridge decrypts the traffic of its peers and encrypts it again for Nebula. Root on the bridge host (A3) has the
  keys of the bridge identity: it can read the traffic of its peers and send as each of its peers, only inside the
  pools of the bridge (only the bridge identity has the pools; the exit nodes have only the public ranges, question
  496). The owner of the bridge host is such a root: hence the rule of §6 for the host.
- The bridge is a single entry point. When it stops, its peers have no access. It needs a public UDP port, and it is
  a target on the internet (A1: WireGuard answers only to known keys).
- No agent on the peer: no managed settings, no kill switch, no exit node choice, no debug mode, no posture report, no
  protection of the key. A stolen private key works until the revocation or the end of the peer (at most
  `wireguard_max_lifetime`).
- The peer table on the bridge is the list of credentials. It comes only in the configuration bundle (typed fields
  under the agreement of two nodes, `nebulacfg.AgreementHash`; ADR-0043): one compromised server node (A6) can not add
  a peer. The agent refuses a peer with an address outside the pools of the certificate of the bridge identity, and two
  peers with one key.
- The threat model (plan 39) has the bridge, the bridge identity and the peer as components, with the rows of the
  attackers.

## 9. Implementation

- **The second Nebula instance:** on a device, the agent runs it as `magrathea nebula` runs the first one: its own
  configuration directory, its own Nebula device (`mgwg0`), its own UDP port, its own key (made by the agent; the
  agent enrolls it with its device certificate, as the controller of plan 56 enrolls a proxy; the signer issues only
  with the signed entitlement of ADR-0052). On a server node, the server process runs it, as its own Nebula.
  Technical design (decided by the agent, step d): the agent makes the Nebula key and the WireGuard key of the bridge
  and signs a statement with its device signing key (purpose `wireguard-bridge`: the bridge ID, the device ID, both
  public keys, the time). A server node adds the time and submits it; the state machine checks the signature with the
  signing key of the host device in the state (as a key rotation, plan 16), so that one compromised server node can
  not set a key of a bridge (A6). The entitlement of the bridge identity (subject: the bridge ID) has this Nebula key,
  the name (the bridge ID), the group `mg:wireguard-bridge`, the address of the identity and the pools as unsafe
  networks; the signer issues the certificate only with the signatures of a majority of the voters on it (ADR-0052).
  A new key (`bridge rekey`) is a new statement.
- **A network namespace for each bridge** (decided by the agent, step d, 2026-12-18): the bridge identity and `wg0`
  run in their own network namespace. Reason: Nebula 1.12 sets the routes of its device in the main routing table; a
  second Nebula in the namespace of the host has the overlay network on a second device, and the traffic of the host
  could go through the bridge identity. In the namespace there are only `lo`, `wg0` and the Nebula device of the
  identity (`mgwg0`). The drops of §3 are in the namespace: from `wg0` only to the Nebula device of the identity and
  to the DNS of the pools. The bridge does not depend on the firewall of the host for this separation.
  The process model (decided by the agent, step d, 2026-12-18): the unit `magrathea-wgbridge` (`magrathea wgbridge
  supervise`, user `magrathea-nebula`, started by its path unit when the generation has a file `wgb_*.pb`) starts one
  process for each bridge (`magrathea wgbridge run`). The process stays in the namespace of the host; one locked thread
  makes the namespace of the bridge (`unshare`) and does all work that must be in it: the tun device of the identity
  (through the `deviceFactory` of Nebula: the device is made and activated on this thread), the addresses, the
  forwarding, the nftables rules, the WireGuard netlink socket and the DNS sockets. The other threads stay in the
  namespace of the host: there Nebula has its underlay UDP socket, and `wg0` is made there (its UDP socket stays on the
  host, on the port of the endpoint) and then moved into the namespace. Thus the host needs no `veth` pair, no NAT and
  no forwarding. The unit has `CAP_SYS_ADMIN` only for the namespaces (`RestrictNamespaces=net`): each bridge process
  removes it from all its threads before it reads data from the network (`AllThreadsSyscall`, no cgo). The process loads
  the Nebula configuration from memory: Nebula has no reload (a reload of the device sets its routes from a thread in
  the namespace of the host). A change of a bridge other than its peers restarts its process; a change of the peers and
  the end of a peer change only the peers in `wg0` (the session of a peer that stays is kept).
- **WireGuard on the bridge:** the kernel WireGuard of Linux, controlled through generic netlink without cgo (ADR-0004;
  the messages are made with the netlink package that Nebula already uses, no new module). The agent (or the server
  process) makes the WireGuard key itself (a key file as the Nebula key; ADR-0062), sets the interface `wg0`, the peers
  and their `AllowedIPs`, and sets the whole set of peers at each configuration (it removes the peers that are not in
  it).
- **The state:** the ranges, the bridges and their pools, the bridge identities, the offers, the peers, the address
  quarantine, the settings of §6; operations with a feature gate (`wireguard`, plan 23); the gate of the exit nodes
  (question 496, a gate of the certificates).
- **The compiler** (plan 17): the rules of §3 of the bridge identity and of the destinations; the routes; the DNS
  answers of the bridge; the device feature `firewall-cidr`.
- **The frontends** (plan 55, parity), with the pattern of the exit nodes:

  ```sh
  magrathea admin wireguard range 10.99.0.0/16 fd99::/48               # critical, once
  magrathea admin wireguard gate 30d                                    # critical: on, the maximum lifetime
  magrathea admin wireguard bridge put -name home -device n1 -endpoint vpn.example.org:51820   # critical
  magrathea admin wireguard bridge rekey home                           # high
  magrathea admin wireguard offer -group family -bridges home [-groups none|inherit] [-approval admin|none]
  magrathea admin wireguard offer -clear -group family                  # medium
  magrathea admin wireguard approve <peer> | list | range none | gate off
  magrathea wireguard add -name iphone -bridge home [-public-key <key>]   # high, step-up: the file and the QR code
  magrathea wireguard list | config <name> | renew <name> | rekey <name> | revoke <name>
  ```

  The web GUI (the page WireGuard), the TUI (the command palette) and MCP have the same functions (MCP only with a
  public key). The network document has the type `wireguard`: the ranges, the gate, the bridges and the offers, not
  the peers (they are not configuration; the gate `config/document-wireguard`).

## 10. Tests

- The spike `spike-wireguard` stays (not in `check`): it runs again after a Nebula upgrade.
- A VM test `wireguard` (in `check`): the NixOS module with a bridge on a device and on a server node, a destination
  and clients with `wg-quick`; the policy for each peer (permitted, refused); a peer does not reach another peer; DNS
  (the view of the peer, refused names); the reports of the handshakes; new keys of the bridge; a revocation.
- The other cases of the design are in unit tests (SR-2026-12-18, S-427): the drops outside Nebula (the bridge host,
  its local network, another peer) and a peer that sends from another address in the rules of the namespace
  (`wgbridge` `TestScript`); a rule that permits the bridge host does not permit a peer, an exit node, a host without
  the feature `firewall-cidr` (`policy` `TestWireGuardSources`, `TestWireGuardDestinations`,
  `TestWireGuardBridgeIdentity`); the end of a peer (`wgbridge` `TestLive`, `fsm` `TestPeerEnds`); the quota and the
  approval (`fsm` `TestWireGuardPeers`, `TestPeerQuarantineLimit`).
- Unit tests of the compiler (the rules of §3; no rule of the bridge identity without `local_cidr`; no group of the
  bridge for a peer) and of the FSM (the ranges and their overlaps, the pools, the keys, the quota, the quarantine, the
  approval, the risk classes, the ends of §6). A fuzz target of the `wg-quick` file.

## 11. Steps

a. Done (2026-12-18): ADR-0089 Accepted, release 0.50 (question 493), plan 39. The review of the design (2026-12-18):
   ADR-0090, questions 495 to 498.
b. Done (2026-12-18): the state, the operations and the feature gates; the ranges, the pools, the bridge
   identities, the peers; the exit nodes with the public ranges.
c. Done (2026-12-18): the compiler (the rules of the bridge identity and of the destinations, `policy.CheckBridge`,
   the routes with the MTU 1280, the selector `wireguard:<bridge>`), the device feature `device/firewall-cidr`
   (a device: its last posture; a server node: the node gate), the model of the bridges and peers, the NAT of the
   gateways for the ranges (the bundle field `wireguard_ranges`), the names of the peers in the zone views of the
   hosts that reach them. Technical defaults: the certificate name of a bridge identity is the ID of the bridge (no
   device or node can have it); the identity has a bundle as a device. The DNS view of each peer on the bridge (§5)
   moves to step d, with the DNS server of the bridge.
d. The agent on the bridge: the second Nebula instance, WireGuard through netlink, the drops on `wg0`, the peers,
   the reports of the handshakes; the same in the server process. Done so far (2026-12-18): the statement of the
   bridge keys and the certificate of the identity (the API), the bridges in the bundle of their host, the checks of
   a bridge configuration, the process of a bridge in its own namespace and the unit `magrathea-wgbridge` (only in the
   firewall mode `managed`), the agent part (the keys, the statement, the certificate, the files in the generation),
   the DNS of the bridge (a view for each peer), the capability `wireguard-bridge`, the reports of the handshakes to
   the nodes and the idle limit of the peers, the switch "disconnected" also for the bridges (the supervisor of the
   unit `magrathea-wgbridge` reads the file `disconnected` of the agent and runs no bridge while it exists; no new
   right in polkit), the removal of the keys of a bridge that left the bundle, the bridges on a server node (the same
   host code, `wgbridge.Step`; the node key signs the statement of the keys, with the new purpose `wireguard-bridge`
   of the node key; plain key files as the Nebula key of the node; the units `magrathea-server-wgbridge.service` and
   `.path`, `wgbridge supervise -server`). Done (2026-12-18).
e. Done (2026-12-18): the frontends and the configuration file with the QR code: the views (`ListWireGuard`: an
   admin reader sees all, a user the own peers and the offered bridges) and the configuration of a peer
   (`GetWireGuardPeerConfig`, never a private key), the file `wg-quick` from parsed values (`internal/wgconf`, with a
   fuzz target), the operation `RekeyWireGuardBridge` (the bundle field `rekey`; the host makes new keys only while
   the bundle has its current keys; the peers are outdated after a change of the key), the type `wireguard` of the
   network document, the tools of MCP, the commands of the CLI, the page WireGuard of the web GUI, the documentation
   (`doc/admin/wireguard.md`, `doc/user/wireguard.md`).
f. Done (2026-12-18): the VM test `wireguard` (a bridge on a service device and on a server node, clients with
   `wg-quick` only), the documentation (with the guarantees of §8), the threat model (plan 39).
g. Done (2026-12-18): the security round SR-2026-12-18 (plan 30, S-403 to S-430; all fixed in 0.50 except S-430, in
   the backlog), then the full check and the status of the release.

## 12. Open questions

None (2026-12-18).
