# 58 – The WireGuard bridge: standard WireGuard clients in the overlay

Status: design (2026-12-18), no release (question 490). It promotes IDEA-0050. The spike `wireguard-bridge`
(`plans/spikes/wireguard-bridge.md`) passed. The owner decided questions 487 to 490; questions 491 to 493 are open.
Related: ADR-0089 (Proposed), plan 24 (routes and gateways), plan 25 (unmanaged devices: the model of the gate),
plan 56 (a host that represents devices without Nebula), plan 35 (the confirmation limit), plan 39 (threat model).

## 1. The use

A device with a standard WireGuard client gets access to the overlay: the official WireGuard app or `wg-quick` on
Linux, Windows, macOS, iOS, iPadOS, Android, ChromeOS and OpenWrt. The device has no software of Magrathea. The use:

- platforms without a client of Magrathea (iOS, iPadOS, ChromeOS, routers);
- devices where the user can not install software (a laptop of a company);
- a guest, or a phone of a user without the app.

The access has weaker guarantees than a device with the agent (§7). The function is off by default.

## 2. The model

- **The range.** The network has one WireGuard range (question 487), for example `10.99.0.0/16`. It is outside the
  overlay networks, and it does not overlap a route of plan 24. The spike showed the reason: a receiver drops a source
  address of an unsafe network inside its own overlay network (`ErrUnsafeVPNOverlap`).
- **The bridge.** A managed Linux device with the agent, in a profile with the flag `wireguard_bridge`. The FSM gives
  each bridge a pool (a `/24`) from the range. The certificate of the bridge has its pool as an unsafe network (as a
  gateway of plan 24). The bridge has a public UDP port for WireGuard, and an endpoint (a host name or an address and
  the port) that the admin sets.
- **The peer.** A device of a new kind `wireguard`: an owner, a name, the groups of a device of its owner, an address
  from the pool of its bridge, the WireGuard public key, the end of its validity. Its names are in the overlay zone as
  the names of other devices (`<device>.<login>.<zone>`). A peer belongs to exactly one bridge.
- **The key** (question 488). Two ways, as for unmanaged devices (ADR-0036):
  - The client makes the key; the user gives the public key to the frontend (recommended; the WireGuard apps make
    keys).
  - The frontend makes the key pair and shows the complete configuration once (a file and a QR code). The private
    key leaves the frontend; the review says so. MCP never makes a private key (an AI client would see it).
  - The server nodes never make or see a private key.

## 3. The data path and the controls

The spike `wireguard-bridge` showed each part with Nebula 1.12 (no patch):

- **WireGuard on the bridge** accepts a packet of a peer only from the address of the peer (cryptokey routing,
  `AllowedIPs` = the `/32` of the peer). A peer can not send as another peer.
- **The Nebula firewall of the bridge** is the control for each peer on the bridge:
  - outbound: for each policy rule with the peer as the source, a rule with `local_cidr` = the `/32` of the peer and
    the destination of the policy rule (host, groups, `cidr`);
  - inbound: for each policy rule with the peer as the destination, a rule with `local_cidr` = the `/32` of the peer
    and the source of the policy rule.
  On a host with unsafe networks, a rule without `local_cidr` covers only the own overlay address. Thus the rules of
  the bridge itself stay as they are.
- **The Nebula firewall of the destination** permits a peer with a rule `cidr` = the `/32` of the peer. Nebula checks
  the source address against the certificate of the sender before the rules, so only the bridge of the peer can send
  from that address. The compiler never uses the groups of the bridge for a peer: such a rule permits each peer of
  the bridge.
- **The routes.** Each device that the policy permits to reach a peer, or that a peer can reach, gets
  `tun.unsafe_routes` for the pool of the bridge through the bridge. The bridge forwards between WireGuard and Nebula
  without NAT, so the address of the peer stays visible.
- **Between two peers** of the same bridge: the bridge forwards through its Nebula firewall only when the policy
  permits it (the same rules). Peers of two bridges: through both bridges.

Two controls apply to each packet, and the client controls neither (ADR-0014): the bridge and the destination.

## 4. The configuration of a peer

A standard `wg-quick` file. The frontends show it as a file and as a QR code (no scripts, question 488):

```
[Interface]
PrivateKey = <the key of the peer, only when the frontend made it>
Address = 10.99.3.7/32
DNS = 10.99.3.1, <zone>
MTU = 1280

[Peer]
PublicKey = <the key of the bridge>
Endpoint = wg.example.org:51820
AllowedIPs = <the overlay networks>, <the routes that the policy permits>
PersistentKeepalive = 25
```

Technical defaults (decided by the agent): MTU 1280 (WireGuard inside the MTU 1300 of the Nebula device of the
bridge); keepalive 25 s; `AllowedIPs` has the overlay networks and the routes of plan 24 that the policy gives to the
peer, not `0.0.0.0/0` (no exit node in the first release, §8). The DNS search domain is the zone.

## 5. DNS

The bridge answers DNS on the first address of its pool. It answers from the overlay zone, filtered by the policy of
the peer that asks (the source address is the peer), as the stub resolver of a device. Other names: the bridge
forwards them to its own resolver, or refuses them (an option of the bridge; default: forward).

## 6. Lifecycle, rights and risk classes

- **The gate** (as `unmanaged_max_lifetime`, plan 25): the network setting `wireguard_max_lifetime` (0: off; else 1 to
  90 days). To turn it on is critical. To set the range is critical, and only possible when no bridge has a pool.
- **A bridge.** The profile flag `wireguard_bridge` and the endpoint: critical (the bridge carries the traffic of
  other devices). A bridge on a server node: question 491.
- **Who adds a peer** (question 489): a user for themselves, up to a quota (the network setting
  `wireguard_peers_per_user`, default 3, technical default); an admin also for another user. Each new peer and each
  new key: risk class high with step-up. A revocation: low.
- **Validity.** A peer is valid until its end: at most `wireguard_max_lifetime` after the last confirmation. The
  owner extends it with a login in a frontend (the confirmation of ADR-0059; a step-up as for a new key). The bridge
  removes a peer at its end itself, from the replicated configuration, also when no server node is reachable.
- **Revocation.** The bridge removes the peer at the next configuration (seconds). There is no certificate to wait
  for.
- **Presence.** The bridge reports the last handshake of each peer as its last contact (`last_seen`, `online_via` =
  the bridge).
- **Documents** (plan 47): the owner accepts them in a frontend for the peer; a peer with a missing acceptance is
  stopped as a restricted device.

## 7. Security

The weaker guarantees go into the documentation, the review of each peer, and the device lists ("WireGuard through
`<bridge>`"):

- The bridge decrypts the traffic of its peers and encrypts it again for Nebula. A compromised bridge (A3 with root on
  the bridge) can read the traffic of its peers and send as each of its peers, only inside the pool of the bridge:
  the CA gives the pool only to that bridge, and the destinations check the source against the certificate.
- The bridge is a single entry point. When it stops, its peers have no access. It needs a public UDP port, and it is
  a target on the internet (A1: WireGuard answers only to known keys).
- No agent on the peer: no managed settings, no kill switch, no exit node choice, no debug mode, no posture report, no
  protection of the key. A stolen private key works until the revocation or the end of the peer (at most
  `wireguard_max_lifetime`).
- The threat model (plan 39) gets the bridge as a new component: A3 (a compromised bridge), A1 (the WireGuard port),
  A4 and A5 (the quota and the risk classes of the peers).

## 8. Not in the first release

- An exit node through the bridge (`0.0.0.0/0` in `AllowedIPs`).
- A second bridge for a peer (a fallback).
- A bridge on another system than Linux.
- IPv6 addresses of the peers (question 492).

## 9. Implementation

- **WireGuard on the bridge:** the kernel WireGuard of Linux, controlled through netlink with a Go library without cgo
  (ADR-0004). The agent sets the interface, the private key of the bridge (a key file as the Nebula key; ADR-0062),
  the peers and their `AllowedIPs`.
- **The state:** the range, the pools of the bridges, the peers (a new table), the settings of §6; operations with a
  feature gate (`wireguard`, plan 23).
- **The compiler** (plan 17): the rules of §3 on the bridge and on the destinations; the unsafe routes; the DNS
  answers of the bridge.
- **The frontends** (plan 55, parity): `magrathea wireguard add|config|list|renew|revoke`, the admin commands for the
  gate, the range and the bridges; the web GUI, the TUI and MCP (MCP only with a public key).

## 10. Tests

- The spike `spike-wireguard` stays (not in `check`): it runs again after a Nebula upgrade.
- A VM test `wireguard` (in `check`): the NixOS module with a bridge, a destination and a client with `wg-quick`; the
  policy for each peer (permitted, refused, between peers), DNS, a revocation, the end of a peer, the quota, a peer
  that sends from another address.
- Unit tests of the compiler (the rules of §3, no group of the bridge for a peer) and of the FSM (the range, the
  pools, the quota, the risk classes).

## 11. Steps

a. ADR-0089 to Accepted, and the open questions 491 to 493.
b. The state, the operations and the feature gate; the range and the pools.
c. The compiler: the rules of the bridge and of the destinations, the routes, the DNS of the bridge.
d. The agent on the bridge: WireGuard through netlink, the peers, the reports of the handshakes.
e. The frontends and the configuration file with the QR code.
f. The VM test `wireguard`, the documentation (with the guarantees of §7), the threat model.
g. A security round before the release.

## 12. Open questions

- 491: a bridge on a server node (behind the gate of ADR-0038)?
- 492: IPv6 addresses of the peers in the first release?
- 493: the release.
