# ADR-0090: The WireGuard bridge with its own identity

- Status: Accepted
- Date: 2026-12-18
- Supersedes: ADR-0089

## Context

ADR-0089 accepted the WireGuard bridge (plan 58) on 2026-12-18. A review of the design before the implementation
(Fable, 2026-12-18, before plan 58 step b) found that ADR-0089 states wrong guarantees:

1. **Not all traffic of a peer goes through Nebula.** A packet of a peer to the bridge host itself, to another peer of
   the same bridge, or to the local network of the bridge host never goes into the Nebula device. Thus the Nebula
   firewall does not see it, and today nothing else filters it. On a server node, the bridge host has the CA keys.
2. **The bridge had the identity of its host.** Each rule that permits the bridge host (its groups, its owner, `any`)
   also permits each peer of the bridge, because the packet of a peer comes from the certificate of the bridge. On a
   host with unsafe networks, the compiler gives each outbound rule `local_cidr: any` (`compile.go`), so the control
   for each peer on the bridge does not apply.
3. **"Only the bridge has its pools" is wrong.** The certificate of each exit node has `0.0.0.0/0` and `::/0`.
   Nebula accepts a packet with each source address in the networks of the certificate of the sender, and a `cidr`
   rule matches the source address alone, not the sender. Thus root on an exit node (A3) can send packets as each
   peer (one way: the replies go to the real bridge).
4. **A user can add a peer with the groups of the user (`-groups inherit`) without an approval.** An unmanaged Nebula
   device needs an admin (plan 25).

The owner decided questions 495 to 498 on 2026-12-18.

## Decision

The decisions of ADR-0089 stay (the bridge as a named object, the ranges outside the overlay, dual stack, a bridge
on a server node behind the gate of ADR-0038, the offers with `-groups none|inherit`, the keys in two ways, the gate
`wireguard_max_lifetime`, the quota, release 0.50), with these changes:

- **The bridge has its own Nebula identity** (question 495): a second Nebula instance on the bridge host, with its
  own certificate, overlay addresses and Nebula device (as the proxies of ADR-0085). Its certificate has only the pools
  of the bridge as unsafe networks and only the system group `mg:wireguard-bridge`. A policy can not select this
  group, and `any` does not include it. The certificate of the bridge host does not change. The compiler gives the
  bridge identity only the rules of its peers, each with `local_cidr` = the addresses of the peer, and never
  `local_cidr: any`. The destinations permit a peer only with `cidr` rules, never through the bridge identity.
- **The exit nodes carry only the public ranges** (question 496): the certificate of an exit node has the public
  ranges (the ranges that the compiler already uses for the exit destinations), not `0.0.0.0/0` and `::/0`. The
  WireGuard ranges must be outside the public ranges, and a route of plan 24 must not overlap a WireGuard range (both
  directions). Thus only the bridge identity has the addresses of its peers.
- **The bridge host filters `wg0` fail-closed** (question 497): nftables rules of the agent let the WireGuard
  interface forward only to the Nebula device of the bridge identity (and back), and permit as input only DNS and
  ICMP to the DNS addresses of the pools. No traffic between two peers of the same bridge in the first release. The
  agent does not start a bridge in the firewall modes `protect` and `off` (plan 54).
- **The offer sets the approval of new peers** (question 498): `-approval none|admin`, default `admin`. With `admin`,
  a new peer is pending until an approver approves it (the approval mode `approval` of plan 03). With `none`, the
  user adds peers up to the quota alone. `any` never selects a peer as a source.

## Consequences

- Two controls apply to each packet between a peer and the overlay: the bridge identity and the destination. A rule
  that permits the bridge host does not permit its peers. The traffic that does not go through Nebula has the drops of
  the agent on `wg0`.
- Root on the bridge host (A3) still reads the traffic of its peers and can send as them inside the pools of the
  bridge: the host has the keys of the bridge identity. Root on an exit node can not send as a peer.
- Each bridge needs a second Nebula process and a second overlay address on its host. A server node as a bridge runs
  the second instance in the server process.
- The certificates of the exit nodes change at the next renewal after the gate of question 496. Until then an older
  certificate of an exit node still has `0.0.0.0/0`; the review of the WireGuard gate says so.
- `cidr` rules are new in the configuration of a host. Agents up to release 0.49 refuse them, so the compiler gives
  them only to hosts that report the device feature `firewall-cidr` (plan 23); the review shows the hosts without it.
- The rest of plan 58 follows the review: the configuration of a peer comes only from checked values (no injection
  into `wg-quick`), the keys of peers are unique, the peers are in the configuration bundle under the agreement of
  two nodes, the addresses of ended peers stay blocked for 30 days, and the DNS of the bridge refuses other names by
  default.

## Related ideas

- IDEA-0050 (WireGuard clients through a bridge): promoted to ADR-0089, now this decision.
- IDEA-0016 (the agent on routers): a router with WireGuard can use a bridge without the agent; the agent on routers
  stays the better way for a managed router.
- IDEA-0054 (services of a device without Kubernetes): easier; the second identity of a host and the offers are
  its pattern.
