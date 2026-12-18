# Spike: wireguard-bridge

- Date: 2026-12-18
- Nebula version: 1.12.0 with the patches of Magrathea (ADR-0040); Linux kernel WireGuard, `wireguard-tools`
- Test: `nix/tests/spike-wireguard.nix` (`nix build -L .#spikes.spike-wireguard`; not in `check`)

## Question

Can a standard WireGuard client reach a Nebula host through a bridge, with a control for each WireGuard peer on the
bridge and on the destination, and without a patch of Nebula (IDEA-0050)?

## Method

One VM with network namespaces. Underlay `10.2.0.0/24`: a lighthouse, the bridge, a destination and two WireGuard
clients A and B. The overlay is `192.168.100.0/24`. The address pool of the WireGuard peers is `172.30.0.0/24`. It is
outside the overlay, and it is an unsafe network in the certificate of the bridge (v2). The test is dual stack, as
the devices of Magrathea: also the overlay `fd00:100::/64` and the pool `fd30::/64`. The destination has the pools in
`tun.unsafe_routes` through the bridge. The clients have only kernel WireGuard with the settings of a
`wg-quick` file (an address, the peer of the bridge, `AllowedIPs` = the overlay and the pool). The bridge forwards
between `wg0` and `nebula1` without NAT. Eight checks (W1 to W8, in the header of the test).

## Result

All eight checks pass (about 40 s of test time):

| Check | Result |
|-------|--------|
| W1: A reaches the destination through the bridge | yes, at once; the destination sees the source address `172.30.0.2` (no NAT) |
| W2: a destination rule `cidr: 172.30.0.2/32` | permits A, refuses B |
| W3: the destination reaches A | yes |
| W4: A sends from the address of B | WireGuard on the bridge drops it (cryptokey routing) |
| W5: a pool address inside the overlay (`192.168.100.200/32` as an unsafe network) | the destination drops it (`firewall.incoming.dropped.remote_addr`, Nebula `ErrUnsafeVPNOverlap`) |
| W6: a destination rule with the group of the bridge | permits each peer: in one rule, `groups`, `host` and `cidr` are alternatives |
| W7: an outbound rule of the bridge with `local_cidr: 172.30.0.2/32` and `host: dst` | permits A, refuses B on the bridge (`firewall.outgoing.dropped.no_rule`) |
| W8: IPv6, a destination rule `cidr: fd30::2/128`, the route of the IPv6 pool through the IPv6 overlay address of the bridge | permits A, refuses B; the destination reaches A over IPv6 |

The first run failed at W1: the bridge dropped the packets of the peers with "no matching rule in firewall table".
On a host with unsafe networks, a rule without `local_cidr` covers only the own overlay addresses of the host
(`firewall.go`, `firewallLocalCIDR.addRule`). The rules of the bridge for the peers need a `local_cidr`.

The code of Nebula 1.12 (upstream, not a patch of Magrathea) gives the reasons:

- `HostInfo.buildNetworks` (`hostmap.go`): the unsafe networks of the certificate of a peer are valid source
  addresses of that peer; a part that overlaps an overlay network of the receiver is `NetworkTypeUnsafeVPNOverlap`,
  and the firewall drops incoming packets from it.
- `Firewall.Drop` (`firewall.go`): the check of the source address against the certificate comes before the rules.
  Thus a `cidr` rule for the address of a peer matches only packets of a host whose certificate has that address: the
  bridge, when only the bridge has the pool.

## Decision

The design of IDEA-0050 is feasible without a patch of Nebula, with these changes to the idea:

- The address pool of a bridge must be outside the overlay network. The overlay network of the devices and the pools
  of the bridges are separate ranges, and two bridges have pools that do not overlap.
- The control on the bridge can be the Nebula firewall of the bridge: rules with `local_cidr` = the address of the
  peer. A separate nftables firewall on the bridge is not necessary for the traffic into the overlay.
- The control on the destination is a rule with `cidr` = the address of the peer. The policy compiler must not use
  the groups of the bridge for this: a group rule permits each peer of the bridge (W6).

## Effect on ADRs and ideas

- IDEA-0050: the pool outside the overlay network; the Nebula firewall of the bridge as the control on the bridge; no
  patch of Nebula (ADR-0040 is not affected).
- No ADR changes.
