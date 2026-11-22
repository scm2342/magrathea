# Spike: routing (gateway and exit-node, Linux)

- Date: 2026-11-22
- Nebula version: 1.12.0
- Test: `nix/tests/spike-routing.nix` (`vm-test spike-routing`, approximately 100 seconds)

## Questions

1. **gateway**: Do subnet routes (`unsafe_routes`, `unsafe_networks` in the certificate) operate with
   `local_cidr` rules on the gateway, so that the gateway enforces the policy (ADR-0016, ADR-0014)? Can one route
   have more than one gateway?
2. **exit-node** (Linux): Can a device send all traffic through an exit node without a routing loop? Does the
   exit node refuse access to its own private networks (ADR-0027) and to devices without permission?

## Method

One VM with network namespaces. Underlay: the devices `dev` (groups dev, remote) and `guest` (group guest) are
behind a router; the lighthouse `a`, the gateways `gw1`, `gw2` and the exit node `e` are on a second subnet. A
site LAN 172.16.0.0/24 with host `h` is behind `gw1` and `gw2`. The exit node has a private LAN (192.168.50.0/24,
host `p`) and an "internet" (198.51.100.0/24, host `w`). Gateways and exit node do NAT (masquerade).

- Gateway certificates: `-unsafe-networks 172.16.0.0/24`. Exit node: `-unsafe-networks 0.0.0.0/0`.
- Gateway rule: `icmp` for `group: dev` with `local_cidr: 172.16.0.0/24`.
- Exit node rules: `any` for `group: remote`, with one `local_cidr` rule for each public range (52 rules: all of
  IPv4 without 0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.168/16).
- Device: `tun.unsafe_routes` 172.16.0.0/24 via both gateways (weight 1 each), and 0.0.0.0/0 via `e` with
  `install: false`. Full tunnel as in WireGuard: route table 100 with `default dev nebula1`, rule
  `table main suppress_prefixlength 0`, rule `not fwmark 0x51 lookup 100`, and `listen.so_mark: 0x51` in Nebula.

## Result

| Step | Result |
|------|--------|
| G1: dev → site host h | Operates at once. |
| G1: guest → h | Blocked by the gateway (no rule for its group). |
| G1: dev → overlay IP of gw1 | Blocked: a rule with `local_cidr` applies only to the routed network. |
| G2: 20 new flows dev → h | 6 via gw1, 14 via gw2 (distribution for each flow). |
| G3: gw1 stops | Flows on gw2 continue. Flows on gw1 fail until Nebula changes them; 5 good pings in a row after 7.5 s. |
| E0: full tunnel **without** the mark rule | Routing loop: the UDP packets of Nebula go into the tunnel. Internet **and the overlay** stop. |
| E1: full tunnel **with** `so_mark` + `not fwmark` rule | Internet through e after 4.6 s; 0 of 50 packets lost; all 50 through the exit node. Overlay and site LAN routes continue. |
| E2: dev → private host p of the exit node | Blocked (public `local_cidr` rules only). |
| E3: guest adds the route to the exit node itself | Blocked by the exit node (no rule for its group). |

## Decision

- **Subnet gateways operate as designed** (ADR-0016). The gateway enforces the access with `local_cidr` rules
  (ADR-0014). More than one gateway for each route operates; Nebula distributes flows. After a gateway fails, its
  flows move to the other gateway in approximately 7 s. This is sufficient; document it.
- **Exit nodes on Linux**: the agent uses the method of E1. Nebula gets `unsafe_routes` 0.0.0.0/0 (and ::/0) with
  `install: false`, and `listen.so_mark`. The agent makes the route table and the two rules. The agent must
  never install the default route without the mark rule: E0 shows that the full overlay stops.
- **Exit node policy** (ADR-0027): the compiler emits one `local_cidr` rule for each public range (52 for IPv4).
  This operates and blocks the private LAN of the exit node.
- The agent on the gateway and on the exit node turns on IP forwarding and NAT (masquerade), as the test does.
- Open for the exit node on Android: `VpnService.protect()` (spike gomobile). ADR-0016 can become Accepted for the
  design; the Android method stays a Phase 0 item.

## Effect on ADRs and ideas

- ADR-0016: verified on Linux (gateways, more than one gateway, exit node without loops).
- ADR-0027: the exit-node rule for public ranges is verified.
- Plan 10: the routing-loop method for Linux is fixed (see above).
- IDEA-0006 (Kubernetes network integration): level 1 (gateway in the cluster) uses the same mechanism.
