# ADR-0016: Routing: subnet gateways and exit nodes

- Status: Accepted
- Date: 2026-11-22

## Context

Users must reach networks behind a host (for example, an office LAN). Some users must send all traffic through
the network (exit node). Nebula supports this with `unsafe_routes` and `unsafe_networks` in the certificate.

## Decision

- The admin defines routes (CIDR + gateways) and exit nodes (`0.0.0.0/0`, `::/0`).
- Magrathea puts the CIDRs into the certificates of the gateways. It puts `unsafe_routes` into the configuration
  of the devices.
- Policies use `route:<name>` and `exit:<name>` as destinations. The compiler makes the rules on the gateway, with
  `local_cidr`.
- Exit node modes: `off`, `optional`, `default-on`, `required`. Settings: allow local network, kill switch.

## Consequences

- The gateway enforces the access (ADR-0014).
- The agent must prevent routing loops for exit nodes on each platform. Phase 0 must verify a method.
- Phase 0 must verify the support for more than one gateway for each route.
- Verified on Linux by the spike routing (2026-11-22, `plans/spikes/routing.md`): gateways with `local_cidr`,
  more than one gateway, exit node with `listen.so_mark` and policy routing. Verified on Android by the
  spike exit-node (2026-11-27, `plans/spikes/exit-node-android.md`): app exclusion instead of `protect()`.
