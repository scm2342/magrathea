# ADR-0060: Direct paths first: hole punching on for the managed devices

- Status: Accepted
- Date: 2026-12-02

## Context

The tunnels between hosts in one LAN went through a relay (plan 36): the stateful firewall of each host dropped the
direct handshake, Magrathea did not set hole punching, and the relay answered first. The owner wants direct paths
when they are possible, and the relays only as the fallback. Questions 244 to 250.

## Decision

- The configuration of each managed device has `punchy.punch` and `punchy.respond` on; the client setting `punchy`
  (advanced) turns it off.
- The NixOS module can set a fixed Nebula port and open it in the firewall for listed source networks (default off).
- The live paths mark a relayed path between two hosts in the same underlay network as "should be direct".
- No change of Nebula in this release: the delay of the relays and the change of a relayed tunnel to direct are
  IDEA-0028.

## Consequences

- Most tunnels in one LAN or behind simple NAT are direct; the relays carry less traffic.
- A host sends a small punch packet to its peers after a handshake starts (more packets, no new access: the packets
  are not authenticated and open nothing in Magrathea).
- A tunnel that started through a relay can stay relayed until its next handshake (IDEA-0028).

## Related ideas

- IDEA-0028 (the Nebula patches for direct paths): this ADR makes the first step; the idea is the second.
- IDEA-0058 (the time of the first connect): measures the effect of hole punching.
- IDEA-0059 (a faster first connect): the next steps after hole punching; item 2 goes with IDEA-0028.
