# ADR-0015: DNS service in the Nebula network

- Status: Accepted
- Date: 2026-11-22

## Context

Users want names, not IPs. The lighthouse DNS of Nebula knows only the hosts that the lighthouse knows. It has
no admin records. The DNS must be as resilient as the rest of Magrathea.

## Decision

- Each Magrathea node is an authoritative DNS server for the overlay zones. It uses its local replica.
- The admin can add records and zones. The admin can make other devices DNS servers for the network.
- The agent has a stub resolver with a local cache of the overlay zones.
- DNS modes: `split` (default), `full`, `off`.
- The client accepts overlay DNS answers only from the Nebula IPs of known DNS hosts.

## Consequences

- Names resolve also when no Magrathea node is reachable.
- The agent must configure the DNS of each operating system (systemd-resolved, VpnService, later NRPT and
  `/etc/resolver`).
- The DNS server is new code on the server nodes.
