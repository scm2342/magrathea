# ADR-0007: Bootstrap and operational certificates with an outage budget

- Status: Accepted
- Date: 2026-11-22

## Context

Short-lived certificates make revocation fast (security). But if all Magrathea nodes are unavailable for longer
than the lifetime, the fleet stops (resilience).

## Decision

- Each device has a bootstrap certificate with a long lifetime and only the group `mg:bootstrap`. It can connect
  only to the Magrathea API.
- Each device has an operational certificate with its real groups.
- The admin sets the outage budget B for each profile. Lifetime = B + renewal interval. Defaults: 1 day for
  laptops and phones, 3 days for servers.
- The bootstrap certificate has a default lifetime of 90 days. The admin can change it for each profile. The
  agent renews it after 1/2 of its lifetime.
- Server nodes sign their own certificates.
- The last fallback is public HTTPS with a signature from the device identity key.

## Consequences

- The fleet operates for a known time B during a total outage.
- Revocation through expiry takes up to the lifetime. For urgent cases, use the blocklist.
- Phase 0 must verify the change between two certificates with the same IP and key.
- Verified by the spike two-certs (2026-11-22, `plans/spikes/two-certs.md`). The agent must install the bootstrap
  certificate before the operational certificate expires.
