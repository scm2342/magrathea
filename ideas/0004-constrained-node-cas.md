# IDEA-0004: Constrained node CAs

- Status: Parked
- Date: 2026-11-22
- Related ADRs: ADR-0006 (one CA for each node; makes this possible), ADR-0027 (a node CA can sign any group and
  IP; this idea limits that), ADR-0037 (server nodes run services: this idea is more important)

## Idea

Nebula CA certificates can limit the groups and the networks of the certificates that they sign. Give some node
CAs constraints. Example: the CA of a non-voter on a small lighthouse can sign only for the devices of one
region or one network range, and never for admin groups.

## Reason

A compromised node CA can sign a certificate with any group and any IP (plan 02, *What a compromised node can
do*). Constraints limit the effect of a compromised node.

## Notes

- Every node must still be able to renew the devices that use it. Thus, constraints decrease resilience.
  This is a conflict between security and resilience (ADR-0002).
- Phase 0 can check how Nebula enforces CA constraints with v1 and v2 certificates.
