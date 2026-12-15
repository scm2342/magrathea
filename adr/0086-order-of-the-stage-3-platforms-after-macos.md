# ADR-0086: Order of the stage 3 platforms after macOS: OpenBSD, FreeBSD, then Windows

- Status: Accepted
- Date: 2026-12-15

## Context

ADR-0030 set the order macOS, Windows, FreeBSD, then OpenBSD and NetBSD, because the workstations of the admins came
first. Question 420 kept Windows before FreeBSD. macOS is done (release 0.39). On 2026-12-15 the owner has a request
for OpenBSD (a beta tester who wants an OpenBSD host as a gateway, question 442) and no request for Windows.

OpenBSD and FreeBSD hosts are mostly servers, firewalls and gateways. Their port is smaller than the port of Windows:
they are Unix (the model of macOS, plan 51), and Magrathea does not change their firewall (question 442). Windows
needs a new model of identity, processes and keys (plan 52, ADR-0083).

## Decision

Support the remaining stage 3 platforms in this order (question 479):

1. OpenBSD
2. FreeBSD (in the same plan as OpenBSD, plan 57; in the same release when its difference is small)
3. Windows (plan 52)
4. NetBSD only after a request

iOS stays delayed until the purchase (ADR-0011). This ADR supersedes ADR-0030.

## Consequences

- The request of a user comes first. The workstations of the admins on Windows wait; they can use the web GUI of
  another device or the CLI over SSH.
- The test VMs of the BSDs (ADR-0087) come before the Windows VMs (ADR-0082). The spike of plan 57 step b shows the
  pattern of a test VM that is not NixOS, and plan 52 step b uses it.
- Plan 05, plan 09 and plan 52 show the new order.
- No attacker of plan 39 changes: the order is not a control.

## Related ideas

- IDEA-0016 (the agent on OpenWrt routers): not changed; it stays an idea.
