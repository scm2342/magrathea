# IDEA-0013: A small renewal helper for unmanaged routers

- Status: New
- Date: 2026-11-26
- Related ADRs: ADR-0036 (the base), ADR-0007 (the aim: short-lived certificates also there), ADR-0014

## Idea

A router with a plain Nebula (OpenWrt, question 64) runs a small script or binary that renews its certificate
through the Magrathea API, with a key of the router. Then the certificate of an unmanaged router can be
short-lived again.

## Reason

Unmanaged devices have long-lived certificates (ADR-0036). A small helper can remove this exception for devices
that can run a script but not the agent.

## Notes

- Possibly a reduced `magrathea` binary (open question 64: size, packages).
