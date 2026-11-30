# IDEA-0023: The web GUI on the server nodes

- Status: Parked
- Date: 2026-12-01
- Related ADRs: ADR-0026 (admin sessions and change sets are bound to the key of an enrolled device: a browser on
  another host has no such key), ADR-0024 (the public web presence is optional), ADR-0054 (a redirect through the
  edge is not designed for it)

## Idea

An admin web GUI that each server node serves over HTTPS, for an admin on a host without Magrathea (plan 32 §9). The
login is local (password and TOTP, or a passkey) or OIDC. Possible scopes: a read-only view, or a full GUI where a
passkey of the user signs the change sets instead of a device key.

## Reason

An admin can work from any browser, without an enrolled device. Today the local web GUI (on an enrolled device), the
TUI, the CLI and the Android app are the admin frontends.

## Notes

- Question 220 (2026-12-01) moved it out of Phase 7.
- It needs a TLS certificate that browsers trust (ACME on the node and a public name) and an HTTPS redirect URI on the
  node.
- A new ADR for browser sessions without a device key: what binds the session, and what signs a change set (plans/16).
  A read-only scope is the smaller step.
