# IDEA-0023: The web GUI on the server nodes

- Status: Parked (not planned; the direction of 2026-12-13 is in the notes)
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
- Discussion of 2026-12-13 (the owner; not planned). The core question is what signs a change: a central host that
  signs for the admins is a signing oracle for all of them (against ADR-0014, ADR-0042). Thus not through the edge
  (ADR-0054: least access, on the internet), not the edge with an agent on the same host, and not the local web GUI
  without its loopback protections (one shared device identity, the audit loses the device of a change).
- The direction: a server node (or a dedicated admin host) serves the GUI over the overlay or HTTPS with ACME. The
  login with a passkey or OIDC; a passkey of the user signs each change set and approval (the WebAuthn challenge is
  the hash of the change set). Read and change come in one step (the decision of the owner).
- Transparent: the lower security is visible to all. A separate session type "browser session", off by default (a
  setting of the network), marked in the audit log, on each approval, and in the lists of the sessions. The server
  renders the review that the passkey signs, so a compromised server can show another change: a browser session is
  weaker by rule, for example it is never the only approval of a high or critical change (a second approver on a
  frontend with a device key; the approval requirements of plan 50).
- It needs a new ADR (browser sessions without a device key, an addition to ADR-0026) and rows in plan 39.
