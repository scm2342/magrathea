# ADR-0057: The signer without a legacy mode, its own clock, the lifetimes of the voters, and the roles of a new OIDC device

- Status: Accepted
- Date: 2026-12-01

## Context

ADR-0052 (release 0.18) lets the signer of a node issue only what a majority of the voters signed (the
entitlements). The security assessments of 2026-12-01 (plan 30, questions 226 to 231) found four gaps:

- S-08 (finding 2, M-4): the signer has a legacy mode. Without a network fingerprint, without a verified manifest, or
  with a kept manifest that it can not read, it issues each certificate. A server process that sends no manifest
  chain to a new signer (for example after a lost kept manifest) gets the legacy mode.
- S-09 (finding 3, M-3): the server gives the time of the issue and the lifetime. One compromised server process can
  get a certificate that starts in the past or the future, or that lives longer than the state gives, and the issue
  log has the time of the server. `TLSLeaf` accepts each window of at most 7 days.
- S-16 (H-1): `ENROLL_OIDC_DEVICE` has the signature of one credential node. The account key, the mode and the new
  user come from that node. One compromised server process can enroll a device for each OIDC user, also an owner or
  an admin, and sign a session for it.
- S-18 (M-4): with one voter, the entitlements have no effect (that node is the majority), and no frontend shows it.

ADR-0002: security first. ADR-0014: security does not depend on the client; here, it must also not depend on one
server process.

## Decision

### The signer (S-08)

- When the signer has a network fingerprint (the pin), it issues a certificate only with a verified manifest: the
  kept manifest, or a newer chain from the pin. No verified manifest, or a kept manifest that it can not read, is a
  refusal, never the legacy mode.
- A signer without a pin refuses each certificate. The unit writes the pin before the start (from the explicit
  value, else from `node.json` at the first start); a node before its init gets the pin at the next start.
- When a verified manifest requires the entitlements, the signer writes a mark into its directory. With the mark,
  the signer requires the entitlements also when the kept manifest is lost.
- There is no way back to the legacy mode (question 231). The repair command `magrathea signer -repair-fingerprint
  <hex>` (as root, the signer stopped) sets the pin again from a fingerprint that the admin gives, as at `server
  join`. It keeps the mark.
- Each server node reports the state of its guard (ok, or the reason of a refusal) with its version report; `admin
  node list`, the web GUI, the TUI and MCP show a signer that refuses.

### The time and the lifetimes (S-09)

- The signer takes the time of an issue and of its issue log from its own clock, not from the request.
- The voters authorize the longest lifetime of each certificate: the entitlement has `max_lifetime_ms` (the
  operational certificate of a device, the certificate of a server node, the certificate of an unmanaged device) and
  `bootstrap_lifetime_ms`. The state gives them (the profile: the outage budget and the bootstrap lifetime; the
  default values; the authorization of an unmanaged certificate; 30 days for a server node). A renewal without quorum
  uses the same entitlement and the same limit. The token entitlement of the enrollment without quorum has them too.
- The signer refuses a longer lifetime. The fields are in the entitlement only after the gate `check/fixes-0.24`
  (all server nodes on release 0.24): before it, the voters sign the content of release 0.23.
- `TLSLeaf` accepts only a window that starts at most 2 hours before and 5 minutes after the time of the signer, with
  at most the lifetime of a TLS key (7 days).

### The roles of a new OIDC device (S-16, question 229)

- The network setting `oidc.role_device` limits a new OIDC device of a user with a role (owner, admin, approver,
  debugger, viewer), and of a new user whose identity rules give a group with critical access:
  - `role-waits` (default): the device is active with the mode of the rules, but the roles of the user have no effect
    on this device until an approver confirms the device (`admin device confirm-oidc`, risk high), or a break-glass
    with the root key. Each OIDC device that a node enrolls after the gate gets the mark; it acts only while the user
    has a role (also a role that comes later). The state machine checks the mark where it checks a role: change sets, approvals, decisions, sessions
    with a step-up, the debug queries.
  - `device-waits`: the device waits in the mode `approval`.
  - `none`: no limit; the review warns (risk critical).
- A change of the setting is critical (`admin idp role-device`). The full fix (a majority of the credential nodes checks the ID token) is
  IDEA-0025.

### One voter (S-18)

- `magrathea status` on a server node, `admin node list`, the web GUI and the TUI say that the entitlements have no
  effect when the current manifest has one voter.

## Consequences

- A signer that lost its state refuses until the admin repairs the pin; the node can not renew certificates in that
  time (the other nodes can). The status shows it.
- A compromised server process can not choose the time or the lifetime of a certificate beyond what the voters
  signed, and can not use the roles of a user through an OIDC device that no approver confirmed.
- An owner or an admin who enrolls a new device with OIDC has no roles on it until an approver approves it (default).
  In a network with one owner, the owner approves the new device from another device with the role, or with the
  root key.
- The entitlements of release 0.24 have new fields: the voters sign them again after the gate.

## Related ideas

- IDEA-0025 (a majority of the credential nodes checks an OIDC login): the full fix of S-16.
- IDEA-0021 (voter-signed OIDC user entitlements): related to S-16.
