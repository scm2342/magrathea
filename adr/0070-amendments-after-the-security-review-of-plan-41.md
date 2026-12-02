# ADR-0070: Amendments after the security review of plan 41

- Status: Accepted
- Date: 2026-12-02

## Context

A security review of plan 41 and its ADRs (a Fable reviewer, 2026-12-02; the points P-01 to P-15 in
`.cache/security-round/plan-41-review.md`, not in git) found no critical and no high point, but seven medium points.
Some fixes change decisions of the accepted ADR-0066, ADR-0068 and ADR-0069. The owner decided them (questions 293 to
296). Nothing of plan 41 was implemented before this ADR.

## Decision

Amendments of ADR-0066 (the switch and "Forget network"):

- **The proof of a self-revocation (P-01).** A body `DeviceSelfRevocation{version, network_id, device_id, time_ms,
  os_user}` that the signing key of the device signs with its own purpose. The state machine verifies it against the
  key of the device in the state; a node can not make it. The agent signs it only in the socket call `Forget`;
  `Sign` and `SignRequestHeader` refuse this purpose and its path. Refused for a server node and an unmanaged client;
  a repeated body changes nothing.
- **Who may forget and switch (P-02, question 293).** The agent records the user who joined the host. That user,
  root and the members of `magrathea-users` may forget and switch; "forget" asks that user for their own password
  (polkit `auth_self`). Another user of an active session needs the password of an admin (the polkit action
  `org.magrathea.agent.forget-other`). ADR-0066 said that A7a needs the group: with ADR-0069 this is no longer
  true; this rule replaces it.
- **A forget without a node (P-12).** The agent signs the self-revocation body first; the frontend offers it as a
  text or a QR code, and each node accepts it later from any sender. The body and the audit record carry the OS
  user.
- **The declarative join (P-07).** "Forget" writes a marker `forgotten`; the unit `magrathea-agent-join` has the
  condition that it does not exist; the result names the join file for root to delete.
- **Always on with a required exit (P-09, question 294).** When `exit.mode` is `required` or the kill switch is on,
  the default of `connection.user_disconnect` is `deny`, unless an admin sets it. Disconnect: stop Nebula, check
  that it stopped, write the state, send the report; an error leaves the device connected. Connect: renew and get the
  configuration with the agreement of a second node (ADR-0043) before the start.

Amendments of ADR-0068 (webhooks):

- **The secret (P-06, question 295).** The webhook secret has its own key, readable only by the credential nodes (as
  the refresh tokens, plan 32). A credential node sends the events of the state (a lease of the leader). A node-local
  alert of another node goes to a credential node, which signs and sends it.
- **The text (P-05).** `text` has fixed words and IDs; a name in it is cleaned (`textsafe`), the markup of chats is
  escaped, it is at most 64 characters, and no text of a requester becomes a link. The names are in `objects`, marked
  as not verified. Events of one kind in a short time are one post with a count.
- **The receiver (P-10).** No redirects, no proxy; the dialer refuses loopback, link-local, unspecified and multicast
  addresses (after `Unmap`) and the addresses of the node; a timeout of 10 s; at most 4 KiB of the answer are read,
  and never shown; only the web PKI.

Amendments of ADR-0069 (polkit):

- **The calls and the actions (P-03).** A table maps each call of the socket to an action; a call without an action
  is refused. The debug consent maps to `settings` (as today: root or `magrathea-settings`), not to `use`.
- **The groups first (P-08).** The agent decides root, its own UID and the members of the two groups itself, as
  today, without D-Bus. It asks polkit only for other callers. Each error of polkit or D-Bus is a refusal.
- **The caller (P-04).** The agent takes the caller once, at the accept: `SO_PEERPIDFD` and the polkit subject
  `pidfd` when they exist; else the PID, the UID and the start time at the accept, with a refusal when the process
  changed. The plan names the minimum polkit.
- **The cache and the load (P-15).** Only a "yes" without a password is kept, for at most 5 minutes, and it ends at
  the polkit signal `Changed`. At most 4 checks at once for one UID; a timeout of 60 s with a password dialog, 5 s
  without.

Amendments of ADR-0067 (the minimal agent, P-14): build tags only in `cmd/magrathea`; a check refuses them below
`internal/`; the linter, `govulncheck` and the unit tests also run with the tag; each tarball has its signature and
its SBOM; the version text and the device list name the variant.

The feature gates (P-11): the new key of the settings catalogue (`Since`), the self-revocation, and the records of
the webhooks.

## Consequences

- The self-revocation can not be made by a node or by a caller of `use`; a host with more than one user does not
  let another user move it to another network without the password of an admin.
- The debug consent keeps its stronger right; the groups work without D-Bus.
- "Forget" asks for a password of its user (also when the network is not reachable: the password is local).
- More to implement and to test (the table of the calls, the caller at the accept, the lease of the sender).
- Attackers of plan 39: A4, A7a and A7b (P-02, P-03, P-04), A6 (P-01, P-06), A1 through a requester name (P-05).

## Related ideas

- None.
