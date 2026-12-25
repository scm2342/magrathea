# ADR-0099: The session limit: short confirmation limits for user devices

- Status: Accepted (2026-12-25, the owner, questions 590 to 596); amends ADR-0059
- Date: 2026-12-25

## Context

ADR-0059 gives each device an idle limit and a confirmation limit, with a minimum of 7 days and two operational
lifetimes. A stolen or lost user device that nobody revoked keeps its access until its confirmation is due (default
180 days, at least 7 days), and its tunnels end up to one operational lifetime (about 1.4 days) after that.

The owner asked whether an admin can make users log in to connect (2026-12-25, IDEA-0064). A login at each connect is
not a control: a device with a valid certificate connects without the server nodes (ADR-0014). Some organizations
require a login each work day for remote access.

ADR-0002: security and resilience first, ease of use very close. Here they conflict: a short session limits a
stolen device, but a device can not connect after the end of its session during an outage of the server nodes. The
default stays as it is (no session), and the admin selects a session.

## Decision

- **One limit.** The confirmation limit of a user device permits hours: at least 1 hour. The frontends call a limit
  under 1 day a "session". Service devices keep the minimum of ADR-0059.
- **No certificate after the due time.** The operational certificate of each device with a confirmation limit ends at
  the time when the confirmation is due, at the latest. This changes the consequence of ADR-0059 "its tunnels end at
  the latest one operational lifetime after that" to "at the due time".
- **A group layer** for user devices: device, user, the shortest value of the groups of the user, network. The same
  for the idle limit.
- **A confirmation limit can be shorter than the idle limit.** The rule of ADR-0059 "not shorter than the idle limit
  of the same layer" goes away.
- **IdP users:** a confirmation login through an IdP, with a limit under 1 day, asks the IdP for a fresh
  authentication (`max_age`); the node checks `auth_time`.
- **WireGuard peers:** the end of a peer is not after the due time of its owner; a renewal of the peer (with its
  step-up) is its confirmation.
- **A client setting** `connection.end_session` deletes the operational certificate at a disconnect, for a limit
  under 1 day. It is for an honest client only, not a control.
- The feature gate `device/session`; the default does not change (user devices: 180 days).

## Consequences

- A stolen user device of a user with a session keeps its access for at most the rest of the session. With an
  unlocked device and an IdP session within `max_age`, the attacker can log in; a revocation stays the only way to
  stop a device at once.
- Resilience: during an outage of the server nodes, the users with a session can not connect after the end of their
  session, and they can not log in. The review of a value under 1 day warns.
- Ease of use: the users with a session log in once for each session, with a warning before the end.
- The load of the server nodes: a login for each session and more renewals near the end of a session.
- The tunnels of a device with a long limit also end at the due time (up to 1.4 days earlier than before); the
  warning comes 14 days before.
- The entitlements of the voters do not change; the node that renews checks the limits (ADR-0059).
- Plan 68 has the design and the steps.

## Related ideas

- IDEA-0064 (a session limit for user devices): promoted to this ADR and plan 68.
- IDEA-0050 (WireGuard clients through a bridge): the peers end with the session of their owner.
