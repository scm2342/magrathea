# ADR-0099: The network access limit: short confirmation limits for user devices

- Status: Accepted (2026-12-25, the owner, questions 590 to 596 and 598 to 605); amends ADR-0059
- Date: 2026-12-25

## Context

ADR-0059 gives each device an idle limit and a confirmation limit, with a minimum of 7 days and two operational
lifetimes. A stolen or lost user device that nobody revoked keeps its access until its confirmation is due (default
180 days, at least 7 days), and its tunnels end up to one operational lifetime (about 1.4 days) after that.

The owner asked whether an admin can make users log in to connect (2026-12-25, IDEA-0064). A login at each connect is
not a control: a device with a valid certificate connects without the server nodes (ADR-0014). Some organizations
require a login each work day for remote access.

ADR-0002: security and resilience first, ease of use very close. Here they conflict: a short limit limits a stolen
device, but a device can not start its network access again when the server nodes have no quorum. The default stays
as it is (no short limit), and the admin selects a short limit.

A design review (2026-12-25, plan 68 §9) found gaps in the first version of this ADR. The owner decided questions 598
to 605; this version has the result.

## Decision

- **One limit.** The confirmation limit of a user device permits hours: at least 1 hour. Service devices keep the
  minimum of ADR-0059.
- **The term.** The texts for users call the time to the due time "network access" ("Network access until 17:30. Log
  in to continue."; "Network access ended. Log in to connect again."). The admins keep the term "confirmation
  limit". The word "session" is not used for this limit. These texts and the other rules for a short limit apply to a
  limit of 24 hours or shorter.
- **No certificate after the due time.** Each certificate of a device with a confirmation limit ends at the due time,
  at the latest: the operational certificate, the certificate of a bridge and of the services of the device, through
  one helper. The Kubernetes proxies and the publications are service devices without a limit by default; with a
  limit of their profile the same helper applies. This changes the consequence of ADR-0059 "its tunnels end at the
  latest one operational lifetime after that" to "at the due time". It is an exception to G4 of plans 08 and 18.
- **A group layer** for user devices: device, user, the groups of the user, network. Only the active memberships
  count; the shortest duration wins; `off` on a group counts only when no other group of the user has a duration.
  The same for the idle limit. A change that makes an effective limit longer through the groups has the risk class
  high.
- **A confirmation limit can be shorter than the idle limit.** The rule "not shorter than the idle limit of the same
  layer" goes away. This rule is in the code and in the admin documentation, not in ADR-0059.
- **The start of the network access.** A login of the owner on the device starts it, at `min(time of the login, time
  of the state machine)`. For an IdP login it starts at `auth_time`. A confirmation needs the Raft quorum; there is no
  local queue for it, and the login tells the user when the quorum is missing.
- **IdP users with a short limit:** the flow `loopback` sends `max_age`; the flows `web` and `device` send
  `prompt=login` and `max_age`; the node checks `auth_time`. An IdP that ignores it can not confirm. An enrollment
  through an IdP has the same rules.
- **The transition.** A change that makes a limit shorter gives each affected device a due time of at least the time
  of the change plus the warning time (1/4 of the limit, at most 14 days).
- **Users without credentials.** The state machine refuses a change set that gives a short limit to a user without
  credentials (no password, no passkey, no IdP account), until the user has credentials or a user or device value.
- **WireGuard peers:** the end of a peer is not after the end of the network access of the peer; a renewal of the
  peer (with its step-up) starts it again. Each frontend has one action "Renew all my peers" with one step-up.
- **A client setting** `connection.end_session`: at an explicit disconnect of the user, with a short limit, the agent
  writes a local mark and does not renew the operational certificate until a login on the device. It is for an honest
  client only, not a control.
- **The gate** `check/session-limit` (plan 23); the default does not change (user devices: 180 days).

## Consequences

- A stolen user device keeps its access for at most the rest of its network access. With an unlocked device and an
  IdP session that is new enough, the attacker can log in through the flow `loopback`; the access then ends at
  `auth_time` + the limit. A revocation stays the only way to stop a device at once.
- A shorter limit has its effect on the certificates that exist only at their end (up to one operational lifetime).
- Resilience: when the server nodes have no quorum, the users with a short limit can not start their network access
  after its end. A new network access also needs a credential node, and for IdP users the IdP. The review of a short
  limit warns.
- Ease of use: the users with a short limit log in once for each network access, with a warning before the end. The
  liveness of an IdP (ADR-0053) stays separate; the frontends show the earlier of the two due times.
- Some users and devices need a decision of the admin first: the users without credentials, the user devices
  without a person (a device value or a profile), the IdPs without `auth_time`. The review lists them.
- The load of the server nodes: a login for each network access, a peak at the start of the work day, and about 13
  to 14 renewals for each network access of 8 hours.
- The tunnels of a device with a long limit also end at the due time (up to 1.4 days earlier than before); the
  warning comes 14 days before.
- The entitlements of the voters do not change; the node that renews checks the limits (ADR-0059). A confirmation is
  a statement of one credential node.
- Plan 68 has the design and the steps.

## Related ideas

- IDEA-0064 (a session limit for user devices): promoted to this ADR and plan 68.
- IDEA-0050 (WireGuard clients through a bridge): the peers end with the network access.
