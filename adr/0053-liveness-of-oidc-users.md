# ADR-0053: The liveness of OIDC users: an IdP proof for each user, and a soft lapse

- Status: Accepted
- Date: 2026-11-29

## Context

OIDC gives only just-in-time provisioning: Magrathea learns about a user at the first login, and it gets no
reliable signal when the IdP disables or deletes the user. A device renews its certificates with its own keys
(plan 02), without the IdP. Thus a user that the IdP disabled keeps the network until an admin acts in Magrathea.
Question 164 decided a refresh check "at the renewals" and optional SCIM. The design of Phase 7 (plan 32,
questions 180 to 182, 196 and 197) gives the details and changes the place of the refresh.

## Decision

- **An IdP proof for each user**, not for each device: the last confirmation of the account (a refresh or a
  login), the last round trip through a browser to the IdP, the `auth_time` of the last ID token, the IdP session
  (`sid`), and the lapse. A login on one device renews the proof for all devices of the user.
- **One refresher.** A background task on one credential node (a lease in the state) refreshes the refresh token
  of each user every `oidc.refresh_interval` (1 h), and writes the new token (encrypted with the credential key,
  ADR-0050) before its next use. The access token is never used.
- **Signals**, selected by the coupling of each IdP (`account` by default, `session`, `login-only`): the refresh
  check, the end of the IdP session (a session-bound refresh token, back-channel logout), the browser check
  (`oidc.browser_max_age`, 30 days; silent with `prompt=none`), and optional the authentication age.
- **A lapse is a soft state in the state machine**, with a reason (`refused`, `logout`, `max-age`, `rules`,
  `scim`, `restore`, `unreachable`). The active devices of the user get the new device state `lapsed` (as
  quarantined: the operational certificates go on the blocklist at once, the bootstrap certificate stays). A login
  that the IdP and the identity rules accept resumes the user and the devices; no admin is necessary.
- **The renewal reads only the lapse** in its replica: it needs no quorum and no IdP (plan 08). Without quorum, no
  lapse can be written; the default accepts this conflict (ADR-0002). `max_replica_staleness` and the new
  `oidc.max_verdict_age` (default off) make the renewals depend on a refresher that operates.
- **Errors of the IdP**: a refusal of this user (`invalid_grant`) lapses at once, with a brake when many users of
  one IdP are refused in 1 hour (a proposal for a human). A fault of the client registration is never a lapse.
  An IdP that does not answer lapses its users after `oidc.unreachable_grace` (24 h, the secure default); the next
  successful refresh resumes them (`oidc.unreachable_resume auto`).

## Consequences

- The offboarding gap closes within the refresh interval, also without the edge and SCIM.
- A refusal is not always a disabled account (a new password, a policy of the IdP): the user logs in again, and
  the headless devices of the user are off the network until that login.
- A lapse ends the access at once only with quorum; without quorum, a refused renewal ends it at the end of the
  certificate.
- Plans 03, 08, 13 and 15 follow; the text of question 164 changes (a refresh for each user, not at the renewals).

## Related ideas

IDEA-0018 (MCP and the catalogs on the public web presence): a hosted AI tool has no device key, so its session
is not bound to a device and the liveness of its user is the only control. The Shared Signals Framework (CAEP) is
not an idea entry yet.
