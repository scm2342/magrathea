# ADR-0055: Identity rules with CEL: attributes become groups at the issue of a certificate

- Status: Accepted
- Date: 2026-11-29

## Context

Nebula enforces only the groups, names and networks in the certificates, and the control must be on a host that
the client does not control (ADR-0014). With OIDC and SCIM, an organization wants access from IdP groups, claims
and custom claims. Plan 03 has "OIDC rules" for the enrollment, without a language. The design of Phase 7 (plan
32, questions 189 to 191 and 205) decided the language and the combination.

## Decision

- **Attributes never go into the firewall directly.** The identity rules map the attributes of a user (the
  declared claims, the IdP groups, the SCIM attributes) to Magrathea groups when the server issues a certificate.
  The policy language stays group-based (plan 17).
- **CEL (`cel-go`)** for the expressions, in a small line format in the style of `.mgpolicy`: pure Go, not Turing
  complete, typed, with a cost limit. The server type-checks each expression against the declared claims
  (`keep`) before it proposes the change set, and refuses functions with time, random data or I/O.
- **The state machine does not run CEL.** One node evaluates, and the result goes into the state; two versions of
  the library in one cluster can not make two states.
- **Rules:** `deny` wins (and lapses an existing user, ADR-0053); `grant` gives the union of the groups of all
  matching rules; `enroll` gives the mode and the profile of a new device (the first match). An error of an
  expression never opens access: an error in `deny` denies, an error in `grant` or `enroll` does not match.
- **Groups from a claim** (`give groups from '<CEL>'`) fill only groups that the admin marked as IdP-managed; other
  values are candidates that the admin can adopt. A rule can give a role only as a proposal (critical) for each
  user and role, never `owner`. Dynamic groups (`group <name> = '<CEL>'`) also cover local users.
- A change of the rules is a change set; the review evaluates the new rules against the stored attributes of all
  known users and shows the difference.

## Consequences

- A new dependency (about 1 MB); the spike S7-4 checks the determinism, the cost limit and the size.
- The admin writes rules for groups and modes, not for each user; the IdP can never put a user into a local group.
- The number of groups from the IdP is limited (`oidc.max_idp_groups`, 32): they go into the certificate.
- Device posture is not an attribute: it comes from the client (ADR-0014).

## Related ideas

IDEA-0002 (the shared compiler in WASM): the same compiler could check the identity rules in a frontend.
