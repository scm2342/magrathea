# ADR-0073: Declarative configuration: the network document, the proposer and managed scopes

- Status: Accepted (2026-12-13, the owner; question 452)
- Date: 2026-12-04

## Context

Many admins keep their infrastructure in git and in NixOS. They want a review in pull requests, a history and a
reproducible configuration (IDEA-0001, IDEA-0034). In Magrathea, the authority is the signatures of humans: each change
is a change set with the approvals of its risk class (ADR-0021, plan 19), and the approval binds to the effects
(ADR-0027). A file that applies itself is a security regression: whoever controls the file, the CI runner or a server
node then controls the network.

The owner decided the frame on 2026-12-04: all parts in one design (question 317), a service identity that can only
propose (question 318), and no change of question 70 (question 319). Plan 43 has the design.

## Decision

- **The network document.** A YAML document (`version:`, `network:`, one top-level key for each object type) describes
  the network configuration: policy, groups, memberships of users, profiles, DNS records, routes, exit nodes, client
  settings, server node participant settings, IdPs, identity rules and network options (plan 43 §2.2). Identities and
  events (users, devices, tokens, decisions), the cluster and the manifest are not in it. The document never contains
  the rules of its own approval: the authentication methods, the step-up policy, the roles, the proposers and the
  managed scopes. It has a canonical form; `export` then `plan` gives no change.
- **Plan and propose.** `magrathea config plan` calculates the operations, the effects and the risk class on a server
  node and changes nothing. `magrathea config propose` sends a signed change set with the document; the origin has the
  git commit (not verified). The Connect service `ConfigService` (`Export`, `Plan`, `Propose`, `GetProposal`,
  `Withdraw`) is the API for the CLI and the OpenTofu provider (plan 45).
- **The document is the content.** The change set carries the hash of the canonical document in its signed body. The
  state machine on each node runs the operations and refuses the change set when the export of each of its object types
  is not the document.
- **Deletions.** The document controls only the object types that it lists. A deletion has at least the class medium;
  five or more deletions, or all objects of a type, are high.
- **Secrets by reference.** A secret is never in the document, in an answer of `ConfigService`, or in a change set of a
  proposer. A reference keeps the current sealed value; a new secret comes only from a human, sealed on the machine of
  the admin.
- **The proposer.** A service identity of a network with an Ed25519 key (the proposer token `MGP1:`, a token of the
  kind `proposer`), a list of object types and an expiry. It can only export and plan its object types and propose
  documents of them; it can not approve, read a secret or call other procedures. Its creation is critical; its
  revocation is low and ends its open proposals. Rate limits on each node and at most 3 open proposals.
- **The approval of a change set of a proposer.** It applies only with the approval of an active `owner` or `admin`,
  each approval with a step-up for this change set (also for the class low), and four-eyes counts humans only. This
  replaces, for proposers only, the rule of plan 22 "a change set applies only with the approval of its author". No
  automatic approval (plan 11).
- **Managed scopes.** A critical change set marks object types as managed (optional: only some proposers). Then the
  state machine accepts operations of these types only in a change set with a document, or with break-glass
  (ADR-0035: the offline root and an owner, with the alert). Events (revocations, removals, enrollments) stay possible
  and show as drift. Removing a scope is critical.
- **The gate.** The new operations, `ProposeChangeSet` version 3 and the check of the document have features of the
  gate (plan 23); the document version too.

## Consequences

- Admins can manage the network configuration in git and in OpenTofu, with the same approvals as before.
- No new path to an approval: a stolen proposer token, a compromised CI or a false commit can only make proposals.
  The review shows the effects that the state machine calculates, not the text of the pull request.
- A proposer can read the export of its object types (policy, group names, logins of members, DNS names): a leak of
  its token leaks them (P-C, P-PRIV).
- A managed scope makes a fast change in an incident slower (a conflict with the resilience, ADR-0002, written down in
  plan 43 §7.3): the revocations stay possible, a policy change needs a document, break-glass or `config unmanage`.
- The state machine needs a deterministic export of the state (`internal/netdoc`); each change of the format needs
  a new document version behind the gate.
- New operations, tables and API (plan 43 §8); plans 11, 14, 15, 16, 19, 22 and the documentation follow.
- Attackers of plan 39: A1 (the proposer token is a new entry point), A5 (four-eyes counts humans only; a managed
  scope stops a direct change), A6 (the checks of the document and of the scopes are in the state machine of each
  node), A7b (the step-up for each change set of a proposer), A10 (the repository and the CI of the configuration can
  only propose). Plan 39 §4 gets the rows of plan 43 §10 at the implementation.

## Related ideas

- IDEA-0034 (declarative configuration with signed approval): this decision realizes it, without the declarative
  join of a server node (step 5 of the idea), which stays in the idea.
- IDEA-0001 (the GitOps import): this decision realizes it.
- IDEA-0036 (the OpenTofu provider and module): made possible; the provider uses `ConfigService` and a proposer
  (plan 45).
- IDEA-0035 (automatic encrypted backups to targets): not affected; the targets are owner functions and are not in the
  document.
- IDEA-0018 (MCP and the catalogs on the public web presence): not affected; a proposer does not go through the edge
  in this decision.
