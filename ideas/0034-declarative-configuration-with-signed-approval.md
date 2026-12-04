# IDEA-0034: Declarative configuration with signed approval

- Status: Promoted to plan 43 / ADR-0073 (2026-12-04; no release set)
- Date: 2026-12-03
- Related ADRs: ADR-0021 (all changes go through change sets; the export as text), ADR-0027 (the approval binds to
  the effects), ADR-0035 (break-glass), ADR-0043 (agents trust no single node), ADR-0052 (voter-signed
  entitlements), ADR-0002 (the secure option is the default)

## Idea

Make the configuration of Magrathea declarative (as in NixOS), but keep the approval imperative. A file describes
the state that the admin wants. The file does not give the permission to apply it. Each change still goes through a
change set with the approval of a human (plan 11, plan 19).

The idea has three layers, with different answers:

| Layer | Examples | Declarative? |
|-------|----------|--------------|
| Host configuration | ports, `dataDir`, DNS, `keyProtection`, the edge, `joinFile` | Yes, already (NixOS module). Possible addition: a declarative join of a server node with a bundle that the root key signed. |
| Network configuration | policy, groups, DNS records, routes, client settings, IdPs, CEL rules, risk rules | Yes, through change sets (see below). |
| Identity and events | devices, users, enrollments, approvals, revocations, tokens, secrets | No. These are events, not configuration. Many of them have no inverse. |

The flow for the network configuration (as "plan" and "apply" in Terraform, but "apply" needs signatures):

1. **A canonical text format** of the network configuration, with a round trip: `export`, edit, `plan`. Plan 11
   has the export as YAML; on 2026-12-03 the code has only `admin policy set` and `admin policy show`.
2. **`magrathea config plan <file>`** calculates the difference between the file and the current revision. It
   makes a change set and shows the effects and the risk class (`PreviewChangeSet`). It changes nothing.
3. **`magrathea config propose <file>`** sends the change set as a proposal. The origin contains the git commit.
4. **The approval stays as it is**: a human in a Magrathea UI, with the step-up and four-eyes of the risk class.
   The review shows the diff and the effects that Magrathea calculates, not the text of the pull request.
5. **Rules for deletions**: the file controls only the object types that it lists. A deletion makes the risk
   class higher. The import never deletes devices, users or tokens.
6. **No secrets in the file**: the file refers to a secret by name (for example `idp.clientSecret: ref
   "corp-idp"`). A command sets the secret.

Changes in a UI to a part that a file controls (the open note of IDEA-0001):

- **(a) Drift report.** Changes in a UI are permitted. `config plan` shows the drift. Nothing new must be secure.
- **(b) Managed scopes.** A critical change set marks object types (for example `policy`, `dns`) as "managed by a
  file". The UIs then refuse direct changes there, except with break-glass. This is a normal critical setting; a
  frontend that ignores it gets no additional permissions.
- **(c) Free mix**, the last change wins. Not recommended: approvals can conflict and nobody sees it.

Recommendation: first (a), then (b).

Nix as a generator: Nix can make the canonical document (the evaluation has no side effects). A NixOS option such as
`services.magrathea.network = { … }` can at most propose, and only from the machine of an admin. The activation of
a server node must never apply or propose the network configuration: else root on one node is the authority again.

Possible order of the work:

1. the canonical format, with a round-trip test;
2. `config plan` and `config propose`, with the git commit in the origin;
3. the rules for deletions and the drift report (a);
4. the managed scopes (b);
5. possibly the declarative join of a server node with a bundle that the root key signed.

Steps 1 and 2 add no new trust paths.

## Reason

Many admins manage their infrastructure in Git and in NixOS. They want a review in pull requests, a history in Git
and a reproducible configuration. A direct "apply the file" is a security regression: in NixOS, the person who
controls the configuration controls the machine. In Magrathea, the authority is the signatures of humans with a
step-up, four-eyes and risk classes (plan 11, plan 19); the agents trust no single node (ADR-0043); the signer issues
only with entitlements that the voters signed (ADR-0052). If a file on a server node, a CI runner or a git
repository could apply changes, an attacker who controls one of them controls the network.

## Notes

- This idea extends IDEA-0001 (the GitOps import). IDEA-0001 stays as the first part.
- **Approval before the push** (a further option): admins sign the hash of the document on their own machines; a
  CI bot only sends the signed change set. Thus the bot needs no trust. But an approval binds to the base revision,
  and each rebase makes all approvals invalid (question 70). A change set that was signed before can fail when a
  different change is applied first. A change of question 70 (for example "valid if the effects on the new base
  are the same") is a security decision and needs a new ADR.
- **Automatic approval of low-risk changes for a bot** (an opt-in of the admin, ADR-0002): plan 11 says "no
  automatic approval" for all sources. Do not change this without a strong use case and an ADR.
- Open questions for the owner:
  1. Is the goal a review and a history in Git (steps 1 to 3), or a repository that is the authority (step 4)?
  2. Can a CI identity that can only propose exist, or do only humans propose (`config propose` on their
     machines)?
  3. Keep "each rebase needs a new approval" (question 70), or examine the approval before the push?
- IDEA-0036 (2026-12-04) uses this idea: an OpenTofu provider is one more generator and proposer.
