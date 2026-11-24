# ADR-0035: Break-glass approval with the offline root

- Status: Accepted
- Date: 2026-11-24

## Context

In a network with two or more admins, changes of the risk classes `high` and `critical` need the approval of a
second admin (four-eyes, plan 11). If the second admin is not available (vacation, a lost device, an admin who
left), nobody can make such a change. Then the administration of the network can be blocked, for example the
revocation of many devices or a change of the roles. The rules for four-eyes can also not change, because a less
strict rule is itself a critical change.

## Decision

- A user with the role `owner` can approve a `high` or `critical` change set alone if the change set also has a
  signature of the **offline root key** (plan 16). This is the break-glass path.
- The FSM checks the signature of the root key against the key in the cluster manifest. The step-up of the risk
  class is still necessary.
- Each break-glass approval makes an audit event and a security alert (`magrathea_security_alerts_total` with the
  kind `break_glass`), so that all admins see it.
- Without an offline root (`-no-offline-root`), there is no break-glass path.
- The other admins can not stop a break-glass approval. They can roll the revision back after it (where an inverse
  exists).

## Consequences

- A lost second admin does not block the network administration.
- The offline root key becomes more important: whoever has it and an owner account can make critical changes
  alone. This was already true for the node membership. Keep the root key offline and separate from the owner's
  devices (README.md, step 1).
- The CLI needs a command that signs a change set with the root key (with its passphrase), on a machine that has
  the key file. The design is part of Phase 2 (questions 79–82).
- This decision answers question 81 in `plans/06-open-questions.md`.

## Related ideas

None.
