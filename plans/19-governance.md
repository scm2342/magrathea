# 19 – Governance in the CLI (release 0.2)

The design of Phase 2, release 0.2 (question 79): more users, roles, invitations, the approval mode, risk classes,
step-up, four-eyes with break-glass, and the effects in the review. Everything in the CLI; the TUI (0.3) uses the
same API. The rules come from 11 (change proposals, risk classes), 13 (users) and 16 (signatures); this document
gives the formats and the technical defaults.

## Users, roles and invitations

- Roles (13): `owner`, `admin`, `approver`, `viewer`; a user without a role manages only the own devices. Since
  0.3 (question 85, 20), such a user can also create a single-use token for the own user in the mode `approval`.
- CLI: `magrathea admin user create -login bob [-roles admin,approver]`, `admin user list`, `admin user roles bob
  <roles>`, `admin user disable|enable bob`. The operations exist since Phase 1 (`CreateUser`, `SetUserRoles`,
  `SetUserState`).
- Invitation: `admin token create -user bob` (exists). Bob joins his first device with the token, then sets his
  credentials without a session (`credential setup`, the first credentials of an invited user, 13).

## Risk classes

`internal/fsm` calculates the risk class from the operations and the effects. The FSM, the preview and the review
use the same function, so that the class in the review is the class that the FSM checks. The class of a change
set is the highest class of its operations and of its effects.

| Operation | Class |
|-----------|-------|
| `RenameDevice`, `CreateGroup`, `RevokeToken` | low |
| `CreateToken`: single-use user token for the own user | low |
| `CreateToken`: other user (from 0.14: high), or a profile token with one use or not `auto` | medium |
| `CreateToken`: a profile token with mode `auto` and more than one use (or no limit) | high |
| `ApproveDevice`, `SetDeviceGroups`, `SetGroupMembers`, `DeleteGroup`, `PutProfile` (from 0.14: high with a source group of the policy) | medium |
| `SetDeviceState`: `suspended`, `active`, or `revoked` for fewer than 5 devices in the change set | medium |
| `SetDeviceState`: `revoked` for 5 or more devices in the change set | high |
| `CreateUser` without roles; `SetUserState` `active` | medium |
| `SetUserState` `disabled` | high |
| `CreateUser` with roles, `SetUserRoles` | critical |
| `SetPolicy` | from the effects |
| `CreateProposer`, `SetManagedScopes` (release 0.40, plan 43) | critical |
| `RevokeProposer`, `SetGroupDescription` (release 0.40) | low |
| A network document that deletes (release 0.40, plan 43 §5.1) | at least medium; five deletions, or all objects of a type: high |

Effects (17, `policy.Diff`): only removed grants, or no change → low; added grants on fewer than 10 hosts →
medium; added grants on 10 or more hosts, or on more than half of the hosts → high. Changed certificates count as
changed hosts.

The admin can make the rules stricter (11): this setting comes after 0.2; 0.2 uses these defaults.

Technical defaults (step 0.2b): the FSM and the preview calculate the effects with one function
(`fsm.Preview`, and `runOperations` in `ApplyChangeSet` version 2): the same operation code in the transaction of
the change set, the compiler model from `internal/statemodel` (also used by the server for the configurations)
before and after the operations. The API port is a setting of each node, not part of the state: the effects use
the canonical port 4242 (`statemodel.CanonicalAPIPort`), so that the effects hash is the same on each node. The
preview runs in a transaction that it rolls back.

## Approvals and the step-up

| Class | Approvals |
|-------|-----------|
| low | the author (self-approval) |
| medium | the author, with a step-up |
| high | the author with a step-up; if the network has two or more active users with `owner` or `admin`, also a different one of them with a step-up |
| critical | as high; with only one such user, the author with a step-up (the first second admin must be possible) |

- **Step-up proof** (as for `SetOwnCredential`, 15): an approval of class medium or higher contains the session of
  the approver (`Approval.session`, the node-signed session token). The FSM checks it with `verifySession`: the
  session of an active node, of the approver and the device that signed the approval, not revoked, and with a
  step-up that is valid at the approval time.
- **Effects in the approval** (ADR-0027 item 11): `Approval.effects_hash` must be the hash that the FSM calculates
  (`policy.Effects.Hash`, with the compiler version). Each rebase makes all approvals invalid (question 70).
- **Break-glass** (ADR-0035): instead of the second approver, the change set can have a `root_approval`: the same
  approval body (user ID empty), signed by the offline root key with the purpose `break-glass`. The author must have
  the role `owner`. The FSM checks the key against `root_pubkey` of the current manifest, and records a security
  alert in the audit log.
- Technical defaults (step 0.2e): the root approval comes with `ApproveChangeSet` (`root_approval`) of an active
  owner, with a step-up; an owner who approved already (for example, the author) can approve again with it, and the
  new approval replaces the recorded one. The root approval is part of the revision hash (`ApplyChangeSet`
  `root_approval`). The server writes the audit event `alert.break_glass`, a warning in the log, and the metric
  `magrathea_security_alerts_total{kind="break_glass"}`. CLI: `magrathea change approve -root-key <file>
  [-root-passphrase-file <file>] <ID>` (the passphrase is asked in a terminal).

## Raft commands

- **`ApplyChangeSet` version 2**: as version 1 (16, 15), plus the effects check, the risk class and the approvals
  above, and the optional `root_approval`. After the first version-2 change set of a network, the FSM refuses
  version 1 (a flag in the state). Thus, old log entries replay with the rules of version 1, and an upgraded
  network can not fall back to self-approval.
- Technical defaults (step 0.2c): four-eyes uses the state **before** the operations (the number of active
  owners and admins, and the roles of the approvers): else a change that removes the second admin would pass with
  the author alone. Only active users count. The flag is the column `networks.min_change_set_version` (state
  migration 2, the first migration after a release). The step-up is checked with the time of the command.
- **`ProposeChangeSet`** (signed by the author): a change set that does not have enough approvals yet. The FSM
  checks the signatures, the rebase rule and the effects, stores it as `proposed` with its effects hash and risk
  class, and records the approval of the author.
- **`ApproveChangeSet`** (signed by the approver): adds an approval to a proposed change set. When the approvals are
  sufficient, the same command applies the change set (a new revision). A rejection (`Decision` reject) ends the
  proposal (`rejected`).
- **Risk classes from release 0.14** (F18 of plan 30, question 151; feature gate `check/risk-groups`): the
  membership of a group that is a source in the policy is high; a join token for another user is high. Technical
  defaults: `SetGroupMembers` of a source group, and `SetDeviceGroups`, `SetNodeGroups` and `PutProfile` with a
  source group in their list, are high (the source groups of the policy before and after the change set; also an
  unchanged membership: the safe side); `CreateToken` of the kind user for another user is high.
- **Who decides** (release 0.13, F17 of plan 30; feature gate `check/decision-roles`): a decision (approve or
  reject) on the change set of another user needs an active user with the role `owner` or `admin` (the roles that
  count as approvers). The rejection of a change set with the risk class medium or higher needs a step-up, as an
  approval does (without the passkey rule of question 133). The author can reject the own proposal without a role
  and without a step-up.
- A proposal expires after 7 days (`expired`, checked with the time of the leader).
- Technical defaults (step 0.2d): the server submits each change set as `ProposeChangeSet`; the FSM applies it at
  once when the approvals are sufficient, else stores it as `proposed`. The FSM checks the step-up of an approval
  with the time of the command that records it (a proposal can wait for days). It calculates the effects of a
  proposal in a SQLite savepoint and rolls back to it. `conflict` and `expired` are not stored: the server
  calculates them (the base revision, `expires_ms`), and the FSM refuses an approval in both cases. When an
  approval applies a proposal, the revision hash covers the change set with all approvals (an `ApplyChangeSet`
  message). A rejection uses `ApproveChangeSet` with the decision reject (the command type `REJECT_CHANGE_SET`
  stays unused). The CLI makes change sets that expire after 7 days. If the revision changes before
  it is applied, the proposal becomes `conflict`: the author makes a new change set on the new base (a rebase is a
  new body, question 70).

## CLI

- `admin …` and `change rollback` show the effects and the risk class before the submission (`PreviewChangeSet`). In an
  interactive terminal (stdin and stdout), they ask for a confirmation (`-yes`: no question); else (scripts, tests),
  they show the review and continue. The question is for the ease of use; the FSM checks the approvals. A change set
  that needs more approvals becomes a proposal: the CLI shows its ID.
- `magrathea change list -proposed`, `change show <id>` (operations, effects, risk class, approvals),
  `change approve <id>`, `change reject <id>`.
- Reading the change sets (`change list`, `change show`, the GUI, the TUI) needs a reading role (`owner`, `admin`,
  `approver`, `viewer`); a user without one sees only the own change sets (release 0.13, F02 of plan 30).
- `magrathea change approve -root-key <file> <id>`: break-glass on a machine with the root key file (asks for the
  passphrase); the owner's session is necessary.
- A step-up that is expired: the CLI asks for `magrathea login -step-up` (exists since Phase 1).

## Approval mode `approval` (question 80)

`EnrollDevice` version 1 supports it (a pending device). 0.2 adds: `admin device list` shows pending and
quarantined devices first, with their verification codes; `ApproveDevice` is medium (step-up). The audit event
`device.enrolled` and the metric `magrathea_devices{state="pending"}` exist.

## Implementation steps (roadmap, Phase 2)

1. 0.2a users and roles in the CLI; pending devices first.
2. 0.2b risk classes and effects in the API (`PreviewChangeSet`), the review in the CLI.
3. 0.2c `ApplyChangeSet` version 2 (effects, step-up, risk class), the version flag.
4. 0.2d proposals: `ProposeChangeSet`, `ApproveChangeSet`, reject, expiry, conflict; CLI.
5. 0.2e break-glass (`root_approval`, purpose `break-glass`); CLI.
6. 0.2f documentation (README, slides), a VM test with two admins, the release 0.2.0.
