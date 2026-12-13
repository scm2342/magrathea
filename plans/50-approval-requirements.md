# 50 – Approval requirements for each risk class

This plan is the design of IDEA-0040. The owners set for each risk class what a change set needs. The requirements are
a **ratchet**: a stronger requirement applies at once, under the requirements of before; a weaker one waits, and each
admin or owner can stop it. ADR-0079 records the decision; the questions 396 to 403 are decided (2026-12-05). The
release is 0.38, before the soft release (question 403).

## 1. Today

The risk class of a change set comes from its operations and their effects (plan 19). The fixed rules
(`doc/admin/changes.md`):

| Class | Approval |
|-------|----------|
| low | the author |
| medium | the author with a step-up |
| high | the author with a step-up; with two or more owners or admins, also a second of them with a step-up |
| critical | as high; with one owner or admin, the author with a step-up |

Settings and rules that make it stronger: `auth step-up-critical` (a passkey for critical, or for high and critical;
question 133), `auth step-up-each-change` (question 141), the owner rule (a second owner for some operations, plan
44). Break-glass (ADR-0035): the offline root replaces the second person.

## 2. The requirement of a class

A requirement has these parts. Each part has an order from weak to strong.

| Part | Values (weak to strong) | Today |
|------|-------------------------|-------|
| `step_up` | none, login (10 minutes), each change (this change set), passkey (in the approval) | low: none; medium to critical: login |
| `approvers` | 0, 1, 2 (the persons other than the author) | low, medium: 0; high, critical: 1 when the network has two or more owners and admins |
| `approver_role` | admin or owner, owner | admin or owner (the owner rule for its operations) |
| `approver_step_up` | login, passkey | login |

- A requirement is **stronger or equal** when each of its parts is stronger or equal. A change that makes one part
  weaker is a **lowering**, also when it makes another part stronger.
- **The floor** is the rule of today (§1). A requirement can not be weaker than the floor. The owner rule stays for its
  operations.
- A higher class is never weaker than a lower class: the setting of a class is at least the setting of the class
  below it (the frontends set the higher classes with it, and show it).
- `auth step-up-critical` and `auth step-up-each-change` become parts of the table. The commands stay and set the
  table (question 401).

## 3. The way up

- A change of the table that is stronger or equal is **critical** (question 397). It needs the requirement of the
  class critical **of before**, not the new one.
- It applies with its revision.

## 4. The way down (question 398, the owner)

- A lowering is **critical** under the requirement of before. Then it **waits 72 hours** (a pending activation, as a
  new backup target, plan 44; the time of the voters, not the clock of one node).
- All owners and admins see a notice: the dashboard of the web GUI, the TUI, `magrathea change list`, the webhook
  event `approvals.lowering_pending`, the alert `MagratheaApprovalsLowering`.
- **Each active owner or admin can cancel it alone** (risk medium, with a step-up). The cancel needs no second person:
  one person who does not agree stops the lowering. The author can withdraw it.
- After 72 hours without a cancel, the new table applies.
- Break-glass (the offline root) replaces the approvers and the waiting time of a lowering, with the security alert
  to all admins, as for a new backup target (question 400). The root key should not be with one person: IDEA-0041.
- Not chosen: the consent of each owner and admin. One person who left, is on holiday or lost the device would block
  it for all time; and two persons could remove the others first.

## 5. Guards against a lock-out

- The FSM refuses a table that the network can not satisfy: more approvers than the active owners and admins (or
  owners, for `approver_role` owner) minus the author; a passkey for persons without a passkey (question 399).
- The FSM refuses a change that makes a class not satisfiable: the removal, the disable or the role change of an owner
  or admin, when the table then needs more persons than there are. The review says why. Break-glass with the offline
  root stays the way out.

## 6. The frontends

- The review of each change set shows the requirement of its class (as today "needs: a second owner").
- `magrathea admin approvals show|set`, the web GUI (Settings → Approvals), the TUI (view Settings) and MCP
  (`approvals_status`, read-only; MCP does not propose a change of the approval requirements: plan 55 §3,
  question 447).
- The documentation: `doc/admin/changes.md` (the table) and a runbook "A lowering of the approvals waits".

## 7. The state and the gate

- The table is in the state (a new operation of the change set, the gate `check/approval-requirements`). Without the
  gate, the rules of §1 apply. The waiting time of a lowering is a part of the table (default 72 hours, 24 to 720
  hours; a longer time is the way up; question 402).
- The FSM computes the requirement of each change set from the table of its revision. The waiting lowering uses the
  pending activations of plan 44 (`BACKUP_STEP` takes them at the time of the freshness statements).

## 7a. Technical defaults of the implementation (the agent, 2026-12-06)

- The step-up of the approvers has the same values as the step-up of the author (none, login, each-change, passkey);
  the floor of both at low is none, so that the floor is the rule of §1.
- The floor value 1 of the approvers at high and critical stays conditional (two or more owners and admins); a
  value above the floor is absolute and has the guard of §5. A guard counts the author: n approvers need n + 1
  persons of the role.
- A change set of only `CancelApprovalLowering` has the floor of medium (the author with a step-up), also under a
  stronger table: each owner or admin cancels alone.
- `SetApprovalRequirements` needs the role owner; a new table replaces a lowering that waits.
- The commands of §2 (q401) set the step-up parts of all classes by their meaning (the floor; each-change when
  `step_up_each_change` is on; a passkey for the classes of the policy); the approvers stay. The state keeps the two
  old settings in step with the table (the rules of the passkeys read them).
- The guard of the users applies to a change after which a class has a problem that it did not have before (by class
  and kind); a table change on each problem. Such a change set does not apply with approvals: the review shows a
  warning, the proposal waits, and only break-glass applies it (a refusal of the preview would block the way out,
  found in the VM test `governance`). A direct ApplyChangeSet is refused with the reason.
- The TUI shows the table in the tab Features (with the backups), not in a view Settings; the webhook kinds are
  `approvals.lowering_pending`, `approvals.lowering_active` and `approvals.lowering_cancelled`; the metric is
  `magrathea_approvals_lowering_until_timestamp_seconds` (0: none).
- The passkeys (§5): while the table has a passkey part (also only for the approvers, or below high), the last
  passkey of an owner or admin stays, and `SetAuthMethods` can not turn off `webauthn`, as the old rule of the
  passkey policy (question 133).

## 8. Questions

396 (the parts of a requirement and their values), 397 (the class of the way up), 398 (the way down), 399 (the
guards), 400 (break-glass and the waiting time), 401 (the old settings), 402 (the waiting time: fixed or a setting),
403 (the release).

## 9. Tests

- FSM: each part up and down; a lowering waits, a cancel by one admin stops it, it applies after 72 hours of the
  voters; the guards; the requirement of before for the change of the table.
- API: a change set of class high under a table with two approvers needs both approvals; a lowering through
  break-glass applies at once and gives the security alert.
- VM test `governance`: two owners, a stronger table, a lowering that one admin cancels.

## 10. Related

IDEA-0040, IDEA-0041, ADR-0079, ADR-0035, ADR-0074; plans 19, 44, 47, 48.
