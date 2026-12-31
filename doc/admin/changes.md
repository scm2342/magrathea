# Changes and audit

Each change of the network is a **change set**: a list of operations that the device of the author signs. An applied
change set becomes a **revision**; the revisions form a hash chain.

The diagram shows the states of a change set. The sections below give the rules of each step.

```mermaid
stateDiagram-v2
    state "the review in the frontend" as review
    state "applied: a new revision" as applied
    state "approved: waits for the voters" as approved
    [*] --> review: the author makes a change
    review --> [*]: not confirmed, or refused by the nodes (nothing changes)
    review --> applied: signed, and the approval of the author is sufficient
    review --> proposed: signed, but more approvals are necessary
    review --> approved: signed and sufficient, with a change of the cluster manifest
    proposed --> applied: the approvals are sufficient, or break-glass
    proposed --> approved: sufficient, with a change of the cluster manifest
    approved --> applied: the voters sign the manifest
    proposed --> rejected: another user rejects, or the author withdraws
    proposed --> expired: the expiry (also a proposal in conflict that nobody rebased)
    applied --> [*]
```

A change set and an approval need an active device of the author: the state machine accepts only the signature of
such a device. Make the change on your own device, for example your laptop or the Android app. A login on another
device can only read ([Read-only devices](#read-only-devices)).

## The review

Before a change applies, each frontend shows the review: the risk class, the effects (for example
`user:alice gets tcp/22 on 3 hosts`), the hosts that get a new configuration or certificate, and warnings.

- In a terminal, the CLI asks for a confirmation on stderr: type `y` or `yes`.
- A critical change also asks for the name of its object. A second approver (four-eyes) or a step-up for this change
  replaces this question. After `y`, type the last argument of the command, for example `alice` for
  `magrathea admin user remove alice`. For a command without an argument, type `yes`. The TUI asks in the same way;
  the web GUI asks for the name of the object.
- `-yes` skips the question; the CLI still shows the review. A script gives `-yes` before or after the subcommand
  (`magrathea admin -yes …`, `magrathea admin user remove -yes alice`, `magrathea change approve -yes <ID>`,
  `magrathea config manage -yes …`, `magrathea consent backup-key attest -yes …`).
- Without a terminal (a script or a pipe) and without `-yes`, the CLI refuses the change or the approval: nothing
  changes.
- `magrathea change rebase` and `magrathea config propose` only make a proposal: they show the review and do not ask.
  The approval asks.

The exit codes of a command that makes a change set are 0 (applied), 3 (a proposal that waits for approvals) and 4
(refused). All codes are in [Frontends](../frontends.md#exit-codes). These cases are special:

- 0 also when the cluster manifest of the change set waits for the signatures of the voter nodes. The voter nodes sign
  it automatically.
- 0 for `change rebase` when it made the proposal.
- 3 also for a proposal that waits for the passkey of its author in the web GUI.
- 4 for `change approve` when its change set does not apply because of a guard.

## Risk classes and approvals

| Class | Examples | Approval |
|-------|----------|----------|
| low | rename a device, make a group, a token for one own device, a policy that only removes grants | the author |
| medium | approve, suspend or revoke a device, set the groups of a device, a profile, a policy that adds grants on fewer than 10 hosts | the author, with a step-up |
| high | disable a user, enable a user with a role, revoke 5 or more devices, routes, exit nodes, a token for another user, a policy that adds grants on 10 or more hosts | the author with a step-up; with two or more owners or admins, also a second of them with a step-up |
| critical | server nodes, the authentication settings, roles | as high; with only one owner or admin, the author with a step-up |

The class of a policy comes from its effects. The review shows the class before you confirm.

**Step-up** is a login with the password and the TOTP code (or a passkey) in the last 10 minutes. Renew it with
`magrathea login -step-up`. A login through an IdP is a step-up only when the IdP asked for the credentials in this
login (`auth_time`). A session of the IdP in the browser is not a step-up. The settings of
[Users and authentication](users.md#step-up-policies) can make it stronger.

### Approve a proposal

A change that needs a second owner or admin (four-eyes) becomes a **proposal**. To approve or reject it, you need the
role `owner` or `admin`, and the step-up of the risk class (the table above). Some changes need an `owner`
([The owner rule](#the-owner-rule)).

1. List the proposals:

   ```sh
   magrathea change list -proposed
   ```

2. Read the review of the proposal:

   ```sh
   magrathea change show <change set ID>
   ```

3. Approve it, or reject it:

   ```sh
   magrathea change approve <change set ID>        # or: magrathea change reject <change set ID>
   ```

4. Check the result: `magrathea change list` shows the new revision.

The TUI (view Changes) and the web GUI (page Changes) show the proposals with a badge. They approve or reject them
after the same review.

**The decision signs only the change set that the review showed.** When the server node gives another change set for
the ID, the frontend refuses ("changed since the review; read it again"). `magrathea change approve` shows the review
of the change set that it signs, and refuses a change set with another ID.

The rules of proposals:

- A rejection of the proposal of another user of risk medium or higher needs a step-up. The author can withdraw the
  own proposal (`reject`, without a step-up).
- A proposal expires after 7 days. It expires at most 30 days after it was made.
- Each user has at most 10 open proposals. The limit counts the open proposals on each revision, also a proposal in
  conflict. The network refuses more.
- A new proposal of a user deletes the expired proposals of this user. It also keeps only the 10 newest proposals that
  this user withdrew, and deletes the older ones. A proposal that another user rejected stays.
- Each user can submit 120 change sets and approvals at once, then one each second
  ([the limits of the API](monitoring.md#limits-of-the-api)).

### Conflicts and rebase

A proposal is for one revision. When another change came first, propose it again at the current revision, and approve
the new one:

```sh
magrathea change rebase <ID>
magrathea change approve <new ID>
```

The rebase first withdraws the old proposal (it stays readable), so the new one fits in the limit of open proposals.
To remove a proposal in conflict that you do not want, run `magrathea change reject <ID>` (the author, or an owner or
admin).

### The owner rule

When the network has two or more active owners, some changes need a second **owner**. The approval of an admin is
refused. These changes are:

- the backup recipients, a backup target and its removal, a shorter waiting time of the backups, the cancel of new
  backup recipients ([Backups](backups.md));
- a new owner, the role owner given or taken;
- a change of the state of an owner (disable, remove).

With one owner, an owner or an admin approves them as for four-eyes. The review warns: "this change needs the approval
of a second owner (an admin can not approve it)". Give the network two owners.

### Proposers and managed object types

- **A proposer** (a CI job; refer to
  [The network configuration as a document](config.md#a-proposer-documents-from-a-ci-job)): its change set needs the
  approval of an active owner or admin with a step-up for this change set, at each risk class. Four-eyes counts
  humans only. Each approval needs the stronger step-up of the class in the
  [approval requirements](#approval-requirements) (of the author or of the approvers, for example a passkey).
- **A managed object type** (refer to [Managed scopes](config.md#managed-scopes)): a change set without a document of
  the type waits as a proposal, and only break-glass applies it.

### Break-glass

When no second admin is available, an owner approves a high or critical change alone with the offline root key.
**All admins see an alert.**

```sh
magrathea change approve -root-key /media/usb/magrathea-root.key <ID>
```

Use `-root-detached` when the root key is on another machine: `magrathea root sign` there shows the hash of the change
set. Compare it with `magrathea change show <ID>`.

## Approval requirements

The owners can make the rules of each risk class stronger. A **requirement** of a class has four parts:

| Part | Values (weak to strong) | The rules above |
|------|-------------------------|-----------------|
| The step-up of the author | `none`, `login` (a login in the last 10 minutes), `each-change` (the password and the TOTP code, or a passkey, for this change set), `passkey` (in the approval) | low `none`; medium to critical `login` |
| The approvals of other persons | 0, 1, 2 | high and critical: 1, only when the network has two or more owners and admins |
| The role of the approvers | `admin-or-owner`, `owner` | `admin-or-owner` (the owner rule for its changes) |
| The step-up of the approvers | as the step-up of the author | as the author |

- A value above the rules is absolute: for example, 1 approver at medium needs a second person also in a network
  with few owners and admins.
- The rules above are the floor: a requirement can not be weaker.
- A higher class is never weaker than a lower class: `set` makes the classes above it at least as strong.

```sh
magrathea admin approval show
magrathea admin approval set high -approvers 2 -approver-step-up passkey
magrathea admin approval set critical -role owner -waiting 168h
magrathea admin approval cancel
```

The review of each change set shows what its class needs ("Needs: step-up + two more owners or admins").

### Stronger and weaker requirements

- **Stronger:** a table that is stronger or equal in each part is a critical change under the current requirements.
  It applies at once.
- **Weaker (a lowering):** a table that is weaker in one part, or has a shorter waiting time, is a critical change
  under the current requirements. Then it **waits** for the waiting time (default 72 hours, 24 to 720 hours). The end
  of the waiting time is the time of the voters, not the clock of one node.
- All owners and admins see a lowering that waits: `admin approval show`, the dashboard of the web GUI, the TUI (tab
  Features), the webhook event `approvals.lowering_pending` and the alert `MagratheaApprovalsLowering`.
- **Each owner or admin can cancel a lowering alone** with `admin approval cancel`. The cancel needs the step-up of
  medium and no second person, also under a stronger table.
- A new table replaces a lowering that waits.
- **Break-glass** with the offline root replaces the approvers and the waiting time: a lowering applies at once, and
  all admins see the security alert. **Keep the root key away from the daily admins.**
- The settings `auth step-up-critical` and `auth step-up-each-change` (refer to [Users and
  authentication](users.md#step-up-policies)) set the step-up parts of all classes. To turn one off is a lowering: it
  waits.

### Guards

Some changes do not apply with approvals. The review shows a warning, and the change set waits as a proposal. Add the
persons first, or approve it with break-glass. The guards check the active table and a lowering that waits. These
changes are:

- a table that the network can not satisfy: more approvers than the owners and admins of the role, minus the author,
  or a passkey that too few owners and admins have.
- a change of the users (a role, a disable, a removal) after which a class can not be satisfied.

### Passkeys in the requirements

While a class needs a passkey (of the author or of the approvers, also in a lowering that waits):

- the method `webauthn` can not be turned off.
- a passkey can not be removed when then too few owners and admins have one. With two or more owners and admins, the
  approver of a class needs a passkey too.

To remove these limits, set a table without a passkey first (a lowering: it waits).

## Revisions and rollback

```sh
magrathea change list            # the newest revisions; the hash chain is checked
magrathea change show 42         # the operations of a revision and its undo operations
magrathea change rollback 42     # a new change set that reverts revision 42 (with its review)
```

A rollback is a normal change set with its own risk class. A revocation can not be rolled back. A critical rollback
asks for the revision number as the name of its object ([The review](#the-review)): `magrathea change rollback 42`
asks for `42` after `y`.

## Audit log

```sh
magrathea admin audit list -since 24h
```

All server nodes replicate the audit events (logins, enrollments, applied change sets, key rotations, rollbacks of
configurations, and more). The newest events show some seconds later. The TUI has the view Audit (24 hours). The
page Audit of the GUI shows 24 hours by default; its field "Span" sets another span (for example 30d), as
`magrathea admin audit list -since`.

The events form a hash chain: each event has a number and a hash over the hash of the event before it and its own
content. `audit list` checks the chain of the events that it shows (`Hash chain: … links checked`). A changed,
removed or inserted event gives a warning and the exit code 1. The state hash of the checkpoints (attested by the
voters) also covers the audit log, so one node can not change its copy unnoticed.

The server nodes keep the audit events for 365 days (the default). Each hour, the leader deletes the older events.
The time comes from a statement that a majority of the voters signed, not from the clock of one node: one
compromised node can not delete the history. The first remaining event links to the last deleted one, so the rest of
the chain stays checkable. To change the time (at least 30 days):

```sh
magrathea admin audit retention 730    # 2 years (medium risk)
magrathea admin audit retention 90     # less than 365 days: high risk
```

## Read-only devices

A login on a device of another user, of a profile or of a server node can only read. On such a device, the node
refuses the review at once ("this device belongs to …"). The node checks each change, but the frontends show the
limit before you try:

- The web GUI shows "Read only." with the reason on each page and hides the forms that make a change. The login, the
  step-up, your own credentials, the debug mode and the exit node of this device stay.
- The TUI shows "read only" in the header and gives the reason for each action key.
- The Admin tab of the Android app shows the reason and disables its buttons.

## Networks with older server nodes

Some rules apply only when all server nodes have a feature ([Server nodes](server-nodes.md#upgrade)):

- `enable` of a user with a role is high: `check/fixes-0.43`.
- The limit of 10 open proposals and the expiry at most 30 days after a proposal was made: `check/fixes-0.43`.
  Without `check/fixes-0.45`, the limit counts only the open proposals on the current revision.
- A new proposal deletes the expired proposals of its user: `check/fixes-0.45`.
- A new proposal keeps only the 10 newest withdrawn proposals of its user: `check/fixes-0.46`.
- The approval of a proposer needs the stronger step-up of the approval requirements: `check/fixes-0.45`.
- The owner rule: `check/owner-approval`.
- The approval requirements can change: `check/approval-requirements`. Before that, the rules of the risk classes and
  the step-up settings apply.
- The author withdraws the own proposal, and a user rejects a proposal in conflict: release 0.40 or later on all
  server nodes. Before that, the network refuses these rejections, and the old proposal stays until it expires.
