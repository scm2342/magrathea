# Changes and audit

Each change of the network is a **change set**: a list of operations that the device of the author signs. When it
is applied, it becomes a **revision**; the revisions form a hash chain.

A change set and an approval need an active device of the author: the state machine accepts only the signature of such a
device. A login on a device of another user, of a profile or of a server node can only read. The node refuses the review
on such a device at once ("this device belongs to …"); make the change on a device of your own (for example your laptop
or the Android app). The frontends show this before you try: the web GUI shows "Read only." with the reason on each page
and hides the forms that make a change (the login, the step-up, your own credentials, the debug mode and the exit node
of this device stay), the TUI shows "read only" in the header and gives the reason for each action key, and the Admin
tab of the Android app shows the reason and disables its buttons. The node checks each change anyway.

## The review

Before a change applies, each frontend shows the review: the risk class, the effects (for example
`user:alice gets tcp/22 on 3 hosts`), the hosts that get a new configuration or certificate, and warnings. In a
terminal, the CLI asks for a confirmation on stderr: type `y` or `yes`. `-yes` (for example
`magrathea admin -yes …`) skips the question, but the review is still shown. Without a terminal (a script or a
pipe) and without `-yes`, the CLI refuses the change or the approval: nothing changes. A script gives `-yes`
(`magrathea admin -yes …`, `magrathea change -yes approve|rollback …`, `magrathea consent backup-key attest -yes
…`). `magrathea change rebase` and `magrathea config propose` only make a proposal: they show the review and do not
ask; the approval asks.

The exit code of a CLI command that makes a change set: 0 when it applied (also when its cluster manifest waits for
the signatures of the voter nodes: they sign it automatically), 3 when it became a proposal that waits for approvals
(refer to "Four-eyes" below; also a proposal that waits for the passkey of its author in the web GUI), 1 for an
error, 2 for a wrong use of the command. `change rebase` and `config propose` end with 0 when they made the
proposal.

## Risk classes and approvals

| Class | Examples | Approval |
|-------|----------|----------|
| low | rename a device, make a group, a token for one own device, a policy that only removes grants | the author |
| medium | approve, suspend or revoke a device, set the groups of a device, a profile, a policy that adds grants on fewer than 10 hosts | the author, with a step-up |
| high | disable a user, enable a user with a role (when all server nodes have `check/fixes-0.43`), revoke 5 or more devices, routes, exit nodes, a token for another user, a policy that adds grants on 10 or more hosts | the author with a step-up; with two or more owners or admins, also a second of them with a step-up |
| critical | server nodes, the authentication settings, roles | as high; with only one owner or admin, the author with a step-up |

The class of a policy comes from its effects; the review shows the class before you confirm.

- **Step-up**: a login with the password and the TOTP code (or a passkey) in the last 10 minutes. Renew it with
  `magrathea login -step-up`. The settings of [Users and authentication](users.md#step-up-policies) can make it
  stronger.
- **Four-eyes**: a change that needs a second owner or admin becomes a **proposal**. The second one reviews and
  approves it:

  ```sh
  magrathea change list -proposed
  magrathea change show <change set ID>
  magrathea change approve <change set ID>        # or: reject
  ```

  A rejection of the proposal of another user of risk medium or higher also needs a step-up. The author can withdraw
  the own proposal (`reject`, without a step-up) when all server nodes have release 0.40 or later.
  A proposal expires after 7 days. Each user has at most 10 open proposals on the current revision, and a proposal
  expires at most 30 days after it was made: the network refuses more when all server nodes have the feature
  `check/fixes-0.43`. When all server nodes have `check/fixes-0.45`, the limit counts the open proposals on each
  revision, also a proposal in conflict (rebase or withdraw it, below), and a new proposal of a user deletes the
  expired proposals of this user. When all server nodes have `check/fixes-0.46`, a new proposal also keeps only the
  10 newest proposals that this user withdrew, and deletes the older ones. A proposal that another user rejected
  stays. Each user can submit 120 change sets and approvals at once, then one each second
  ([the limits of the API](monitoring.md#limits-of-the-api)).
- **A proposer** (a CI job; refer to
  [The network configuration as a document](config.md#a-proposer-documents-from-a-ci-job)): its change set needs the
  approval of an active owner or admin with a step-up for this change set, at each risk class; four-eyes counts
  humans only. When all server nodes have `check/fixes-0.45`, each approval needs the stronger step-up of the class
  in the approval requirements (of the author or of the approvers, for example a passkey).
- **A managed object type** (refer to [Managed scopes](config.md#managed-scopes)): a change set without a document of
  the type waits as a proposal, and only break-glass applies it.
- **Owner rule**: some changes need a second **owner** when the network has two or more active owners: the approval
  of an admin is refused. These are the backup recipients, a backup target and its removal, a shorter waiting time of
  the backups, the cancel of new backup recipients (refer to [Backups](backups.md)), a new owner, the role owner given
  or taken, and a change of the state of an owner (disable, remove). With one owner, an owner or an admin approves
  them as for four-eyes. The review shows "needs: a second owner". Give the network two owners.
  The rule applies when all server nodes have the feature `check/owner-approval` (refer to
  [Server nodes](server-nodes.md#upgrade)).
- **Conflict**: a proposal is for one revision. When another change came first, propose it again at the current
  revision, and approve the new one: `magrathea change rebase <ID>`, then `magrathea change approve <new ID>`. The
  rebase first withdraws the old proposal (it stays readable), so that the new one also fits at the limit of open
  proposals. A proposal in conflict that you do not want any more: `magrathea change
  reject <ID>` (the author, or an owner or admin). When a server node is older than release 0.40, the network refuses
  these rejections, and the old proposal stays until it expires.
- **Break-glass**: an owner approves a high or critical change alone with the offline root key, when no second
  admin is available. All admins see an alert:
  `magrathea change approve -root-key /media/usb/magrathea-root.key <ID>`, or `-root-detached` when the root key is
  on another machine (`magrathea root sign` there shows the hash of the change set; compare it with
  `magrathea change show <ID>`).

The TUI (view Changes) and the GUI (page Changes) show the proposals with a badge, and approve or reject them
after the same review. The decision signs only the change set that the review showed: when the
server node gives another change set for the ID, the frontend refuses ("changed since the review; read it again").
`magrathea change approve` shows the review of the change set that it signs, and refuses a change set with another
ID.

## Approval requirements

The owners can make the rules of each risk class stronger. A **requirement** of a class has four parts:

| Part | Values (weak to strong) | The rules above |
|------|-------------------------|-----------------|
| The step-up of the author | `none`, `login` (a login in the last 10 minutes), `each-change` (the password and the TOTP code, or a passkey, for this change set), `passkey` (in the approval) | low `none`; medium to critical `login` |
| The approvals of other persons | 0, 1, 2 | high and critical: 1, only when the network has two or more owners and admins |
| The role of the approvers | `admin-or-owner`, `owner` | `admin-or-owner` (the owner rule for its changes) |
| The step-up of the approvers | as the step-up of the author | as the author |

A value above the rules is absolute: for example 1 approver at medium needs a second person also in a network with
few owners and admins. The rules above are the floor: a requirement can not be weaker. A higher class is never weaker
than a lower class: `set` makes the classes above it at least as strong.

```sh
magrathea admin approvals show
magrathea admin approvals set high -approvers 2 -approver-step-up passkey
magrathea admin approvals set critical -role owner -waiting 168h
magrathea admin approvals cancel
```

- **Stronger:** a table that is stronger or equal in each part is a critical change under the requirements that
  apply before it. It applies at once.
- **Weaker (a lowering):** a table that is weaker in one part, or has a shorter waiting time, is a critical change
  under the requirements before it. Then it **waits** for the waiting time (default 72 hours, 24 to 720 hours; the
  time of the voters, not the clock of one node). All owners and admins see a notice: `admin approvals show`, the
  dashboard of the web GUI, the TUI (tab Features), the webhook event `approvals.lowering_pending` and the alert
  `MagratheaApprovalsLowering`. **Each owner or admin can cancel it alone** (`admin approvals cancel`: the step-up of
  medium and no second person, also under a stronger table). A new table replaces a lowering that waits.
- **Break-glass** with the offline root replaces the approvers and the waiting time: a lowering applies at once, and
  all admins see the security alert. Keep the root key away from the daily admins.
- **Guards:** a table that the network can not satisfy (more approvers than the owners and admins of the role, minus
  the author; a passkey that too few owners and admins have), or a change of the users (a role, a disable, a removal)
  after which a class can not be satisfied, does not apply with approvals: the review shows a warning, and the change
  set waits as a proposal. Add the persons first, or approve it with break-glass. The guards check the active table
  and a lowering that waits.
- **Passkeys:** while a class needs a passkey (of the author or of the approvers, also in a lowering that waits), the
  method `webauthn` can not be turned off, and a passkey can not be removed when then too few owners and admins have
  one (with two or more owners and admins, the approver of a class needs a passkey too). Set a table without a
  passkey first (a lowering: it waits).
- The settings `auth step-up-critical` and `auth step-up-each-change` (refer to [Users and
  authentication](users.md#step-up-policies)) set the step-up parts of all classes. To turn one off is a lowering: it
  waits.
- The review of each change set shows what its class needs ("Needs: step-up + two more owners or admins").
- The table can change when all server nodes have the feature `check/approval-requirements` (refer to [Server
  nodes](server-nodes.md#upgrade)). Before it, the rules above and the step-up settings apply as they are.

## Revisions and rollback

```sh
magrathea change list            # the newest revisions; the hash chain is checked
magrathea change show 42         # the operations of a revision and its undo operations
magrathea change rollback 42     # a new change set that reverts revision 42 (with its review)
```

A rollback is a normal change set with its own risk class. A revocation can not be rolled back.

## Audit log

```sh
magrathea admin audit list -since 24h
```

The audit events (logins, enrollments, applied change sets, key rotations, rollbacks of configurations, and more)
are replicated to all server nodes. The newest events show some seconds later. The TUI has the view Audit (24
hours). The page Audit of the GUI shows 24 hours by default; its field "Span" sets another span (for example 30d), as
`magrathea admin audit list -since`.

The events are in a hash chain: each event has a number and a hash over the hash of the event
before it and its own content. `audit list` checks the chain of the events that it shows (`Hash chain: … links
checked`); a changed, removed or inserted event gives a warning and the exit code 1. The state hash of the
checkpoints (attested by the voters) also covers the audit log, so one node can not change its copy unnoticed.

The server nodes keep the audit events for 365 days (the default). Each hour, the leader deletes the older events.
The time for this comes from a statement that a majority of the voters signed, not from the clock of one node: one
compromised node can not delete the history. The first remaining event links to the last deleted one, so the rest
of the chain stays checkable. To change the time (at least 30 days):

```sh
magrathea admin audit retention 730    # 2 years (medium risk)
magrathea admin audit retention 90     # less than 365 days: high risk
```
