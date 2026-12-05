# ADR-0074: Automatic encrypted backups to targets, approved by the owners

- Status: Accepted (2026-12-05, release 0.37: plan 44, questions 362 and 371 to 373)
- Date: 2026-12-04

## Context

ADR-0046 gives an encrypted backup of the replicated state: `magrathea admin backup` of an owner with a step-up,
encrypted with age to the recipients of the network. A manual backup is easy to forget, and after the loss of all
server nodes only a backup and the offline root make the network again (plan 08). IDEA-0035 proposes that the server
nodes make the backup automatically and send it to targets.

The automatic path has no human for each backup. ADR-0046 says that a backup needs the role owner (with a step-up,
plan 30). A target is also a request of each node to a URL of an admin: the risk of the webhooks (ADR-0068, SSRF).
The target and the recipients together are a path to send the state out of the network.

The owner decided (2026-12-04, questions 320 to 322): the targets and their credentials are in the replicated state,
so that all admins and all nodes see where the backups go; three guards; only the Raft leader makes the backup;
the targets are a spool folder, S3 (and compatible storage) and WebDAV. Plan 44 has the design.

## Decision

- **The automatic backup.** When an owner policy turns it on, the Raft leader makes the backup of ADR-0046 at an
  interval and sends it to each active target. The state records each upload (the target, the result, the revision,
  the indexes, the time, the node, the object, the size and the hash). A new leader continues from the records.
- **The approval of the target replaces the approval of each backup.** For the automatic path, the human decision is
  the approval of the target, the recipients and the policy, not each backup. This changes the point of ADR-0046 "It
  needs the role owner" (with the step-up of plan 30) for the automatic path only. The manual backup keeps it.
- **The targets are in the replicated state** with their credentials: the location in clear for all users with a
  role; the secrets sealed to the credential key (as the webhook secret). Kinds: `spool` (a folder of the host
  configuration; the state has no path), `s3` (a minimal SigV4 client, no AWS SDK) and `webdav` (with a warning: the
  credentials of a node can delete). No git target, no command of the host.
- **Guard a, the owner rule.** A new approval rule: an operation can have the approver role `owner`. Then the author is
  an owner and, when the network has two or more active owners, a second, different owner approves with a step-up;
  the approval of a user who is not an owner does not count. A root approval (ADR-0035) replaces the second owner.
  The rule applies to each change of a target and to a shorter waiting time. Other operations can get it later, each
  with a decision and a gate.
- **Guard b, the waiting time.** A new or changed remote target becomes active only after a waiting time (default 72
  hours, at least 24 hours), measured with the freshness statements of the voters (ADR-0043). All owners get a notice
  (the frontends and a webhook event); each owner can cancel it alone. The spool target has no waiting time.
- **Guard c, the visibility.** Each upload is an audit event; all frontends show the targets, their state and the
  newest good backup.
- **The URL rules of the webhooks** (ADR-0068, ADR-0070 P-10) apply to the targets: HTTPS, no user information, the
  address rule at each connection, no redirect, no proxy, an answer that is never shown.
- **Integrity without decryption.** The node signs a header of each file (the purpose `backup-file`); `magrathea
  backup verify` checks the file, the revision and the attestations of the voters without the age key. The restore
  shows the time and the revision and asks for a confirmation.
- **Monitoring.** Each node alerts when the newest good backup is older than the maximum age (a metric, the alert
  `alert.backup_stale`, an alert rule). Another credential node checks that the newest object exists, when the
  credentials permit it.
- **No change** of ADR-0050: the backup has no credential key and no keys of the nodes. A restore removes the sealed
  secrets of the targets. The backup of the root key stays manual and offline.

## Consequences

- A recent backup exists without a human action, and a missing one gives an alert on each node.
- One owner or one admin can not send the state to a new target alone on a network with two owners. Two owners
  together can, after the waiting time and with a notice; this stays. On a network with one owner, the owner can do
  it alone after the waiting time (the frontends warn; two owners are recommended).
- A compromised node has the state in clear already; it gets the secrets of the targets (as the webhook secret). It
  can not delete the history on S3 with versioning or object lock and put-only credentials; it can on WebDAV (the
  warning, ADR-0002: a conflict of ease of use and resilience, written down).
- The operator of a target sees the encrypted files and their header (the network fingerprint, the nodes and their
  endpoints, the times, the sizes).
- New code: the approver role in the state machine, the targets, two node commands, the file format, a minimal S3 and
  WebDAV client in a shared package with the webhook client, frontends. Each new operation and command has its gate
  (plan 23).
- Attackers of plan 39: A5 (the owner rule, the waiting time), A6 (no deletion on S3 with object lock; the check of a
  second node), A8 (the operator of a target), A2 (TLS), A10 (no AWS SDK). Plan 39 §4 gets a row.
- Follow-up: plans 07, 08, 12, 14, 16, 19, 39; the documentation of plan 44 §7.
- Decided on 2026-12-04 (questions 331 to 334, plan 44 §10): `SetBackupRecipients` also needs the owner rule, and
  remote uploads wait for the waiting time after a change of the recipients; a leader without the credential key
  skips the remote targets with an alert; a root approval activates a target at once; the check of a second node is
  on by default for S3 and WebDAV.

## Related ideas

- IDEA-0035 (automatic encrypted backups to targets): promoted by this ADR. The ADR does not follow its first
  recommendation (the targets in the host configuration): the owner decided question 320.
- IDEA-0034 (declarative configuration): the owner rule can serve its managed scopes later; the readable export for
  git is a different function and stays in the idea.
- IDEA-0036 (OpenTofu provider): a target can not come from a file without the approval of the owners in a frontend
  (question 318); the provider can propose it.
