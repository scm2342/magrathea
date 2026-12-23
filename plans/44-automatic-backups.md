# 44 – Automatic encrypted backups to targets (spool folder, S3, WebDAV)

This plan makes IDEA-0035 a design. The server nodes make the encrypted backup of ADR-0046 automatically, at an
interval, and send it to targets. The owner decided the scope on 2026-12-04 (questions 320 to 322, plans/06); this
plan gives the details and the technical defaults. ADR-0074 (Proposed) records the decision: the automatic path has
no human for each backup; the human decision is the approval of a target by the owners. The release is not set.

Status of the plan: the design. The owner decided its questions (plan 06, questions 320 to 322 and 331 to 334; §10).

## 1. Goals

- A recent backup exists without a human action. A backup that is too old gives an alert on each node.
- All users with a role, and all nodes, see where the backups go: the targets are in the replicated state
  (question 320). The hosts can have different admins.
- An insider can not send the state to a new target alone: only owners approve a change of a target, a new target
  waits before it becomes active, and all owners get a notice and can cancel it (question 320).
- A compromised node can not delete the history on a target that has the secure default (S3 with object lock or
  versioning, question 322).
- An admin can check a backup file without the age key (the key stays offline).
- No change of ADR-0050: the backup has no credential key and no keys of the nodes. The backup of the root key stays
  manual and offline.
- The reports of the devices (plan 65, release 0.53): the backup has the replicated state, thus the closed windows of
  the statistics (`report_windows`) and the read tickets, but not the identified values: they are in the local store
  of each node. A restore thus gives no identified values back (their retention is at most 90 days).

## 2. What exists (release 0.34)

- `magrathea admin backup -out <file>` (`internal/admin/backup.go`, `AdminService.Backup` in
  `internal/server/backup.go`): an owner with a step-up gets the backup. The node makes it (`makeBackup` in
  `internal/servernode/backup.go`: the newest checkpoint of ADR-0042, the attestations of the voters, the entries
  after the checkpoint) and encrypts it with age to the recipients (`internal/backup`). The audit event is
  `backup.made`. The file is the message `magrathea.backup.v1.Backup`, encrypted with age.
- The recipients: the operation `SetBackupRecipients` (47, critical, the author must be an owner; 1 to 8 age X25519
  recipients; `internal/fsm/backup.go`).
- The restore: `magrathea server recover -from-backup <file> -identity <file>` (`internal/servernode/restore.go`,
  `RecoverCluster` version 2 in `internal/fsm/restore.go`). It checks the state hash, the manifest chain and the
  attestations of a majority of the voters (`backup.Verify`). It removes the credentials (ADR-0050) and, from
  release 0.34 (S-101, the gate `check/fixes-0.34`), the other values that the lost credential key sealed.
- The webhooks (plan 41 §2.3, ADR-0068, ADR-0070 P-06, P-10): the URL rule of the state (`checkWebhookURL`,
  `WebhookAddrPermitted`), the client of the sender (no redirect, no proxy, the address rule at each connection, the
  own addresses refused, a timeout, a small answer that is never shown), the secrets sealed to the credential key
  (`credential.SealBytes`, opened only on a credential node), the node-local alerts (`RECORD_ALERT`, 52).

## 3. The design

### 3.1 The targets in the replicated state (question 320)

A target is a row of the state. The state has at most 4 targets for each network (a technical default).

| Kind | The fields in clear (all users with a role see them) | The sealed fields |
|------|------------------------------------------------------|-------------------|
| `spool` | the name of the target | none |
| `s3` | the name, the endpoint (`https://host[:port]`), the region, the bucket, the prefix, the addressing (`path` or `virtual`), the access key ID, a CA certificate (optional, PEM) | the secret access key |
| `webdav` | the name, the URL of the collection (`https://host[:port]/path/`), the user name, a CA certificate (optional, PEM) | the password |

- **The URL rules of the webhooks** (ADR-0068, P-10) apply to the endpoint and to the URL: HTTPS only, a host, no
  user information, no query, no fragment; a literal address must not be loopback, link-local, unspecified or
  multicast. Private ranges are permitted (question 292), also the overlay addresses of other hosts.
- **The location is in clear.** The webhook keeps only its origin in clear and seals the full URL (S-72), because a
  URL can contain a token. A target has no token in its location: the bucket, the prefix and the path are in clear,
  so that each user with a role sees where the backups go (question 320). The state machine refuses a path, a
  bucket or a prefix with characters outside `A-Za-z0-9._-/` (no `%`, no query).
- **No free path on the nodes.** The spool target has no path in the state. Each node has its spool folder in the
  host configuration (§3.6). Thus an approved change set can not make the nodes write to a path of its choice.
- **The secrets are sealed** to the credential key by the frontend (`credential.SealBytes`, as the webhook secret).
  Only a credential node opens them. The API never returns them; the backup has them only in the sealed form,
  without the credential key (ADR-0050).
- **A CA certificate** (optional) replaces the web PKI for one target, for example a NAS with a private CA. It is
  public data and is in clear. Without it, only the web PKI.
- **The rotation of the credential key** (plan 23, `RotateCredentialKey`) opens and seals the target secrets again,
  as the webhook secret (`TestRotationReseals`). The command must have exactly the records of the state; the target
  secrets are new records of it.
- **The restore** (`RecoverCluster` version 2) removes the sealed secrets of the targets (as S-101). A target with a
  secret gets the state `credentials-missing`; an owner sets the secret again (a change of a target, §3.2). The
  spool target continues at once.

### 3.2 The owner rule: a new approval rule (question 320, guard a)

Today the approvals depend only on the risk class (plan 19): a high or critical change set needs a second active
user with the role `owner` or `admin` when the network has two or more of them. The new rule is general: an
operation can have its own **approver role**.

- **The rule.** Each operation has an approver role: `admin` (the default: `owner` or `admin`, as today) or `owner`.
  The approver role of a change set is the strictest role of its operations. For the role `owner`:
  - the author must be an active owner (the operations of this plan already require it: `rolesRBAC`);
  - when the network has two or more active owners (the state before the change set, as four-eyes in plan 19),
    a second, different active owner must approve it, with a step-up;
  - with one active owner, the author with a step-up (as for the critical class: the first second owner must be
    possible). The documentation recommends two owners, and the frontends show a warning on a network with one
    owner and a remote target;
  - the approval of a user who is not an owner is refused with a clear message ("this change needs a second
    owner"); it does not count;
  - a root approval (break-glass, ADR-0035) replaces the second owner, with the security alert of ADR-0035.
- **The risk class stays.** The owner rule changes only who approves, not the step-up, the passkey policy (question
  133), the effects or the human approval of MCP proposals (F31).
- **The operations with the owner rule** (this plan): `SetBackupTarget`, `RemoveBackupTarget`, a `SetBackupPolicy`
  that makes the waiting time shorter, and (question 331, 44-A in §10) `SetBackupRecipients`.
- **For later.** A later plan can give the owner rule to other operations (for example `SetWebhook`, the audit
  export, `SetCredentialNodes`). Each such change needs its gate and a decision of the owner.
- **Code.** The table of the approver roles is in `internal/fsm/review.go`, next to `operationsRisk`; the preview
  (`PreviewChangeSet`) returns it, so that the review shows "needs: a second owner". `settle` and `fourEyesBefore`
  in `internal/fsm/changeset_v2.go` count the owners for a change set with the role `owner`.

### 3.3 The waiting time and the notice (question 320, guard b)

- **The waiting time.** A new or changed remote target (`s3`, `webdav`) becomes active only after the waiting time.
  The default is 72 hours; the range is 24 hours to 30 days (a setting of the policy, §3.4). Until then, its state is
  `pending` with the time of its end. The spool target has no waiting time: it sends nothing off the node, and the
  node has the state in clear.
- **The end of the waiting time** is the time of a freshness statement of the voters (ADR-0043), as the grace period
  of the device features (plan 23): one node can not end the waiting time early with a wrong clock. The leader
  submits the node command `BACKUP_STEP` with the newest freshness statement (about each hour); the state machine
  sets each pending target whose end is not after the time of the statement to `active`.
- **The notice.** At the commit of the change set, the state machine makes the webhook event
  `backup.target_pending` (the target, its location, the end, the authors). All frontends show a notice to each
  owner until the end: the CLI (`magrathea status` and `admin backup show` of an owner), the TUI, the web GUI (a
  banner on each page), the Android app (the admin functions) and the tray (a notification for an owner). The audit
  log has the change set. At the activation, the event `backup.target_active`.
- **The cancel.** Each active owner can cancel a pending target alone: the operation `CancelBackupTarget`, the risk
  class medium (a step-up), the author must be an owner, no second owner (a cancel only removes a risk). The target
  goes back to its value before the change (a new target: it goes). The event `backup.target_cancelled`.
- **Break-glass.** A change set with a root approval (ADR-0035) activates the target at once, with the security
  alert. This is for an emergency and for the time after a restore (question 333, 44-C in §10).
- **Generic.** The state has a table of pending activations (the object type, the ID, the end, the change set), not
  a column of the targets only. Thus a later operation with a waiting time uses the same table, the same step and
  the same notice.

### 3.4 The policy

The operation `SetBackupPolicy` (one row for each network):

| Field | Default | Range | Note |
|-------|---------|-------|------|
| `enabled` | off | on, off | off: no automatic backup; the manual backup stays |
| `interval` | 24h | 1h to 7 days | the time between two backups of the leader |
| `max_age` | 48h | the interval plus 1h, to 30 days | a node alerts when the last good backup is older |
| `waiting_time` | 72h | 24h to 30 days | §3.3 |

- The risk class is high (four-eyes of plan 19). A shorter waiting time also needs the owner rule (§3.2): it weakens
  guard b. `enabled` off makes the event `backup.disabled` and a notice to the owners.
- The automatic backup needs the recipients (`SetBackupRecipients`) and at least one active target.

### 3.5 Which node makes the backup (question 321)

- **Only the Raft leader.** The leader checks each minute: when the newest good backup of a target is older than the
  interval, it makes one backup (`makeBackup`, then the file of §3.7) and sends it to each active target. A new
  leader reads the records of the state and continues; it does not repeat a backup that the old leader recorded.
- **The record.** After each upload, the leader submits the node command `RECORD_BACKUP` (node-signed): the target,
  the result (`ok` or `failed` with a fixed reason: `connect`, `tls`, `auth`, `refused`, `server`, `credentials`,
  `size`), the revision of the state, the Raft index of the last entry, the checkpoint index, the time, the node, the
  object name, the size and the SHA-256 of the file. The state machine accepts it only from an active voter, checks
  the time (`fresh`, `notAhead`, S-69), and refuses it for a target that is not active. The state keeps the newest
  good record of each target and the last 50 records of each target. No text of the target goes into the state (as
  P-10: the answer is never shown).
- **The audit.** Each upload is an audit event: `backup.uploaded` or `backup.upload_failed`, the actor
  `node:<name>`, the target and the object name (question 320, guard c).
- **Retries.** After a failure, the leader tries again with a backoff from 1 minute to 1 hour. It records each
  failure. The first failure after a good backup makes the webhook event `backup.failed`; then at most one event
  each 24 hours for one target.
- **The leader and the credential node.** The secrets open only on a credential node. A voter is a credential node by
  default (plan 07, plan 23), and the leader is a voter. When the leader is not a credential node, it sends only to
  the spool target and records `credentials` for the other targets; the alert follows. The frontends warn when a
  voter is not a credential node and a remote target exists (question 332, 44-B in §10).
- **The alert on each node.** Each node reads the newest good record from its replica. When it is older than
  `max_age`, the node shows it in the metrics and submits the node-local alert `alert.backup_stale` through
  `RECORD_ALERT` (at most once an hour, as the other alerts). Thus a leader that stops the backups does not stop the
  alert.
- **The manual backup** (`admin backup`) stays: an owner with a step-up, the audit event `backup.made`. New:
  `magrathea admin backup run` (an owner with a step-up) asks the leader for an automatic backup now (for example
  after the activation of a target).

### 3.6 The targets (question 322)

- **The common client.** One package `internal/egress` has the client of the webhook sender (the dialer with the
  address rule, no proxy, no redirect, TLS 1.2 or newer, the timeouts, a limit of 4 KiB for an answer that is never
  shown). The webhook sender and the backup targets use it. An optional CA certificate of a target replaces the
  roots of the web PKI for that target.
- **The object name.** `<prefix><network>-<time>-r<revision>-i<index>.mgbackup`, for example
  `magrathea/home-20261204T020000Z-r812-i90311.mgbackup` (the time in UTC). The name is new for each backup: a
  target never gets an overwrite.
- **Spool folder.** The host configuration sets the folder: the flag `-backup-spool <dir>` of `magrathea server run`,
  the NixOS option `services.magrathea.server.backupSpool` (default `/var/lib/magrathea-server/backup-spool`, mode
  0750, the group `magrathea-backup`; the files 0640). The node writes a temporary file, syncs it and renames it.
  The node keeps the newest 7 files of its own name pattern and deletes the older ones (else a stopped external tool
  fills the disk of a server node). An external tool (rclone, restic, borg) runs as a member of `magrathea-backup`
  and takes the files. A spool target in the state with no folder on the leader gives the reason `refused`. The
  folder is on the node that was the leader at that time: the external tool runs on each server node.
- **S3 and compatible storage.** A minimal client in `internal/egress/s3`: only `PutObject` (and `HeadObject` for the
  check of §3.9), AWS Signature Version 4 with the payload hash, `Content-MD5` and `x-amz-checksum-sha256` (a bucket
  with object lock requires a checksum). No AWS SDK (A10). The secure default in the documentation: a bucket with
  versioning and object lock (the default retention of the bucket, for example 30 days in the mode `COMPLIANCE`), and
  credentials of the node that permit only `s3:PutObject` (and `s3:GetObject` for the check of §3.9) on the prefix.
  The retention and the deletion of old versions are rules of the bucket, not of Magrathea. The frontends show a
  warning when a target is not marked as "object lock: yes" by the owner (a field in clear; the node can not check
  it with put-only credentials).
- **WebDAV.** `PUT` with basic authentication and `If-None-Match: *`; no `MKCOL` (the admin makes the collection).
  The frontends show a warning at each change and on the status: "The credentials of the nodes can delete and
  change the backups on this target."
- **Not a target:** git (IDEA-0035: binary files, a repository that only grows, a force-push), commands of the host
  (no "after the backup, run X" in the state).

### 3.7 The file: integrity without decryption

- **The format.** A new file format version: the magic line `MGBACKUP2\n`, then a signed header (protobuf
  `magrathea.backup.v1.FileHeader`, signed by the node key with the new purpose `backup-file`), then the age data
  of today. The header has: the network fingerprint, the node ID, the time, the revision, the last index, the
  checkpoint index, the state hash of the checkpoint, the attestations of the voters, the manifest chain (public
  data, signed by the root and the voters), the SHA-256 and the size of the age data, and the fingerprints of the
  recipients.
- **`magrathea backup verify <file> -fingerprint <network fingerprint>`** (offline, no session; not in the minimal
  build). It checks without the age key: the manifest chain from the fingerprint, the node of the signature in
  that chain, the signature of the header, the hash and the size of the age data, and the attestations of a majority
  of the voters of the checkpoint for the state hash of the header. It prints the network, the node, the time, the
  revision and the indexes. With `-identity <file>`, it also decrypts and runs `backup.Verify`, and checks that the
  content has the state hash of the header.
- **The restore** (`server recover -from-backup`) reads the old format (only age) and the new one. It shows the
  network, the time, the revision and the node, and asks for a confirmation (`-yes` for a script): nobody restores an
  old backup by mistake. A header that differs from the content stops the restore.
- **The manual backup** writes the new format too. A node signs only files that it made.
- **What the target sees.** The target and its operator see the header: the network fingerprint, the node names and
  endpoints of the manifest chain, the times and the sizes. They do not see the state.

### 3.8 Monitoring

- Metrics (plan 12): `magrathea_backup_last_success_timestamp_seconds{target}` and
  `magrathea_backup_max_age_seconds` (each node, from the state), `magrathea_backup_uploads_total{target,result}` and
  `magrathea_backup_size_bytes{target}` (the leader), `magrathea_backup_targets{state}` (`pending`, `active`,
  `credentials-missing`).
- Alert rules (`contrib/monitoring/prometheus/alerts.yml`, the NixOS module), each with `runbook_url`:
  `MagratheaBackupTooOld` (the age of the newest good backup is more than `max_age`) and
  `MagratheaBackupTargetPending` (a target waits; information for the owners).
- Webhook events (new kinds of `internal/hookevent`): `backup.target_pending`, `backup.target_active`,
  `backup.target_cancelled`, `backup.disabled`, `backup.failed`, `alert.backup_stale`, `alert.backup_missing`
  (§3.9). The text has fixed words and IDs (P-05); the location is in the objects.

### 3.9 The check of a second node (A6)

A compromised leader can record a good backup that it did not send. When the credentials of a target permit
`HeadObject` (S3) or `HEAD` (WebDAV), another active credential node checks the newest good record once in each
interval: the object exists with the size of the record. A difference gives `alert.backup_missing`. The check is a
field of the target (`check: on|off`, default on for S3 and WebDAV); with `off` or without the permission, the
status says "not checked". The spool can not be checked from another node.

### 3.10 Frontends (question 320, guard c)

All frontends show the targets, their state (with the end of the waiting time), the newest good backup of each
target and its age.

| Frontend | Show | Change |
|----------|------|--------|
| CLI | `magrathea admin backup show`; `magrathea status` of an owner has the notice | `admin backup target set <name> -kind s3 ...`, `target remove`, `target cancel`, `admin backup policy`, `admin backup run`, `backup verify` |
| TUI | the page Backup | set, remove, cancel, policy |
| Web GUI | Advanced: Backup; the banner of a pending target | set, remove, cancel, policy, run |
| Android | the admin functions: the status and the notice | cancel |
| MCP | a read tool `backup_status` | none (the secrets are not for an AI agent) |

The frontends seal the secrets with the credential public key before the submission, as for the webhook.

## 4. Security

| Attacker (plan 39) | Before | With this plan |
|--------------------|--------|----------------|
| A5, one owner or admin | one owner with a step-up downloads a backup; the recipients need four-eyes (owner or admin) | a target needs two owners and waits 72 hours with a notice to all owners; each owner can cancel it alone; all users with a role see it. With 44-A, the recipients also need two owners |
| A5, two owners together | — | they can set a target and recipients. Stays (written down). The waiting time, the notice and the audit make it visible |
| A6, one compromised node | it has the state in clear; it can send it anywhere | no change for the exfiltration. It can not delete the history on S3 with object lock and put-only credentials; a false file fails `backup verify` (no majority of attestations); a stop of the backups gives the alert of the other nodes; a false record gives `alert.backup_missing` (§3.9). On WebDAV it can delete (the warning) |
| A8, the operator of a target | — | it sees the encrypted files and the header (§3.7); it can withhold or delete them (the alert of §3.9 finds a deletion); it can give an old file at the restore (the restore shows the time and the revision) |
| A2 | — | TLS with the web PKI or the CA of the target; SigV4 does not send the secret |
| A10 | — | no AWS SDK and no WebDAV library: a minimal client with the test vectors of AWS |
| A1 | — | no new listener |

- **SSRF.** A target is a request of each leader to a URL of the state. The rules of the webhooks apply (§3.1, §3.6),
  and the owner rule and the waiting time come before the first request. The answer is never shown and never goes
  into the state.
- **ADR-0014.** Each control is on the server nodes (the state machine) and on the target (object lock), not on a
  client.
- **ADR-0002.** The secure default: the spool folder needs no secret; S3 with object lock is the documented default
  for a remote target; WebDAV is permitted with a warning (question 322). Conflict written down: WebDAV gives ease
  of use and less resilience against A6.
- **What stays.** Two owners together can exfiltrate the state (encrypted to their recipient) to their target after
  the waiting time. A compromised credential node has the secrets of the targets (as the webhook secret). On a
  network with one owner, that owner alone can do it after the waiting time (the warning, plan 39).
- Plan 39 gets a row "The automatic backup" in §4 and the changes of A5, A6 and A8.

## 5. Compatibility and the feature gate (plan 23)

- New operations: `SetBackupTarget`, `RemoveBackupTarget`, `CancelBackupTarget`, `SetBackupPolicy` (the gates
  `op/<n>`, the next free numbers at the implementation).
- New node commands: `BACKUP_STEP` and `RECORD_BACKUP` (`cmd/<n>/1`).
- The owner rule on `SetBackupRecipients` (if 44-A): the gate `check/owner-approval` (an old voter would apply such a
  change set with the approval of an admin).
- The new kinds of `RECORD_ALERT` and of the webhook (`SetWebhook` refuses an unknown kind today): the gate
  `check/backup-events`.
- The restore that removes the target secrets, and the rotation that seals them again: under the gate of the
  operations (a network without the gate has no targets).
- The file format: `server recover -from-backup` of this release reads both formats. An older binary can not read
  the new format: the release notes say it.
- The test of the gate (`TestSettingSinceFeatures`, the tests of `features.go`) covers each new feature.

## 6. Tests

Go tests through the API (each with the failing test first where it fixes a gap):

- `internal/fsm`: `TestBackupTarget` (the URL rule, the characters, at most 4 targets, the sizes of the sealed
  fields, the spool target without fields), `TestOwnerApproval` (two owners: an owner and an admin are refused, two
  owners apply; one owner: the author with a step-up; the approval of an admin does not count; a mixed change set
  takes the strictest role; break-glass replaces the second owner), `TestBackupWaiting` (pending until a freshness
  statement after the end; a wrong clock of the leader does not end it; cancel by one owner; cancel by an admin is
  refused; break-glass activates at once; the spool target is active at once), `TestRecordBackup` (only an active
  voter, not for a pending target, the newest good record, 50 records), `TestBackupPolicy` (the ranges, a shorter
  waiting time needs the owner rule), `TestRestoreClearsBackupSecrets`, the gate tests.
- `internal/server`: `TestBackupScheduler` (only the leader; the interval; a new leader continues from the state; the
  backoff; the leader without the credential key sends only to the spool), `TestBackupStaleAlert` (each node),
  `TestBackupSecondCheck` (§3.9), `TestRotationReseals` (extended with the target secrets), `TestBackupEvents`.
- `internal/egress`: `TestEgressAddrRule` (a table test, shared with the webhook), `TestSigV4` (the test vectors of
  the AWS Signature Version 4 test suite), `TestS3Put` and `TestWebDAVPut` (an `httptest` TLS server that checks the
  signature, the checksums and `If-None-Match`; no redirect is followed; the answer is not read beyond 4 KiB),
  `TestSpool` (the rename, the modes, the newest 7 files).
- `internal/backup`: `TestFileHeader` (the signature, the chain, the attestations; a changed age data, a file of
  another network, a node outside the chain and a header without a majority are refused), the old format.
- `cmd/magrathea`: `TestBackupVerifyCommand`, `TestBackupTargetCommands`; `internal/gui`: `TestBackupGUI` (the banner,
  the warning of WebDAV, the sealed secret never in a page); `internal/tui`: `TestBackupTUI`.
- Fuzz targets (in `check` with their seeds): `FuzzBackupFileHeader` (the parser of the file), `FuzzBackupTarget`
  (the rules of the state machine).
- **The VM test `backup-targets`** (`nix/tests/backup-targets.nix`): three server nodes with an offline root; a host
  `storage` with an S3-compatible server and a WebDAV server; the laptop of the owners alice and bob and of the admin
  carol; a webhook receiver (as the VM test `webhook`).
  - The S3 server: `versitygw` (in the pinned nixpkgs, version 1.9.0; the POSIX backend) with versioning and object
    lock. The first part of step d confirms that it supports object lock in the POSIX backend; else SeaweedFS (also
    in nixpkgs). Not MinIO: the pinned nixpkgs marks it with known vulnerabilities. Not Garage: it has no object
    lock.
  - The WebDAV server: the NixOS module `services.webdav` (the package `webdav`, version 5.11.9), with TLS from a test
    CA (the CA certificate of the targets).
  - The steps: carol and alice can not set a target; alice and bob set the S3 target; it is pending, the receiver
    gets `backup.target_pending`, the TUI and `status` of bob show the notice; bob cancels it; alice and bob set it
    again with a root approval (active at once); the WebDAV target (the warning in the output); the spool target;
    `admin backup run`; the three uploads, the audit events and the records; the leader stops, a new leader makes
    the next backup; `backup verify` on the laptop without the age key, and with a changed byte (refused); with the
    credentials of the node, a `DELETE` of an object (curl with `--aws-sigv4`) leaves the version in the bucket;
    the S3 server stops: the record `failed`, `backup.failed`, the metric; `server recover -from-backup` from the
    object of S3 on a new host (it shows the time and the revision), the targets have `credentials-missing`, the
    spool target continues.
  - The activation by the waiting time (72 hours) is not in the VM test: `TestBackupWaiting` tests it with the time
    of the freshness statements.
- The tests that are not automatic: AWS S3 and a Nextcloud server (tested by hand; plan 14 has the record).

## 7. Documentation

- `doc/admin/backups.md` (new; one topic, one page): the policy, the targets, the owner rule, the waiting time and the
  cancel, the setup of S3 with versioning, object lock and a put-only policy (an example policy of AWS IAM and of
  `versitygw`), WebDAV and its warning, the spool folder with rclone and restic, `backup verify`, the restore. The
  section Backup of `doc/admin/server-nodes.md` moves there (a link stays).
- `doc/admin/changes.md` and `doc/admin/users.md`: the owner rule (which changes need a second owner; two owners are
  recommended).
- `doc/admin/webhooks.md`: the new event kinds. `doc/admin/monitoring.md`: the metrics and the alerts.
- `doc/admin/runbooks.md`: "A backup is too old", "An unknown backup target waits", "A backup is missing on the
  target", and the restore with the new confirmation.
- `doc/frontends.md`: the backup in each frontend. `doc/installation.md`: the spool folder and the group
  `magrathea-backup` (the NixOS option, `magrathea install -server`).
- `README.md`: the status and the limits (two owners together; WebDAV).
- Plans: 07 and 08 (the backup), 12 (the metrics), 14 (the VM test), 16 (the file format, the purpose
  `backup-file`), 19 (the approver role in the table of the approvals), 39 (§4), 05 (the roadmap, when the release
  is set). The presentation (the ADR list).
- `contrib/`: the alert rules, sysusers (the group `magrathea-backup`), the unit (`-backup-spool`); the same in
  `nix/module.nix`.

## 8. Steps

| Step | Release | Content | Tests |
|------|---------|---------|-------|
| a | not set | the approver role and the owner rule (§3.2), the gate; `SetBackupRecipients` with 44-A | `TestOwnerApproval`, the gate tests |
| b | not set | the targets, the policy, the pending activations, `BACKUP_STEP`, `CancelBackupTarget`, the notices; the rotation and the restore of the secrets | `TestBackupTarget`, `TestBackupWaiting`, `TestBackupPolicy`, `TestRestoreClearsBackupSecrets`, `TestRotationReseals` |
| c | not set | the file format, the purpose `backup-file`, `backup verify`, the restore with the confirmation | `TestFileHeader`, `TestBackupVerifyCommand`, `FuzzBackupFileHeader` |
| d | not set | `internal/egress` (the webhook moves to it), the spool, S3 (SigV4), WebDAV; the check of `versitygw` | `TestEgressAddrRule`, `TestSigV4`, `TestS3Put`, `TestWebDAVPut`, `TestSpool`, `TestWebhookSender` |
| e | not set | the scheduler of the leader, `RECORD_BACKUP`, the audit, the metrics, the alert rules, the webhook events, the stale alert, the check of a second node | `TestBackupScheduler`, `TestBackupStaleAlert`, `TestBackupSecondCheck`, `TestBackupEvents` |
| f | not set | the frontends (CLI, TUI, web GUI, Android, MCP) | `TestBackupTargetCommands`, `TestBackupGUI`, `TestBackupTUI` |
| g | not set | the documentation, plan 39, the VM test, a security round (the skill `security-round`) | the VM test `backup-targets`, `check` |

The steps go in the order of the table. Step a can go into a release alone (it makes the recipients stricter).

## 9. Technical defaults (decided in this plan)

At most 4 targets; the waiting time 72 hours (24 hours to 30 days); the interval 24 hours; `max_age` 48 hours; the
backoff 1 minute to 1 hour; 50 records for each target; the newest 7 files in the spool; the spool folder and the
group `magrathea-backup`; the spool target without a waiting time; the location in clear and only the secret sealed;
the access key ID and the WebDAV user in clear; an optional CA certificate for each target; the object name; no
`MKCOL`; `If-None-Match: *` for WebDAV; the file format with a signed header and the manifest chain; `backup verify`
as an offline command; the manual backup in the new format; `admin backup run`; the cancel by one owner (risk
medium); the fixed reasons of a failure; the package `internal/egress`; MCP only reads.

## 10. Decided questions

The owner decided the four questions on 2026-12-04, as recommended (plan 06):

- **44-A** (question 331): `SetBackupRecipients` also needs the owner rule, and the uploads to the remote targets wait
  for the waiting time after a change of the recipients (the spool and the manual backup continue), with the same
  notice and cancel. A target and the recipients together are the path of an exfiltration.
- **44-B** (question 332): a leader that is not a credential node skips the remote targets, with an alert and a
  warning in the frontends; no lease to a credential node.
- **44-C** (question 333): a root approval (ADR-0035) activates a target at once, with the security alert.
- **44-D** (question 334): the check of a second node is on by default for S3 and WebDAV.

## The review of 2026-12-05 (release 0.37; questions 362, 371 to 373)

Release 0.37 has plan 44 with the three targets (question 362); ADR-0074 becomes Accepted at the implementation, and
ADR-0046 gets "Amended by ADR-0074" (the role owner). The corrections against the code of release 0.36:

- The numbers: the next free operations (from 84) and node commands (from 55) at step a; the migration from 59.
- The URL of a target: a new check `checkTargetURL` with `WebhookAddrPermitted` and a path (`A-Za-z0-9._-/`); the rule
  of the webhooks (only an origin, S-72) does not fit S3 and WebDAV.
- The common client `internal/egress`: the client of the webhooks with its test hooks moves there; the client of OIDC
  stays separate (another rule).
- `BACKUP_STEP` copies the pattern of `CONSENT_STEP` (the freshness statement, its own `*_step_ms`, the check of the
  gate of the command).
- The owner rule: a count of the owners (`owners()`) beside `admins()`; the approver role in the review and the
  preview; four-eyes stays the floor (question 371).
- The secrets of the targets are new fields of `RotateCredentialKey` (as the webhook, S-74), not records; the restore
  clears them under the new gate (the state `credentials-missing`).
- `RECORD_ALERT`: the object type `backup_target` (ID prefix `bkt_`), `alert.backup_stale` and `alert.backup_missing`
  under the gate.
- The spool: `/var/lib/magrathea-backup`, mode 2750 `magrathea:magrathea-backup`, files 0640 (the data directory of the
  server is 0750 and `ProtectSystem=strict`): tmpfiles, `ReadWritePaths=`, the NixOS option `server.backupSpool`, the
  units, `install -server` and the package `magrathea-server`.
- The header of a file has the current manifest chain (the node can rotate its keys after the checkpoint);
  `PurposeBackupFile` goes into `NodePurposes` of the signer.
- The scheduler checks the majority of the attestations before the upload (the reason `attestations`); the largest
  file is 1 GiB (the reason `size`; one PUT).
- Android: the notice and the cancel in the native tab Admin (a passkey or an IdP owner can not do a step-up in the
  WebView); all other changes through the web GUI in the app.
- Technical defaults: the old value of a target stays active while a change waits (a cancel restores it); S3 sends
  `If-None-Match: *`, `x-amz-checksum-sha256` and `Content-MD5`, path addressing; the second node check is the active
  credential node with the lowest ID that is not the leader, once each interval, recorded as `RECORD_BACKUP` of the kind
  `check`; the standard library only (SigV4 with the test vectors of AWS); the VM test with versitygw (object lock),
  SeaweedFS as the fallback, and `services.webdav`; the alert rules with promtool tests; the documentation in a new
  `doc/admin/backups.md`. The gates: the operations, `cmd/55/1`, `cmd/56/1`, `check/owner-approval`,
  `check/backup-events`.

Done (2026-12-05): step a. The approver role owner (`ownerOperation` and `ownerRule` in `internal/fsm/review.go`):
`SetBackupRecipients` has it. With two or more active owners (the state before the change), the change set needs the
approval of a second owner; `checkDecider` refuses the approval of a user without the role owner ("this change needs
a second owner"). With one owner, four-eyes stays the floor (question 371). Break-glass replaces the second owner. The
gate `check/owner-approval`. The preview returns `second_owner` (the field of `Effects`) and a warning; the TUI shows
"needs: step-up + a second owner". Tests: `TestOwnerApproval`, `TestReviewSecondOwner`.

Done (2026-12-05): step b. The operations 84 to 87 (`SetBackupTarget`, `RemoveBackupTarget`, `CancelBackupTarget`,
`SetBackupPolicy`) and the node command `BACKUP_STEP` (55) in `internal/fsm/backuptarget.go`; migration 59 (the tables
`backup_targets` and `pending_activations`, the columns of the policy). The ID prefix `bkt_`. `checkTargetURL` (the
endpoint of S3 without a path; the URL of a WebDAV collection ends with `/`). The applied value of a target stays active
while a change waits; a new target is only in `pending_activations`. A new secret or access key ID at the same location
does not wait (question 372); the spool target and break-glass apply at once. New recipients apply at once and wait for
the remote uploads (`RecipientsWaiting`, 44-A); a cancel restores the recipients of before. The leader submits
`BACKUP_STEP` with each new freshness statement when a waiting time ended (`Server.BackupStep`). The restore clears the
target secrets (`credentials-missing`) and the changes that wait; the rotation reseals them (`backup_secrets` of
`RotateCredentialKey`). The webhook kinds of §3.8 and the gate `check/backup-events`. Tests: `TestBackupTarget`,
`TestBackupWaiting`, `TestBackupPolicy`, `TestCredentialRotation` and `TestRestoreCluster` (extended). The
documentation follows with the frontends (step f) and `doc/admin/backups.md` (step g).

Done (2026-12-05): step c. The file format 2 (`internal/backup/file.go`: `Seal`, `Split`, `VerifyFile`, `Open`; plan
16), the purpose `backup-file` in `NodePurposes`. The manual backup writes it. `magrathea backup verify -fingerprint <fp>
[-identity <file>] <file>` (not in the minimal build, and not on the platforms without SQLite). The restore reads both
formats, shows the network, the time, the revision and the node before the question, and stops when the header differs
from the content. The header has the current manifest chain and the attestations of the voters of its current manifest
(the voters that `makeBackup` asks). Tests: `TestFileHeader`, `TestBackupVerifyCommand`, `FuzzBackupFileHeader` (in
`check` and `fuzz-long`), the VM test `restore`.

Done (2026-12-05): step d. The package `internal/egress` (one package, not a sub-package for S3): the client of the
webhook sender moved there (`egress.Client`, `AddrPermitted`, `OwnAddr`, `Drain`); the S3 client (`PutObject` with
`If-None-Match: *`, `Content-MD5`, `x-amz-checksum-sha256` and SigV4 over all headers, path addressing; `HeadObject`);
the WebDAV client (`PUT` with basic authentication and `If-None-Match: *`; `HEAD`); the spool (`WriteSpool`: a temporary
file, sync, rename, 0640, the newest 7 files of the network); the object name (`ObjectName`); the fixed reasons of a
failure. Tests: `TestEgressAddrRule`, `TestSigV4` (get-vanilla of the SigV4 test suite and the PUT and GET examples of
the S3 documentation), `TestS3Put`, `TestWebDAVPut`, `TestSpool`, the webhook tests of `internal/server`.

Done (2026-12-05): step e. `RECORD_BACKUP` (56, `internal/fsm/backuprecord.go`; migration 60: the table
`backup_records`, the column `failed_event_ms`): only an active voter, the time of the command (fresh, notAhead), only
for an applied target; a fixed reason; the newest good upload and the last 50 records of each target stay; the event
`backup.failed` after a good upload (or the first one), then at most each 24 hours; a check with the reason `missing`
gives `alert.backup_missing`. `RECORD_ALERT` has `alert.backup_stale` behind the gate `check/backup-events`, with the
object type `backup_target`. The scheduler (`internal/server/backupauto.go`, `BackupAutoStep` in the loop of the node):
on the leader one file for all targets that are due (the interval since the newest good upload; the backoff of 1 minute
to 1 hour after a failure), the check of the attestations and of the size (1 GiB) before the upload, the spool, S3
and WebDAV, the record, the audit events `backup.uploaded` and `backup.upload_failed` (the actor `node:<name>`), the
metrics; remote targets wait while new recipients wait (44-A); without the credential key the reason `credentials`
(44-B). On each node the stale alert. The check of a second node: the active voter with the credential key and the
lowest ID that did not make the newest good upload (not "that is not the leader": the uploader is the node to check),
once in each interval. The metrics of §3.8. The spool folder: `-backup-spool`, `/var/lib/magrathea-backup` (2750,
`magrathea:magrathea-backup`; the unit makes it in `ExecStartPre=+`, the NixOS option `server.backupSpool` with
tmpfiles), the group in sysusers. Tests: `TestRecordBackup`, `TestBackupScheduler`, `TestBackupStaleAlert`. The alert
rules and the runbooks come with the CLI (step f): the runbooks name its commands.

Done (2026-12-05): step f. The API: `AdminService.GetBackupStatus` (each user with a role; never a secret; the
warnings of WebDAV, of a bucket without object lock, of a target without the check, of one owner and of a voter without
the credential key) and `RunBackup` (an owner with a step-up). `admin backup run` on any node goes to the leader as
the node command `REQUEST_BACKUP` (57; the column `backup_run_ms`): the leader sends to each target whose newest upload
record is older. The CLI: `admin backup show`, `policy`, `target set|remove|cancel`, `run`. MCP: the read tool
`backup_status`. The TUI: the status and the notices in the tab Features (read only). The web GUI: Advanced, Backup
(the status, the forms of the targets and of the policy, the cancel, "Backup now") and an item of the waiting work on
the dashboard. The alert rules (`MagratheaBackupTooOld`, `MagratheaBackupTargetPending`, with promtool tests), the
runbooks and `doc/admin/backups.md`. Tests: `TestBackupStatus` (in `TestBackupScheduler`), `TestBackupGUI`, the TUI
test of the tab Features, the MCP parity, `TestGUICoversAdmin`.

Not in release 0.37 (moved to a later release, plan 48; the owner sees them in the summary): the notice in `magrathea
status` (a device command without a session), the notification of the tray, the native notice and cancel in the
Android tab Admin (the web GUI in the app has the dashboard and the page Advanced), the forms of the TUI (the TUI shows
the status; the changes are in the CLI and the web GUI), and a banner on each page of the web GUI (the dashboard has
the item).

Done (2026-12-05): step g. The VM test `backup-targets` (one server node with an offline root; the owners alice and
bob; the desktop of bob is also the storage: versitygw 1.9.0, the POSIX backend with versioning and object lock, and
`services.webdav`, both with a test CA given as `-ca-file`): with two owners the recipients and the policy wait for
the second owner; break-glass applies the recipients at once (else the remote uploads wait, 44-A, seen in the test);
the spool target; a new S3 target waits, the notice, bob cancels it; break-glass applies S3 and WebDAV; `admin backup
run`; the uploads to the three targets, the records, the audit event; `backup verify` on the laptop without the age
key, with the key, and a changed byte; a DELETE with the credentials of the nodes leaves the version; the S3 server
stops: the reason `connect` and the metric. Not in the VM test: three server nodes and a new leader, the check of a
second node (`TestBackupScheduler`), the restore from S3 (the VM test `restore` restores a file of format 2). Found
with it: the flags of `admin backup target set` after the name. Plan 39 has the row of the automatic backup.

## 11. Related

- Questions 320 to 322 and 331 to 334 (44-A to 44-D, §10).
- ADR-0074 (this design); ADR-0046 (changed for the automatic path), ADR-0050, ADR-0035 (break-glass, also for the
  waiting time with 44-C), ADR-0043 (the freshness statements), ADR-0062, ADR-0068 and ADR-0070 (the URL rules, the
  sealed secrets), ADR-0002, ADR-0014, ADR-0021.
- Plans 07, 08, 12, 14, 16, 19, 23, 30 (S-72, S-101), 39, 41 §2.3.
- IDEA-0035 (promoted by this plan); IDEA-0034 (a readable export for git is a different function; the owner rule can
  serve its managed scopes later).
