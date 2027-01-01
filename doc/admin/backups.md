# Backups

The server nodes make encrypted backups of the replicated state. An owner can download one manually ([Backup and
recovery](recovery.md#backup)). This page is about the automatic backups: the leader makes one and sends it to the
**targets**: the spool folder of the nodes, S3 (or a compatible storage) and WebDAV.

A backup has no node keys and no credential key. Only the holders of the age keys of the **recipients** can read it.
Keep these keys offline.

## Set up the automatic backups

You need the role `owner`. With two or more active owners, a second owner must approve most of these changes (refer
to [Who can change the backups](#who-can-change-the-backups)).

1. Set the recipients: the age keys that can read the backups. Post-quantum keys are described in
   [Post-quantum recipients](recovery.md#post-quantum-recipients).

   ```sh
   magrathea admin backup recipients age1pq1…
   ```

2. Add at least one target, for example the spool folder of the server nodes or an S3 bucket
   ([The targets](#the-targets)):

   ```sh
   magrathea admin backup target put spool -kind spool
   ```

3. Turn on the automatic backups ([The policy](#the-policy)):

   ```sh
   magrathea admin backup policy -enabled on
   ```

4. Optional: make a backup to each target now. This needs an owner with a step-up, and it is possible at most once in
   10 minutes.

   ```sh
   magrathea admin backup run
   ```

5. Check the result. The output shows the policy, the targets, the newest backups and the notices:

   ```sh
   magrathea admin backup show
   ```

A new S3 or WebDAV target becomes active only after the waiting time (default 72 hours,
[A new remote target waits](#a-new-remote-target-waits)). The spool target is active immediately.

## The policy

```sh
magrathea admin backup policy -enabled on -interval 24h -max-age 48h -waiting 72h
```

| Setting | Default | Range |
|---------|---------|-------|
| `-enabled` | off | on, off (off: no automatic backups; the manual backup stays) |
| `-interval` | 24h | 1h to 168h: the time between two backups of a target |
| `-max-age` | 48h | the interval plus 1h, to 720h: older than this, each node alerts |
| `-waiting` | 72h | 24h to 720h: the waiting time of a new remote target |

Flags that you do not give keep their values. The automatic backups also need the recipients and at least one active
target.

## The targets

```sh
magrathea admin backup target put spool -kind spool
magrathea admin backup target put offsite -kind s3 -endpoint https://s3.eu-central-1.amazonaws.com \
    -region eu-central-1 -bucket acme-magrathea -prefix home/ -access-key AKIA… -secret-file s3-secret.txt -object-lock
magrathea admin backup target put nas -kind webdav -endpoint https://nas.example.org/backups/ -user magrathea \
    -secret-file dav-password.txt -ca-file nas-ca.pem
magrathea admin backup target remove nas
```

- At most 4 targets. A name has a-z, 0-9 and `-` (at most 32 characters); `recipients` is reserved. You can not
  change the kind of a target: remove it and set a new one.
- The endpoint and the URL: HTTPS only, without user information, query and fragment. Not a loopback, link-local or
  multicast address (private addresses are permitted). A redirect is a failure.
- `-ca-file`: the CA certificate of the target (PEM). It replaces the web PKI for this target, for example for a NAS
  with a private CA.
- The file name on the target: `<prefix><network>-<time UTC>-r<revision>-i<index>.mgbackup`. Each backup has a new
  name; the nodes never overwrite a file (`If-None-Match: *`).

### The spool folder

Each server node has the spool folder `/var/lib/magrathea-backup` (mode 2750, the group `magrathea-backup`; the NixOS
option `services.magrathea.server.backupSpool`, the flag `-backup-spool` of `magrathea server run`). The leader writes
the file there and keeps the newest 7 files of the network. Because the leader changes, collect the files on **each**
server node with an external tool, as a user in the group `magrathea-backup`:

```sh
sudo usermod -aG magrathea-backup restic
sudo -u restic restic -r sftp:backup@store.example.org:/magrathea backup /var/lib/magrathea-backup
```

`apt purge magrathea-server` keeps the folder.

### S3

The nodes send only `PutObject` (and `HeadObject` for the check of a second node), signed with AWS Signature Version
4, with the checksums that object lock needs, and with path addressing (`https://endpoint/bucket/key`).

The secure default: a bucket with versioning and object lock (a default retention, for example 30 days in the mode
`COMPLIANCE`), and credentials that permit only these actions on the prefix. Then a compromised node can not delete
the history. Mark such a target with `-object-lock`. The node can not check it; without the flag, the frontends show a
warning. An example policy of AWS IAM:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": ["s3:PutObject", "s3:GetObject"],
    "Resource": "arn:aws:s3:::acme-magrathea/home/*"
  }]
}
```

The retention and the deletion of old versions are rules of the bucket, not of Magrathea.

### WebDAV

`PUT` with basic authentication, into an existing collection (the nodes do not make it). The credentials of the nodes
can also delete and change the files, so the frontends show a warning. Prefer S3 with object lock.

## Who can see and change the backups

- **The recipients and the targets are in the replicated state.** Each user with a role sees them: `magrathea admin
  backup show`, the TUI (tab Features), the web GUI (Advanced: Backup) and MCP (`backup_status`). The state has the
  location of each target in clear.
- **The secret of a target is sealed.** The secret (the S3 secret access key or the WebDAV password) is sealed to the
  credential key for this target only. Only the credential nodes can read it. A node opens no other sealed value as
  the secret of a target, and no frontend shows it.

### Who can change the backups

- Only owners change the recipients, the targets and the policy.
- With two or more active owners, these changes need the approval of a second **owner** (the
  [owner rule](changes.md#risk-classes-and-approvals)): a change of a target or of the recipients, and a shorter
  waiting time.
- The risk classes: a remote target and the recipients are critical. The spool target, the removal of a target and the
  policy are high.
- Give the network two owners. With one owner, that owner alone can send the state to a new remote target after the
  waiting time. The frontends show a warning.

### A new remote target waits

- A new or moved S3 or WebDAV target applies only after the **waiting time** (default 72 hours). Until then, the old
  value stays active.
- All owners see a notice: the dashboard of the web GUI, the webhook event `backup.target_pending` and the alert
  `MagratheaBackupTargetPending`.
- **Each owner can cancel it alone** (risk medium): `magrathea admin backup target cancel <name>`.
- The end of the waiting time is the time of the voters, not the clock of one node.
- New recipients also wait for the uploads to the remote targets. The spool and the manual backup use them
  immediately. To cancel the new recipients, run `magrathea admin backup target cancel recipients`. This brings back
  the previous recipients. Because it changes the active recipients, it needs a second owner.
- These changes do not wait: the spool target; a new secret or access key ID at the same location; a change set with
  the approval of the offline root (break-glass, with the security alert).

## The leader and the second node

The leader sends the backups, and a different voter checks them. The diagram shows one round to a remote target:

```mermaid
sequenceDiagram
    participant L as Raft leader
    participant R as Replicated state
    participant T as Target (S3 or WebDAV)
    participant C as A different credential voter
    Note over L: Each minute: which targets are due?
    Note over L: Make one file<br/>check: a majority of the voters attested the checkpoint<br/>open the secret of the target with the credential key
    L->>T: Upload the file
    L->>R: Record the upload (a good record names a new file)
    Note over C: Once in each interval
    C->>T: Does the newest object exist with its size?
    C->>R: Record the check (a missing object: an alert)
```

- Each minute, the Raft leader checks the targets. A target is due when its newest good backup is older than the
  interval. The leader makes one file for all due targets, checks that a majority of the voters attested the
  checkpoint, and sends it. After a failure, it tries again after 1 minute, then at intervals of up to 1 hour.
- A leader that is not a credential node sends only to the spool; the remote targets record the reason
  `credentials`. Make the voters credential nodes.
- Each upload is a record in the state (the node, the object, the size, the result and a fixed reason) and an audit
  event (`backup.uploaded`, `backup.upload_failed`). The state keeps the newest good backup and the last 50 records
  of each target.
- **The check of a second node:** once in each interval, a different credential voter checks that the newest object
  of each remote target exists with its size. A missing object gives the alert `MagratheaBackupMissing`, the audit
  event `backup.check_failed` and the webhook event `alert.backup_missing`. `-no-check` turns the check off for a
  target (for credentials that can not read).

## Monitoring

- Metrics: `magrathea_backup_last_success_timestamp_seconds{target}`, `magrathea_backup_max_age_seconds`,
  `magrathea_backup_targets{state}`, `magrathea_backup_check_ok{target}` (each node, from the state),
  `magrathea_backup_uploads_total{target,result}` and `magrathea_backup_size_bytes{target}` (the leader). Refer to
  [Monitoring](monitoring.md).
- Alerts: `MagratheaBackupTooOld`, `MagratheaBackupMissing` and `MagratheaBackupTargetPending`
  (`contrib/monitoring/prometheus/alerts.yml`).
- Webhook events: `backup.target_pending`, `backup.target_active`, `backup.target_cancelled`, `backup.disabled`,
  `backup.failed`, `alert.backup_stale`, `alert.backup_missing` ([Webhooks](webhooks.md)).
- Runbooks: [A backup is too old](runbooks-backups-and-services.md#a-backup-is-too-old), [An unknown backup target
  waits](runbooks-backups-and-services.md#an-unknown-backup-target-waits), [A backup is missing on the
  target](runbooks-backups-and-services.md#a-backup-is-missing-on-the-target).

## Check and restore

To check a file (also without the age key) and to restore it, refer to [Restore from a
backup](recovery.md#restore-from-a-backup):

```sh
magrathea backup verify -fingerprint 033bc0c0… home-20261204T020000Z-r812-i90311.mgbackup
```

The changes after the time of the backup, also the revocations, are not in the restored state: refer to
[the runbook](runbooks-backups-and-services.md#after-a-restore-from-a-backup).

After a restore, the remote targets have the state `credentials-missing`: set their secrets again (no waiting time).
The spool target continues immediately.
