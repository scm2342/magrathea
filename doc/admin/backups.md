# Backups

The server nodes make encrypted backups of the replicated state. An owner can download one manually ([Server
nodes](server-nodes.md#backup)). This page is about the automatic backups: the leader makes one and sends it to the
**targets**: the spool folder of the nodes, S3 (or a compatible storage) and WebDAV.

A backup has no node keys and no credential key. Only the holders of the age keys of the **recipients** can read it.
Keep these keys offline.

## The rules

- **The recipients and the targets are in the replicated state.** Each user with a role sees them: `magrathea admin
  backup show`, the TUI (tab Features), the web GUI (Advanced: Backup) and MCP (`backup_status`). The state has the
  location of each target in clear. The secret of a target (the S3 secret access key or the WebDAV password) is
  sealed to the credential key for this target only: only the credential nodes can read it, a node opens no other
  sealed value as the secret of a target, and no frontend shows it.
- **Only owners change them.** With two or more active owners, a change of a target or of the recipients, or a
  shorter waiting time, needs the approval of a second **owner** (the
  [owner rule](changes.md#risk-classes-and-approvals)). A remote target and the recipients are critical; the spool
  target, the removal and the policy are high. Give the network two owners: with one owner, that owner alone can send
  the state to a new remote target after the waiting time (the frontends show a warning).
- **A new remote target waits.** A new or moved S3 or WebDAV target applies only after the **waiting time** (default
  72 hours). Until then, the old value stays active, and all owners see a notice: the dashboard of the web GUI, the
  webhook event `backup.target_pending` and the alert `MagratheaBackupTargetPending`. **Each owner can cancel it
  alone** (medium): `magrathea admin backup target cancel <name>`. The end of the waiting time is the time of the
  voters, not the clock of one node.
- **New recipients also wait** for the uploads to the remote targets (the spool and the manual backup use them
  immediately). To cancel: `magrathea admin backup target cancel recipients`. This brings back the previous
  recipients; because it changes the active recipients, it needs a second owner.
- **No waiting time:** the spool target; a new secret or access key ID at the same location; a change set with the
  approval of the offline root (break-glass, with the security alert).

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

Flags that you do not give keep their values. The automatic backups also need the recipients (`magrathea admin
backup recipients age1pq1…`, post-quantum keys: [Backup](server-nodes.md#backup)) and at least one active target.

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
  of each target. A good record must name a new file: its name has the revision and the index of the record, and the
  index is after the newest good backup of the target.
- **The check of a second node:** once in each interval, a different credential voter checks that the newest object
  of each remote target exists with its size. A missing object gives the alert `MagratheaBackupMissing`, the audit
  event `backup.check_failed` and the webhook event `alert.backup_missing`. `-no-check` turns the check off for a
  target (for credentials that can not read).
- `magrathea admin backup run` (an owner with a step-up) asks the leader for a backup to each target now; at most once
  in 10 minutes.

## Monitoring

- Metrics: `magrathea_backup_last_success_timestamp_seconds{target}`, `magrathea_backup_max_age_seconds`,
  `magrathea_backup_targets{state}`, `magrathea_backup_check_ok{target}` (each node, from the state),
  `magrathea_backup_uploads_total{target,result}` and `magrathea_backup_size_bytes{target}` (the leader). Refer to
  [Monitoring](monitoring.md).
- Alerts: `MagratheaBackupTooOld`, `MagratheaBackupMissing` and `MagratheaBackupTargetPending`
  (`contrib/monitoring/prometheus/alerts.yml`).
- Webhook events: `backup.target_pending`, `backup.target_active`, `backup.target_cancelled`, `backup.disabled`,
  `backup.failed`, `alert.backup_stale`, `alert.backup_missing` ([Webhooks](webhooks.md)).
- Runbooks: [A backup is too old](runbooks.md#a-backup-is-too-old), [An unknown backup target
  waits](runbooks.md#an-unknown-backup-target-waits), [A backup is missing on the
  target](runbooks.md#a-backup-is-missing-on-the-target).

## Check and restore

To check a file (also without the age key) and to restore it, refer to [Server nodes](server-nodes.md#backup):

```sh
magrathea backup verify -fingerprint 033bc0c0… home-20261204T020000Z-r812-i90311.mgbackup
```

The changes after the time of the backup, also the revocations, are not in the restored state: refer to
[the runbook](runbooks.md#after-a-restore-from-a-backup).

After a restore, the remote targets have the state `credentials-missing`: set their secrets again (no waiting time).
The spool target continues immediately.
