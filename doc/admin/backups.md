# Backups

The server nodes make an encrypted backup of the replicated state. An owner downloads one by hand (refer to [Server
nodes](server-nodes.md#backup)), or the leader makes one automatically and sends it to the **targets**: the spool
folder of the nodes, S3 (or a compatible storage) and WebDAV. This page is about the automatic backups.

The backup has no keys of the nodes and no credential key. Only the holders of the age keys of the **recipients** can
read it. Keep these keys offline.

## The rules

- **The recipients and the targets are in the replicated state.** Each user with a role sees them: `magrathea admin
  backup show`, the TUI (tab Features), the web GUI (Advanced: Backup) and MCP (`backup_status`). The state has the
  location of each target in clear; the secret of a target (the S3 secret access key or the WebDAV password) is sealed
  to the credential key, for this target only: only the credential nodes can read it, a node opens no other sealed value
  as the secret of a target, and no frontend shows it.
- **Only owners change them.** With two or more active owners, a change of a target, of the recipients, or a shorter
  waiting time needs the approval of a second **owner** (the [owner rule](changes.md#risk-classes-and-approvals)). A
  remote target and the recipients are critical; the spool target, the removal and the policy are high. Give the
  network two owners: with one owner, that owner alone can send the state to a new remote target after the waiting
  time (the frontends show a warning).
- **A new remote target waits.** A new or moved S3 or WebDAV target applies only after the **waiting time** (default
  72 hours). Until then the old value stays active, and all owners see a notice: the dashboard of the web GUI, the
  webhook event `backup.target_pending`, the alert `MagratheaBackupTargetPending`. **Each owner can cancel it alone**
  (medium): `magrathea admin backup target cancel <name>`. The end of the waiting time is the time of the voters, not
  the clock of one node.
- **New recipients wait too** for the uploads to the remote targets (the spool and the manual backup use them at once).
  Cancel: `magrathea admin backup target cancel recipients` (the recipients of before come back; this cancel changes
  the active recipients, thus it needs a second owner).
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

The flags that you do not give keep their values. The automatic backups also need the recipients (`magrathea admin
backup recipients age1pq1…`, post-quantum keys: refer to [Backup](server-nodes.md#backup)) and at least one active
target.

## The targets

```sh
magrathea admin backup target set spool -kind spool
magrathea admin backup target set offsite -kind s3 -endpoint https://s3.eu-central-1.amazonaws.com \
    -region eu-central-1 -bucket acme-magrathea -prefix home/ -access-key AKIA… -secret-file s3-secret.txt -object-lock
magrathea admin backup target set nas -kind webdav -endpoint https://nas.example.org/backups/ -user magrathea \
    -secret-file dav-password.txt -ca-file nas-ca.pem
magrathea admin backup target remove nas
```

- At most 4 targets. A name has a-z, 0-9 and `-` (at most 32 characters); `recipients` is reserved. The kind of a
  target does not change: remove it and set a new one.
- The endpoint and the URL: HTTPS only, without user information, query and fragment; not a loopback, link-local or
  multicast address (private addresses are permitted). A redirect is a failure.
- `-ca-file`: the CA certificate of the target (PEM) replaces the web PKI for this target, for example for a NAS with
  a private CA.
- The file name on the target: `<prefix><network>-<time UTC>-r<revision>-i<index>.mgbackup`. Each backup has a new
  name; the nodes never overwrite a file (`If-None-Match: *`).

### The spool folder

Each server node has the spool folder `/var/lib/magrathea-backup` (mode 2750, the group `magrathea-backup`; the NixOS
option `services.magrathea.server.backupSpool`, the flag `-backup-spool` of `magrathea server run`). The leader writes
the file there and keeps the newest 7 files of the network. An external tool takes the files, as a user in the group
`magrathea-backup`, on **each** server node (the leader changes):

```sh
sudo usermod -aG magrathea-backup restic
sudo -u restic restic -r sftp:backup@store.example.org:/magrathea backup /var/lib/magrathea-backup
```

`apt purge magrathea-server` keeps the folder.

### S3

The nodes send only `PutObject` (and `HeadObject` for the check of a second node), signed with AWS Signature Version
4, with the checksums that object lock needs, and the path addressing (`https://endpoint/bucket/key`).

The secure default: a bucket with versioning and object lock (a default retention, for example 30 days in the mode
`COMPLIANCE`), and credentials that permit only these actions on the prefix. Then a compromised node can not delete
the history. Mark such a target with `-object-lock` (the node can not check it; without the flag, the frontends show
a warning). An example policy of AWS IAM:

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

`PUT` with basic authentication, into a collection that exists (the nodes do not make it). The credentials of the
nodes can also delete and change the files: the frontends show a warning. Prefer S3 with object lock.

## The leader and the second node

- The Raft leader checks each minute: a target is due when its newest good backup is older than the interval. It
  makes one file for all due targets, checks that a majority of the voters attested the checkpoint, and sends it.
  After a failure it tries again after 1 minute, then up to 1 hour.
- A leader that is not a credential node sends only to the spool; the remote targets record the reason
  `credentials`. Make the voters credential nodes.
- Each upload is a record in the state (the node, the object, the size, the result and a fixed reason) and an audit
  event (`backup.uploaded`, `backup.upload_failed`). The state keeps the newest good backup and the last 50 records
  of each target. A good record must name a new file: its name has the revision and the index of the record, and the
  index is after the newest good backup of the target.
- **The check of a second node:** once in each interval, another credential voter checks that the newest object of
  each remote target exists with its size. A missing object gives the alert `MagratheaBackupMissing`, the audit event
  `backup.check_failed` and the webhook event `alert.backup_missing`. `-no-check`
  turns it off for a target (for credentials that can not read).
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
  `backup.failed`, `alert.backup_stale`, `alert.backup_missing` (refer to [Webhooks](webhooks.md)).
- Runbooks: [A backup is too old](runbooks.md#a-backup-is-too-old), [An unknown backup target
  waits](runbooks.md#an-unknown-backup-target-waits), [A backup is missing on the
  target](runbooks.md#a-backup-is-missing-on-the-target).

## Check and restore

Check a file without the age key, for example on the host of the backups. Without the key, `verify` checks the header
(the chain, the signature of the node, the attestations) and that the encrypted data are complete and not changed;
only with the key (`-identity`) does it check the content against the header:

```sh
magrathea backup verify -fingerprint 033bc0c0… home-20261204T020000Z-r812-i90311.mgbackup
```

The restore after the loss of all server nodes: refer to [Server nodes](server-nodes.md#backup). After a restore, the
remote targets have the state `credentials-missing`: set their secrets again (no waiting time). The spool target
continues at once.
