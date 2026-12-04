# IDEA-0035: Automatic encrypted backups to targets (spool folder, S3, WebDAV)

- Status: Promoted to plan 44 / ADR-0074 (2026-12-04; no release set)
- Date: 2026-12-03
- Related ADRs: ADR-0046 (the encrypted backup to age recipients), ADR-0050 (the backup does not have the credential
  key), ADR-0062 (secrets in systemd credentials), ADR-0068 (webhooks: requests to URLs of the admin), ADR-0002

## Idea

The server nodes make the encrypted backup of ADR-0046 automatically, at an interval, and send it to a target. On
2026-12-03 the backup is manual: `magrathea admin backup` (the role owner, with a step-up).

The risk is small: the node already has the state in clear text, and the backup is encrypted to the age recipients
that a critical change set set. The node never has the private key of a recipient. The design must answer other
questions:

1. **No commands and no free URLs in the replicated state.** A setting "after the backup, run X" or a target URL in
   the state lets one approved change set run code or send requests on all nodes (refer to the webhooks,
   ADR-0068). Thus the targets and their credentials are in the host configuration (the NixOS module or a file;
   secrets in systemd credentials, ADR-0062). The replicated state has only the policy: the recipients (they exist),
   the interval, and the maximum age of the last backup before an alert.
2. **The node can write, but not delete.** An attacker who controls a node must not delete the history. For S3:
   credentials that can only put, with versioning or object lock; the lifecycle rules of the bucket do the
   retention, not Magrathea. WebDAV and git can not enforce this.
3. **Which node.** The Raft leader makes the backup. A Raft command records "the last backup: revision, time,
   node". Thus each node sees a backup that is too old and gives an alert. After a change of the leader, the new
   leader continues.
4. **Integrity without decryption.** The node signs each backup file with its identity key. `backup verify` checks
   the file, the revision and the attestations of the voters without the age key (it stays offline). The restore
   shows the revision and the time, so that nobody restores an old backup by mistake.
5. **Monitoring**: a metric for the age of the last good backup, a webhook event, an audit event for each backup.
6. **No change**: the backup does not have the credential key (ADR-0050) and the keys of the nodes. The backup of
   the root key stays manual and offline.

Targets:

| Target | Opinion |
|--------|---------|
| Local folder (spool) | Always available, the base. An external tool (restic, rclone, borg) takes the files. Smallest attack surface, no new dependencies. |
| S3 (and compatible: MinIO, Garage, B2, R2) | The best built-in target: versioning and object lock protect against deletion. A minimal SigV4 client is small; no AWS SDK (supply chain, `govulncheck`). |
| WebDAV | Easy (Nextcloud), but no immutability: the credentials of the node can delete. Permitted with a warning. |
| git | Not recommended for encrypted full backups: binary files that are never the same, a repository that only grows, and a node that can force-push without a protected branch. git is a better target for the readable export of IDEA-0034. |

Recommendation: version 1 has the spool folder and S3 (object lock as the documented secure default); WebDAV later;
no git target for backups. On NixOS, the module can also connect rclone or restic to the spool folder; this gives
many more targets without code in Magrathea.

## Reason

A manual backup is easy to forget. After the loss of all server nodes, only a backup and the offline root make the
network again (ADR-0046, plan 08). An automatic backup with an alert makes sure that a recent backup exists.

## Notes

- Open questions for the owner:
  1. Targets and credentials only in the host configuration (recommended), or also a target setting in the
     replicated state (a high-risk change set, with the SSRF rules of the webhooks)?
  2. Only the leader makes the backup (recommended), or each node (more copies, more traffic)?
  3. Targets in version 1: the spool folder and S3 (recommended), or also WebDAV?
- ADR-0046 says that the backup needs the role owner with a step-up. An automatic backup by the node has no human.
  This changes ADR-0046 for the automatic path: a new ADR must decide it (ADR-0031).
- Retention (for example daily, weekly, monthly) is a function of the target, not of Magrathea.
