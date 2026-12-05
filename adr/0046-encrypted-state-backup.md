# ADR-0046: An encrypted backup of the replicated state, without the keys of the nodes

- Status: Accepted; amended by ADR-0074 (the automatic backups; the role owner for the recipients)
- Date: 2026-11-27

## Context

Plan 08 and Phase 9 of the roadmap ask for backup and restore; the security review of release 0.11.0 (group E, plan
30) found that there is none. The replicated state has the users, the credentials (the TOTP seeds: secrets, plan 07),
the devices, the policy and the revisions. The keys of the nodes are on each node only.

## Decision

- `magrathea admin backup` writes an encrypted backup of the replicated state: the newest checkpoint (ADR-0042) and
  the entries after it, with the state hash and the attestations of the voters. It needs the role owner, and it is
  in the audit log.
- The backup is encrypted to age recipients that the admin sets for the network (a setting, risk critical; at least
  one; for example a key on a USB stick). The node never has the private key of a recipient.
- The keys of the nodes are not in the backup (question 155).
- `magrathea server recover -from-backup` makes a new cluster from a backup: new nodes with new CAs, a new manifest
  signed by the offline root (ADR-0044); the devices renew with the new nodes: their signing keys are in the state
  (plan 08).

## Consequences

- A lost cluster can be made again from a backup and the offline root. A stolen backup without a recipient key
  gives nothing.
- The restore changes the CAs: each device gets new certificates at its next renewal; the CA bundle of the devices
  changes through the manifest.
- Without the offline root, a restore is not possible (as the recovery of plan 08).
- Plans 07, 08, 30 and the README follow.

## Related ideas

None.
