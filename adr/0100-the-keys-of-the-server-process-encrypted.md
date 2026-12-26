# ADR-0100: The keys of the server process, encrypted with wrapping keys

- Status: Proposed
- Date: 2026-12-26
- Extends: ADR-0049 (the signer), ADR-0062 (the keys of a Linux device)

## Context

S-571 (plan 30): the server process of a server node keeps three keys as plain PEM files in
`/var/lib/magrathea-server/keys/`:

- `credential.key` (0600): the credential key of the network on a credential node. It opens the sealed secrets of the
  state: the TOTP seeds, the password hashes, the data of the recovery codes, the client secrets and refresh tokens of
  the IdPs, the webhook secret, the secrets of the backup targets.
- `credential-share.key` (0600): the own key of the node for its share of the credential key. It opens the credential
  key from the share in the state.
- `nebula.key` (0640, group `magrathea`): the Nebula key of the own Nebula of the node (the lighthouse).

The signer does not take them (ADR-0049: the keys of the signer are the CA keys, the node key and the vote key). Thus
a copy of the data directory of one voter (a disk, a snapshot of a VM, a file backup of the host) gives all secrets of
the state. ADR-0049 and ADR-0062 solved the same problem for the signer and for the keys of a device. Question 607
decided the fix for release 0.56.

## Decision

- **The method of ADR-0049 and ADR-0062.** Root makes two wrapping keys one time, each in a systemd credential
  (`LoadCredentialEncrypted=`):
  - `server-key`: only the unit `magrathea-server` loads it. It encrypts `credential.key` and `credential-share.key`.
  - `server-nebula-key`: the units `magrathea-server` and `magrathea-server-nebula` load it. It encrypts `nebula.key`.
    The server process writes the Nebula key, so it knows that key in any case.

  Not the wrapping key of the signer: the server process must not open the CA keys, and the signer must not open the
  credential key. Not one key for both units: the Nebula process must not open the credential key.
- **The seal.** With the TPM2 and the host key of systemd when the host has a TPM2; else with the host key only. The
  file `key-protection` next to the credentials records the seal (as S-366 for the signer).
- **Who makes them.** A oneshot unit `magrathea-server-key.service` (`magrathea server -make-wrapping-keys`; as
  `magrathea-signer-key.service`), `magrathea install -server` and the NixOS module. The credential files are
  `server-key.cred` and `server-nebula-key.cred` in `/var/lib/magrathea-server/`.
- **The format.** The format of the signer: AES-256-GCM, the file name in the additional data, the code of
  `internal/signer`. The encrypted file replaces the plain file (`<name>.enc`); a reader takes only the encrypted file
  when a wrapping key is there.
- **Each writer writes only the encrypted form** when it has the wrapping key: the start of a new network, a new
  share key, the credential key from a share, a rotation of the credential key, the Nebula key of the node.
  `server init` and `server join` run before the unit and have no credential: they write plain files, and the next
  start of the unit encrypts them (the migration).
- **The migration.** At each start, the server process encrypts each plain key file that it finds: it writes the
  encrypted file, reads it back, compares the key, and only then removes the plain file. After an interruption, the
  encrypted file wins, and the plain file goes after the same check.
- **Without systemd** (OpenBSD and FreeBSD, a lab): the wrapping keys are files of the server user outside the data
  directory (plan 57 step i: the method of the signer, the seal `file`). Without a wrapping key the files stay plain
  (tests and labs only); the node logs a warning at each start.
- **The report.** The key protection of the node (the field of ADR-0049 and S-366: `tpm`, `host`, `file`) is the weaker
  of the seal of the signer and the seal of the server process. No new field, no Raft command, no feature gate.
- **No downgrade.** An older release can not read the encrypted files. As for each state migration, a node does not go
  back to an older release; the release notes say it, and the recovery is the replacement of the node.

## Consequences

- A copy of the data directory gives no secret of the state without the TPM or the host. With a TPM, a copy of the
  full disk also gives none.
- The limits stay, and the docs say them: without a TPM the host key is on the same disk, thus a copy of the full disk
  still opens the keys (disk encryption stays necessary); the seal has no condition on the boot state (IDEA-0007);
  root on the running node can read the keys; on OpenBSD and FreeBSD the wrapping keys are files; old blocks, old
  snapshots and old backups keep the plain keys; the window between `server init` or `server join` and the first
  start has plain files.
- The other data of the state (the users, the devices, the policy, the audit log) stays plain
  (`doc/admin/server-nodes.md`).
- Two more credentials and one more oneshot unit on each server node (`contrib/systemd/`, the NixOS module,
  `magrathea install -server`). `contrib/` and `nix/module.nix` stay equal.
- Plans 30, 39 (the threat model), 62 (PQ-02: the plain files), 63 and 69 follow.

## Related ideas

IDEA-0007 (a seal with a condition on the boot state) would close the limit of a stolen server with its TPM; it is not
a condition of this ADR.
