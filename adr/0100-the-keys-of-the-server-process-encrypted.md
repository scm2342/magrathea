# ADR-0100: The keys of the server process, encrypted with wrapping keys

- Status: Accepted
- Date: 2026-12-26
- Extends: ADR-0049 (the signer), ADR-0062 (the keys of a Linux device)

## Context

S-571 (plan 30): the server process of a server node keeps its keys as plain PEM files in
`/var/lib/magrathea-server/keys/`:

- `credential.key` (0600): the credential key of the network on a credential node. It opens the sealed secrets of the
  state: the TOTP seeds, the password hashes, the data of the recovery codes, the client secrets and refresh tokens of
  the IdPs, the webhook secret, the secrets of the backup targets.
- `credential-share.key` (0600): the own key of the node for its share of the credential key. It opens the credential
  key from the share in the state.
- `nebula.key` (0640, group `magrathea`): the Nebula key of the own Nebula of the node (the lighthouse).
- `<id>.nebula.key` and `<id>.wireguard.key` (0640): the keys of the WireGuard bridges of the node (plan 58).

The signer does not take them (ADR-0049: the keys of the signer are the CA keys, the node key and the vote key). Thus
a copy of the data directory of one voter (a disk, a snapshot of a VM, a file backup of the host) gives all secrets of
the state. ADR-0049 and ADR-0062 solved the same problem for the signer and for the keys of a device. Question 607
decided the fix for release 0.56; questions 611 to 613 and the design review of plan 69 §9 made it exact.

## Decision

- **The method of ADR-0049 and ADR-0062.** Root makes two wrapping keys one time, each in a systemd credential
  (`LoadCredentialEncrypted=`). The name of a credential is in its file (`systemd-creds --name`), so each unit loads
  it with that name:
  - `server-key` (`server-key.cred`): only the unit `magrathea-server` loads it. It encrypts `credential.key` and
    `credential-share.key`.
  - `nebula-key` (`server-nebula-key.cred`): the units `magrathea-server`, `magrathea-server-nebula` and
    `magrathea-server-wgbridge` load it under the name `nebula-key`. It encrypts `nebula.key` and the keys of the
    bridges. `magrathea nebula` and the bridge supervisor decrypt with it as on a device (ADR-0062). The server
    process writes these keys, so it knows them in any case.

  Not the wrapping key of the signer: the server process must not open the CA keys, and the signer must not open the
  credential key. Not one key for all units: the Nebula process must not open the credential key.
- **The seal.** With the TPM2 and the host key of systemd when the host has a TPM2; else with the host key only. The
  file `key-protection` next to the credentials records the seal (as S-366 for the signer).
- **Who makes them.** A oneshot unit `magrathea-server-key.service` (`magrathea server -make-wrapping-keys`; as
  `magrathea-signer-key.service`), `magrathea install -server` and the NixOS module. The credential files are in
  `/var/lib/magrathea-server/`. `-make-wrapping-keys` refuses to make a new wrapping key when encrypted key files are
  there (a new key can not open them).
- **The format.** The format of the signer and of the device keys (`internal/keystore`): AES-256-GCM, the file name in
  the additional data. The encrypted file is `<name>.enc` (0600; the Nebula keys 0640 for the group of Nebula). The
  configuration of the own Nebula of the node names `keys/nebula.key.enc`.
- **Each writer writes only the encrypted form** when it has the wrapping key: the start of a new network, a new
  share key, the credential key from a share, a rotation of the credential key, the Nebula key of the node, the keys
  of a bridge. `server init`, `server join` and `server restore` run before the unit and have no credential: they
  write plain files, and the next start of the unit encrypts them (the migration).
- **The migration.** At each start, before the first use of a key, the server process encrypts each plain key file:
  it writes `<name>.enc`, syncs the directory, reads the file back, decrypts it and compares the key. For
  `nebula.key`, it then writes a new generation of the Nebula configuration with `nebula.key.enc` and waits until
  Nebula has it. Only then it removes the plain file and the temporary files of an earlier write. After an
  interruption, the encrypted file wins when both files have the same key. When they have different keys, the start
  stops and names both files: no automatic choice.
- **No wrapping key.** An encrypted key file without a wrapping key, or one that the wrapping key can not open, always
  stops the start: the node does not make a new key in its place. Under systemd, a unit without the credential stops
  the start (as the signer), unless the admin gives `-allow-plain-keys` (question 611): then the files stay plain, the
  node logs a warning at each start, and it reports the protection `none`. This is a conflict of security and
  resilience (ADR-0002): the secure option is the default.
- **Without systemd** (OpenBSD and FreeBSD): the wrapping keys are files of the server user in
  `/var/db/magrathea-server-keys/` (0700), not in the data directory; the node reports `file`. A backup of the host
  must not take this folder (the docs say it). A start by hand without a wrapping key needs `-allow-plain-keys`.
- **The report.** The key protection of the node (the field of ADR-0049 and S-366; the values `credential` (TPM),
  `host`, `file`, `none`) is the weaker one of the seal of the signer and the seal of the server process. No new
  field, no Raft command, no feature gate. The texts of the warnings name "the keys of the node", not only the signer.
- **No downgrade.** An older release can not read the encrypted files: it finds no `nebula.key` and stops. As for each
  state migration, a node does not go back to an older release; the release notes say it.

## Consequences

- A copy of the data directory gives no secret of the state without the TPM or the host. With a TPM, a copy of the
  full disk also gives none.
- The loss of the TPM or of a credential file has the effect of the loss of the signer: the node is replaced. On a
  network with two or more credential nodes, the new node gets the credential key from a share; with one credential
  node, the credential key is lost (the runbook says it and recommends a second credential node).
- The limits stay, and the docs say them: without a TPM the host key is on the same disk, thus a copy of the full disk
  still opens the keys (disk encryption stays necessary); the seal has no condition on the boot state (IDEA-0007);
  root on the running node can read the keys; on OpenBSD and FreeBSD the wrapping keys are files; the window between
  `server init`, `server join` or `server restore` and the first start has plain files; `owner.mgjoin` (a one-time
  token) stays plain.
- The keys that were plain stay the same keys: old blocks, old snapshots and old backups open the secrets of today.
  The upgrade notes tell the admin of a network whose disks or backups were not protected to rotate the credential
  key and the node keys after all credential nodes run 0.56.
  Note (SR-2026-12-26b, S-574): a new credential key alone is not enough, because it is sealed to the share keys of
  the credential nodes, and these do not change; the upgrade notes tell the admin to replace each credential node.
- The other data of the state (the users, the devices, the policy, the audit log) stays plain
  (`doc/admin/server-nodes.md`).
- Two more credentials and one more oneshot unit on each server node (`contrib/systemd/`, the NixOS module,
  `magrathea install -server`). `contrib/` and `nix/module.nix` stay equal.
- Plans 30, 39 (the threat model), 62 (PQ-02: the plain files), 63 and 69 follow.

## Related ideas

IDEA-0007 (a seal with a condition on the boot state) would close the limit of a stolen server with its TPM; it is not
a condition of this ADR.

IDEA-0068 (a command that renews the credential key and the key files of a server node) would make the plain keys
in old copies useless without the removal of a credential node; it is not a condition of this ADR.
