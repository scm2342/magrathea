# ADR-0062: The keys of a Linux device, encrypted with wrapping keys in systemd credentials

- Status: Accepted
- Date: 2026-12-02

## Context

A Linux device keeps its signing key and its Nebula key as plain PEM files (`<dir>/keys/`, modes 0600 and 0640).
The signing key of the device of an admin is one of the two things that a change needs (the second assessment of
2026-12-01, L-1). Android keeps its keys in the Keystore, and the signer of a server node encrypts its keys with a
wrapping key in a systemd credential (ADR-0049). A copy of the data directory of a Linux device, or a backup of it,
gives the keys. Security does not depend on the client (ADR-0014): this is a defense on the device only.

The agent runs as the user `magrathea` and Nebula as `magrathea-nebula`, not as root. Only root can seal a new
systemd credential, and the agent makes new keys at the join and at each key rotation. ADR-0049 solved the same
problem for the signer with one wrapping key.

## Decision

- **The method of ADR-0049.** Root makes two wrapping keys one time, each in a systemd credential: `agent-key` for
  the unit `magrathea-agent` and `nebula-key` for the unit `magrathea-nebula`. `magrathea install`, the NixOS
  module, or a privileged `ExecStartPre=+` of the unit makes them (`LoadCredentialEncrypted=`). The agent loads both
  (it makes the Nebula key, so it knows that key in any case); `magrathea-nebula` loads only `nebula-key`.
- **The seal.** With the TPM2 and the host key of systemd when the device has a TPM2; else with the host key only.
- **The agent encrypts the keys itself** (AES-256-GCM, the file name in the additional data; the code of the signer):
  the signing key with `agent-key`, the Nebula key with `nebula-key`. It does this at the join and at each rotation,
  without root. There is no plain key file. A compromised Nebula process can not open the signing key.
- **Nebula.** `magrathea nebula` (Nebula as a library) decrypts the Nebula key in memory and gives it to Nebula in
  the configuration in memory (an inline PEM). A key rotation needs a reload, not a restart.
- **The default** is `keyProtection = "auto"`: the credentials when systemd is there. `"off"` keeps plain files.
  Without systemd, or in the mode `magrathea up`, the keys stay plain files.
- **Migration.** An existing device encrypts its keys at the first start of the new version, and removes the plain
  files only after a successful test decryption.
- **The posture report** says `tpm`, `host` or `none` for the keys. In this ADR, it is information for the admin,
  not a condition.

Details: plan 38 §2.2, questions 263 and 268.

## Consequences

- A copy of the data directory gives no key. With the TPM: also a copy of the whole disk to other hardware gives
  no key; the device must join again after a move to other hardware or a reset of the TPM. With the host key only:
  a copy of the whole disk (with `/var/lib/systemd/credential.secret`) gives the keys.
- A downgrade to a release before 0.31 can not read the keys: the device must join again. The release notes and
  `doc/admin/devices.md` say this.
- One method for the signer and the devices. More code paths for the keys (encrypted and plain): the tests cover
  both.
- A process of root on the running device can still get the keys. The credentials protect the keys at rest, not
  against root on the running host.

## Related ideas

- IDEA-0026 (the keys of a Linux device in a TPM or a systemd credential): promoted by this ADR.
- IDEA-0007 (measured boot and remote attestation): easier; a later step can bind the credentials to PCR values and
  report them.
- IDEA-0006 (Kubernetes network integration): more difficult; an agent in a container has no systemd, thus a
  gateway in a cluster needs a different place for the device keys.
