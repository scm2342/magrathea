# ADR-0062: The keys of a Linux device in a systemd credential sealed with the TPM

- Status: Proposed
- Date: 2026-12-02

## Context

A Linux device keeps its signing key and its Nebula key as plain PEM files (`<dir>/keys/`, modes 0600 and 0640).
The signing key of the device of an admin is one of the two things that a change needs (the second assessment of
2026-12-01, L-1). Android keeps its keys in the Keystore, and the signer of a server node encrypts its keys with a
credential that the TPM seals (ADR-0049). A copy of the disk of a Linux device, or a backup of it, gives the keys.
Security does not depend on the client (ADR-0014): this is a defense on the device only.

## Decision

- On Linux with systemd and a TPM2, the agent keeps both keys as systemd credentials, encrypted with the TPM2 and the
  host key (`systemd-creds encrypt --with-key=auto`). The units read them with `LoadCredentialEncrypted=`; systemd
  decrypts them into the credential directory of the unit. Nebula reads its key from there.
- This is the default (`keyProtection = "auto"`). The admin can turn it off (`"off"`). A device without a TPM2,
  without systemd, or in the mode `magrathea up` keeps the plain files.
- An existing device moves its keys at the first start of the new agent; it removes the plain files only after a
  successful test decryption.
- The posture report tells whether the keys of a device are protected. In this ADR, it is information for the admin,
  not a condition.

Details: plan 38 §2.2, question 263.

## Consequences

- A copy of the disk to other hardware can not use the keys. The device must join again after a move to other
  hardware or a reset of the TPM.
- A rotation of the Nebula key restarts the Nebula unit (systemd loads a credential only at the start).
- More code paths for the keys (credential and plain file): the tests cover both.
- A process of root on the running device can still read the decrypted keys in the credential directory. The
  credential protects the keys at rest, not against root on the running host.

## Related ideas

- IDEA-0026 (the keys of a Linux device in a TPM or a systemd credential): promoted by this ADR.
- IDEA-0007 (measured boot and remote attestation): easier; a later step can bind the credential to PCR values and
  report them.
