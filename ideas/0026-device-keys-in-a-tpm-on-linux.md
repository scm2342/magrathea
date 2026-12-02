# IDEA-0026: The keys of a Linux device in a TPM or a systemd credential

- Status: Promoted to ADR-0062 / plan 38 (release 0.31)
- Date: 2026-12-01
- Related ADRs: ADR-0062 (promotes this idea),
  ADR-0049 (the signer of a server node has encrypted keys with a TPM-sealed credential: the same
  method for a device), ADR-0014 (security does not depend on the client: this is defense on the device only)

## Idea

An option of the agent on Linux: the signing key and the Nebula key of the device are encrypted with a systemd
credential (TPM-sealed where a TPM exists), not plain PEM files.

## Reason

The second security assessment of 2026-12-01 (finding L-1): the signing key of the device of an admin is one of
the two things that a change needs. Android uses the Keystore, and the server nodes use an encrypted key store. A
Linux device has only file modes.

## Notes

- Nebula reads its key from a file or from the configuration: `magrathea nebula` must give it the key in memory.
- An installation without systemd or without a TPM keeps the plain files.
- Possibly only a recommendation for devices of users with a role (a posture check).
