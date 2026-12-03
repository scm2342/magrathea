# IDEA-0032: Device keys sealed to a TPM without systemd

- Status: New
- Date: 2026-12-03
- Related ADRs: ADR-0062 (the keys of a Linux device in systemd credentials: this idea adds a way without systemd;
  it does not change ADR-0062), ADR-0004 (no cgo: the TPM library must be pure Go), ADR-0067 (the minimal agent, the
  package of Alpine)

## Idea

The agent seals the wrapping keys of the device keys to the TPM itself, with a pure-Go TPM 2.0 library (for example
`github.com/google/go-tpm`), when the host has no systemd. The encryption of the key files stays as in ADR-0062
(AES-256-GCM, the file name in the additional data); only the seal of the wrapping keys changes. Without a TPM, a
host key file (mode 0600, as the host key of systemd-creds) protects a copy of the key directory only.

## Reason

On a host without systemd (Alpine with OpenRC, question 302), the device keys are plain files (mode 0600), and the
posture report shows `key_protection: none`. Phase 8a accepts this and documents it (the owner, 2026-12-03). With
this idea, a copy of the disk to other hardware can not use the keys, as on a host with systemd and a TPM.

## Notes

- A new dependency (the TPM library): its review, its license, its size in the minimal build.
- The same format as the systemd credentials is not necessary; the posture field `key_protection` gets `tpm` or
  `host` as with systemd.
- Tests: a software TPM (swtpm) in a VM test of Alpine.
- Phase 9 has "keep the device signing keys in a TPM" (plan 05); this idea is one step of it.
