# IDEA-0007: Measured boot and remote attestation

- Status: New
- Date: 2026-11-22
- Related ADRs: ADR-0014 (an exception to "client data is only informational": a TPM quote is evidence that the
  server can verify, so it can be a control on the server), ADR-0007 (attestation can be a condition for the
  renewal of the operational certificate; the outage budget then also covers the verifier), ADR-0002 (a conflict
  between security and resilience: a firmware update changes the measurements and can lock out devices),
  ADR-0008 (reference values are replicated state; each node verifies alone, without quorum), ADR-0027 (the
  device signing key can be in the TPM and bound to the measurements), ADR-0005 (a NixOS module can supply the
  boot setup), ADR-0013 (Linux first; Android key attestation second)

## Idea

Two parts:

1. **A setup for measured boot.** Supply a tested configuration, first for NixOS: Secure Boot with our own keys
   (for example, lanzaboote), unified kernel images (UKI), measurements into the TPM PCRs, and optionally IMA. Add
   documentation for other distributions (systemd-boot, UKI, `systemd-pcrlock`).
2. **Remote attestation in Magrathea.** At enrollment and at renewal, the server sends a nonce. The agent returns
   a TPM quote over the selected PCRs, signed by an attestation key (AK) that the TPM endorsement key (EK)
   certifies. The server verifies the quote against the reference values of the profile. The result controls the
   certificate:
   - attestation passes → operational certificate with the normal groups;
   - attestation fails → no operational certificate. The device goes to `quarantined` (only the bootstrap
     certificate), and an approver gets a notification.

A profile sets the attestation mode: `off`, `report` (record only), `required`.

## Reason

Today, Magrathea trusts a device because it has its key. It cannot know if the operating system was changed
(ADR-0014). Attestation lets a profile require a known boot chain before the device gets access, for example for
admin devices, servers or gateways.

## Notes

- **Updates are the main risk.** A firmware, bootloader or kernel update changes the PCRs. Use signed PCR policies
  (UKI with a signed PCR 11, `systemd-pcrlock`) instead of fixed PCR values. Roll out new reference values with
  the staged rollout (plan 08, G7). `report` mode first.
- **Resilience.** Each node must verify without quorum, from its local replica (ADR-0008). An attestation failure
  must not stop a whole fleet: limit the number of devices that a reference-value change can quarantine at one
  time.
- **Libraries.** `google/go-tpm` and `go-attestation` are pure Go and use `/dev/tpmrm0` (no cgo). Compare with
  Keylime: integrate it, or build only what Magrathea needs.
- **Android**: Key Attestation with the hardware keystore (verified against the Google attestation root, no
  Google service necessary). Play Integrity needs Google; do not depend on it (ADR-0024 spirit).
- **Privacy.** EK certificates identify the hardware. Keep them only on the server and hide them from MCP.
- **Nodes.** The same mechanism can protect the node CA keys: seal them to the PCRs of the node (Phase 9).
- **Policy.** Attestation results could become groups (for example, `mg:attested`), so that policies can require
  them.
