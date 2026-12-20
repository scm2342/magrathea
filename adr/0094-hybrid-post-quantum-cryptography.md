# ADR-0094: Hybrid post-quantum cryptography in the formats of Magrathea; Nebula waits for upstream

- Status: Proposed
- Date: 2026-12-20

## Context

The inventory of plan 62 shows each place with cryptography that a quantum computer can break. Three kinds:

- Key agreement and encryption to a public key. An attacker can record the data now and decrypt it later. The
  items: the Nebula handshake, the credential key in the replicated state, the WireGuard bridge, backups to old
  recipients, TLS with a classical key agreement.
- Signatures. They fail only when a quantum computer is available while a key is trusted. All signatures of
  Magrathea and of Nebula are classical.
- Parts where a third party selects the algorithm.

Only the backups have a control today (question 457). The formats of Magrathea have an algorithm value in a
signature, but not in a public key, and many fixed sizes.

The owner decided on 2026-12-20: the design comes first (question 522); hybrid algorithms in each place (question
523); no patch of Nebula, we wait for the Nebula project (question 524); the WireGuard bridge gets a pre-shared key
(question 525).

## Decision

- **Hybrid in each place that Magrathea controls** (plan 63). A key agreement and an encryption use a classical and
  a post-quantum algorithm together. A signature is valid only with a classical and a post-quantum signature of the
  same principal.
- **The algorithms** are those of the Go standard library: X25519MLKEM768 for TLS; HPKE with MLKEM768-X25519 for
  sealed values; Ed25519 with ML-DSA-65 for signatures. The backups keep the hybrid recipients of age.
- **Each new format names its algorithm.** A public key has an algorithm value, and a principal has a key set. A
  sealed value has a format byte. No new code gets an algorithm from a length.
- **No silent downgrade.** After its feature gate, a part refuses the classical form. An exception is a setting of
  the admin that each frontend shows.
- **The order:** first the items of the first kind that are our code (TLS between Magrathea parts, backups, sealed
  values, the WireGuard key), then the signatures, then the authentication of TLS and the release signature.
- **A network in use changes without a new start.** An anchor manifest, signed by the old rule and by the new key
  sets, starts the hybrid part of the manifest chain. Its hash is the new network fingerprint.
- **The secrets that were under a classical key get a mark,** and the frontends show them until a person replaces
  them. A new seal does not protect a secret that an attacker copied before.
- **The pre-shared key of a WireGuard peer** is made by the frontend and sealed to a key of the bridge. A server
  node cannot read it. This changes the rule "no pre-shared key" of plan 58 and keeps its reason.
- **Nebula does not change.** The handshake and the certificates of Nebula stay classical until the Nebula project
  has a post-quantum design. Magrathea does not carry a patch of the Nebula handshake (ADR-0040 permits patches;
  this decision does not use it here).

## Consequences

- After plan 63, the control plane and the stored secrets are safe against a quantum computer. The traffic of the
  overlay is not: an attacker who records it now can read it later. The documentation says this, and tells the
  user to use applications with their own current encryption for secrets.
- Keys, signatures and manifests become larger: about 2 kB for a key set, 3.4 kB for a signature. The header of a
  signed request and the join text change. A QR code has no signature; the device verifies the manifest chain
  against the fingerprint.
- An older release cannot connect to a network after the gates. The admin sees the devices below the minimum
  version before a gate opens.
- A network that does not replace old backup recipients gets no new backups, unless the admin sets the exception.
  This is a conflict of security with resilience (ADR-0002); the default is the secure option.
- The TLS handshake between Magrathea parts proves the possession of an ML-DSA key only. The statement about that
  key is hybrid. This is a risk that stays.
- An Android device has no post-quantum key in its hardware (question 527).
- Plan 39 changes: the attacker who stores data now and decrypts it later (today only in the row of the backups)
  becomes a row for each control of plan 63. The attackers A2 (a network attacker), A6 (one server node) and A8
  (the operator of a target or of a proxy) get this capability. The risks that stay are in plan 63 §9.
- Follow-up: the design review of plan 63 §6 and §7; the answers to questions 526 to 533; a new plan when Nebula
  has a post-quantum design.

## Related ideas

- IDEA-0041 (a root of k of n persons): easier. A key set of the root is a step to more than one root key; the
  larger signatures make each root signature a file, not a text for a QR code.
- IDEA-0026 and IDEA-0032 (device keys in a TPM): more difficult. A TPM has no ML-DSA key today (external); the
  same choice as for Android (question 527) applies.
- IDEA-0007 (measured boot and remote attestation): more difficult for the same reason.
- IDEA-0033 (external Nebula from the distribution): no effect now. It becomes more difficult if a later plan
  needs a Nebula with a post-quantum handshake that a distribution does not have.
- IDEA-0012 and IDEA-0013 (unmanaged clients): no effect; they stay classical with Nebula.
- IDEA-0055 (X.509 client certificates for services): no effect; it must name its algorithms when it gets a plan.
