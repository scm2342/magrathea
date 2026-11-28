# ADR-0048: An identity key and a vote key for each server node, and short-lived TLS keys

- Status: Accepted
- Date: 2026-11-28

## Context

Finding F11 of the security review (plan 30) showed: one Ed25519 key of a server node makes its TLS identity, signs
its node commands, seals, attestations and freshness statements, and votes on the cluster manifest, the trust anchor
of the agents. The key never changes. Questions 158 to 161 decided the direction: an identity key and a vote key; the
identity key signs short-lived TLS keys; a rotation on a command of the admin; F11d, then F11c, then F12.

## Decision

- **Identity key**: the `api_pubkey` of the manifest node, as today. It signs the node commands, the seals, the
  attestations (ADR-0042), the freshness statements (ADR-0043), the join descriptors (with the NodeCert of the root)
  and the TLS keys.
- **Vote key**: a new field `vote_pubkey` of the manifest node. Only it signs manifests (the votes of plan 23, the
  rotations of ADR-0047). The manifest chain counts the vote keys of the voters; a node without `vote_pubkey` (made
  before release 0.14) votes with its identity key until its keys are rotated (F11c).
- **TLS**: the node makes a new TLS key each day. A leaf certificate of 7 days, signed by the identity key, and the
  self-signed certificate of the identity key form the chain. A client accepts a chain when a certificate in it has
  a pinned SPKI hash (the `tls_spki_hash` of the manifest, as today) and each link from the leaf to that certificate
  verifies. The pins do not change.
- **Compatibility**: a client of release 0.14 or newer announces the check of the chain with the ALPN value
  `magrathea-tls-chain/1` (besides `h2`); for a client without it, the node presents its old self-signed certificate
  of the identity key. A later release removes the old form.
- **Rotation** (F11c, question 160): `magrathea admin node rotate-keys <node>` makes new keys on the node and a
  manifest change with them (signed by the voters with their current vote keys, or by the offline root). During an
  overlap, the TLS chain also has the new identity certificate signed by the old identity key, so that clients with
  the old pin still connect and get the new manifest. `node list` warns when the keys of a node are older than 2
  years.
- The signer process of ADR-0045 (F12) holds the identity key and the vote key.

## Consequences

- A leaked TLS key is valid for 7 days at most and gives no signatures; a leaked identity key does not change the
  manifest chain; the vote key, the key that matters most, is used only for manifests.
- The manifest format has a new field; the agents of release 0.14 or newer count the vote keys.
- More code in the TLS check of the clients (`internal/tlspin`); the Android app uses the same Go code.
- Plans 02, 16, 23 and 30 follow.

## Related ideas

None.
