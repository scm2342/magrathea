# IDEA-0025: The IdP proof checked by a majority of the credential nodes

- Status: New
- Date: 2026-12-01
- Related ADRs: ADR-0052 (the entitlements: this idea uses the same model for the result of an IdP login),
  ADR-0053 (the liveness: the refresh results have the same weakness), ADR-0055 (the identity rules: each node
  evaluates them), ADR-0014 (the control is on more than one host)

## Idea

The entry of an OIDC enrollment carries the raw ID token. Its nonce is bound to the hash of the enrollment body. A
majority of the credential nodes checks the token against the keys of the IdP and the identity rules, and signs the
result. The state machine accepts the entry only with these signatures. The same model applies to a session of a
user with a role.

## Reason

The second security assessment of 2026-12-01 (finding H-1, plan 30 S-16): the state machine takes the result of
an IdP login on the word of one credential node. S-16 limits the effect (a device of a user with a role needs an
approval). This idea removes the cause: one compromised server process can not make an ID token.

## Notes

- Related: IDEA-0021 (the signer checks the ID token, for the enrollment without quorum). The two ideas can share
  the format of the proof.
- The ID token is personal data in the Raft log: keep only its hash after the check, or seal it.
- Each credential node needs the keys of the IdP (the JWKS) at the same time: a key rotation must not split them.
- A network with one credential node gets no protection (the same limit as one voter).
