# IDEA-0021: Voter-signed entitlements of OIDC users for the enrollment without quorum

- Status: New
- Date: 2026-11-30
- Related ADRs: ADR-0052 (the signer issues only with entitlements that the voters signed: this idea adds a kind
  of entitlement), ADR-0053 (the liveness: only a user that is not lapsed gets one), ADR-0055 (the identity rules
  give the groups of the entitlement), ADR-0014 (the signer checks the ID token itself, not the server)

## Idea

The voters sign, for each OIDC user that the state knows and that is not lapsed, an entitlement: the IdP (the
issuer and its signing keys, the JWKS), the key of the user (`iss`, `sub` or the selected claim), the groups that
the identity rules give, the mode and the profile of a new device, and an end. Without quorum, a node gives the
signer of its node the ID token of the login and the signatures of the voters. The signer checks the signature of
the ID token with the keys of the entitlement, the audience, the nonce of the request and the time, and issues
the certificate of the new device from the IP pool lease of its node.

## Reason

Question 210 decided: without quorum, a new OIDC device gets only the bootstrap certificate and waits as pending
until the quorum is back. With this idea, a known user can also enroll a new device during an outage of the
quorum, as with a profile token (plan 30, step 3), and a compromised server process still can not enroll a device
for a user (it can not make an ID token).

## Notes

- The signer must verify JWTs (RS256, ES256, EdDSA): a larger attack surface in the process with the keys.
- The keys of the IdP rotate: the entitlement needs the new JWKS in time (the voters sign it again).
- The groups from claims change at the next refresh: the entitlement is old until the voters sign again.
- A replay of an ID token: the nonce of the request and a short validity; the signer keeps the used nonces.
- Related: IDEA-0025 (a majority of the credential nodes checks the ID token, with quorum; plan 30 S-16).
