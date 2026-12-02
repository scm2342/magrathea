# IDEA-0022: Android App Links, "Continue in app", the invitation link without a token, passkeys and push

- Status: Parked
- Date: 2026-11-30
- Related ADRs: ADR-0065 (the guided onboarding: the OIDC login on Android without App Links; the invitation link
  without a token moves into plan 40), ADR-0024 (no custom URL scheme: App Links need the edge), ADR-0026 (a passkey
  assertion alone gives no session), ADR-0054 (the edge serves `assetlinks.json` and the landing page)

## Note (2026-12-02, plan 40, question 274)

The OIDC login on Android operates without App Links: the app opens the login in a Custom Tab, and the Go core asks
the node until the login is complete (plan 40 §3.3, release 0.32). The invitation link without a token
(`/n/<network>/j`) and its QR code are in plan 40 §3.5. App Links and "Continue in app" stay in this idea, for a later
time (they need a real phone and a public domain for the test); only `assetlinks.json` in the bundle comes with step d
of plan 40.

## Idea

The Android parts of plan 32 that were in release 0.23 (question 218 moved them out of Phase 7):

- App Links: the edge serves `/.well-known/assetlinks.json` from the bundle (the package name and the SHA-256 of the
  signing certificate of the app); a join link or an invitation link on the host of the edge opens the app.
- "Continue in app": the landing page `/j` of the edge offers an intent URL to the app (spike S7-1 first).
- The invitation link without a token (§5.5, question 203): `https://<edge>/n/<network>/j` for a network with OIDC;
  the app shows the confirmation screen and starts the enrollment with the IdP.
- Passkeys on Android (question 139): the RP ID is the host of the edge; the server makes the challenge and checks
  the assertion.

## Reason

Easier onboarding on phones: one link instead of a join file or a QR code, and passkeys instead of a password and TOTP
on Android.

## Notes

- The tests need a real phone, a public domain with a trusted certificate (Android verifies `assetlinks.json` over
  HTTPS), Chrome, and for passkeys Google Play services with an account. The emulator of `check` can test only the
  logic of the app. Spike S7-1 (the intent URL, the loopback redirect in the app) comes first.
- The field `assetlinks` of the bundle (`magrathea.edge.v1.Bundle`, field 8) and the path of the edge exist since
  release 0.22; the edge serves `[]` until the cluster publishes the file.
- The edge operator is a trusted party for the passkeys (plan 32 §4.2, question 198).
- Push (FCM and UnifiedPush; only a signal, never data, ADR-0024; question 36) is here too (question 219,
  2026-12-01): it needs the same tests on a phone, and FCM needs a Firebase project of the operator.
