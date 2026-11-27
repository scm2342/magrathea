# IDEA-0015: An Android-only factor: a Keystore key with the fingerprint or the PIN of the phone

- Status: New
- Date: 2026-11-27
- Related ADRs: ADR-0039 (the device key of Android in the Keystore; this idea adds a second key), ADR-0026 (local
  users first: a new credential type for local users)

## Idea

The Android app makes a second key in the Android Keystore that needs the user authentication of the phone
(`setUserAuthenticationRequired`: the fingerprint, the face or the PIN of the phone). The server registers its
public key as a credential of the user (a new type, not WebAuthn). A login or a step-up on the phone signs a
challenge of the server with this key.

## Reason

Passkeys on Android (Credential Manager) need a web domain with Digital Asset Links (question 139). Magrathea has
no such domain before Phase 7. This factor gives the phone a login without the password and TOTP before Phase 7.

## Notes

- Question 139 decided: passkeys on Android come with Phase 7; the app uses the password and TOTP until then.
- A new credential type needs the same rules as the other methods: `auth.methods`, the removal of the data when it
  is off, the invariant of ADR-0026, a security review (Phase 9).
- The key is bound to one phone (not synced): a lost phone needs the other credentials.
- Promote it only when Phase 7 is far away, or when the users need it.
