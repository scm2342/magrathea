# ADR-0039: Foundations of the Android client

- Status: Accepted
- Date: 2026-11-27

## Context

Phase 5 brings the second platform: an Android app with the Nebula core and the agent logic in Go (gomobile,
ADR-0004, ADR-0013). Some choices are permanent or hard to change later: the application ID, the minimum Android
version, where the keys live, and how we build and test the app (questions 124 to 129).

## Decision

- **Scope of release 0.10**: the client only: join (a file or an `MGJ1:` QR code), the VPN (VpnService), automatic
  renewal, overlay DNS, routes, the exit node selection, client settings (simple and advanced mode), the screen
  "This device", the login of the user. Admin and approver functions stay in Phase 6 (question 124).
- **Minimum version**: Android 13, API 33 (question 125).
- **Keys** (question 126): the device signing key is an ECDSA P-256 key in the Android Keystore (not exportable,
  in hardware where the device has it). The Nebula X25519 key must be bytes in the Go core: it is in the private
  storage of the app, encrypted with an AES key from the Keystore. This supersedes nothing: plan 07 already says
  that the identity keys stay on the device or in the Android Keystore.
- **Build**: Nix builds the gomobile `.aar` and the APK with `androidenv`; the flake accepts the Android SDK
  License for this project (question 127). The build also operates without Nix for F-Droid (plan 09).
- **Tests**: the Go core with the Android code paths runs in the normal checks on Linux; an emulator test (join,
  VPN, reach a host) is also in `check` (question 128). Each release also gets a manual test on a phone.
- **Application ID**: `io.github.scm2342.magrathea` (question 129).

## Consequences

- Phones with Android 12 or older can not use the app; they can use Mobile Nebula as an unmanaged device (ADR-0036).
- A rooted phone can not copy the signing key; the X25519 key is protected by the Keystore key, but the running
  app has it in memory.
- `check` becomes slower and needs the Android system image for the emulator.
- The QR scanner and all libraries must be free software (F-Droid): no Google Play services, no ML Kit.

## Related ideas

- IDEA-0015 (an Android-only factor): a second Keystore key with the user authentication of the phone, next to the
  device key of this ADR; a login without a domain for passkeys (question 139).
- IDEA-0019 (keep the invitation through the installation from an app store): more difficult: the install referrer
  is a function of Google Play, so only a build for Google Play can have it.
