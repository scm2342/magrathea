# Spike: keys (Android Keystore)

- Date: 2026-11-27
- Nebula version: 1.12.0
- Test: `nix build .#spike-android-emulator` (`nix/android.nix`; `KeysActivity` in `spikes/android/app`, the
  verifier in `spikes/android/verify`)

## Question

Can a P-256 key in the Android Keystore (API 33) sign a request so that the signature check of Magrathea
(`internal/sign`, ECDSA P-256) accepts it, and can an AES key in the Keystore wrap the X25519 key of Nebula (plan 28,
ADR-0039, question 126)?

## Method

- `KeysActivity` makes the key `signing` (EC `secp256r1`, `PURPOSE_SIGN`, `DIGEST_SHA256`) in `AndroidKeyStore`
  and signs a message with `SHA256withECDSA`. It logs the public key (the uncompressed point of 65 bytes: the last
  65 bytes of the SubjectPublicKeyInfo), the signature (ASN.1) and the message, base64.
- It logs whether the private key is exportable (`getEncoded() != null`) and the security level (`KeyInfo`).
- It makes the key `wrap` (AES-256, GCM, no padding) in the Keystore, encrypts 32 random bytes (the size of an
  X25519 key), reads the key from the Keystore again and decrypts.
- The test reads the log lines with `adb logcat` and verifies the signature with the Go verifier, which uses the
  same check as `internal/sign` for P-256.

## Result

```
MagratheaKeys: pub=BGdzB9/U… sig=MEYCIQCV… msg=…
MagratheaKeys: exportable=false security=0
MagratheaKeys: wrap=true sealed=48 bytes
the Keystore signature is valid for Magrathea (ECDSA P-256, SHA-256, ASN.1)
```

- The Keystore signature has the format that `internal/sign` expects (ASN.1 DER, SHA-256); no conversion is
  necessary. The public key is the uncompressed point at the end of the SubjectPublicKeyInfo.
- The private key can not be exported.
- The wrapped X25519 key has 48 bytes (32 bytes and the GCM tag of 16 bytes; the IV of 12 bytes is stored with it).
- The security level in the emulator is 0 (`SECURITY_LEVEL_SOFTWARE`): the emulator has no TEE. A phone gives 1
  (TEE) or 2 (StrongBox). The manual test on a phone for each release (question 128) records the level.

## Decision

- Question 126 operates as decided: the signing key in the Keystore, the X25519 key wrapped by a Keystore AES key.
- The signer interface of the Go core (0.10b) gives the message to Kotlin and gets the ASN.1 signature back; Go
  does not see the private key.
- The app shows the security level of the key in "This device" (software, TEE, StrongBox).
- StrongBox is not required (many phones do not have it); the app uses it when it is available
  (`setIsStrongBoxBacked`, with a fallback to the TEE).

## Effect on ADRs and ideas

- ADR-0039: confirmed (the Keystore signature is compatible with `internal/sign`).
