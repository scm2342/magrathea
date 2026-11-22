# ADR-0011: Delay platforms that need a purchase

- Status: Accepted
- Date: 2026-11-22

## Context

Some platforms and channels need a purchase or a machine: Apple Developer Program, a Mac for iOS, a Windows code
signing certificate, a Google Play account.

## Decision

Plan these platforms now. Start their support only after the purchase. The architecture must not prevent them.
Until then, use channels without purchase: Homebrew, Scoop, the zip, F-Droid and the APK.

## Consequences

- macOS and Windows users see warnings for downloaded binaries, if they do not use Homebrew or Scoop.
- No iOS client and no Google Play at the start.
- Refer to `plans/09-build-and-distribution.md`.
