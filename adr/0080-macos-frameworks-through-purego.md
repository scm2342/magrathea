# ADR-0080: The frameworks of macOS through purego: the tray and the keychain

- Status: Accepted; the keys: superseded by ADR-0081
- Date: 2026-12-06

## Context

Release 0.39 brings a device of macOS (plan 51). The tray of Linux uses D-Bus (ADR-0061), and the device keys of
Linux use systemd credentials (ADR-0062). On macOS the menu bar needs AppKit, and the keychain needs the Security
framework. Magrathea has no cgo (ADR-0004): one static binary, cross builds on Linux. The spike
`plans/spikes/macos-purego.md` tested `github.com/ebitengine/purego` (calls into the frameworks without cgo) on the
Mac of the owner: the menu bar icon, its menu, updates from other goroutines, a notification, and the keychain as the
user and as root all operated.

## Decision

Questions 379 and 381 (the owner, 2026-12-05; the spike passed 2026-12-06):

- On macOS, Magrathea calls AppKit and the Security framework through purego. The binary stays without cgo and is
  built on Linux.
- The tray of macOS is a `tray.UI` for the menu bar; the model of `internal/tray` stays the same for both platforms.
  The notifications use `osascript` (an unsigned binary without a bundle has no `UNUserNotificationCenter`).
- The device keys of macOS are protected by a key in the system keychain, behind the `KeyProtector` of the agent, as
  the systemd credentials of Linux.

## Consequences

- A new dependency (purego, Apache-2.0) only in the code of macOS; it is in the SBOM and in govulncheck.
- The calls into the frameworks have no type check of the compiler: the code of macOS needs the tests of the Mac
  (levels A and C of plan 51).
- ADR-0061 stays the decision for Linux; this ADR adds the way of macOS.
- The system keychain is open to root only: `magrathea service` (root) reads the wrapping key and gives it to the agent
  (the user `_magrathea`), as systemd gives the credentials on Linux.
- The protection is limited: the system keychain is not bound to the hardware (the key that opens it is a file of
  root on the same disk). It protects the device keys against a copy of the state folder (for example a backup of
  it), not against a copy of the whole disk; FileVault protects a disk of a Mac that is off. The Secure Enclave
  needs a signed app (ADR-0011) and stays in Phase 9. The documentation says this.

## Related ideas

- IDEA-0048 (a macOS app bundle with a signature of Apple): a bundle with a signature can use
  `UNUserNotificationCenter` instead of `osascript`.
