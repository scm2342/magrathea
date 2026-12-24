# IDEA-0048: A macOS app bundle with a signature of Apple

- Status: Parked (later; the owner needs an account of Apple first)
- Date: 2026-12-13
- Related ADRs: ADR-0011 (an account of Apple is a purchase; the signature and the notarization wait for it),
  ADR-0080 (a bundle with a signature can use `UNUserNotificationCenter` instead of `osascript`), ADR-0081 (with a
  Developer ID, the device keys can go back to the system keychain), ADR-0098 (a `.dylib` of the C ABI library
  needs the signature of Apple: this idea makes it possible)

## Idea

Deliver Magrathea on macOS also as an app bundle `Magrathea.app` (a Homebrew cask, and a file of the release page),
with a Developer ID signature and the notarization of Apple. A double click starts the tray before the service is
installed. The tray then offers "Install the service…": macOS asks for the password of an admin (the dialog of the
system, for example `osascript … with administrator privileges`, or a privileged helper of the system), and the tray
runs `magrathea install`. After that, the tray continues with the join (the guided onboarding).

## Reason

The field test of the Homebrew tap on a Mac (2026-12-13): after `brew install`, a user must open a terminal and type
`sudo magrathea install`; only then is there a tray. A user who does not use a terminal can not start. A bundle
with a double click, and the password in a dialog, makes the first start as easy as on Android.

## Notes

- Without a bundle, nothing starts the tray after `brew install`: the user types `magrathea tray` in a terminal, and
  can as well type `sudo magrathea install`. Thus the dialog is worth it only together with the bundle.
- The account of Apple can change the design: the notarization, the Developer ID, `SMAppService` for the daemon
  and the login item (instead of the plists of `magrathea install`), the notifications of a bundle, the keychain
  (ADR-0081). Decide the details when the account is there.
- Security: the dialog of the system asks for the password; the tray does not see it. The command that runs as root
  must be the binary of the bundle (a signed path that the user can not change), not a binary in a directory that
  the user can write.
- Without the bundle, `sudo magrathea install` already starts the tray of the user at the screen (the fix of the
  same field test).
