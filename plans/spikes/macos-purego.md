# Spike: macOS frameworks from Go without cgo (purego)

- Date: 2026-12-06 (the code and the run on the Mac of the owner)
- Nebula version: not used
- Test: manual on the Mac of the owner (plan 51, questions 379, 381 and 389): `spikes/macos-purego`

## Question

Can Magrathea call the frameworks of macOS without cgo (ADR-0004), with `github.com/ebitengine/purego` v0.11.3:

1. AppKit: an icon in the menu bar with a menu, changed from other goroutines (as `tray.UI.Show`), and a
   notification?
2. The Security framework: a secret in the keychain (as root for the system keychain, and as the user), read back
   and deleted?

## Method

Build on Linux (no cgo):

```sh
cd spikes/macos-purego
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -o macospurego .
```

Copy `macospurego` to the Mac, then:

1. `./macospurego report` (the versions for this record).
2. `sudo ./macospurego keychain` (level B: root, without a desktop session).
3. `./macospurego keychain` (level C: the user).
4. `./macospurego menubar` in the desktop session (level C): the icon "M" shows in the menu bar; its number counts
   every 2 seconds; "Send a notification" shows a notification; "Quit" ends the program.

A downloaded binary that is not signed: Gatekeeper stops it. Copy it with `scp` (no quarantine attribute), or
remove the attribute: `xattr -d com.apple.quarantine macospurego`.

## Result

The run on the Mac of the owner (2026-12-06): macOS 26.7.2 (25G332), Apple silicon, the binary of `go1.27.4
darwin/arm64` without cgo, built on Linux.

- `report`: the versions above; uid 501.
- `keychain` as the user: `SecItemAdd: ok`, `SecItemCopyMatching: ok, the same 32 bytes`, `SecItemDelete: ok`,
  `PASS: keychain`.
- `sudo … keychain` (root, the system keychain): the same lines, `PASS: keychain`.
- `menubar`: the icon shows in the menu bar ("M 14" on the photo of the owner: the number counts, so the updates from
  another goroutine through the main thread operate). A click opens the menu; "Send a notification" shows the
  notification (osascript); "Quit" ends the program.

## Decision

- The keychain (question 381): it operates as root and as the user. The keys of a device go into the system keychain
  in 0.39 (a `KeyProtector` with the Security framework through purego).
- The menu bar (question 379): all steps operate. The tray of macOS in 0.39: a `tray.UI` for the menu bar with
  purego; the model of `internal/tray` stays.

## Effect on ADRs and ideas

ADR-0080 (new): the frameworks of macOS through purego. ADR-0061 (the tray of Linux) and ADR-0004 (no cgo) stay.
