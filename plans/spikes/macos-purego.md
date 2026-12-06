# Spike: macOS frameworks from Go without cgo (purego)

- Date: 2026-12-06 (the code); the run on the Mac: open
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

Open: the run on the Mac. The code builds for `darwin/arm64` and `darwin/amd64` without cgo, and `go vet` passes.

## Decision

Open. If steps 1 to 4 pass: the tray of macOS (a `tray.UI` for the menu bar) and a key protector with the keychain in
0.39. If the menu bar fails: no tray in 0.39 (the web GUI in the browser). If the keychain fails: the keys stay files
of root with mode 0600 (question 381).

## Effect on ADRs and ideas

None yet. A positive result needs an amendment of ADR-0061 (the tray in pure Go, now also with purego on macOS).
