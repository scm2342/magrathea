# 29 – Frontends on more devices (Phase 6)

Phase 6 of the roadmap (05): an admin can do all tasks without the CLI. The foundations are in ADR-0025 (the
frontends in the binary), ADR-0026 (local users first), plan 13 (the local web GUI, passkeys with the RP ID
`localhost`, the agent socket), plan 11 (the change review, the debug mode) and plan 03 (the approval modes).
The open points are questions 131 to 137 (06).

## Scope (roadmap)

- The local web GUI `magrathea gui` with the admin and the client functions of the TUI (plan 20).
- Passkeys and security keys for local users: in the local web GUI, `magrathea login --webauthn`, and on Android
  (Credential Manager). The passkey step-up for critical changes (question 69).
- The review of change proposals in the web GUI and in the Android app.
- The approver functions on Android: the pending devices, approve or deny, the "add device" QR codes.
- The debug mode for clients (opt-in; plan 11, part 3) in all UIs and in MCP.
- The approval mode `auto-restricted` (plan 03).
- **Exit:** an admin can do all tasks without the CLI.

## Already decided (do not change without the user)

- `magrathea gui` listens only on `127.0.0.1`, on a random port. It opens the browser with a single-use secret in
  the URL fragment (60 s), which the GUI changes into a cookie (`HttpOnly`, `SameSite=Strict`, the path of the
  GUI). The server checks `Host` and `Origin`, and sets a strict Content Security Policy and
  `X-Frame-Options: DENY` (plan 13, ADR-0027).
- The GUI runs as the operating-system user and signs through the agent socket, as the TUI does. The server binds
  the session to the device and to the operating-system user.
- Passkeys in the local web GUI use the RP ID `localhost`, with the mitigations of plan 13 (the server checks the
  `origin` with the port that the local web server tells it, signed with the device key).
- The TUI and the CLI have no cgo: for a passkey, `magrathea login --webauthn` opens the login of the local web
  GUI, which gives the session back.
- The web GUI on the server nodes stays optional, only with a TLS certificate that the browsers trust (Phase 7).
- `auto-restricted`: the group `mg:new-device` gets only the overlay DNS and the Magrathea API; 7 days
  (configurable) or until an admin promotes the device (plan 03, question 55).
- The debug mode: the user of the device turns it on (an admin can only request it); limited time (default 4 h,
  maximum 7 days); read-only; no keys, tokens, traffic or remote commands; each query in the audit log (plan 11).

## Small technical defaults (decided by the agent; tell the user)

- WebAuthn on the server: `github.com/go-webauthn/webauthn` (pure Go, no cgo).
- The browser tests in `check`: a NixOS VM test with Chromium, driven from Go with `chromedp` (the Chrome DevTools
  Protocol); WebAuthn with the virtual authenticator of Chromium (plan 14, step 6).
- The GUI is in English only. Translations later.
- The GUI uses the session file of the operating-system user, the same as the CLI and the TUI: a login in one of
  them is a login in all (plan 13).

## Open questions (06)

- 131: the releases of Phase 6.
- 132: the technology of the web GUI (an SPA with a JavaScript toolchain, or pages that the Go server makes).
- 133: the passkey step-up for the risk class `critical` (question 69).
- 134: the functions of the Android app in Phase 6.
- 135: the debug mode on Android.
- 136: what happens when `auto-restricted` ends without a promotion.
- 137: the scope of the first release of the web GUI (all admin views of the TUI, or the client view and the
  review first).

## Steps

Comes after the decisions of questions 131 to 137.
