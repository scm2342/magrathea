# IDEA-0037: The web GUI in the Android app (an advanced function)

- Status: Promoted to plan 46 / ADR-0076 (2026-12-04; release 0.35, question 344)
- Date: 2026-12-04
- Related ADRs: ADR-0039 (the Android client: the Go core through gomobile), ADR-0041 (the web GUI: pages from the Go
  server), ADR-0025 (the frontends in the binary), ADR-0014 (security does not depend on the client)

## Idea

The Android app opens the full web GUI (plan 29, `internal/gui`) in a WebView, as an advanced function behind a
warning (as the page "Advanced" of the web GUI). Syncthing on Android does the same. The page does not need to be
nice: the web GUI has a layout for narrow screens (below approximately 800 pixels).

On 2026-12-04 the app has only some admin functions (`doc/user/android.md`, "Admin"): "Add a device", the devices
that wait, and the proposals. All other admin functions are in the web GUI, the TUI and the CLI.

### Go is not the problem

- The Go core (gomobile bind) runs in the process of the app. A goroutine can serve `net/http` on `127.0.0.1`; no
  `main`, no second process, no other native binary.
- The core already uses `internal/admin.Client` (`mobile/admin.go`). The backend of the web GUI is a thin wrapper
  around `admin.Client` (`cmd/magrathea/gui.go`). The app makes the backend from its client, with the same login.
- New dependencies (`go list -deps`, `./internal/gui` against `./mobile`): only `internal/gui`, `internal/topology`,
  `internal/qrtext`, `html/template` and `rsc.io/qr`, and approximately 170 KB of templates and static files.

### Work

1. **The functions of "This device".** Some functions of `gui.Backend` use the local agent socket: `LocalStatus`,
   `SetExit`, `CloseTunnel`, `SetConnected`, `Forget`, `LocalDebug`. On Android, the core is the agent. Hide these
   pages in the WebView: the native tabs of the app have them.
2. **The WebView (Kotlin)**: one screen; a download listener (join files, backups, `host.crt` and `nebula.yml`
   through the file picker of the system); a file chooser for uploads; the back navigation; links to other origins
   open in the browser.
3. **The lifecycle**: the server starts when the screen opens and stops when the screen closes, with a short idle
   stop. The Go runtime runs while the VPN runs.
4. The documentation (`doc/user/android.md`, `doc/frontends.md`) and the Go unit tests.

### Security

- **All apps on the phone can connect to loopback.** On Linux, the users are separate and the link is in a file of
  mode 0600. On Android, each app with the permission "internet" can connect to `127.0.0.1:<port>`. The protections
  of the web GUI must also be sufficient there; check each one: the secret in the link (valid once, for 60 seconds),
  the cookie only for the random path `/s/<random>/`, the check of the `Host` header and of the origin of form posts.
- **The link does not leave the process.** The Go core gives the link directly to the WebView of the app: no
  intent, no other browser. The cookie stays in the private storage of the WebView. Do not use Chrome Custom Tabs.
- **The WebView is closed**: no `addJavascriptInterface`, no file access, only the loopback origin, and
  `FLAG_SECURE` on the screen (TOTP secrets, recovery codes and tokens as QR codes).
- **No port?** `shouldInterceptRequest` could send the requests directly to Go. But Android does not give the body
  of a POST request there, and the web GUI uses form posts. Thus a loopback port with the secret is simpler.
- **ADR-0014 does not change**: the web GUI is one more frontend; the server nodes check each change.

### Limits

- **Passkeys**: WebAuthn in an Android WebView is limited and not certain, mostly with the RP ID `localhost`. The
  first version uses the password and the TOTP code for the login and the step-up (refer to IDEA-0022).
- The commands on a server node itself (`server init`, the root key) are not in the web GUI on Linux either.
- No change of the server nodes: no feature gate (plan 23).

## Reason

The Android app has fewer admin functions than the web GUI (plan 29). An admin on the road can need more, for example
a revocation of a lost device, a DNS record or a route. A native screen for each function is much work. The web GUI
has all of them already.

## Notes

- Recommendation: the native tab "Admin" stays for the frequent tasks on the phone (the devices that wait, the
  approvals); the web GUI is the advanced entry.
- Effort: some days (Go: an adapter of the backend, start and stop exported from `mobile`; Kotlin: the WebView screen).
- Not testable on a phone in the sandbox (as the other admin screens of the app).
