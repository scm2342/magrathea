# ADR-0076: The web GUI in the Android app: a loopback server only for the WebView of the app

- Status: Accepted (2026-12-13, the owner; question 452)
- Date: 2026-12-04

## Context

IDEA-0037 puts the full web GUI (plan 29, ADR-0041) into the Android app: the Go core serves the pages on a
loopback port, and a WebView of the app shows them. Plan 46 is the design.

On Linux, the protections of the local web server (ADR-0025, ADR-0027, F40 and F41 of plan 30) separate the GUI from
other OS users: the link goes to the browser through a file of mode 0600, and each user has a separate browser. On
Android, each app with the permission `INTERNET` (A7c, new in plan 39) can connect to each port of `127.0.0.1`. A
scan of the ports takes seconds. An app sets any `Host` and `Origin` header, so these checks give no protection
against it; they protect only against web pages in a browser (DNS rebinding, CSRF).

The checks of plan 46 §4 found:

- The one-time secret (256 bits, once, 60 seconds), the random base `/s/<base>/` (132 bits) and the cookie are
  sufficient for the server, when the secret goes from the core to the WebView in the same process.
- After a stop of the GUI, the port is free. Another app can bind it, and the WebView sends its next request there:
  the update of `gui.js` puts the answer into the page, and a navigation shows a page of the other app at the same
  origin (for example a false login form).
- The link of the desktop uses `localhost`, and the GUI ignores a failed bind of `[::1]`. An app that holds
  `[::1]:<port>` can get the request of a WebView that resolves `localhost` to `::1`, and read the secret.
- The WebView can not connect to a Unix socket or an abstract socket. `shouldInterceptRequest` does not give the
  body of a POST, and the GUI uses form posts.

## Decision

1. **A TCP port on `127.0.0.1` only.** In the app, the GUI binds only `127.0.0.1` (no `[::1]`), and the link uses
   `http://127.0.0.1:<port>/s/<base>/#<secret>`. The `Host` check accepts only `127.0.0.1:<port>`.
2. **The link does not leave the process.** The core gives the link to the WebView of the app directly: no intent, no
   other browser, no Custom Tab, no file, no clipboard, no log. The WebView screen is an activity that is not
   exported and takes no URL from an intent.
3. **The protections of the server stay** as on Linux: the one-time secret (60 seconds, ADR-0027), the theft stop
   (F41), the random base and the cookie for its path (F40), the `Host` and `Origin` checks, the CSP. Outside the
   base, the server answers HTTP 404 without a text. The GUI in the app has no route outside the base (no OIDC
   callback).
4. **The gate in the WebView.** The WebView sends a request only to `http://127.0.0.1:<port>/s/<base>/` of the
   running start (`shouldInterceptRequest`; else an HTTP 403 of the app). The core calls `Stopping` before the
   listener closes; the gate closes then, and the screen shows "The web GUI stopped". A new open is a new start with
   a new port, base and secret.
5. **The WebView is closed.** No `addJavascriptInterface`, no file access and no content access, no file chooser,
   no multiple windows. Clear text only to `127.0.0.1` (a network security configuration). `FLAG_SECURE` on the
   screen. The cookies, the cache and the web storage are deleted at the close.
6. **The downloads do not go through a URL.** The core gives the bytes to the app (`Save`), and the user selects the
   place in the system file picker.
7. **The GUI runs only while it is in use**: it starts with the screen and stops with it, 5 minutes after the app
   went to the background, after 15 minutes without a request, at the logout and at "Forget network".
8. **No passkeys and no OIDC login in the WebView** in the first version (the password and the TOTP code; the
   defaults of the lead, IDEA-0022).
9. ADR-0014 does not change: the web GUI is one more frontend; the server nodes check each call.

Not chosen:

- **TLS on loopback with a certificate of each start that the app pins** (in `onReceivedSslError`). It also closes
  the takeover of the port, also against a gate with an error. It needs more code (the key, the certificate, the
  check of each error). It stays the alternative if a review finds a gap in the gate.
- **A JavaScript bridge** (`addJavascriptInterface`, `WebMessageListener`) in the place of the port: each form would
  become a script (against ADR-0041), and the bridge is a new interface into the core.
- **The browser of the phone or a Custom Tab**: the link would leave the process through an intent, and the cookie
  would be in a jar that other web pages share.

## Consequences

- An admin can do each function of the web GUI on the phone without a new native screen.
- The security of the GUI on the phone depends on the secret, the base, the cookie and the gate, not on the `Host`
  and `Origin` checks. A test of the core uses a raw HTTP client as A7c; the emulator test uses `adb shell`.
- Another app can still find the port, learn that a local web server runs, and make the GUI slow with many
  connections. Accepted: the GUI runs only while the screen is in use.
- Malware with the accessibility service or root can read the screen and act as the user (as for each app). The
  step-up stays the control for the changes of risk medium and higher.
- A critical change under the step-up policy `webauthn` needs a computer. A user without a password can not log in
  in the app (also before this ADR).
- Attackers of plan 39: a new A7c (another app on the phone) with this ADR as its control; A1 (a web page in a
  browser on the phone) is refused by the `Host` and `Origin` checks as before. Follow-up: plan 39 gets A7c and a
  row in §4 (plan 46 step d).
- The same checks found two possible gaps of `magrathea gui` on Linux (A7a, plan 46 §4.6). They are not part of this
  ADR.

## Related ideas

- IDEA-0037 (the web GUI in the Android app): this ADR is its security model; plan 46 is its design.
- IDEA-0022 (App Links, passkeys on Android): more difficult in the WebView: the origin `http://127.0.0.1:<port>` is
  not a valid RP ID. Passkeys stay in the native app or on a computer.
- IDEA-0015 (an Android-only factor): easier: the app and the web GUI share the session file, so a native step-up
  with that factor would also apply in the web GUI.
- IDEA-0023 (the web GUI on the server nodes): not changed; a phone could also use it with a browser.
