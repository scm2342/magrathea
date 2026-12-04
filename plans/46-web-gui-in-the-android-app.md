# 46 – The web GUI in the Android app (IDEA-0037)

This plan is the design of IDEA-0037: the Android app opens the full web GUI (plan 29, `internal/gui`) in a WebView, as
an advanced function behind a warning. Release 0.35 has all steps (question 344). The security model of the loopback
server on the phone is ADR-0076 (Proposed). The base: plan 29 (the frontends on more devices), ADR-0041 (the web GUI),
ADR-0039 (the Android client), ADR-0025 and ADR-0027 (the protections of the local web server), plan 39 (the threat
model).

The lead decided three defaults on 2026-12-04 (no question for the owner):

- The native tab "Admin" of the app stays for the frequent tasks (the devices that wait, the proposals, "Add a
  device").
- The web GUI is an advanced entry behind a warning.
- The first version has no passkeys in the WebView: the login and the step-up use the password and the TOTP code
  (refer to IDEA-0022).

## 1. Goals

- An admin on the road can do each admin function of the web GUI on the phone, for example the revocation of a lost
  device, a DNS record, a route or a setting.
- No new native screen for each function: the app shows the pages of `internal/gui`, the same pages as on Linux.
- No new server call, no new wire format and no change of the server nodes. The server nodes check each change
  (ADR-0014).
- Another app on the phone gets no access to the web GUI, also when it knows the port (ADR-0076).

## 2. The code today (the check of IDEA-0037)

The agent checked each claim of IDEA-0037 against the code on 2026-12-04 (`main`, abc7c21).

### 2.1 The dependencies

`nix develop -c go list -deps` of `./internal/gui` and of `./mobile` (also with `GOOS=android GOARCH=arm64`) gives
these packages that `internal/gui` adds to the Android core:

| Package | Note |
|---------|------|
| `internal/gui`, `internal/topology`, `internal/qrtext` | Magrathea |
| `html/template`, `text/template`, `text/template/parse`, `image`, `image/color` | the standard library |
| `rsc.io/qr`, `rsc.io/qr/coding`, `rsc.io/qr/gf256` | already in `go.mod` (v0.2.0), new for the Android core |
| `google.golang.org/protobuf/types/known/durationpb` | already in the module `google.golang.org/protobuf` |

The embedded files are 132 KB of templates and 40 KB of static files. `rsc.io/qr` is a first import in the Android
core: run `update-vendor-hash` (AGENTS.md). Step b measures the change of the size of the `.aar`.

### 2.2 The backend and the functions of "This device"

- `gui.Backend` (`internal/gui/gui.go`) is an interface. The adapter is `guiBackend` in `cmd/magrathea/gui.go`: a
  wrapper of `*admin.Client` (the login drops the old session; `WhoAmI` drops a session that the node refuses; the
  passkey and the decision helpers). It is in the package `main`, so `mobile` can not import it.
- `admin.Client` uses an `admin.Device`. On Linux, the frontends use the agent socket (`devclient.Socket`). The
  Android core has no agent socket: `mobile/auth.go` makes the client with `admin.Direct` on the agent of the core.
- With `admin.Direct`, `Status` and `Debug` (read) operate. `SetExit`, `CloseTunnel`, `SetConnected`, `Forget` and
  `SetDebug` return an error ("… needs the agent socket"), because `Direct` was made for an agent that does not run.
- The GUI uses these functions only on the page "This device" (`internal/gui/pages.go`: `GET /device`, `POST /exit`,
  `POST /device/tunnel`, `POST /device/connection`, `POST /device/forget`, `GET /device/forget`, `POST
  /devices/left` with `SendLeave`) and in its section of the debug mode (`LocalDebug`, `SetLocalDebug`,
  `internal/gui/debug.go`). The page "Debug" (the sessions of the network and the queries of a debugger) uses the
  admin client and operates on Android.
- The native app has all functions of "This device": the tabs Home (the switch, the exit node), Network (the
  tunnels, "Reconnect") and Settings (the debug mode, "Forget network", the account).

### 2.3 The protections of the web GUI (the real values)

| Protection | Value in the code (`internal/gui/gui.go`) |
|------------|--------------------------------------------|
| The listener | `127.0.0.1:0` (a random port of the kernel), and `[::1]` on the same port when the bind succeeds; a failed bind of `[::1]` is ignored |
| The link | `http://localhost:<port>/s/<base>/#<secret>` (`localhost`: the RP ID of the passkeys) |
| The base | `/s/` and 22 characters of a random token (132 bits); each page, `/auth` and `/static/` are below it; other paths: HTTP 404 |
| The one-time secret | 32 random bytes (base64url) in the URL fragment; valid once and for 60 seconds (`secretValid`); a constant-time compare; `NewLink` makes a new one |
| A second use of the secret | a theft (F41): the GUI drops all cookies and stops |
| The cookie | `magrathea_gui`, 32 random bytes, `Path=/s/<base>/`, `HttpOnly`, `SameSite=Strict`, no `Secure` (HTTP), a session cookie |
| The `Host` check | the exact header `localhost:<port>`, `127.0.0.1:<port>` or `[::1]:<port>`; else HTTP 421 |
| The `Origin` check | each request other than GET and HEAD (forms and the JSON posts of `gui.js`) needs `Origin: http://<Host>`; else HTTP 403 |
| The headers | a strict CSP (`default-src 'none'`, scripts and styles only from `'self'`, `frame-ancestors 'none'`), `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: same-origin`, `Cache-Control: no-store` |
| The timeouts | `ReadHeaderTimeout` 10 s, `IdleTimeout` 2 min; one backend call at a time, 20 s each |
| The idle stop | default 12 hours (`magrathea gui -idle-stop`), the tray 30 minutes; only a request with the cookie counts (S-39) |
| Outside the base | `GET /oidc/callback` (the redirect of the IdP): only the `Host` check and the `state` check (S-103) |

### 2.4 Downloads and uploads

- Downloads (`Content-Disposition: attachment`): the join file of a review (`GET /review/{id}/join`), the result
  files of a review (`GET /review/{id}/file/{name}`: `host.crt`, `ca.crt`, `nebula.yml` of an unmanaged device), the
  backup (`POST /advanced/backup`, with a step-up) and the join file of an IdP (`POST /advanced/idps/{id}/descriptor`).
  Two of the four are answers to a POST.
- Uploads: the only file field is on the page "Join a network" (`page_join.html`, the guided onboarding). The app
  joins natively, so the WebView does not show this page. The other inputs (the PEM key of an unmanaged device, the
  `MGN1:` request, the age recipients, the policy) are text areas.
- The QR codes are `data:` images in the page (`img-src 'self' data:`).

### 2.5 The app today

- One activity (`MainActivity`, exported for the launcher, `SEND` of a text and `VIEW` of a join file) with the tabs
  Home, Network, Admin (for `owner`, `admin`, `approver`) and Settings. `minSdk` 33, `targetSdk` 37,
  `allowBackup="false"`.
- The app uses `FLAG_SECURE` nowhere. The screens with secrets (the TOTP secret and the recovery codes in
  `AccountScreen.kt`, the QR code of "Add a device" in `AdminScreen.kt`) can be in a screenshot and in the image of
  the recent apps (question A in §8).
- The app has no network security configuration. With `targetSdk` 28 or later, Android refuses clear-text HTTP in
  the WebView by default. The Go core is not affected: it does not use the network stack of Android.
- The app has no OIDC login for the session (only the password, the TOTP code or a recovery code: `mobile/auth.go`);
  the OIDC login of the guided onboarding uses a Custom Tab (plan 40).

### 2.6 Corrections to IDEA-0037

1. "Some functions of `gui.Backend` use the local agent socket": on Android there is no agent socket. With
   `admin.Direct`, `LocalStatus` and `LocalDebug` operate, the others return an error. The list also misses
   `SetLocalDebug` and `SendLeave` (`POST /devices/left`).
2. "The backend is a thin wrapper around `admin.Client` (`cmd/magrathea/gui.go`)": correct, but in the package
   `main`. It moves to `internal/gui` (§3.2).
3. The new dependencies: also `text/template`, `image`, `image/color`, the sub-packages of `rsc.io/qr` and
   `durationpb`. `rsc.io/qr` needs `update-vendor-hash`. The size (approximately 170 KB of files) is correct.
4. "A file chooser for uploads": not necessary. The only file field is on the page "Join a network".
5. "A download listener": not sufficient. A `DownloadListener` gets only the URL, and two downloads are answers to a
   POST. The design gives the bytes from Go to the app directly (§3.7).
6. "The Go runtime runs while the VPN runs": the Go runtime runs in the process of the app; only the agent of the
   core runs while the VPN runs. The native admin functions and the web GUI also operate without the VPN: the core
   reaches the server nodes on their public endpoints (plan 28).
7. "`FLAG_SECURE` on the screen": correct as a new rule; the app has no `FLAG_SECURE` today.
8. "Only the loopback origin": the link of the GUI uses the name `localhost`, and the GUI ignores a failed bind of
   `[::1]`. In the app, the link uses `127.0.0.1` and the server binds only `127.0.0.1` (§4.3). The WebView needs a
   network security configuration for clear text to `127.0.0.1`.
9. The OIDC login is missing in the idea: the login page shows a button for each IdP, and the redirect leaves the
   loopback origin. The app hides it (§3.8).
10. With the step-up policy `webauthn` (question 133), a critical change needs a passkey. The app can not approve it
    (§3.8).
11. "Hide these pages": the mode of the app removes the routes (HTTP 404), not only the tabs.
12. "No feature gate (plan 23)": correct (§3.9).
13. "The secret in the link (valid once, for 60 seconds), the cookie only for `/s/<random>/`": correct. "The origin
    of form posts": the check applies to each request other than GET and HEAD, also the JSON posts of `gui.js`.

## 3. The design

### 3.1 The entry and the warning

- The tab Settings has the group "Advanced" with "Open the web GUI". It shows for a user with a session and a role
  that the web GUI uses (`owner`, `admin`, `approver`, `viewer` or `debugger`; the roles of the tabs in
  `internal/gui/pages.go`). The tab Admin has the link "More admin functions: the web GUI" at its end.
- Each open shows a warning first (as the page "Advanced" of the web GUI): "The web GUI has all admin functions of
  the network. It is made for a large screen. Each change shows the review of the server nodes, as in the app.
  Passkeys and the OIDC login are not available here." The buttons: "Open" and "Cancel". The tab is not a control:
  the server nodes check the roles of each call.

### 3.2 The mode "in the app" of `internal/gui`

- The adapter of `cmd/magrathea/gui.go` (`guiBackend`, `guiPrepared`) moves to `internal/gui` as
  `gui.AdminBackend(c *admin.Client) Backend`. `magrathea gui`, `magrathea login -webauthn` and the tray use it. The
  minimal build (ADR-0067) does not change: `internal/gui` is not in it.
- New fields of `gui.Options`:
  - `InApp bool`: the GUI runs in the Android app (plan 46). It removes the routes of "This device" and of its
    debug section (§2.2), the passkey routes (`/webauthn/*`), the OIDC login and its callback (`/login/oidc`,
    `/oidc/callback`), the page "Desktop" and the onboarding. These paths answer HTTP 404. The tab "This device" and
    the passkey and IdP buttons are not on the pages. The start page is the dashboard (with a read role), else
    "Account", else the login.
  - `Host string`: the host of the link and of the listener. Empty: `localhost` (as today). In the app:
    `127.0.0.1`. With `127.0.0.1`, `Listen` binds only `127.0.0.1`, and the `Host` check accepts only
    `127.0.0.1:<port>`.
  - `Save func(name, mime string, data []byte) error`: when set, each download gives its bytes to `Save` and goes
    back to its page with the notice "Choose where to save <name>". One helper (`s.attachment`) serves the four
    downloads of §2.4 in both modes.
  - `Stopping func()`: called once before the listeners close (the end of the context, the idle stop and the stop
    after a theft, F41).
- In the mode `InApp`, the HTTP 404 outside the base has no text (no sign of Magrathea for a port scan).
- The review page of a change that needs a passkey (the step-up policy `webauthn` or `webauthn-high`) shows: "This
  change needs a passkey: approve it in the web GUI on a computer." It has no button for the approval.

### 3.3 The adapter in the core (`mobile/webgui.go`)

- `coreDevice` is an `admin.Device`: `Identity`, `Call`, `Sign`, `Status` and `Debug` use `admin.Direct` on
  `c.agent()` at each call (the running agent while the VPN runs, else a loaded copy). The other functions return
  the error "in the app: use the tabs Home, Network and Settings". The routes of §3.2 do not call them; the error is
  the second line of defense.
- The exported API for Kotlin (gomobile):

| Function | Content |
|----------|---------|
| `OpenWebGUI(l WebGUIListener) (string, error)` | Stops a running GUI, makes the client from the session file of the core, starts `gui.New` with `InApp`, `Host: 127.0.0.1`, `IdleStop` 15 minutes, `OnLogin` (writes the session file), `Save` and `Stopping` (to the listener), and returns the link with a new secret |
| `CloseWebGUI()` | Stops the GUI (the listener gets `Stopping` first) |
| `WebGUILink() (string, error)` | A new link of the running GUI (`NewLink`), for a new WebView after the activity was made again |

- `WebGUIListener` (Kotlin implements it): `Stopping()` and `Save(name, mime string, data []byte)`.
- The core stops the GUI at `Logout`, at "Forget network" (`Forget` with `deleted`) and at the end of the process.

### 3.4 The WebView screen (Kotlin)

- A separate activity `WebGuiActivity`, `android:exported="false"`: no other app can start it or give it a URL. It
  takes no URL from an intent; it gets the link only from `OpenWebGUI` in the same process.
- `FLAG_SECURE` on its window: no screenshot, no screen recording, a blank image in the recent apps.
- `configChanges` for the orientation, the size and the keyboard: a rotation keeps the WebView and its cookie.
- The settings of the WebView: JavaScript on (`gui.js`: the secret into the cookie, the updates, the forms), DOM
  storage on (`gui.js` keeps the values of a form in `sessionStorage`), file access and content access off, no
  `addJavascriptInterface`, no multiple windows, no geolocation, no mixed content. Web contents debugging only in the
  debug build. No `onShowFileChooser` (it refuses).
- **The gate** (ADR-0076): `shouldInterceptRequest` lets a request through only when the GUI runs (a flag that
  `Stopping` clears) and the URL is `http://127.0.0.1:<port>/s/<base>/…` of this start. Else it answers HTTP 403
  itself; the request does not leave the WebView. `shouldOverrideUrlLoading` keeps the navigations to the base in
  the WebView, opens an `https:` link of another origin in the browser (`ACTION_VIEW`), and refuses all others.
- The back key goes back in the WebView history; at its start it closes the screen.
- At the close: `CloseWebGUI`, then the cookies, the cache and the web storage of the WebView are deleted, and the
  WebView is destroyed.
- A network security configuration permits clear text only for `127.0.0.1`. All other traffic of the WebView stays
  HTTPS only.

### 3.5 The lifecycle

- The GUI starts when the screen opens, and stops when the screen closes.
- When the app goes to the background, a timer of 5 minutes starts; then the core stops the GUI. Its own idle stop
  is 15 minutes (only requests with the cookie count, S-39; the updates of `gui.js` stop on a hidden page).
- When the GUI stops (for any reason), the gate closes at once (`Stopping` comes before the listeners close), and
  the screen shows "The web GUI stopped" with "Open again" (a new start, a new link).
- When Android ends the process, the WebView and its renderer end with it.
- The VPN is not necessary: the core reaches the server nodes on the underlay, as for the tab Admin.

### 3.6 The session

- The web GUI and the app share the session file of the core (`c.sessionPath()`). A login or a step-up in the web
  GUI writes it (`OnLogin`); the tabs of the app see it at their next update.
- The adapter reads the session file again before `WhoAmI` when its modification time changed: a native login or
  step-up applies in the web GUI too. A native logout ends the session on the node, and the core stops the GUI.

### 3.7 Downloads

- `Save` gets the name, the type and the bytes. The activity keeps the bytes in memory and starts the system file
  picker (`ACTION_CREATE_DOCUMENT`, the Storage Access Framework) with the name. The user selects the place. The app
  writes the bytes, then deletes them from memory; "Cancel" deletes them too.
- The bytes do not go through a URL, so no other app can get them from the port. The app writes no file to a shared
  folder by itself. A join file has the value of a token: the page says it.

### 3.8 The limits of the first version

- **Passkeys**: none in the WebView (the defaults of the lead; IDEA-0022). The origin `http://127.0.0.1:<port>` is
  not a valid RP ID, and WebAuthn in an Android WebView needs Digital Asset Links. With the step-up policy
  `webauthn`, a critical change needs a computer (§3.2).
- **OIDC**: no login and no step-up with an IdP in the WebView. The redirect leaves the origin, and many IdPs refuse
  embedded WebViews. A user without a password can not log in in the app (also today, §2.5).
- **"This device"**: in the native tabs (§2.2).
- **The commands on a server node** (`server init`, `prepare-join`, `join`, `recover`, the offline root key,
  `root set`): not in the web GUI on Linux either (plan 29).

### 3.9 Compatibility and the feature gate

- No new server call, no new operation, no new wire format, no change of the state and no new behavior of the
  agent: no node feature and no device feature (plan 23, question 174). The gate does not apply to a frontend.
- The pages and the core come from the same build: no version skew between them. A page whose call an older
  server node does not have shows `ErrOlderServer` ("upgrade the server nodes first"), as on Linux.
- Question 134 kept the policy "in the web GUI, the TUI and the CLI". With this plan, the web GUI is also in the app;
  the native screens do not change.

## 4. Security (ADR-0076)

### 4.1 The attacker

A7c (new in plan 39): another app on the same phone with the permission `INTERNET`. It can connect to each port of
`127.0.0.1`, send any HTTP request with any headers, and bind a free port. It can not read the memory, the files or
the WebView data of the app (the app sandbox, a separate Linux user). Android 10 and later refuse `/proc/net` to
apps, but a scan of the ports of `127.0.0.1` takes seconds. Thus the design assumes that A7c knows the port.

Not in A7c: malware with the accessibility service or with root (the same as A7b and root of plan 39), and the user
of the phone.

### 4.2 Each protection against A7c

| Protection | Against a web page in a browser on the phone (A1) | Against another app (A7c) |
|------------|---------------------------------------------------|---------------------------|
| `Host` check | DNS rebinding: refused (HTTP 421) | none: an app sets any `Host` header |
| `Origin` check | CSRF: refused (HTTP 403) | none: an app sets any `Origin` header |
| The base `/s/<base>/` (132 bits) | the page does not know it | the app does not know it: each request outside the base gets HTTP 404 without text |
| The one-time secret (256 bits) | not known | not known: it goes from Go to the WebView in the same process, never through an intent, a file, the clipboard or the log |
| The window of 60 seconds | – | not a risk: the app gives the link to the WebView within milliseconds, and A7c can not read it; the 60 seconds stay (ADR-0027) |
| The theft stop (F41) | – | A7c can not cause it: it needs the used secret |
| The cookie (`HttpOnly`, `SameSite=Strict`, the path) | the cookie jar of the browser is not the jar of the WebView | the jar of the WebView is in the private storage of the app; the path has no function here |
| `/oidc/callback` outside the base | – | removed in the mode `InApp` |
| The gate (§3.4) | – | the WebView sends no request to a port that the GUI does not hold (§4.3) |
| `FLAG_SECURE` | – | no screenshot or screen recording of the TOTP secrets, the recovery codes and the QR codes of tokens |

The result: the secret, the random base and the cookie protect the server; the `Host` and `Origin` checks protect
only against web pages. The gate protects the WebView.

### 4.3 The port, DNS rebinding and a takeover of the port

- **Port scan.** A7c finds the port. Without the base, the secret or the cookie, it gets only HTTP 404 (§4.2). It
  learns that a local web server runs (the 404 has no text). It can open many connections (a denial of service of
  the GUI: `ReadHeaderTimeout` limits each one); this stays.
- **DNS rebinding.** A web page in a browser on the phone that resolves its name to `127.0.0.1` sends its own name
  in `Host`: HTTP 421. Chrome also blocks requests from public pages to loopback addresses (Private Network Access);
  Magrathea does not depend on it.
- **A takeover after a stop.** After the GUI stops, the port is free. A7c can bind it. Without the gate, the WebView
  would send its next request there: the update of `gui.js` puts the answer into the page (`innerHTML`), and a
  navigation would show a false login form at the same origin. The gate closes this: `Stopping` clears the flag
  before the listener closes, and the WebView then sends no request to the port. The cookie that A7c could get is
  of no use: the cookies of a stopped server are gone.
- **`[::1]`.** The link of the desktop uses `localhost`, and `Listen` ignores a failed bind of `[::1]`. If A7c holds
  `[::1]:<port>` first, a WebView that resolves `localhost` to `::1` loads the page of A7c, and its script can read
  the secret from the fragment. Thus the app uses `127.0.0.1` in the link and binds only `127.0.0.1` (§3.2).

### 4.4 Why a TCP port

- **A Unix socket or an abstract socket**: the WebView (Chromium) connects only to TCP addresses; it has no
  transport for a Unix socket.
- **`shouldInterceptRequest` without a port**: Android does not give the body of a POST request there, and the web
  GUI uses form posts (ADR-0041). Not possible without a change of each form.
- **A JavaScript bridge (`addJavascriptInterface`, `WebMessageListener`)**: each form would become a script, against
  ADR-0041 (pages and forms, a small script), and a bridge is a new interface into the core. Refused.
- **TLS on loopback with a certificate of each start that the app pins** (in `onReceivedSslError`): this also
  closes the takeover. Not in the first version: more code (a key, a certificate, the check of each error), and the
  gate closes the same gap with less. ADR-0076 keeps it as the alternative.

### 4.5 What stays

- A7c can make the GUI slow with many connections (a denial of service), and it learns that a local web server
  runs on a port.
- Malware with the accessibility service reads the screen and can tap (as for each app). `FLAG_SECURE` does not
  stop it. Android 12 and later block the touches through untrusted overlays.
- The autofill service of the user sees the password field, as in a browser.
- An admin who leaves the phone unlocked: the session of the app permits what the native tab Admin permits; a change
  of risk medium or higher needs the step-up (plan 19).

### 4.6 Findings for Linux (for plan 30)

The check of §4.3 also applies to `magrathea gui` and the tray on Linux, with A7a (another OS user) in the place of
A7c. Not part of this plan; the owner decides (question B in §8):

1. Another user who holds `[::1]:<port>` before the GUI binds `127.0.0.1:<port>` gets the request of a browser that
   prefers `::1` for `localhost`, and its page reads the secret from the fragment. The first use of the secret is
   then the theft, so F41 does not see it. To verify with the browsers. A possible fix: when the host has `::1` and
   its bind fails, take another port.
2. After the idle stop (12 hours; the tray: 30 minutes), an open tab still sends its updates to the port. Another
   user who binds the port can put HTML into the page (`innerHTML`) or answer a navigation. A possible fix: a key of
   each start in the page that `gui.js` compares with a header of each update, and a page "The GUI stopped".

## 5. Tests

### 5.1 Go unit tests

`internal/gui` (with the fake backend of `base_test.go`):

- The mode `InApp`: the paths of "This device" (`/device`, `/exit`, `/device/tunnel`, `/device/connection`,
  `/device/forget`, `/devices/left`), `/webauthn/begin`, `/webauthn/finish`, `/login/oidc`, `/oidc/callback`,
  `/desktop` and `/join` answer HTTP 404; the navigation has no "This device"; the login page has no passkey and no
  IdP button; the start page is the dashboard, "Account" or the login.
- `Host: 127.0.0.1`: `Listen` binds only `127.0.0.1`; the link starts with `http://127.0.0.1:<port>/s/`; the `Host`
  `localhost:<port>` gets HTTP 421.
- `Save`: each of the four downloads calls `Save` with the name, the type and the bytes, and redirects with the
  notice; without `Save`, the answer is the attachment (as today).
- `Stopping`: called once, before the listener closes, for the end of the context, the idle stop and the theft stop.
- The review page of a passkey-only change in the mode `InApp`: the note, no approval button.
- `AdminBackend`: new tests of the adapter (it has none in `cmd/magrathea` today): the login drops the old session;
  `WhoAmI` asks again without a session that the node refuses.

`mobile` (against the test server node of the core tests):

- `OpenWebGUI` returns a link of `127.0.0.1` with a secret; the start page with the secret gives the cookie; a second
  `OpenWebGUI` stops the first (its listener gets `Stopping`); `CloseWebGUI` stops it.
- The attacker of A7c as a raw HTTP client: with the correct `Host` and `Origin`, without the base: HTTP 404; with
  the base and without the cookie: HTTP 403; the secret a second time: the GUI stops.
- The session: a login in the web GUI writes the session file, and `WhoAmI` of the core sees it; a native login
  applies in the web GUI; `Logout` and `Forget` stop the GUI.
- `coreDevice`: `Status` and `Debug` operate; `SetExit` and the others return the error of the app.
- A download of a join file reaches `Save` of a fake listener.

### 5.2 The emulator test (`android-emulator`)

- After the login of the owner (as today): the tab Settings, "Open the web GUI", the warning, "Open". The text of
  the dashboard and of the page "Devices" in the dump of `uiautomator` (the WebView exports its accessibility tree).
- A screenshot of the screen (`screencap`) is black: `FLAG_SECURE`.
- The attacker view: `adb shell` (another Linux user with network access) finds the port (`ss -ltn`) and sends
  `curl` requests with the correct `Host` and `Origin`: HTTP 404 without text.
- The back key at the start closes the screen; then the port is closed.

### 5.3 By hand on a phone (the owner)

The emulator can not show all; each release with this function gets these rows in plan 14:

- The open, the warning, the login with the password and the TOTP code in the WebView, a change with a step-up, and
  a change that becomes a proposal.
- The layout on a phone (portrait and landscape), the keyboard over the forms, the dark mode.
- A download of a join file and of a backup through the file picker; "Cancel" in the file picker.
- 5 minutes in the background, then back: "The web GUI stopped", "Open again".
- No screenshot and a blank image in the recent apps.
- An app with network access (for example Termux with `curl`) gets HTTP 404 from the port.
- A link to another site opens the browser.

## 6. Documentation

- `doc/user/android.md`: "Use": the entry "Web GUI (advanced)" (who sees it, the warning, the limits of §3.8, the
  downloads through the file picker, the stop after 5 minutes in the background); "The screens": the group
  "Advanced" of the tab Settings and the link in the tab Admin; "Tested": the emulator test and what is not tested.
  The sentence "the other admin functions are in the web GUI, the TUI and the CLI" changes: the web GUI is also in
  the app.
- `doc/frontends.md`: the introduction (on Android, the app has the web GUI as an advanced function); the section
  "The web GUI": the mode of the app (no "This device", no passkeys, no OIDC login), and its protections (the link
  does not leave the app, the gate, `FLAG_SECURE`).
- Plan 39: the attacker A7c and a row in §4. Plan 14: the rows of §5.3. Plan 29: a note at question 134. Plan 30:
  the findings of §4.6 if the owner accepts them. `README.md`: the status with the release.

## 7. Decisions of the agent (technical defaults, 2026-12-04)

- The mode `InApp` removes the routes (HTTP 404), not only the tabs; the 404 outside the base has no text.
- The adapter moves to `internal/gui` (`gui.AdminBackend`): one adapter for Linux and Android.
- The link and the listener use `127.0.0.1` only (§4.3).
- The gate in `shouldInterceptRequest` with `Stopping` from Go; not TLS with a pinned certificate (§4.4).
- A separate activity that is not exported, with `FLAG_SECURE`.
- The downloads go through `Save` and the system file picker; no `DownloadListener`, no file chooser.
- The idle stop of the GUI in the app: 15 minutes; the stop after 5 minutes in the background; the stop at the close
  of the screen, at the logout and at "Forget network".
- The entry is in the tab Settings (group "Advanced") for the roles that the web GUI uses, and a link in the tab
  Admin.
- No screen lock (PIN, pattern, biometric) before the web GUI: the tab Admin has none, and the step-up protects the
  changes of risk medium and higher (question C in §8 asks the owner).
- The session file of the core is the session of the web GUI; the adapter reads it again when it changed.

## 8. Decided questions

- **A. `FLAG_SECURE` on the native screens with secrets** (question 337; the owner decided on 2026-12-04, as
  recommended): the tab Settings ("Account": the TOTP secret, the recovery codes) and the tab Admin (the QR code and the
  `MGJ1:` text of "Add a device") get `FLAG_SECURE`, in the release of this plan or earlier; plan 39 names it for A7c.
- **B. The findings of §4.6 for Linux** (question 343; the owner, 2026-12-04): S-109 and S-110 of plan 30, fixed on
  `main` for release 0.35; no patch release.
- **C. A screen lock before the web GUI** (question 338; the owner decided on 2026-12-04, as recommended): no; the
  session and the step-up protect the changes, and the tab Admin does not ask either. Reconsider with IDEA-0015.

## 9. Steps

| Step | Release | Content | Tests |
|------|---------|---------|-------|
| a | 0.35 | `internal/gui`: `gui.AdminBackend` (moved from `cmd/magrathea`), `Options.InApp`, `Host`, `Save`, `Stopping`, the attachment helper, the note on a passkey-only review | the unit tests of §5.1 (`internal/gui`); the VM test `gui` stays green |
| b | 0.35 | `mobile/webgui.go`: `coreDevice`, `OpenWebGUI`, `CloseWebGUI`, `WebGUILink`, `WebGUIListener`, the stop at `Logout` and `Forget`, the session file; `update-vendor-hash`; the size of the `.aar` | the unit tests of §5.1 (`mobile`) |
| c | 0.35 | Android: `WebGuiActivity`, the gate, the navigation, the downloads through the file picker, the back key, the lifecycle, the network security configuration, the entry and the warning | the emulator test of §5.2 |
| d | 0.35 | the documentation of §6; plan 39 (A7c), plan 14 (the rows of §5.3), plan 29 (question 134) | the review of the pages |
| e | 0.35 | a security review of steps a to c (the skill `security-round`, ADR-0076) | – |
| f | 0.35 | the test on a phone (the owner) | §5.3 |

The steps go in the order of the table. Effort: some days (a and b: 2 days; c: 2 days; d: 1 day).

Done (2026-12-04): step a. `gui.AdminBackend` (`internal/gui/backend.go`; `magrathea gui`, `login -webauthn` and the
tray use it); `Options.InApp` (the routes of §3.2 answer HTTP 404, the 404 outside the base has no text, no tab
"This device", the start page of §3.2, the login, account and review pages without passkey and IdP buttons, the note
for a change that needs a passkey), `Options.Host` (`127.0.0.1`: one listener, one `Host`), `Options.Save` (the
helper `attachment` serves the four downloads in both modes) and `Options.Stopping`. Tests: `TestInAppRoutes`,
`TestInAppStart`, `TestInAppHost`, `TestSave`, `TestStopping`, `TestInAppPasskeyReview`, `TestAdminBackend`; the VM
test `gui`.

Done (2026-12-04): step b. `mobile/webgui.go`: `coreDevice` (§3.3), `OpenWebGUI`, `CloseWebGUI`, `WebGUILink`,
`WebGUIListener`; `sessionBackend` reads the session file again when its time changed (§3.6); `Logout` and `Forget`
(deleted) stop the GUI. gomobile copies the comments into Java, and javac refuses the sign "§" there: the exported
comments of `mobile` say "section". `update-vendor-hash` found no new hash (`rsc.io/qr` was already in the vendor
directory of the Android modules). The size (measured, not the estimate of §2.1): `libgojni.so` grows by approximately
8 MB for each ABI (arm64 21.4 MB to 29.3 MB); the universal APK grows from 99.3 MB to 123.7 MB (+25 %), because the
libraries are not compressed in it. The probable cause: `text/template` calls methods by name with reflection, and then
the Go linker keeps all exported methods. Tests: `TestWebGUI` (the link, A7c, the login in the web GUI and the native
WhoAmI, the join file through `Save`, a second open, the theft stop, `CloseWebGUI`, the logout), `TestWebGUISession`,
`TestCoreDevice`.

Done (2026-12-04): steps c and d. Android: `WebGuiActivity` (not exported, `FLAG_SECURE`, the gate in
`shouldInterceptRequest`, `shouldOverrideUrlLoading`, the settings of §3.4, no file chooser, the back key, the stop
after 5 minutes in the background, "The web GUI stopped" with "Open again", the deletion of the cookies, the cache and
the web storage), `network_security_config.xml` (clear text only to `127.0.0.1`), the entry in the tab Settings (group
"Advanced") and the link at the end of the tab Admin, both with the warning (`WebGuiEntry`); `FLAG_SECURE` also on the
screen "Account" and on the result of "Add a device" (`SecureScreen`, question 337). A default of the agent: each
open of the screen starts the GUI again (a new link); `WebGUILink` stays for a later use. The test activity of the debug
build has the mode `login` (the credentials of the owner and a login). The emulator test (§5.2) passed: the entry, the
warning, the pages, `FLAG_SECURE` (`dumpsys window`), HTTP 404 without text for another app (through `adb forward`),
the port closes after the back key. Step d: `doc/user/android.md`, `doc/frontends.md`, plan 39 (A7c and a row), plan 14
(§5.2 and the hand tests of §5.3, open), plan 29 (a note at question 134). Open: step e (the security review, in the
security round of release 0.35) and step f (the phone, the owner).

## 10. Related

- IDEA-0037 (the source of this plan); ADR-0076 (the security model); ADR-0014, ADR-0025, ADR-0027, ADR-0039,
  ADR-0041; questions 133, 134, 139.
- Plans 13, 14, 23, 28, 29, 39, 40.
- IDEA-0022 (passkeys on Android), IDEA-0015 (an Android-only factor), IDEA-0023 (the web GUI on the server nodes).
