# 40 – The guided onboarding, the domain and OIDC on Android, QR codes (releases 0.31 and 0.32)

The owner decided this plan on 2026-12-02 (questions 270 to 276; the draft of the branch `plan-onboarding`). ADR-0065
has the main decision. The work is before Phase 8: release 0.31 has the Linux part (steps a to c, together with the
hardening of plan 38), release 0.32 the Android app, the web GUI and the tray (steps d and e).

## 1. The goals

1. **One guided onboarding.** The user does not have to know the join methods (a token, a join file, the `MGJ1:`
   text, a join link, a domain, OIDC, an access request). The client asks one question ("What did you get?"), finds
   the method, and guides the user to the end (connected, or waiting for an approval). In the CLI, the TUI, the web
   GUI, the tray and the Android app.
2. **Android: the domain, OIDC and the access request**, as Linux has them since releases 0.21 and 0.22.
3. **A QR code for each invitation**, in the CLI, the TUI, the GUI and on the edge, for the phone to scan.

Security does not change: the client never enrolls automatically; the confirmation screen always shows the domain,
the network name and the fingerprint, and says when the fingerprint is not verified (plan 32 §5.1, §5.5).

## 2. What exists (2026-12-02)

| Join channel | Linux CLI | TUI | Web GUI | Tray | Android |
|--------------|-----------|-----|---------|------|---------|
| Join file, `MGJ1:` text | yes | – | – | – | yes (scan, file, paste) |
| Join link `https://…/j#v1.…` (with a token) | yes (it parses it) | – | – | – | it parses a pasted link; no command makes a link (`joindesc.EncodeLink` has no caller) |
| Domain (`example.org`, `example.org/<network>`) | yes (0.22) | – | – | – | no |
| OIDC: loopback (a browser on this host) | yes (0.21) | – | – | – | no |
| OIDC: device grant (`-device`) | yes (0.21) | – | – | – | no |
| OIDC: web through the edge (`-web`) | yes (0.22) | – | – | – | no |
| Access request (`-request`) | yes (0.22) | – | – | – | no |
| An invitation as a QR code | – | a token (key `a`) | a token ("Add a device") | – | – |
| Invitation without a token (`/n/<network>/j`) | – | – | – | – | – (IDEA-0022) |

Linux has OIDC in the onboarding from release 0.21 (`sudo magrathea up -name laptop corp.mgjoin`, `-device`,
`-no-browser`), and with the domain from release 0.22 (`sudo magrathea up -name laptop example.org`). The VM tests
`oidc` and `edge` test it.

The gaps on Linux: the guided flow exists only as flags of the CLI. The TUI, the GUI and the tray need a joined agent:
on a host that did not join, they have nothing to show. The join needs root (`sudo magrathea up`) or the user
`magrathea` (`magrathea-join`).

## 3. The design

### 3.1 One onboarding engine for all frontends (ADR-0065)

A new package `internal/onboard`: the state machine of the guided flow. The frontends only show its steps and give the
answers of the user. The Android core (`mobile/`) uses the same package. Thus each frontend has the same steps, the
same texts and the same checks, and one test of the engine covers all of them.

```
 Input ──▶ Resolve ──▶ [Select network] ──▶ Confirm ──▶ Method ──▶ Wait ──▶ Result ──▶ Connect
```

| Step | What occurs | What the user sees |
|------|-------------|--------------------|
| Input | One field. The engine finds the kind: `MGJ1:` text, join link, join file, invitation link without a token, domain, `domain/network`. Android also: a scanned QR code, an opened file, a shared text. | "Scan the QR code, or enter the invitation or the domain of your organization" |
| Resolve | The peek of the descriptor; for a domain the discovery (`agent.Discover`) and the manifest chain | a short wait |
| Select network | only when the domain lists more than one network | the list (display name, network) |
| Confirm | the network, the domain, the endpoints, the effects (DNS, an exit node), the fingerprint; "verified" when it came from a token or a known fingerprint, else "compare it with your IT" | the confirmation screen; the device name (default: the host name, the phone model) |
| Method | from the descriptor: a token → enroll; `oidc` → the login at the IdP; `request` → the access request; `oidc` and `request` → two buttons, "Log in with <IdP display name>" first | at most one choice, only when the network offers two |
| Wait | OIDC: the browser opens (desktop), the Custom Tab opens (Android), or a code for another device (headless, §3.3); request: the claimed name and e-mail address, then the verification code and "Tell this code to your IT" | one screen with one clear action, and "Cancel" |
| Result | `active`, `pending`, `quarantined`, `auto-restricted` with the verification code | what occurs next, in one sentence |
| Connect | Linux: the units start (systemd) or `up` runs; Android: the VPN permission, then "Connect" | the status page of the frontend |

At the end, the engine offers the next step: "Add another device" (the QR code, §3.5) and, for a new local user of an
access request, "Set your password and TOTP" (ADR-0026).

Technical defaults (decided by the agent, 2026-12-02):

- The engine has no I/O of its own: the frontends give it the functions for the discovery, the enrollment, the OIDC
  flows and the clock. Thus its unit tests need no network, and the Android core uses the same code with the HTTP
  client of the app.
- The steps and the texts are data of the engine (one text for each step and each result); a frontend does not
  change a text. The confirmation screen always has the fingerprint and the words "not verified" when it is not.
- A cancel at any step before the enrollment leaves nothing on the device. After an access request, the engine keeps
  the request ID until the result (§3.4).

### 3.2 Linux: a join without root in the frontend (question 271)

The TUI, the GUI and the tray run as the user. The agent (user `magrathea`) makes the keys of the device, not the
frontend:

- The agent unit also runs **before the join**, in the mode "not joined": no Nebula, no state, only the local socket
  with one new service `Onboard` (start, answer, cancel, watch the steps). The frontends connect to it as now.
- **The right to join:** the members of the group `magrathea-users` (the admin of the host gave this group; it is
  already the group that can use the agent). The admin of the host can remove a user from the group.
- The agent makes the keys and runs the engine; the frontend shows the steps and sends the answers. The frontend
  opens the browser in the session of the user; the loopback listener of the OIDC flow runs in the agent.
- `magrathea join` and `magrathea up` without an argument on a terminal start the guided flow (question 275); the
  flags stay for scripts. `magrathea join` uses `sudo`, or the socket of the agent when it runs.
- The tray: when the agent is "not joined", the menu has "Join a network…"; it opens the page of the web GUI.
- The web GUI: a page "Join a network" (the same steps) that operates without a joined agent.
- The declarative join (`magrathea-agent-join.service`, the NixOS option `joinFile`) stays as it is.
- Technical defaults (decided by the agent, 2026-12-02, step b): the agent unit starts at boot (also without
  `agent.json`); the socket stays the same for the whole life of the process. After a join (the onboarding, or another
  join such as the declarative join), the agent loads the state and switches the handler of the socket to the service
  of the joined device, without a restart; a call that comes before the switch waits for it (at most 10 s), so a
  client never sees "not joined" after a join. The onboarding calls always go to the onboarding service (the frontend
  gets the result of its join); `StartOnboard` after the join is refused. The agent never reads a file of the user:
  the frontend reads a join file and sends its content. One join at a time; only the user who started it (the uid of
  the socket peer) can watch, answer or cancel it.

**Without the installation (`magrathea up`):** there is no group `magrathea-users`. `up` runs as root through `sudo`,
and the agent runs as the user who called `sudo` (`SUDO_USER`), with its socket in `~/.local/state/magrathea/run`
(mode 0700). Thus `sudo` is the right to join, and only this user can use the socket:

- `sudo magrathea up` without a state starts the agent in the mode "not joined" (Nebula after the join), and runs the
  guided flow in the terminal.
- While it waits for the input, the TUI, the GUI and the tray of the same user can show the same steps through the
  socket of `up` (they find it as now, release 0.16.1). Another user can not: the socket has mode 0700.
- `sudo magrathea up` with a state starts as now, without a guided flow.

### 3.3 OIDC on Android (question 272)

The flows of `internal/oidcflow` (loopback, device grant, web) operate in the Go core too. The app selects, in this
order:

1. **Web through the edge** (the default when the descriptor names an edge): the core gets the authorization URL with
   the redirect URI of the edge; the app opens it in a Custom Tab; the user logs in; the edge relays the code to the
   node; the core asks the node until the login is complete (the polling of `-web`). The redirect URI is already
   registered at the IdP for the edge: the app needs no App Links and no local listener. The page of the edge after
   the callback says "Go back to the app".
2. **Loopback** (no edge): the core listens on `127.0.0.1:<random>` in the app; the Custom Tab comes back to it. The
   IdP must accept a loopback redirect (RFC 8252); the same client as the desktop.
3. **Device grant** (the IdP permits it, and the user wants to log in on another device): a code and a link.

The app keeps the user in the app: the Custom Tab closes when the core reports the result (the app comes to the front
with the result). App Links (IDEA-0022) stay a later convenience (question 274): the polling makes them unnecessary
for the login.

### 3.4 The domain and the access request on Android (question 276)

- The core gets `Resolve(input)` (the peek or the discovery; the network list, the methods) and `Enroll(choice)` with
  the progress as events, from `internal/onboard`.
- The access request: the claimed name and e-mail address (optional), then the verification code in large letters,
  and the wait. The wait continues after the app stops: the core keeps the request ID and asks again when the app
  opens (a request lives 7 days). It does not make a new request (a second entry for the approver).
- The input field accepts the domain with a network (`example.org/<network>`).

### 3.5 QR codes (question 273)

One rule for the content of a QR code:

| The invitation | The content of the QR code | Secret? |
|----------------|----------------------------|---------|
| A token, the network has an edge | the join link `https://<edge>/j#v1.<descriptor>` | yes |
| A token, no edge | `MGJ1:<base45>` (as now) | yes |
| No token (OIDC or request), with an edge | the invitation link `https://<edge>/n/<network>/j` | no |
| No token, no edge | the `MGJ1:` text of the descriptor without a token | no |

The scanner of the app reads all of them. The camera app of the phone opens a link: the landing page of the edge
(now it shows the installation of the app and the command for a desktop; with App Links later, it opens the app). The
token stays in the fragment: the edge never sees it (ADR-0019).

Where the QR code is shown:

- **CLI**: `magrathea admin token create … -qr` and `magrathea admin token show <ID> -qr` (a terminal QR code with half
  blocks; only with `-qr`, because the token is a secret). `magrathea admin invite [-qr] [network]` for the invitation
  without a token (only when the network has `oidc` or `request`). At the end of the guided flow: "Add your phone" (a
  token of the same user).
- **TUI and GUI**: as now for a token; new: the invitation without a token (the page "Invitations": the link, the QR
  code, a text to copy).
- **Edge**: the landing page `/n/<network>/j` shows the QR code of its own URL (an SVG that the edge makes from the
  published data, no script). Thus a user who opens the invitation on the desktop can scan it with the phone.
  `/.well-known/magrathea` stays JSON.
- **Tray**: "Add a device…" opens the page of the GUI.

The QR code of a token is shown only after an action of the user ("Show QR code"), with the warning "Do not share
your screen". No QR code in the other direction (the phone shows, the desktop scans): desktops seldom have a camera.

## 4. The steps

Each step delivers its documentation in the same commits (AGENTS.md): `doc/user/join.md` (the guided way first, the
flags for scripts after it), `doc/user/android.md`, `doc/admin/edge.md`, and `doc/getting-started.md` together with
the VM test `getting-started`.

| Step | Release | Content | Tests |
|------|---------|---------|-------|
| a | 0.31 | `internal/onboard`: the engine, the kinds of input, the selection of the method; the CLI wizard (`magrathea join` and `magrathea up` without an argument) | unit tests of the engine and of the terminal; the VM test `edge` with the wizard (the domain, the access request, the confirmation "not verified"); the OIDC flows that the wizard selects are the flows of the VM test `oidc` (the unit tests check the selection); `getting-started` keeps the flags (the tutorial for scripts) |
| b | 0.31 | the agent mode "not joined", the service `Onboard` of the agent socket, the TUI wizard; the case of `up` (§3.2) | VM test `tui` (a host that did not join); a test of the right to join (a user outside `magrathea-users` is refused) |
| c | 0.31 | QR codes: CLI `-qr`, `magrathea admin invite`, the landing page of the edge with a QR code, the page "Invitations" in the TUI and the GUI | unit tests (decode the QR code again); VM test `edge` |
| d | 0.32 | Android: resolve, discovery, the access request, OIDC (web, loopback, device grant), the guided screens, the scanner of all QR contents; `assetlinks.json` in the bundle only (question 274) | the emulator test (`android-emulator`) with a mock IdP; a phone test with a real IdP (a row in plan 14) |
| e | 0.32 | the web GUI wizard and the entries of the tray ("Join a network…", "Add a device…") | VM tests `gui` and `tray` |

Done (2026-12-02): steps a to c (release 0.31). The VM tests `edge` (the wizard with the domain and an access
request; `admin invite`; the QR code of the landing page), `tui` (the TUI wizard; a user outside `magrathea-users` is
refused) and `cluster` (the agent before the join on all devices) pass.

Step d (2026-12-02): the engine runs in the Go core (`mobile/onboard.go`: OnboardStart, OnboardWait, OnboardAnswer,
OnboardCancel, OnboardPending; JSON for the app), the join screen shows its questions; `PreferWeb` of the engine: with
an edge, the login through the edge first (question 272). An access request continues after a stop (question 276): the
agent keeps `access-request.json` and `ResumeAccess` polls again (also on Linux: the VM test `edge` stops the join and
continues it). The login page opens in the default browser (`ACTION_VIEW`), not in a Custom Tab: the library
`androidx.browser` is a new dependency, and the update of the Gradle lock needs `bwrap`, which the sandbox of the agent
refuses (the owner can add it with the Kotlin tests of plan 38). Release 0.36 (2026-12-05, question 352): the owner
updated the lock; the app opens the login page in a Custom Tab (`CustomTab.kt`, else the default browser). The phone
test with a real IdP waits for the owner (a row in plan 14).

A feature gate (plan 23) is necessary only when the server nodes get a new API: the service `Onboard` is local, and
the server API of OIDC and of the access requests exists. If a step needs a new server API, it gets the gate
`check/onboard-<version>`.

## 5. Decisions (2026-12-02, questions 270 to 276)

| Question | Decision |
|----------|----------|
| 270 (O-1) the place in the roadmap | before Phase 8: 0.31 (Linux) and 0.32 (Android, GUI, tray); the onboarding of each new platform uses the engine |
| 271 (O-2) the right to join on Linux | the members of `magrathea-users` with the installation; with `up`, the user who called `sudo` (§3.2) |
| 272 (O-3) the OIDC flow of Android | web through the edge first, loopback without an edge, the device grant on request |
| 273 (O-4) the content of the QR codes | links when the network has an edge, else `MGJ1:` (§3.5) |
| 274 (O-5) App Links and "Continue in app" | later (IDEA-0022); only `assetlinks.json` in the bundle with step d |
| 275 (O-6) the command | `magrathea join` and `magrathea up` without an argument; no new command; the flags stay |
| 276 (O-7) a pending access request on Android | it continues when the app opens again; no new request |
