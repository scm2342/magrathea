# 37 – The desktop app: a tray icon, notifications, and the web GUI as its window (release 0.29)

The owner decided this plan on 2026-12-02 (questions 252 to 258; the draft of the branch `plan-desktop-app`).
ADR-0061 has the decision. It promotes IDEA-0017 (a desktop client app with a tray icon), and it changes question 35
(plan 13).

## 1. What the owner wants

- A tray icon: the Magrathea app icon; grey when the device is not connected, in color when it is connected, with a
  warning sign when something needs the attention of the user.
- Notifications (toasts) for events and updates. The user selects which notifications they get: a settings dialog.
- The window of the app re-uses the local web GUI, securely.

## 2. Earlier decisions and their effect

- Question 35 (2026-11-22): "Desktop apps: Wails, after Phase 8" (plan 13). The plans give no reason. Probably: a
  desktop app helps most on macOS and Windows (the agent comes there in Phase 8), and Wails needs cgo and the web view
  of the platform. **Changed by question 252:** a tray in pure Go in the `magrathea` binary, Linux first, now; Wails
  (or a native helper) only where pure Go is not possible (macOS), with Phase 8.
- ADR-0004 and ADR-0034: one binary, no cgo. On Linux, all parts of this plan are possible without cgo: the tray icon
  (StatusNotifierItem) and the notifications (`org.freedesktop.Notifications`) are D-Bus interfaces, and a pure-Go
  D-Bus library exists (`github.com/godbus/dbus/v5`; a new dependency: review its code and its licence before the
  first use; ADR-0061).
- ADR-0025 (the frontends in the binary) and ADR-0041 (the web GUI pages from the Go server): the window is the local
  web GUI; the app adds no second implementation of the pages.
- ADR-0014: the app only shows data and calls the agent socket and the API, as the CLI. It gets no new rights.

## 3. The parts

### 3.1 The process: `magrathea tray`

- A new subcommand, `magrathea tray`. It runs in the session of the user (not as root), and stays running.
- It gets the state of the device from the agent socket through a new long-poll call `WatchStatus` (question 256):
  the call gives the status at once (the same `GetStatusResponse` as `GetStatus`), and then waits until the status
  changes, or until a timeout (default: 60 s, then the tray calls again). The agent compares a hash of the status
  (without the times that change each second) and answers when it changes. Thus the tray reacts at once and does not
  poll. Other frontends can use it later (the TUI, "This device" of the web GUI). An agent of an older release does
  not have the call: the tray then uses `GetStatus` each 5 s.
- Admin data (the proposals that wait for this user, the pending devices) only with a session of the user, from the
  API as the badge of the web GUI; without a session, the tray shows only the state of the device.
- Autostart: `magrathea tray -install-autostart` writes `~/.config/autostart/magrathea-tray.desktop`; the NixOS
  module gets `services.magrathea.tray.enable` (a systemd user unit with `graphical-session.target`).

### 3.2 The icon

| State | Icon | When |
|-------|------|------|
| Not connected | the app icon, grey | Nebula does not run, or the agent socket does not answer, or no tunnel to a server node |
| Connected | the app icon, in color | Nebula runs, the operational certificate is in use, a tunnel to at least one server node |
| Needs attention | the icon of the state, with a warning sign | one of the items of §3.3 that has the level "attention" |

- The tooltip and the first line of the menu say the state in words (for example "Connected to neuwerk, exit node
  grumbrecht" or "Needs attention: log in to renew this device"). Not only the color: also for color blindness.
- The icons come from `docs/logo/build.py` (the source of the app icon): the color variant, a grey variant, and the
  two with a warning badge, as SVG and as PNG in the sizes of the trays (16 to 64 pixels). StatusNotifierItem gets
  the icon as pixmaps (ARGB32), so it does not depend on the icon theme of the desktop.
- GNOME shows tray icons only with the AppIndicator extension. Without it, the notifications still operate; the
  documentation says so.

### 3.3 The events: attention and notifications

The tray compares each new status with the last one. An event can set the warning sign ("attention") and can give a
notification. The events and their defaults (question 254):

| Event | Source (GetStatus or API) | Attention | Notification by default |
|-------|---------------------------|-----------|--------------------------|
| Connection lost / connected again | `nebula_running`, tunnels to the server nodes | lost: yes | on (lost after 60 s, so that a short change of the network does not give a toast) |
| Only the bootstrap certificate in use | `certificates` | yes | on |
| Renewal refused: log in (idle limit, plan 35) | `renewal_refused` | yes | on |
| The confirmation of the device is due soon (plan 35) | `confirm_due_ms` | yes, from 14 days before | on (once per day) |
| An update of Magrathea is necessary (question 174) | `updates`, `update_refused` | yes | on |
| A configuration was rolled back | the status of the configuration | yes | on |
| The manifest is old (ADR-0043: older than 7 days) | `manifest_confirmed_ms` | yes | on |
| The exit node changed or is not reachable | `exit` | not reachable: yes | on |
| A tunnel uses a relay where a direct path is expected (plan 36) | `tunnels` (the hint of plan 36) | no | off |
| Proposals wait for this user / pending devices (admins) | the API, with a session | no (a number in the menu) | on |
| The session ends soon / ended | the session file | no | off |
| A new version of Magrathea is available | not in the state today (question 257) | no | off |

- At most one notification for each event and state; the same event again only after it was resolved, or after the
  interval of the event.
- The text of a notification has no secrets and no names of other users; the desktop can show it on the lock screen.
  A click on a notification opens the page of the web GUI for it (for example the account page for the login, the
  proposals for an approval).

### 3.4 The settings dialog

- A page "Desktop" in the local web GUI (group "My device"), shown only when the GUI runs inside the tray (§3.5): a
  switch for each notification of §3.3, the autostart, and no "quiet hours" (question 255: the desktop has its own
  "do not disturb").
- The values are personal and local: a file `~/.config/magrathea/tray.json` of the user (mode 0600), not the client
  settings of the cluster (plan 24: those are settings of the device for all users; these are preferences of one
  person on one desktop).
- No native dialog: no toolkit and no cgo, and the same look as the other pages.

### 3.5 The window: the local web GUI

- The tray runs the server of the local web GUI (`internal/gui`) in its own process, when the user opens the window
  (the menu "Open Magrathea", or a click on a notification), and stops it after the idle time of the GUI. The pages,
  the protections and the session are the same as `magrathea gui` (doc/frontends.md): `localhost`, a random port, a
  random path, a one-time secret in a link that is valid for 60 s, a cookie for this browser session, no frames, the
  check of the host name and of the origin.
- Each "Open" makes a new one-time link and gives it to the browser through a file of mode 0600 (F41 of plan 30), not
  through the arguments of a process.
- The window (question 253):
  1. **The decision:** the default browser, as `magrathea gui` today, or a browser in the app mode when one is
     installed (`chromium --app=file:///…/link.html`: a window without the tabs and the address bar, so it looks
     like an app; the secret stays in the file of mode 0600). No cgo.
  2. Not chosen: an embedded web view (Wails, or a small helper with WebKitGTK) looks more like an app, but needs cgo
     and a second binary. Only for macOS in Phase 8, if necessary.
- The tray and the GUI in one process let the page "Desktop" change the settings of the tray directly, and let a
  notification open the right page without a new login of the browser.

### 3.6 The menu of the icon

- The state in words (§3.2), and the item that needs attention, with a link to its page.
- "Open Magrathea" (the web GUI), "Notifications…" (the page "Desktop").
- The exit node: the offered exit nodes and "No exit node" (the same as `magrathea exit use`; needs the settings
  group, else the item is grey with a hint).
- "Reconnect all tunnels" (the agent socket `CloseTunnel`, release 0.28).
- "Log in" (opens the login page of the web GUI; a passkey or OIDC there).
- For admins with a session: "N proposals wait for you" (opens the page Changes).
- "Quit" (stops only the tray, not the agent and not Nebula).

## 4. Security

- No new rights: the tray uses the agent socket of the user (the group `magrathea-users`, and the settings group for
  the exit node), and the session file of the user, as the CLI. It does not run as root.
- The server of the web GUI runs only while the window is used, with the protections of today; the tray adds no
  listener on a port.
- D-Bus: the tray uses the session bus of the user only. Another program of the same user can call the menu of the
  icon (StatusNotifierItem has no authentication): the menu has only actions that the user can do with the CLI
  without a step-up (the exit node, reconnect, open). Write this down (ADR-0002).
- The notifications have no secrets (§3.3).

## 5. Platforms

- Linux now: KDE Plasma, GNOME with the AppIndicator extension, Xfce, Cinnamon, sway/waybar and others with
  StatusNotifierItem; the notifications through `org.freedesktop.Notifications`.
- Windows (Phase 8): the tray icon and the notifications through the Win32 API (Shell_NotifyIcon, pure Go with
  `golang.org/x/sys/windows`); the window as on Linux.
- macOS (Phase 8): the menu bar needs AppKit (cgo, or a small signed helper app); the decision then (question 252).

## 6. Decisions (questions 252 to 258, the owner, 2026-12-02; plans/06)

- 252: a tray in pure Go in the `magrathea` binary, Linux now, before Phase 8; Wails or a helper only for macOS in
  Phase 8. Question 35 changes (plan 13).
- 253: the window is the default browser, or a browser in the app mode; no embedded web view.
- 254: the events and the defaults of the table of §3.3; each event has a switch on the page "Desktop".
- 255: no quiet hours in the first release (the desktop has its own "do not disturb").
- 256: the long-poll call `WatchStatus` in the agent socket (§3.1), not polling; polling only as the fallback for an
  older agent.
- 257: no notification "a new version is available" now (the feature gate of question 174 says when an update is
  necessary).
- 258: release 0.29, after 0.28 and before Phase 8.

## 7. Steps

1. The icons (`docs/logo/build.py`): grey, color, and the warning variants.
2. `WatchStatus` in the agent socket (`proto/magrathea/local/v1`, `gen-proto`), with unit tests: the answer comes at
   once, then only after a change or the timeout; a status that changes only in its times gives no answer.
3. `magrathea tray`: the state from the agent socket, the icon and the menu through D-Bus (StatusNotifierItem,
   `com.canonical.dbusmenu`), the tooltip.
4. The events and the notifications (§3.3), with the rules against repeated toasts.
5. The web GUI inside the tray (§3.5), the page "Desktop", the file of the preferences.
6. The autostart (`-install-autostart`, the NixOS module).
7. Tests: unit tests of the state → icon and the events (a table of statuses); a VM test with a D-Bus session bus, a
   small StatusNotifierWatcher and a notification server in the test, which record the calls (the icon changes
   when Nebula stops; a notification for "renewal refused"; a click opens the GUI link). The documentation
   (`doc/frontends.md`, `doc/user/`), and the screenshots.

## 7a. Done (2026-12-02; defaults by the agent)

- `WatchStatus` compares a hash of the status each second (the tunnels sorted); at most 60 s; the socket client
  gives `ErrNoWatch` for an older agent, and the tray then polls each 5 s.
- The icons: `docs/logo/build.py` writes `internal/tray/icons/*.png` (22, 32, 48 and 64 px; a larger planet than
  the launcher icon, readable at 22 px; grey with the opacity 0.75; an amber badge with "!").
- `internal/tray`: the state and the events (pure Go, tested), the preferences, the menu, and the D-Bus part with
  the introspection data (the hosts of the trays read it). A StatusNotifierWatcher that starts later gets the icon
  again (NameOwnerChanged). Without a watcher, only the notifications operate.
- The status has two new fields: `server_node` of a tunnel (for "connected") and `config_failed` (the event of a
  rolled-back configuration).
- The window: the web GUI in the process of the tray, from the first "Open" until 30 minutes without use; `NewLink`
  makes a new single-use link (60 s) for each "Open", with the page after `|` in the fragment; the page "Desktop"
  only inside the tray. `-browser auto|app|default`: a browser in the app mode (Chromium, Chrome, Brave, Edge) when
  one is installed.
- The menu has no "N proposals wait for you" line with a number; the proposals are an item of the menu (its text has
  the numbers) and the item "Changes".
- The NixOS option `services.magrathea.tray.enable`: a systemd user unit in `graphical-session.target` with
  `ConditionGroup=magrathea-users`. `-install-autostart` writes `~/.config/autostart/magrathea-tray.desktop`.
- The dependency `github.com/godbus/dbus/v5` v5.1.0: it was already in the module graph (indirect); BSD-2-Clause;
  no cgo.
- Tests: the unit tests of `internal/tray`, the web GUI (the page "Desktop", `NewLink`) and the agent
  (`WatchStatus`); the VM test `tray` with a fake desktop (a StatusNotifierWatcher and a notification server in
  Python on a session bus).

## 8. Related

- ADR-0061; IDEA-0017 (promoted by this plan), plan 13 (the frontends), plan 29 (the local web GUI), plan 35 (idle
  limit and confirmation), plan 36 (direct paths, the hint), ADR-0004, ADR-0014, ADR-0025, ADR-0041, ADR-0043.
