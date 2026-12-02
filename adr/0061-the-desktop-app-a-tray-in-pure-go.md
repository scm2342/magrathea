# ADR-0061: The desktop app: a tray in pure Go, the local web GUI as its window

- Status: Accepted (implemented in release 0.29)
- Date: 2026-12-02

## Context

Question 35 (2026-11-22) decided "Desktop apps: Wails, after Phase 8" (plan 13). The owner now wants a desktop app
on Linux before Phase 8: a tray icon that shows the state of the device, notifications for events, and a window
(plan 37, questions 252 to 258). ADR-0004 and ADR-0034: one binary, no cgo; Wails needs cgo and the web view of the
platform. On Linux, the tray icon (StatusNotifierItem) and the notifications (`org.freedesktop.Notifications`) are
D-Bus interfaces, which pure Go can use. ADR-0025 and ADR-0041: the frontends are in the binary, and the web GUI
pages come from the Go server. ADR-0014: the app gets no control.

## Decision

- **A tray in pure Go (question 252).** `magrathea tray` in the `magrathea` binary runs in the session of the user:
  the icon, its menu and the notifications through D-Bus. Linux now (release 0.29); Windows through the Win32 API in
  pure Go, and macOS (AppKit: Wails or a small helper) only in Phase 8.
- **The window is the local web GUI (question 253).** The tray runs the server of the local web GUI with its
  protections when the user opens the window, and opens it in the default browser or in a browser in the app mode
  (the one-time link in a file of mode 0600). No embedded web view.
- **The state through a long-poll call (question 256).** `WatchStatus` in the agent socket answers at once and then
  when the status changes; polling only for an older agent.

## Consequences

- A new dependency: `github.com/godbus/dbus/v5`. Review its code and its licence before the first use, as each new
  dependency.
- The D-Bus menu of the icon has no authentication: another program of the same user can call it. Thus the menu has
  only actions that the user can do with the CLI without a step-up (the exit node, reconnect, open the window).
- GNOME shows tray icons only with the AppIndicator extension; without it, only the notifications operate. The
  documentation says so.
- The app adds no listener and no right: the agent socket and the session file of the user, as the CLI.
- Question 35 changes (plan 13): Wails or a helper only for macOS.

## Related ideas

- IDEA-0017 (a desktop client app with a tray icon): promoted to plan 37 by this ADR.
- IDEA-0029 (minimal builds without the frontends): a build without the tray and its D-Bus library.
