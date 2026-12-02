# IDEA-0017: A desktop client app with a tray icon

- Status: Promoted to plan 37 / ADR-0061 (2026-12-02)
- Date: 2026-11-28
- Related ADRs: ADR-0014 (no control on the client: the app only shows data and asks the agent), ADR-0041 (the web
  GUI has the detailed pages; the app opens them), ADR-0026 (local users first; OIDC users in Phase 7 make the app
  more necessary), ADR-0004 (no cgo: the app must not need a C toolkit, or it is a separate binary), ADR-0011
  (macOS and Windows come later), ADR-0061 (promotes it: a tray in pure Go, the web GUI as its window)

## Idea

A desktop app for users who do not use a terminal. Its center is an icon in the tray of the desktop (Linux:
StatusNotifierItem through D-Bus, the standard of KDE, of GNOME with the AppIndicator extension, and of others;
later macOS and Windows). The app talks to the agent through the agent socket, as the CLI, the TUI and the web GUI
do.

The icon shows the state of the device: connected or not, the exit node in use, an operational or only the
bootstrap certificate, a configuration that the agent rolled back, a warning (for example a notice of question
174). Its menu can:

- join the network: select a join file or paste a token, and compare the fingerprint of the network;
- log in: with a passkey, or with OIDC through the browser (the device grant of Phase 7);
- turn the exit node on or off, and select one (`magrathea exit`);
- open the web GUI (`magrathea gui`) and open the page of a change set that waits for an approval;
- show a notification for an important event (a session ends, an approval is necessary, the device must update).

## Reason

Users who are not technical do not use a terminal. On a laptop, the state of the overlay is now only in a terminal
(`magrathea status`) or in the web GUI, and the join and the login need commands. With OIDC (Phase 7), a user
of the company logs in with the account that they already have; an app that starts this flow with one click is the
natural frontend for it. Users of other VPN clients expect an icon and a menu. The Android app (plan 28) already
does this on phones; this idea is the same for desktops.

## Notes

- The app needs no rights: the agent socket of the user (the group `magrathea-users`) and the settings group for
  the exit node (`magrathea-settings`), as the CLI. It does not change what a user can do.
- The agent service and its installation stay as they are (a package or the NixOS module puts them in place).
  The app does not install the agent; an installer for the desktop is a separate question.
- No cgo (ADR-0004): a pure-Go StatusNotifierItem through D-Bus is possible on Linux. The menus and the dialogs
  can be pages of the web GUI that the app opens, so that the app stays small.
- Autostart with the session of the user (a desktop file in `~/.config/autostart`, or the NixOS module).
- A possible order: first the icon and the menu for the state and the exit node, then the join and the login, and
  the OIDC flow together with Phase 7.
