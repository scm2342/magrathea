# The tray

`magrathea tray` shows the state of this device as an icon on the desktop, with a menu and notifications. Read this
page to use the tray on Linux, macOS or Windows. The other frontends are in [Frontends](frontends.md).

## Start the tray

Start the tray in the desktop session of your user, not as root:

```sh
magrathea tray
```

To start the tray with each desktop session, add an autostart entry:

```sh
magrathea tray -install-autostart    # start it with each desktop session (~/.config/autostart)
magrathea tray -remove-autostart     # remove that entry again
```

- `-install-autostart` keeps the other flags of the same command line in the entry. It uses `magrathea` of the `PATH`
  when that is the same program, so the entry of a Nix profile stays valid after an update.
- The Linux package `magrathea` starts the tray for each desktop user
  ([Installation](installation.md#the-desktop-the-package-magrathea)). The entry of `-install-autostart` has the same
  name and replaces the entry of the package for your user.
- `-remove-autostart` removes only your own entry. When the package (or `sudo magrathea install` on macOS) starts the
  tray for all users, `-remove-autostart` tells how to stop that entry for your user.
- On NixOS, `services.magrathea.tray.enable` starts the tray in the graphical session of each user in
  `services.magrathea.agent.users`.

For macOS and Windows, refer to [macOS](#macos) and [Windows](#windows).

## The icon

| Icon | State |
|------|-------|
| The app icon, grey | not connected: Nebula does not run, the agent does not answer, or no tunnel to a server node |
| The app icon, in color | connected: the operational certificate is in use, and a tunnel to a server node |
| With an amber "!" | something needs your attention (for example "log in on this device"; the menu says what) |

The icon changes at once when the state of the agent changes.

Desktops: KDE Plasma, Xfce, Cinnamon, sway with waybar, and others with StatusNotifierItem. GNOME shows the icon only
with the AppIndicator extension; without it, the notifications still operate.

## Join a network from the tray

On a host that did not join yet, the menu has only "Join a network…" and "Quit the tray".

1. Click "Join a network…". The page "Join a network" of the web GUI opens ([The web GUI](web-gui.md#join-a-network)).
2. Do the join on that page.
3. The menu of the joined device comes, and the GUI of the device opens in a new window. Later, "Open Magrathea"
   opens it again.

## When the agent refuses your user

When the agent refuses your user (polkit; for example, a remote session), the icon is grey and there are no
notifications. The menu then has only "This user can not use Magrathea on this computer: ask the admin of this
computer" and "Quit the tray".

## The menu

The tooltip and the first line of the menu give the state in words and the number of items that need your attention
(for example "Connected to home – 1 item needs attention").

- After a disconnect, the state is "Disconnected (by you)", or "Disconnected (by <user>)" when another user of the
  computer disconnected.
- With a confirmation limit of 24 hours or shorter, the first line also gives the end of the network access (for
  example "Connected to home · network access until 17:00"). After the end, it says "Network access ended".

The items are always in the menu; an item that is not possible now is disabled. While an action runs, its item shows a
busy text (for example "Disconnecting…") and is disabled. The icon and the other items continue to follow the state.
Each action has a time limit. After the limit, the notification of the action says that it failed.

The menu has these groups, with a separator between them:

| Group | Item | What it does |
|-------|------|--------------|
| State | The state, the items that need attention (they start with "⚠"), and the other information lines | A click opens their page. The line "This device offers N services in the network" shows while a service of the device is in the overlay. |
| Connection | "Connect" or "Disconnect" | As `magrathea connect` and `magrathea disconnect`. When the device is always on, the item is disabled, with "(the network does not permit it)". |
| Connection | "Exit node" | As `magrathea exit use`. It needs the settings group. On Linux, the item is always in the menu, with "No exit node is offered" when the network offers none. When the network requires an exit node, the item has no choice "No exit node". |
| Connection | "Reconnect all tunnels" | As `magrathea tunnel close -all`. |
| Connection | "End the debug session now" | Shows while an admin has a debug session on this device, else the disabled "No debug session". Under a debug grant without the end by the user, the disabled item says that only the withdrawal of the grant ends the session. |
| Connection | "Stop all services" | Stops each active service that this device published, as `magrathea services stop` for each one. It is disabled when the device published no active service. |
| Magrathea | "Open Magrathea" | Opens the web GUI ([The window](#the-window)). |
| Magrathea | "Log in" | Starts with "⚠" when the network access ends soon or ended: the login on this device continues it, also when your login session is still valid. |
| Magrathea | "Changes" | Only for admins with a session, else disabled. |
| Magrathea | "Add a device…" | Opens the page "This device" with "Add a device" (a QR code for a new device of yours). |
| Magrathea | "Renew all my WireGuard peers…" | Opens the page WireGuard. Its button "Renew all my peers" needs a step-up. |
| Magrathea | "Desktop settings…" | Opens the page "Desktop". |
| Forget | "Forget network…" | Opens the page "This device", where you type the name of the network. |
| Quit | "Quit the tray" | Stops only the tray, not the agent. |

When the agent does not answer, "Connect" and "Disconnect" are disabled, with "(the agent does not answer)". The other
items that need the agent are disabled too, and the first line tells how to start the agent.

## Notifications

The tray shows a notification for each event of this list. The key of each event is the name of its switch.

- **Notifications** on these events, each with its key:
  - `connection`: the connection is lost (after 60 seconds), or it is back;
  - `bootstrap`: only the bootstrap certificate is in use;
  - `renewal`: the server nodes refuse new certificates;
  - `network-access`: the network access ends soon (in the last quarter of the confirmation limit, at most 14 days
    before the end), or it ended; one notification, not the loss of the connection;
  - `documents`: a document waits for your acceptance;
  - `restricted`: a gatekeeper restricted this device, or it needs a new report of this device before a deadline (the
    notification has only the name of the gatekeeper; the page of the device has its message and the help);
  - `debug`: an admin started a debug session on this device;
  - `debug-grant`: the debug grant of this device ends in 14 days or less;
  - `reports`: a person read the identified values of this device in the last 24 hours (the page Reports);
  - `update`: an update of Magrathea is necessary;
  - `config`: a new configuration was rolled back;
  - `manifest`: the list of the server nodes is old (more than 7 days);
  - `exit`: the exit node is not reachable;
  - `relay` (off by default): a tunnel goes through a relay;
  - `proposals`: proposals or new devices wait for you (for admins with a session);
  - `session` (off by default): the session ends in 30 minutes or less, or it ended.

How the notifications behave:

- Each notification comes once, until its condition ends or its text changes. The network access, the documents, the
  restriction by a gatekeeper and the debug session of an admin come again each day.
- A notification of a read does not name the reader. A new reader gives a new notification.
- The title gives the event (for example "Magrathea: connection lost"). A new notification of the same event replaces
  the old one: "connected again" replaces "connection lost". When a condition ends, its notification closes.
- A lost connection, refused certificates and the end of the network access have the urgency "critical".
- When the agent does not answer, the text tells how to start it. The error is in the log of the tray.
- A click opens the page.

To turn a notification on or off, use the page "Desktop" of the web GUI (only from the tray). It has a switch for
each event. The switches are in `~/.config/magrathea/tray.json` of your user, under `notify` with the key of the event
(for example `{"notify": {"relay": true}}`). The "do not disturb" of the desktop applies too.

## NetworkManager

The tray adds the VPN connection "Magrathea <network>" for your user and keeps it equal to the state of the agent.
Then the network menu of the desktop switches the device ([Daily use](user/daily-use.md#connect-and-disconnect)).

- The file `~/.config/magrathea/nm-profile` records the connection. When you delete the entry, the tray writes `off`
  into this file and does not add the entry again. To get the entry again, delete the file; a new join also adds it
  again.
- A sleep or a lost network device does not switch the agent off.
- A disconnect in the network menu disconnects the device (the default) or only stops the entry. Select this with the
  choice "The network menu" on the page "Desktop". The preference is `nm_disconnect` in `tray.json`.
- After the end of the network access, the entry is not connected ("login failed"), and its notification opens the
  login. After the login on this device, the tray connects the entry again.

## The window

"Open Magrathea" opens the web GUI in a window. The tray runs the web GUI in its own process, with the protections of
`magrathea gui` ([Protections](web-gui.md#protections)). Each "Open" makes a new single-use link, through a file of
mode 0600.

- The tray stops the GUI after 30 minutes without use. Text that you type into a field counts as a use. After the
  stop, open it again with "Open Magrathea".
- `-browser auto` (the default) uses a browser in the app mode (a window without tabs) when one is installed:
  Chromium, Chrome, Brave or Edge. Else it uses the default browser.
- `-browser app` always uses the app mode, and fails when none of these browsers is installed.
- `-browser default` always uses the default browser.

When the web GUI or the browser does not start, the notification "Magrathea: the window did not open" comes. Run
`magrathea gui` in a terminal for the details. When the agent does not answer, the notification tells how to start it.

## Server data in the tray

With a session, the tray asks the server nodes each minute for the session, and each 2 minutes for the number of the
proposals and of the devices that wait. When this call fails, the last numbers stay. After a login in its window, the
tray asks at once. Without a session, the tray does not ask the server nodes.

## Security

**The tray has no new rights.** It uses the agent socket and the session file of your user, as the CLI, and has no
listener of its own.

**Other programs of your user can call the menu through D-Bus without authentication.** Thus the menu has only
actions that you can do with the CLI without a step-up.

## macOS

On macOS, the icon is in the menu bar ([Installation on macOS](installation/macos.md#the-tray-and-the-other-frontends)).

- `sudo magrathea install` starts the tray for all users (`/Library/LaunchAgents/org.magrathea.tray.plist`).
- `-install-autostart` writes a LaunchAgent with the flags of the command for your user
  (`~/Library/LaunchAgents/org.magrathea.tray.user.plist`). For your user, it replaces the tray of all users
  (`launchctl disable`). `-remove-autostart` enables the tray of all users again.
- The item "Exit node" is not in the menu when the network offers no exit node to the Mac.
- The notifications come from "Script Editor", and a click on one does not open a page.
- There is no NetworkManager profile.

## Windows

On Windows, the icon is in the notification area of the taskbar.

- A click on the icon opens the web GUI; a right click opens the menu.
- Before the join, only an administrator in a terminal as administrator can use the agent. Thus the tray does not
  offer "Join a network…". It says that this user can not use Magrathea, and tells you to run `magrathea join` in a
  terminal as administrator. After the join, the user who joined uses the tray without elevation.
- `-install-autostart` writes the value `Magrathea` of the key `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
  with the flags of the command. `-remove-autostart` removes it.
- When the tray has its own console window (a start through the autostart or from Explorer), it closes that window
  and writes its log into `%LOCALAPPDATA%\magrathea\tray.log`. In a terminal, the log goes to the terminal.
- The notifications are messages of the icon. Windows 10 and 11 show them as notifications of the system; a click on
  one opens its page. The icon shows one message at a time: the most urgent open one. When its condition ends, the
  next open message shows.
- The item "Exit node" is not in the menu when the network offers no exit node (Windows has no exit node).
- The preferences are in `%APPDATA%\magrathea\tray.json`. There is no NetworkManager profile.
- The app mode of `-browser` finds a browser only through the `PATH`; usually the default browser opens.
- **Other programs of your user can send messages to the window of the icon**, as D-Bus on Linux.

## Not tested

- Linux: the real trays of the desktops.
- macOS: `-install-autostart` and `-remove-autostart` on a Mac.
- Windows: the icon and the notifications on a desktop.

## Networks with older server nodes

- With an agent older than 0.29, the tray asks the agent each 5 seconds: the icon changes within 5 seconds.
