# Frontends

Magrathea has four frontends on a Linux device: the command line, the TUI, the web GUI and the tray of the
desktop. The tray opens the web GUI as its window. All frontends use the agent socket of the device and the same
session: a login in one frontend is a login in all frontends. Each change shows the same review in each frontend.
The server nodes check each change again. On Android, the app is the frontend (refer to [Android](user/android.md)).
The app also shows the web GUI as an advanced function (refer to [The web GUI](#the-web-gui)).

## Command line

`magrathea` without arguments shows the commands. `magrathea admin` shows all admin commands and their flags;
`<command> -h` shows the flags of a command. The flags have one dash (`-name laptop`); a flag must come before the
arguments of its command. Shell completion: refer to [Installation](installation.md#shell-completion).

## The TUI

```sh
magrathea tui
```

`magrathea tui` is a terminal frontend; it needs a terminal. On a host that did not join yet, it starts
with the guided onboarding: the questions of [Join a device](user/join.md#the-guided-way), answered in the
TUI (a join file of your user is read by the TUI); then it continues with the joined device. The key `i` shows the
invitation without a token of the network
([Invitations](admin/devices.md#invitations-without-a-token)). It operates in a terminal with 80 columns:
then the inactive tabs show only their numbers, and the tables cut the last columns. Without colors (for example with
`NO_COLOR`), each risk class and each state also has a text and a sign, and the active tab is in brackets (for
example `[2 Devices]`).

- The header bar shows the network, your login and roles, the remaining time of the session and of the step-up
  (`step-up none`: there is no valid step-up), and on the right the work that waits (for example
  `● 1 pending device · 1 proposal`, else `nothing waits`). The tabs Devices and Changes show a counter (`●1`) of
  the pending devices and of the proposals that wait for you. The footer shows the result of the last action, the
  time of the data, and the keys of the current screen. `? help` and `q quit` are always at the end; when the
  terminal is too narrow for all keys, the help shows the other keys. In Devices, the footer shows only the keys
  of the selected row (for example `a approve` and `x reject` only for a device that waits).
  When a view can not load its data (for example the agent does not answer), the view shows the error and the next
  step; `r` tries again.

- **This device** (each user who can use the agent socket, also without a role): the connection first (running
  with the number of tunnels, disconnected, or Nebula not reachable), the device, its certificates, Nebula and the
  tunnels with the name of each peer and the path (direct or through a relay). The
  recommendations for owners and admins are in a box at the end of the view.
- With the role `owner`, `admin`, `approver` or `viewer`: the views Devices (pending first), Users, Groups,
  Policy, Certificates (the earliest end first), Audit (24 hours), Changes (the proposals), Features (the
  versions of the server nodes and of the agents, the feature gate, the status of the automatic backups with
  the notice of a change that waits, and the approval requirements of each risk class with a lowering that waits;
  the changes of the backups and of the approvals are in the CLI and the web GUI) and Paths (the key
  `0`: the live paths as a table, as `magrathea admin paths`; a stale path is dim). The header shows a badge
  with the number of pending devices and of the proposals that wait for you. Devices has the column SEEN (which
  devices are connected).
- Without a session, the TUI asks for the password and the TOTP code (`ctrl+r`: a recovery code). With an IdP,
  `ctrl+o` logs in with it (a code to type in a browser); `ctrl+n` selects the next IdP. When you can log in only
  with the IdP (refer to [Your account](user/account.md)), the form shows only the IdP, and `enter` starts the
  login. The header then says `not logged in (L: log in with <IdP>)`, not `magrathea credential setup`.
- Keys: `1` … `9`, `0` or `tab` select a view, `j`/`k` move, `/` filters, `r` refreshes (else at the interval of
  `-interval`, default 5 seconds; with `-interval 0`, only `r` and the actions refresh), `?` shows the help (the keys of
  the current view first; `j`/`k` scroll it, `esc` closes it), `q` quits. The view Paths shows the live paths; the
  web GUI shows them on the page Topology. In Devices and Certificates, `s` changes the state filter: `current`
  (the default: without the revoked devices), `waiting`, `revoked` and `all`. The footer shows the number of the
  hidden devices. In This device, `t` reconnects the tunnel to a peer and `T` all tunnels but the ones to the server
  nodes (refer to [Daily use](user/daily-use.md#reconnect-a-tunnel-magrathea-tunnel-close)); `C` connects or
  disconnects the device, when the setting permits it (refer to
  [Daily use](user/daily-use.md#connect-and-disconnect)); `F` forgets the network (it asks for its name;
  [Daily use](user/daily-use.md#forget-network)). In Devices, `c`
  confirms an idle service device (refer to
  [Devices](admin/devices.md#the-idle-limit-and-the-confirmation-limit)).
- Below each list, a box shows the most important fields of the selected row (for a pending device: the
  verification code; for a proposal: the risk class, the effects and the approvals). `enter` shows all fields; in
  Changes, it shows the full review with the operations.
- Actions: in Devices, `a` approves a pending or quarantined device (compare the verification code), `x` rejects
  it, `R` revokes a device and `n` renames it; on a server node, `m` sets its groups and `o` its strict outbound
  rules. In Groups, `u` sets the users of a group. In Users, `d` disables, `e` enables and `R` removes a user.
  Each action shows the review first: the risk class (`· LOW`, `● MEDIUM`, `▲ HIGH`,
  `◆ CRITICAL`) and what the approval needs, then the sections EFFECTS, NEW CONFIGURATION, NEW CERTIFICATES and
  WARNINGS; for a proposal also OPERATIONS and APPROVALS. A long review scrolls with `j`/`k`; the question stays
  at the bottom. `y` applies it, `n` cancels. When the change needs a step-up, the TUI asks for the password and
  the TOTP code in a box below the review; it sends nothing before the step-up. A change that needs a second admin
  becomes a proposal.
- In Changes, `a` approves and `x` rejects a proposal of another user, after its review. A rejection of a proposal
  of risk medium or higher needs a step-up too. To withdraw your own proposal, use `magrathea change reject <ID>`;
  the TUI tells this when you press `a` or `x` on it.
- In Policy, `e` opens the policy in `$VISUAL` or `$EDITOR` (default `vi`). After the editor, the TUI shows the
  review. When the node does not accept the text, the TUI shows the error: `e` edits again, `esc` cancels.
- In This device, `a` adds a device: the TUI creates a token for one new device of your user, valid for 24 hours,
  and shows it as a QR code and as `MGJ1:` text. `w` writes it to a join file (`add-device-<time>.mgjoin`, mode
  0600, in the current directory). Owners and admins get the mode `auto`. A user without a role gets the mode
  `approval`: the new device waits until an admin approves it. The QR code needs a terminal with about 44 lines
  and 73 columns, and a dark background.
- In This device, the section EXIT NODE shows the offer and the exit node in use. `e` selects the next one: the
  default of the mode, each offered exit node, and off (not for the mode `required`). This is the same as
  `magrathea exit use` and needs the right to change the settings of the host.
- In This device, the section DEBUG MODE shows the debug session and the queries of the debuggers.
  `D` turns it on (4 hours, all scopes, without MCP; it asks first, `y` confirms) or off (at once); during a session
  of an admin under the debug grant, `D` ends it; `magrathea debug on` has the other options (refer to
  [The debug mode](admin/debug.md)). It needs the same right as `e`.

The VM test `tui` covers the login, "add device", the approval and the policy edit. The scan of the QR code with
a phone is not tested.

## The web GUI

```sh
magrathea gui
```

`magrathea gui` starts a local web server on `localhost` (127.0.0.1 and ::1, a random port) and opens the browser. On a
host that did not join yet (with the systemd or NixOS installation, for a member of `magrathea-users` or the user
of the desktop session), it shows only the page "Join a network": the questions of the guided
way ([Join a device](user/join.md#the-guided-way)), a join file as an upload; after the join it opens the
GUI of the device with a new link. It has the views and the actions of the TUI.

**In the Android app**: the app runs the same web GUI in its Go core, on
`127.0.0.1` only (no `localhost`, no `::1`), and shows it in a screen of its own (refer to
[Android](user/android.md#use)). Differences: no page "This device" (the tabs of the app have it), no passkeys and no
login with an IdP, downloads through the file picker of Android, the stop after 15 minutes without use and after 5
minutes in the background. The protections against another app on the phone (it can send any `Host` and `Origin`):
the link with the single-use secret goes from the core to the screen in the same process and never through an
intent; each path outside the random base gets HTTP 404 without text; the screen sends requests only to the base of
this start, and not after the GUI stopped (another app can not take the port and answer); the screen has
`FLAG_SECURE`.

The layout: a navigation on the left with the groups "My device" (This device, Account), "Network"
(Dashboard, Devices, Topology, Policy, DNS, Routes, Exit nodes), "People" (Users, Groups, Profiles and tokens),
"Security" (Changes, Certificates, Audit) and "Advanced" (Client settings, Configuration, Advanced, Debug). The
navigation shows only the pages of your roles. On a screen narrower than approximately 800 pixels, the navigation
is a list above the page. The header shows the network, your login and roles, the end of the session and of the
step-up ("no step-up" when there is none), and the badge with the work that waits: the pending devices and the
proposals that wait for you. The colors follow the light or dark mode of the system. A state and a risk class show
as a word and as a color. Each page has the link "Skip to the content" for the keyboard.

A button that ends with "…" (or the button "Review") shows the review page first; a button without "…" acts at
once. When a server node refuses an action, the page shows the message of the node first, then the next step (for
example "Do a step-up on the page Account", "Log in again" or "ask an owner"), and the code of the API at the end as
a detail. The form stays open with your values and the error next to it. The pages that update every 5 seconds do
not update while you work on the page: while a field has the focus, while a panel ("Actions", "Details" or a form)
that you opened is open, while a refused form shows its error, or while you select text. A notice, an error or a
warning after an action stays on the page until you go to another page.

The start page is the **Dashboard** for a user with the role `owner`, `admin`, `approver` or `viewer` and a session,
else **This device**. The dashboard shows the counts (the proposals that wait for you, the pending devices, the
server nodes, the certificates that end in the next 24 hours), the table "Pending work" with a link to the page of
each item, the server nodes with their warnings, and the counts of the devices and users. It updates every 5
seconds. It has no actions: the actions are on the other pages.

The pages:

- **This device**: at the top the device, its state and the connection ("connected", or "disconnected" with who
  disconnected it and when), then the card "Connection" with "Connect" or "Disconnect" (when the setting permits the
  switch or the device is disconnected), its certificates, DNS, the exit node (with the selection), the debug mode
  (on with the duration, the scopes and MCP; off; the queries; a session of an admin under the debug grant with "End
  now"; the page "The debug grant of the network" to read, accept or withdraw it), the Nebula tunnels with their path
  (direct or through a relay), and the card "Forget network". The page updates every 5 seconds.
- **Log in** with the password and the TOTP code, a recovery code, or a passkey.
- **Add a device**: the review, then the token as a QR code, as a join file to download, and as `MGJ1:` text (as in
  the TUI). A change that needs a step-up asks for the password and the TOTP code on the review page.
- **The review page** of each change: on the left the risk class, the effects, the warnings apart, and for a
  proposal its operations; on the right the panel "Your decision" with the notes, the step-up (when the change
  needs one) and two buttons: the action ("Approve", "Revoke", "Remove"; else "Apply"; red for a removal, a
  revocation or a rejection) and "Cancel". On a narrow screen, the panel is below the effects. The operations show
  each field: a time as a date, a duration complete ("30m", "1h30m", "2d"), and keys and pins in base64.
- With the role `owner`, `admin`, `approver` or `viewer` and a session: the pages **Devices** (approve or reject a
  pending device with its verification code, revoke, rename, suspend, activate and the groups of a
  device; the groups and the strict outbound rules of a server node (with the current value); "Promote" of an
  auto-restricted device; the access requests; "Confirm the OIDC device"),
  **Users** (disable, enable, remove),
  **Groups** (the users of a group; "Add a group"), **Policy**, **Certificates** (the earliest
  end first), **Audit** (24 hours; the retention) and **Changes** (the proposals; a halted staged rollout and
  "Continue to all hosts"). Each list has a filter; the actions of a row are
  under "Actions". Devices and Certificates also have a state filter: by default without the revoked
  devices ("Show all" shows them), or only one state, or the devices that wait.
- **Policy**: "Edit" opens the policy in a text area; "Review the change" shows the review. When the node does not
  accept the text, the page shows the error with your text, so that you can correct it.
- **Changes**: "Review" shows the effects, the operations and the approvals of a proposal; "Approve" and "Reject"
  show the review page first. With the step-up policy `webauthn`, the review page shows "Approve with a passkey".
  "Changes" also shows your change sets in conflict ("Rebase" proposes them again at the current
  revision, as `magrathea change rebase`) and the newest 20 revisions with the check of the hash chain, their
  operations and undo operations ("Roll back" shows the review of the undo operations, as `magrathea change
  rollback`).
- **Account**: register and remove passkeys (refer to [Your account](user/account.md#passkeys)).
- **Credentials** (the login page links it): the first setup without a session (a password,
  the TOTP secret as a QR code and as text, the confirmation with a code, then the recovery codes once), and with a
  session and a step-up the change of the password, a new TOTP secret and new recovery codes (refer to
  [Your account](user/account.md)).
- The daily admin work of the CLI:
  - **DNS**: the admin records of the overlay zone; "Add a record" (A, AAAA or CNAME) and "Remove", as `magrathea
    admin dns record` (refer to [Overlay DNS](admin/dns.md)).
  - **Routes**: the routes to site networks with their gateways; "Add a route" and, under "Actions", change (the
    networks, the gateways as `name` or `name:weight`, routed or NAT, new connections from the site) or remove, as
    `magrathea admin route` (refer to [Routing](admin/routing.md#subnet-gateways)). The gateways of the form are the
    complete list.
  - **Exit nodes**: the exit nodes and the offers of the profiles and groups; "Add an exit node", "Set an offer"
    (mode, exit nodes, kill switch, the local network, priority), and under "Actions" change or remove, as
    `magrathea admin exit` (refer to [Routing](admin/routing.md#exit-nodes)).
  - **Topology**: a drawing of the server nodes, the groups, the gateways and the exit nodes, the hosts
    of each group, the path between two hosts (as `magrathea admin topology` and `admin path`), and the live paths
    as a graph with the filters by host and group, and the switch of the reports of the devices (as
    `admin paths` and `admin paths reports`; refer to
    [Policy](admin/policy.md#the-topology-and-the-path-between-two-hosts)).
  - **Profiles and tokens**: the profiles; "Add a profile" and, under "Actions", change one (outage budget,
    bootstrap lifetime, mode, groups, key rotation, strict outbound; the fields of the form are all fields, as
    `magrathea admin profile put`). "Make a join token" has the options of `magrathea admin token create`: for a
    profile or a user, the mode, the uses (0: no limit), the validity, a fixed IPv4 address, or a device that the
    new device replaces. After the review, the page shows the token as a QR code, as a join file and as text. The
    value stays on this device: when the token needs a second approval, "Changes" shows the join text after it
    (refer to [Devices](admin/devices.md#join-tokens)).
  - **Users**: "Add a user" (login, display name, roles) and, under "Actions", "Set the roles" and "Set the IdP
    account", as `magrathea admin user create`, `user roles` and `user idp` (refer to
    [Users](admin/users.md)). Then invite the user with a join token for
    the user.
  - **Client settings**: the client settings of all layers; "Set a setting" (the layer, the profile, group or device,
    the priority of a group, the setting from the catalogue, the value, the override rule) and, under "Actions", change
    or remove an entry, as `magrathea admin setting set|clear`. "The effective settings of a device" shows the
    values of one device with their source and the conflicts, as `setting list -device` (refer to
    [Client settings](admin/client-settings.md)).
  - **Configuration**: the object types of the network document with their managed scope, the last document and
    its drift (as `magrathea config status`); "Review" sets the managed types (as `config manage`); the proposers
    with "Create a proposer" and "Revoke" (as `magrathea admin proposer`; refer to
    [The network configuration as a document](admin/config.md)).
- **Debug** (for the read roles and the role `debugger`): the open debug sessions; for a debugger a
  query of each scope with its answer (for the scope state also the configuration that the server node compiled
  for the device); for an owner or admin the switch of the network and the debug session of a service device
  (refer to [The debug mode](admin/debug.md)).
- **Advanced** (behind a warning): at the top, the warnings of the cluster, the list "Needs attention" (for example a
  recommendation of a voter, the mass brake of SCIM, a change of a backup target that waits, a lowering of the
  approval requirements that waits, a webhook that fails, a device feature in its notice or grace period; each item
  links to its section) and the list of the sections. Each section folds: its title shows a summary of the current
  values, and it is open when it needs attention or when a protection in it is off. The sections: the server nodes
  (make a voter or a non-voter, relay, credential node, new keys, remove, add a node with its `MGN1:` request), the
  cluster (voter management and target, max staleness, OTLP export, the recommendation, server nodes as gateways
  and exit nodes, the view of the connected devices, the agreement of a second node, the requirement of the
  entitlements; each switch shows its current value and a button for the other value), the authentication
  (methods, the step-up of critical changes, a step-up for each change set) and the device features
  (quota, grace period, hold, enable at once; refer to [Server nodes](admin/server-nodes.md#device-features)), and the
  unmanaged devices (the gate, add with the public key in PEM, renew, issue after an approval; the result has
  `host.crt`, `ca.crt` and `nebula.yml` to download; refer to [Unmanaged devices](admin/unmanaged-clients.md)), the
  backup (the recipients, and "Download a backup": an owner with a step-up), a new CA of a node that waits for the
  offline root (the CLI command), and the identity providers (OIDC; refer to
  [Users](admin/users.md#identity-providers-oidc)), with the SCIM token and the mass brake of an IdP and the setting
  `oidc.role_device`. Advanced also has the mode `auto-restricted` and the pending expiry (section "New devices"), the
  edge (attach and detach; refer to [The edge](admin/edge.md)), the versions and the feature gate, and the section
  Backup (the recipients, the download of a backup, and the automatic backups: the status, the targets, the policy,
  the cancel of a change that waits, "Backup now"; refer to [Backups](admin/backups.md)), and the section Approvals
  (the requirements of each risk class, a folded form for each class with its current values, the cancel of a lowering;
  refer to [Changes](admin/changes.md#approval-requirements)). The dashboard lists a change of a backup target or of
  the recipients that waits, and a lowering of the approval requirements that waits, as pending work. It is only
  ease of use: the server nodes check each change, as from the CLI. A change that needs the signature of the
  offline root (for example a new node in a network with an offline root) shows the command of the CLI with
  `-root-key`; the key file stays offline. Not in the GUI: the commands on a server node itself (`server init`,
  `prepare-join`, `join`, `recover`), the offline root key, `node endpoints`, `root set` and `monitor serve`.

Protections: the link that `magrathea gui` prints (and gives to the browser) contains a secret that is valid once
and for 60 seconds; the browser changes it into a cookie for this browser session. The pages are below a random
path (`/s/<random>/`), and the cookie is only for this path: other web servers on `localhost` do not get it. The
browser gets the link from a file of mode 0600, not from the arguments of a process. When the link is used a
second time (possibly by another program that used it first), the GUI ends all its sessions and stops: start it
again. The GUI refuses requests for other host names and form posts from other pages, and it does not permit
frames or scripts of other origins. `-no-browser` only prints the link. The GUI stops after 12 hours without a
request (`-idle-stop`), or with `ctrl+c`. A new browser session needs a new start of `magrathea gui`.
The GUI uses a port only when it can bind it on 127.0.0.1 and on ::1 (on a host without the IPv6 loopback, only
127.0.0.1): a program of another user on ::1 can not get the link. The open pages of a GUI that stopped do not use
the answers of another program on the port: each page checks the GUI each 5 seconds while it is visible, and before
each form post; after a stop it shows "The GUI stopped" and disables its forms. The key of this check is only in the
answers to the browser that has the cookie of the GUI. Do not use such a
page; start `magrathea gui` again. A click on a link of a stopped page can still open a page of the other program.

Tested: the unit tests of the GUI, and the VM test `gui` with headless Chromium (the start with the link, the
login, "add device", the updates, the badge, the dashboard as the start page, the navigation on a wide and on a
narrow window, the approval and the rename of a pending device, the policy edit, the
admin pages, a change on each daily admin page and a join token for a profile, a passkey with the
virtual authenticator of Chromium, a used link). Not tested: other browsers; a real
security key.

## The tray

On macOS the icon is in the menu bar, and `-install-autostart` writes a LaunchAgent
(`~/Library/LaunchAgents/org.magrathea.tray.plist`) instead of the autostart entry. The notifications of macOS come
from "Script Editor"; a click on one does not open a page. There is no profile of NetworkManager on macOS.

```sh
magrathea tray                       # in the desktop session of your user (not as root)
magrathea tray -install-autostart    # start it with each desktop session (~/.config/autostart)
magrathea tray -remove-autostart     # remove that entry again
```

On a host that did not join yet, the menu has only "Join a network…" (the page "Join a network" of the
web GUI) and "Quit the tray"; after the join, "Open Magrathea" opens the GUI of the device. "Add a device…" opens the
page "This device" with "Add a device" (a QR code for a new device of yours).

`-install-autostart` keeps the other flags of the same command line in the entry, and it uses `magrathea` of the
`PATH` when that is the same program (a Nix profile: the entry stays valid after an update).
The Linux package `magrathea` starts the tray for each desktop user ([the
installation](installation.md#the-desktop-the-package-magrathea)); the entry of `-install-autostart` has
the same name and replaces it for your user.

When the agent refuses your user (polkit: for example a remote session), the icon is grey, the menu has
only "This user may not use Magrathea on this computer: ask the admin of this computer" and "Quit the tray", and
there are no notifications.

`magrathea tray` shows the state of this device as an icon in the tray of the desktop:

| Icon | State |
|------|-------|
| The app icon, grey | not connected: Nebula does not run, the agent does not answer, or no tunnel to a server node |
| The app icon, in color | connected: the operational certificate is in use, and a tunnel to a server node |
| With an amber "!" | something needs your attention (for example "log in on this device"; the menu says what) |

- The tooltip and the first line of the menu say the state in words, and the number of the items that need your
  attention (for example "Connected to home – 1 item needs attention"). The menu has these groups, with a separator
  between them. The items are always in the menu; an item that is not possible now is disabled.
  1. The state, and the items that need attention (a click opens their page).
  2. The connection: "Connect" or "Disconnect" (as `magrathea connect` and `magrathea disconnect`; disabled with
     "(the network does not permit it)" when the device is always on); "Exit node" (as `magrathea exit use`; it
     needs the settings group; on Linux always in the menu, with "No exit node is offered" when the network offers
     none; without "No exit node" when the network requires an exit node); "Reconnect all tunnels" (as
     `magrathea tunnel close -all`); "End the debug session now" while an admin has a debug session on this
     device, else the disabled "No debug session".
  3. Magrathea: "Open Magrathea" (the web GUI); "Log in"; "Changes" (only for admins with a session, else
     disabled); "Add a device…"; "Desktop settings…" (the page "Desktop").
  4. "Forget network…" (the page "This device", where you type the name of the network).
  5. "Quit the tray" (only the tray stops, not the agent).
- Notifications: the connection is lost (after 60 seconds) or back; only the bootstrap certificate is in use; the
  server nodes refuse new certificates; the confirmation of the device is due in 14 days; a document waits for your
  acceptance; an admin started a debug session on this device; an update is necessary; a configuration was rolled
  back; the list of the server nodes is old; the exit node is not reachable; proposals or new devices
  wait (admins, with a session). Off by default: a tunnel through a relay; the end of the session.
  Each notification comes once until its condition ends or its text changes; the confirmation and the documents
  come again each day. The title says the event (for example "Magrathea: connection lost"). A new notification of
  the same event replaces the old one ("connected again" replaces "connection lost"), and when a condition ends,
  its notification closes. A lost connection and refused certificates have the urgency "critical". When the agent
  does not answer, the text says how to start it; the error is in the log of the tray. A click opens the page.
  The page "Desktop" of the web GUI (only from the tray) has a switch for each one; the switches are in
  `~/.config/magrathea/tray.json` of your user.
  The "do not disturb" of the desktop applies too.
- NetworkManager: the tray adds the VPN connection "Magrathea <network>" for your user and
  keeps it equal to the state of the agent; the menu of the desktop then switches the device ([Daily
  use](user/daily-use.md#connect-and-disconnect)). The file `~/.config/magrathea/nm-profile` records it. A sleep or a
  lost network device does not switch the agent off. The page "Desktop" has the choice "The network menu": a
  disconnect in the menu disconnects the device (the default), or only stops the entry (the preference
  `nm_disconnect` in `tray.json`).
- The window: the tray runs the web GUI in its own process when you open it (and stops it after 30 minutes without
  use), with the protections of `magrathea gui`; each "Open" makes a new single-use link, through a file of mode
  0600. `-browser auto` (the default) uses a browser in the app mode when one is installed (Chromium, Chrome, Brave,
  Edge: a window without tabs), else the default browser; `-browser default` always the default browser. When the
  web GUI or the browser does not start, the notification "Magrathea: the window did not open" comes; run
  `magrathea gui` in a terminal for the details.
- The state comes from the agent socket as a long-poll (`WatchStatus`): the icon changes at once. With an agent
  older than 0.29, the tray asks each 5 seconds.
- Desktops: KDE Plasma, Xfce, Cinnamon, sway with waybar, and others with StatusNotifierItem. GNOME shows the icon
  only with the AppIndicator extension; without it, the notifications still operate. NixOS:
  `services.magrathea.tray.enable` starts it in the graphical session of each user in `services.magrathea.agent.users`.
- Security: the tray has no new rights (the agent socket and the session file of your user, as the CLI) and no
  listener of its own. Other programs of your user can call the menu through D-Bus (it has no authentication), so
  the menu has only actions that you can do with the CLI without a step-up.
- Tested: the unit tests (the state, the events, the menu, the loop) and the VM test `tray` (the user unit of the NixOS
  module in the user manager of the user, a fake desktop on a session bus: the registration of the icon, the properties,
  the menu, a notification after Nebula stops and after it starts again, "Reconnect all tunnels", a click on a
  notification opens the web GUI). Not tested: the real trays of the desktops.
