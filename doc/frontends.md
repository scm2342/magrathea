# Frontends

A Linux device has five frontends: the command line, the TUI, the web GUI, the tray of the desktop and MCP for AI
tools ([MCP](#mcp)). The tray shows the web GUI as its window. All frontends use the agent socket of the device and
the same session: a login in one frontend is a login in all of them. Each change shows the same review in the
command line, the TUI and the web GUI, and the server nodes check each change again. MCP only proposes changes. On
Android, the app is the frontend ([Android](user/android.md)); it also shows the web GUI
([In the Android app](#in-the-android-app)).

| Frontend | Use it for |
|----------|------------|
| [Command line](#command-line) | scripts (`-json`), the commands of the host, and the [functions only in the CLI](#only-in-the-cli) |
| [TUI](#the-tui) | the work in a terminal, also through SSH |
| [Web GUI](#the-web-gui) | the daily work in a browser |
| [Tray](#the-tray) | the state of this device on the desktop |
| [MCP](#mcp) | an AI tool that reads the state and proposes changes |

## Command line

- `magrathea` without arguments shows the commands. `magrathea admin` shows all admin commands and their flags,
  ordered by noun. `magrathea admin <noun> -h` (for example `magrathea admin device -h`) shows only the commands of
  one noun.
- `<command> -h` shows the usage of a command, what it does, and its flags.
- Flags have one dash (`-name laptop`). Put each flag before the arguments of its command; `-json` can also follow
  them.
- `-yes` (apply without a question) can be before or after the subcommand: `magrathea admin -yes user remove alice`
  and `magrathea admin user remove -yes alice` are the same.
- An old name of a renamed command gives an error with the new name, for example `magrathea admin approvals show`:
  "the command has a new name: magrathea admin approval show".
- For the shell completion, refer to [Installation](installation.md#shell-completion).
- The tables have a header line and aligned columns; an empty value is `-`. The text output can change between
  releases: scripts use `-json`.

### JSON output

Each command accepts `-json`, except the daemons, the interactive programs and the streams (`nebula`, `agent`,
`service`, `hooks`, `server run`, `signer`, `edge`, `k8s proxy`, `k8s operator`, `nm-plugin`, `wgbridge`, `services
supervise`, `services run`, `tui`, `gui`, `tray`, `mcp`, `monitor top`, `monitor traces`, `monitor serve`;
`monitor logs -json` prints one JSON object for each log line). With `-json`, stdout has one JSON object on one line at the end:

```json
{"version":1,"command":"admin device list","exit_code":0,"result":{"devices":[{"name":"db","state":"DEVICE_STATE_ACTIVE"}]},"output":[]}
```

- `version`: the version of this shape, now 1. A new field does not change it; a removed or changed field does.
- `command`: the words of the command. `exit_code`: the exit code of the command (the same as the exit code of the
  process, [Exit codes](#exit-codes)).
- `result`: the data of the command; absent when the command has no data. `output`: the text lines of the command.
  The text lines also go to stderr at once, with the errors, the questions and the review of a change.
- A secret of a command (a join text, a token, the configuration of a WireGuard peer, the TOTP secret, the recovery
  codes) is only in `output` on stdout. In its place, stderr gets the line
  `(a secret: it is only in the JSON object on stdout)`. A script that keeps stderr in a log does not log the secret.
- The data in `result`:
  - a change (each command that makes a change set, `change approve`, `config propose -wait`): `change` with
    `state` (`applied`, `proposed`, `refused` for a guard, `signing`, or another state of a change set) and, when
    known, `change_set`, `revision`, `needs`, `guard`;
  - `status`: `joined` and `device` (`id`, `name`, `network`, `state`, `verification_code`);
  - `admin device list`: `devices` and `service_identities`; `admin user list`: `users`; `admin group list`:
    `groups`; `admin profile list`: `profiles` and `devices` (the number of the devices of each profile);
    `change list`: `revisions`; `change list -proposed`: `change_sets`.
  - The objects of `devices`, `users`, `groups`, `profiles` and `revisions` are the messages of the API in their
    JSON form (the protobuf JSON mapping, with the field names of the `.proto` files): a field with its zero value is
    absent, and a 64-bit number is a string.
- A change asks its question on the terminal of stderr; a script gives `-yes`.

### Exit codes

All commands use the same exit codes:

| Code | Meaning |
|------|---------|
| 0 | done |
| 1 | an error |
| 2 | a wrong use of the command |
| 3 | a proposal that waits for approvals |
| 4 | refused: a guard, the approvers, no login or a missing right |
| 5 | no server node reachable |

- 3: the change set waits for approvals ([Changes and audit](admin/changes.md#risk-classes-and-approvals)), also
  `config propose` without `-wait`, and `config propose -wait` when the time ends.
- 4: the server nodes refuse the call before a change set (no role, no login, no step-up), a guard of the network (a
  managed scope: only break-glass applies the change set), or the approvers rejected the change set (`config propose
  -wait`).
- 1, not 4: the server nodes refuse the change set itself (a role that the change needs, the step-up for its risk, an
  approval requirement). The error gives the reason, for example `risk high needs a step-up (magrathea login
  -step-up)`.
- 5: no server node answers in time. The device continues to operate; try again later.
- The exception: `config plan -detailed-exitcode` gives 2 when the plan has changes, and 1 for a wrong use of the
  command ([Configuration as a file](admin/config.md#the-plan-of-a-document)).

## The TUI

```sh
magrathea tui
```

`magrathea tui` is a terminal frontend. It needs a terminal.

On a host that did not join yet, the TUI starts with the guided onboarding. It asks the questions of
[Join a device](user/join.md#the-guided-way) and can read a join file of your user. After the join, it continues with
the joined device. The key `i` shows the invitation without a token of the network
([Invitations](admin/devices.md#invitations-without-a-token)). In a small terminal, the lines of the onboarding
wrap, and the older notices give way to the question. After your first answer, `esc` asks first: a second `esc`
stops the join, and another key continues. `ctrl+c` stops it at once.

The TUI operates in a terminal with 80 columns:

- When the tabs do not fit, the inactive tabs without a number show only their first three letters (for example
  `Mon`). Then the inactive tabs with a number show only their numbers.
- The tables cut the last columns.
- Without colors (for example with `NO_COLOR`), each risk class and each state also has a text and a sign. The
  active tab is in brackets (for example `[2 Devices]`).
- The colors follow the background of the terminal. Until the terminal tells its background (some terminals never
  tell it, for example through `screen`), the TUI uses the base colors of the terminal.
- In the Linux console (`TERM=linux`), the signs and the frames are ASCII characters (for example `#` for
  `◆ CRITICAL`). `MAGRATHEA_TUI_ASCII=1` turns this on in each terminal, and `MAGRATHEA_TUI_ASCII=0` turns it off.

### The screen

- The header bar shows the network, your login, your roles, and the remaining time of the session and of the
  step-up (`step-up none`: no valid step-up). On the right, it shows the work that waits (for example
  `● 1 waiting device · 1 proposal`, else `nothing waits`).
- The tabs Devices and Changes show a counter (`●1`) of the waiting devices and of the proposals that wait for you.
- The footer shows the result of the last action, the time of the data, and the keys of the current screen.
  `? help` and `q quit` are always at the end. When the terminal is too narrow for all keys, the help shows the
  other keys. In Devices, the footer shows only the keys of the selected row (for example, `a approve` and
  `x reject` only for a device that waits).
- When a view can not load its data (for example, the agent does not answer), it shows the error and the next step.
  `r` tries again.
- Below each list, a box shows the most important fields of the selected row: for a pending device the verification
  code, for a proposal the risk class, the effects and the approvals. `enter` shows all fields. In Changes, `enter`
  shows the full review with the operations.

### The views

- **This device**: for each user who can use the agent socket, also without a role. First the connection: running
  with the number of tunnels, disconnected, or Nebula not reachable. Then the device, its certificates, Nebula and
  the tunnels, each with the name of the peer and the path (direct or through a relay). The line "Access:" shows the
  network access of the device ([Daily use](user/daily-use.md#the-status-of-your-device)), with "(L: log in)" when a
  login on this device continues it. At the end, a box shows the recommendations for owners and admins.
- With the role `owner`, `admin`, `approver` or `viewer`, also these views:
  - **Devices**: the pending devices first. The column SEEN shows which devices are connected.
  - **Users**, **Groups** and **Policy**.
  - **Certificates**: the earliest end first.
  - **Audit**: the last 24 hours.
  - **Changes**: the proposals.
  - **Features**: the versions of the server nodes and of the agents, and the feature gate. Also the status of the
    automatic backups (with a change that waits), and the approval requirements of each risk class (with a lowering
    that waits). To change the backups and the approvals, use the command palette (`:`), the CLI or the web GUI.
  - **Paths** (key `0`): the live paths as a table, as `magrathea admin paths`. A stale path is dim. The web GUI
    shows the live paths on the page Topology.
- These views have no number key (`tab` and `shift+tab` select them):
  - **Monitor** (roles `owner`, `admin`, `viewer` and `monitor`): the server nodes, as `magrathea monitor top`. A
    node that does not answer shows the error. The role `monitor` reads only the names of the server nodes from the
    state: a server node older than release 0.43 refuses this, and the view shows the error.
  - **Debug** (roles `owner`, `admin`, `approver`, `viewer` and `debugger`): the open debug sessions, as
    `magrathea admin debug list`.
  - **Documents** (each user with a session): your documents, with the deadline. With a read role, also the
    documents of the network, with the number of users who accepted and who wait.
  - **Configuration** (a read role): the status of each type of the configuration as a file, as
    `magrathea config status`. A type that changed outside the file shows `drift`.
  - **Settings** (each user who can use the agent socket, also without a login): the settings of this device, as
    `magrathea settings`.

### Log in

Without a session, the TUI asks for the password and the TOTP code (`ctrl+r`: a recovery code). With an IdP,
`ctrl+o` logs in with it: you type a code in a browser. `ctrl+n` selects the next IdP. When you can log in only with
the IdP ([Your account](user/account.md)), the form shows only the IdP, and `enter` starts the login. The header then
shows `not logged in (L: log in with <IdP>)`, not `magrathea credential setup`.

### Keys

- `1` … `9`, `0` or `tab` select a view. `tab` and `shift+tab` (also `l`/`h` and `right`/`left`) select the next or
  the previous view, also the views without a number key. `j`/`k` move, `g`/`G` (`home`/`end`) go to the first or the
  last row, `pgup`/`pgdown` (`ctrl+u`/`ctrl+d`) move one half page, `/` filters, and `q` quits.
- `enter` shows the details of a row. The keys of the row also work in the details. `esc` or `q` goes back. After a
  refresh, the selection stays on the same object, also when new rows come before it. When the object is gone, its
  details close.
- `r` refreshes. Else the TUI refreshes at the interval of `-interval` (default 5 seconds). With `-interval 0`, only
  `r` and the actions refresh. The state of this device comes from the agent and shows at once, also when no server
  node answers. One refresh of the server data runs at a time, with a limit of 10 seconds. After a failed refresh,
  the TUI waits two times longer for the next one, up to 60 seconds; the footer shows the time of the last good
  data. After one minute without a key, the TUI asks the server nodes only every 5 minutes, and not at all while the
  terminal does not have the focus (when the terminal tells it). The next key or the focus refreshes at once. The
  state of this device continues at the interval.
- The status line above the keys shows the result or the error of the last action. It stays until the next action
  or `r`; a refresh does not remove it. A long text wraps on up to 6 lines. The notices of This device also wrap.
- While an action waits for an answer (for example the review of a change, a connect or a debug query), the status
  line shows what it waits for. The TUI ignores the other keys until the answer comes, so that a key does not go
  into the next screen. `esc` stops the wait for a read or a review; nothing changes. A change on this device (for
  example a disconnect) can not be stopped.
- `?` shows the help, with the keys of the current view first. In the help, `j`/`k` scroll and `esc` closes it.
- `:` opens [the command palette](#the-command-palette).
- In Devices and Certificates, `s` changes the state filter: `current` (default: without the revoked devices),
  `waiting`, `revoked`, `service` (the proxies of the Kubernetes Services and the instances of the workload classes)
  and `all`. The footer shows the number of hidden devices.
- In This device:
  - `t` reconnects the tunnel to a peer. `T` reconnects all tunnels except the tunnels to the server nodes
    ([Daily use](user/daily-use.md#reconnect-a-tunnel-magrathea-tunnel-close)).
  - `C` connects the device, or disconnects it when the setting permits it
    ([Daily use](user/daily-use.md#connect-and-disconnect)). Before a disconnect, the TUI asks and tells the effect:
    the device stays disconnected also after a reboot, and a session through the overlay (for example SSH) ends.
  - `F` forgets the network. It asks for the name of the network ([Daily use](user/daily-use.md#forget-network)).
- In Devices, `c` confirms an idle service device
  ([Devices](admin/devices.md#the-idle-limit-and-the-confirmation-limit)). In Groups, `c` sets the limits of the
  group: type two words, the idle limit and the confirmation limit (for example `inherit 8h`). The box below the
  list of Users and of Groups shows the limits ("Limits").
- In Monitor, `o` shows the recent logs of all server nodes (level `warn` and higher), and `t` the recent traces:
  the newest first, at most 500 lines. `esc` closes them.
- In Debug, `Q` sends a query to the device of the selected session (role `debugger`). Type the scope (`state`,
  `network`, `logs` or `metrics`); for `logs` also the level, for example `logs warn` (default `info`). The TUI waits
  up to 60 seconds. The device sends the answer, so the TUI marks it as not trusted ([The debug mode](admin/debug.md)).
- In Documents, `enter` shows the text of a document, and `w` shows who accepted it and who waits. `A` accepts the
  document: it runs `magrathea consent accept` in the terminal.
- In Configuration, `p` asks for a file and shows its plan, as `magrathea config plan`. To propose the file, use
  `: config propose` in the command palette.
- In Settings, `e` and `u` open the form of `settings set` and `settings reset` with the selected setting. `v` opens
  the form of `settings advanced`.

### Actions

- In Devices, `a` approves a pending or quarantined device. Compare the verification code first; when the network
  requires the attestation `device-approval`, type the code. `x` rejects the device. `R` revokes a device, and `n`
  renames it. On a server node, `m` sets its groups, and `o` sets its strict outbound rules.
- In Groups, `u` sets the users of a group. In Users, `d` disables, `e` enables and `R` removes a user.
- Each action shows the review first: the risk class (`· LOW`, `● MEDIUM`, `▲ HIGH`, `◆ CRITICAL`) and what the
  approval needs. Then come the sections EFFECTS, NEW CONFIGURATION, NEW CERTIFICATES and WARNINGS; a proposal also
  has OPERATIONS and APPROVALS. `j`/`k` scroll a long review; the question stays at the bottom. `y` applies the
  change, and `n` cancels it.
- When the change needs a step-up, the TUI asks for the password and the TOTP code in a box below the review. It
  sends nothing before the step-up. A change that needs a second admin becomes a proposal.
- A change of risk critical that no second approver and no step-up question confirm needs the name of its object
  typed (for example the name of the device) after `y`.
- When the change needs a step-up for it (the setting `step-up-each-change`, or the approval requirements of its
  risk class), `y` signs the change set first. Then the TUI asks for the step-up for this change set, and sends the
  change set after it. "Add device" (`a` in This device) can not do this step-up: use `: admin token create` in the
  command palette.
- In Changes, `a` approves and `x` rejects a proposal of another user, after its review. A rejection of a proposal
  of risk medium or higher also needs a step-up. To withdraw your own proposal, use `magrathea change reject <ID>`;
  the TUI tells you this when you press `a` or `x` on your own proposal.
- In Policy, `e` opens the policy in `$VISUAL` or `$EDITOR` (default `vi`). After the editor, the TUI shows the
  review. In the review, `e` edits again, also after an error of the submit. When the node refuses the text, the TUI
  shows the error: `e` edits again, and `esc` cancels. A cancel keeps the file of your edit and shows its path (in
  the cache directory of your user, mode 0600); the next `e` in Policy continues this edit.
- In This device, `a` adds a device. The TUI creates a token for one new device of your user, valid for 24 hours,
  and shows it as a QR code and as `MGJ1:` text. `w` writes it to a join file (`add-device-<time>.mgjoin`, mode
  0600, in the current directory). Owners and admins get the mode `auto`. A user without a role gets the mode
  `approval`: the new device waits until an admin approves it. The QR code needs a terminal with about 45 lines and
  73 columns, and a dark background. The token is a secret, and the TUI shows it only one time: only `esc` closes
  the screen, and without a join file only a second `esc`.
- In This device, the section EXIT NODE shows the offer and the exit node in use. `e` opens the list of the choices:
  the default of the mode, each offered exit node, and off (not for the mode `required`). `enter` selects one, and
  `esc` changes nothing. This is `magrathea exit use`, and it needs the right to change the settings of the host.
- In This device, the section DEBUG MODE shows the debug session and the queries of the debuggers. `D` asks, then
  turns the debug mode on for 4 hours, with all scopes and without MCP (`y` confirms). When the debug mode is on, `D`
  turns it off at once; during a session of an admin under the debug grant, `D` ends the session. `D` needs the same
  right as `e`. For the other options, use `magrathea debug on` ([The debug mode](admin/debug.md)).

### The command palette

`:` opens the command palette: the commands of the CLI, grouped by area (for example `admin user`, `admin idp`,
`change`, `config`). The commands of the host (for example `install`, `server`, `root`) are not in it. Type words to
filter the list (for example `user create`), select a command with `↑`/`↓`, and press `enter` to open its form.

- The form has the field "Arguments" (the positional arguments; quotes keep spaces in one argument) and one field
  for each flag, with its help. `tab` goes to the next field, and `space` turns a switch on or off. The form shows
  the command line that it runs. `enter` runs it, and `esc` goes back to the list. In a low terminal, the fields
  scroll with the focus; the help of the flag and the command line stay at the bottom.
- When you open the palette in Devices, Users or Groups, the selected device, user or group is the argument.
- A read (`list`, `show`, `status`, `plan`, `test`, `descriptor`, `export`) runs in the TUI, which shows its output.
  `j`/`k` scroll, and `esc` closes it.
- A change runs as the CLI command in the terminal, with the review, the confirmation and the step-up of the CLI.
  At the end, `enter` goes back to the TUI, and the status line shows the exit code (for example 3: the change waits
  for an approval).

The VM test `tui` covers the login, "add device", the approval and the policy edit. The scan of the QR code with a
phone is not tested.

## The web GUI

```sh
magrathea gui
```

`magrathea gui` starts a local web server on `localhost` (127.0.0.1 and ::1, a random port) and opens the browser.
The GUI has the views and the actions of the TUI.

On a host that did not join yet, the GUI shows only the page "Join a network" (systemd or NixOS installation; for a
member of `magrathea-users` or the user of the desktop session). The page asks the questions of
[the guided way](user/join.md#the-guided-way), or it takes the upload of a join file. While the agent waits for the
network, the page shows "Waiting for the network … This page updates by itself." After the join, it opens the GUI of
the device with a new link.

### In the Android app

The Android app shows the same web GUI in a screen of its own. [Android](user/android.md#use) lists the
differences and the limits. The Go core of the app serves the GUI on `127.0.0.1` only (not `localhost` or `::1`).
Another app on the phone can send any `Host` and `Origin`. These protections apply:

- The link with the single-use secret goes from the core to the screen in the same process, never through an
  intent.
- Each path outside the random base gets HTTP 404 without text.
- The screen sends requests only to the base of this start, and not after the GUI stopped. Thus another app can not
  take the port and answer.
- The screen has `FLAG_SECURE`.

### The layout

The navigation on the left has these groups:

- "My device": This device, Desktop (only in the GUI of the tray), Account, Documents, WireGuard and Reports (the
  last four after a login).
- "Network": Dashboard, Devices, Topology, Policy, DNS, Routes, Exit nodes, Kubernetes, Services and Workloads.
- "People": Users, Groups, Profiles and tokens, and Invitations.
- "Security": Changes, Certificates and Audit.
- "Advanced": Client settings, Configuration, Advanced, Debug and Monitor.

The navigation shows only the pages of your roles. On a screen narrower than approximately 800 pixels, it is a
list above the page.

The header shows the network, your login, your roles, and the end of the session and of the step-up ("no step-up"
when there is none). Its badge shows the work that waits: the waiting devices and the proposals that wait for you.
A page without these lists gets only their numbers from the server nodes.

The colors follow the light or dark mode of the system. A state and a risk class show as a word and as a color. Each
page has the link "Skip to the content" for the keyboard.

### Buttons, errors and updates

A button that ends with "…" (for example "Save the webhook …") shows the review page first. A button without "…"
acts at once.

When you click a button, the form shows "Sending …" next to it, and its buttons stop until the answer comes. A second
click on the button of a review does not do the change again: it shows the result of the first click.

When a server node refuses an action, the page shows the message of the node and then the next step (for example
"Do a step-up on the page Account", "Log in again" or "ask an owner"). The code of the API is at the end. The form stays
open with your values, and the error is next to it. A page that can not load its data shows the same text, one line
for each error, and one line for all calls when no server node answers. The CLI, the TUI, MCP and the Android app
use the same texts, with the next step in their frontend: [Messages and problems](user/problems.md).

Some pages update by themselves: This device, the guided join and the live view of Monitor every 5 seconds; the
dashboard and the lists every 15 seconds; Audit and Topology each minute. The page changes only when its data
changed. A page that nobody used for a minute updates less often: This device every 90 seconds, the other pages every
5 minutes. A hidden page (another tab, a minimized window) does not update. When you use or show the page again, it
updates at once if its data is older than its normal interval. The pages do not update while you work on the page:

- while a field has the focus;
- while a panel that you opened ("Actions", "Details" or a form) is open;
- while a refused form shows its error;
- while you select text.

The header of a page with updates shows their state: "Updated 12:04:05", "Updates paused while a panel is open",
"Updates paused while you work on the page", or "No answer since 12:04:10; the page shows the data of 12:04:05". An
update also changes the header (the badge and the session).

A notice, an error or a warning after an action stays on the page until you go to another page.

When no server node answers:

- one update runs at a time; after an update that fails, the next one waits two times longer, up to 60 seconds;
- a page or an update stops after 10 seconds with an error;
- **This device** shows the state of this device at once, with the account and the session of the last answer and
  the warning "No server node answered yet";
- the actions of this device ("Disconnect", "Connect", the exit node, the settings, the debug mode) do not wait for
  the server nodes.

### The start page and the dashboard

The start page is the **Dashboard** for a user with a session and the role `owner`, `admin`, `approver` or `viewer`,
else **This device**.

The dashboard shows the counts of the proposals that wait for you, the waiting devices, the server nodes, and the
certificates that end in the next 24 hours. The tile of the waiting devices opens the device list with the state
filter "waiting". The table "Pending work" links to the page of each item; "Review" of a proposal opens its review on
the page Changes. A change of a
backup target or of the backup recipients that waits, and a lowering of the approval requirements that waits, are
pending work too. The dashboard also shows the server nodes with their warnings, and the counts of devices and users.
It updates every 15 seconds. It has no actions.

### The pages

- **This device**: at the top, the device, its state and the connection ("connected"; after the end of the network
  access "connected" in yellow with "server nodes only"; or "disconnected" with who disconnected it and when). Then:
  - the card "Connection" with "Connect" or "Disconnect" (when the setting permits the switch, or when the device is
    disconnected);
  - the certificates, DNS, and the exit node with the selection;
  - "Network access": the end of the network access of the device, or that it ended, with the button "Log in" when a
    login on this device continues it, also while your session is valid
    ([Daily use](user/daily-use.md#the-status-of-your-device)). The end is information, the warning is yellow, and
    the ended network access is red. The page Account shows the same in the warning and after the end;
  - the debug mode: on (with the duration, the scopes and MCP), off, and the queries. A session of an admin under the
    debug grant has "End now", except under a grant without the end by the user: then the page says that only the
    withdrawal ends it. The page "The debug grant of the network" lets you read, accept or withdraw the grant;
  - the Nebula tunnels with their path (direct or through a relay), "Reconnect" for each tunnel, and "Reconnect all";
  - the card "Forget network".

  The page updates every 5 seconds.
- **Desktop** (only in the GUI of the tray): the switches of the notifications and "The network menu"
  ([The tray](#the-tray)).
- **Log in**: with the password and the TOTP code, a recovery code, or a passkey.
- **Add a device**: the review, then the token as a QR code, as a join file to download, and as `MGJ1:` text. When
  the change needs a step-up, the review page asks for the password and the TOTP code.
- **The review page** of each change. On the left: the risk class, the effects, the warnings, and for a proposal
  its operations. On the right: the panel "Your decision" with the notes, the step-up (when the change needs one),
  and two buttons:
  - the action (for example "Approve", "Revoke", "Remove", "Cancel", "Turn on" or "Apply"). When your change needs
    a second approver, the button is "Propose": the change waits in Changes for the approval. The button is red for
    a removal, a revocation, a rejection, and for each change of risk high or critical;
  - "Back": the review closes, and nothing changes.

  A change of risk critical that no second approver and no step-up on the review confirm needs a typed name: the
  name of its object (for example the device), or the name of the network for a setting of the network.

  On a narrow screen, the panel is below the effects. The operations show each field. A time shows as a date, a
  duration in full ("30m", "1h30m", "2d"), and keys and pins in base64. The other texts of the pages show a duration
  as "40 s", "12 min", "27 h" or "2 days 3 h". A duration field accepts a duration such as "90m" or "24h", days
  ("1d", "30d", "1d12h"), and the text form ("2 days 3 h").
- **Account**: register and remove passkeys ([Your account](user/account.md#passkeys)), and log out on this device.
- **Documents** (after a login): read and accept the documents of the network, or withdraw an acceptance
  ([Documents](user/documents.md)). An admin also sees the documents of the network and who accepted them
  ([Documents](admin/consent.md)).
- **WireGuard** (after a login; [WireGuard peers](user/wireguard.md)): your peers and the bridges that you can use.
  "Add a peer" makes the key pair in the GUI, or takes the public key of the client. "Configuration" shows the file,
  its QR code and "Download <name>.conf", without the private key. "Renew", "Rekey" and "Revoke" (`magrathea
  wireguard`). An admin reader also sees "The bridges (admin)": the ranges, the gate, the bridges, the offers and all
  peers, with "Set the ranges", "Set the gate", "Add or change a bridge", "New keys", "Remove the bridge", "Set an
  offer", "Remove the offer" and "Approve" ([WireGuard bridges](admin/wireguard.md), `magrathea admin wireguard`).
- **Reports** (after a login; [The reporting grant](user/documents.md#the-reporting-grant)): who read the identified
  values of your devices, who can read them now, the values that the server nodes keep, and "Export the reads and the
  values (JSON)". It also shows what this device sent in the last 24 hours. The CLI has the same data:
  `magrathea reports reads`, `sent` and `export`. The roles `owner`, `admin` and `viewer` also see the statistics of
  the last 7 days (`magrathea admin report show`). These roles and the role `debugger` can read the identified values
  of devices (`magrathea admin report device`). Each read is in the audit log, and the users of the devices see it.
  An owner can request the reports of a service device ([Reports of the devices](admin/reports.md)).
- **Credentials** (linked from the login page). Without a session, it does the first setup: a password, the TOTP
  secret as a QR code and as text, and the confirmation with a code; then it shows the recovery codes once. With a
  session and a step-up, it changes the password, and makes a new TOTP secret and new recovery codes
  ([Your account](user/account.md)).

With a session and the role `owner`, `admin`, `approver` or `viewer`, the GUI also has these pages. Each list has a
filter, and the actions of a row are under "Actions". A page of a list has at most 100 rows: above the list, the
count of all rows (for example "Rows 1 to 100 of 2000"); below it, "Previous page" and "Next page". In a list of more
than 25 rows, the page gets the actions of a row when you open its "Actions". After an action (also after its review,
or after a refused form), the list comes back with the same filter and page. Each page does the same as the CLI
command in brackets; the linked page explains the function.

- **Devices**: approve or reject a pending device with its verification code (a pending device has no "Revoke":
  "Reject" removes it). Revoke, rename, suspend and activate a device, and set its groups. Set the groups and the strict outbound rules of a server node (with the current
  value). "Promote" an auto-restricted device. The page also has the access requests and "Confirm the OIDC device".
- **Users** ([Users](admin/users.md)): the column Devices shows the number of devices and the device limit, the column
  Limits shows the effective limits of each user. "Add a user"
  (login, display name, roles; `magrathea admin user create`), disable, enable and remove. Under "Actions": "Set the roles" (`user roles`), "Set the IdP account" (`user idp`), and
  "Set the limits" (`user idle`, with the effective limits of the devices of the user), and "Set the device limit"
  (`user device-limit`). Then invite the user with a
  join token for the user. "Also the removed users" shows the removed users with the date of the removal (`magrathea
  admin user list -removed`).
- **Groups**: the users and the limits of a group, "Add a group", and under "Actions" "Set the limits" (`admin group
  idle`).
- **Policy**: "Edit" opens the policy in a text area, and "Review the change" shows the review. When the node
  refuses the text, the page shows the error with your text, so that you can correct it. "Without the canary phase"
  sends the change to all hosts at once (`magrathea admin policy set -now`).
- **Certificates**: the earliest end first. A certificate that ends in less than 24 hours is marked, with this
  reason in the column "Remaining".
- Devices and Certificates have a state filter. By default, they do not show the revoked devices ("Show all" shows
  them). The filter can also show only one state, or the devices that wait.
- **Audit**: the events of a span (field "Span", for example 30d; default the last 24 hours), and the retention (the
  current value and the form to change it). The column "Action" shows the action in words ("Alert: login failures");
  the details show the name of the action (`alert.login_failures`), as the webhooks and the audit export use it.
- **Changes**: the proposals.
  - "Review" shows the effects, the operations and the approvals of a proposal. "Approve" and "Reject" show the review
    page first. With the step-up policy `webauthn`, the review page shows "Approve with a passkey".
  - A halted staged rollout has "Continue to all hosts".
  - Your change sets in conflict have "Propose again": it proposes them again at the current revision
    (`magrathea change rebase`).
  - The newest 20 revisions show with the check of the hash chain ("The revisions link to each other"), their
    operations and their undo operations. The field "Number of revisions" shows more, at most 1000 (`magrathea
    change list -n`). "Roll back" shows the review of the undo operations (`magrathea change rollback`).
- **DNS** ([Overlay DNS](admin/dns.md)): the admin records of the overlay zone. "Add a record" (A, AAAA or CNAME)
  and "Remove" (`magrathea admin dns record`).
- **Routes** ([Routing](admin/routing.md#subnet-gateways)): the routes to site networks with their gateways. "Add a
  route" adds one; under "Actions", change or remove it. The fields: the networks, the gateways as `name` or
  `name:weight` (the complete list), routed or NAT, and new connections from the site (`magrathea admin route`).
- **Exit nodes** ([Routing](admin/routing.md#exit-nodes)): the exit nodes and the offers of the profiles and groups.
  "Add an exit node" adds one. "Set an offer" sets the mode, the exit nodes, the kill switch, the local network and
  the priority. Under "Actions", change or remove an entry (`magrathea admin exit`).
- **Kubernetes** ([Kubernetes Services](admin/kubernetes.md)): the clusters, their published Services and the
  requests that wait. "Add a cluster" adds one. Under "Actions": for a cluster, the values of the Helm chart, the form
  to change it, and "Remove the cluster"; for a Service, "Unpublish"; for a request, "Approve"
  (`magrathea admin k8s`).
- **Workloads** ([Workload classes](admin/workloads.md)): the workload classes and their open tokens. "Add a workload
  class" adds one. Under "Actions": for a class, "Make a token" (after the apply: the class, the uses, the end and the
  join text, which is a secret; also after the approval of a proposal on the page Changes), the form to change
  it, "Suspend" or "Resume", and "Remove the class"; for a class with a ServiceAccount, "Download the join text";
  for a token, "Revoke the token" (`magrathea admin workload`).
- **Services** ([Services of a device](admin/services.md)): the gate, the offers, the services and their identities
  on the hosts. "Add or change a service" (a service of an admin) and "Set an offer" add one. Under "Actions": for the
  gate, "Set the gate"; for an offer, "Change" and "Remove the offer"; for a service, "Change" (a service of an
  admin), "Remove" and, while it waits, "Approve" (`magrathea admin service`).
- **Topology** ([Policy](admin/policy.md#the-topology-and-the-path-between-two-hosts)): a drawing of the server
  nodes, the groups, the gateways and the exit nodes (on a small screen, the drawing scrolls), the table of the server
  nodes with their roles, and the hosts of each group. It shows the path between two hosts
  (`magrathea admin topology` and `admin path`). It also shows the live paths as a graph, with filters by host and
  group, and the switch of the reports of the devices (`admin paths` and `admin paths reports`).
- **Profiles and tokens**: the profiles, and "Add a profile".
  - Under "Actions", change a profile: outage budget, bootstrap lifetime, mode, groups, key rotation and strict
    outbound. The form has all fields of `magrathea admin profile put`.
  - "Make a join token" has the options of `magrathea admin token create`: for a profile or a user; the mode, the
    uses (0: no limit), the validity, a fixed IPv4 address, or a device that the new device replaces. After the
    review, the page shows the token as a QR code, as a join file and as text.
  - The value of the token stays on this device. When the token needs a second approval, "Changes" shows the join
    text after the approval ([Devices](admin/devices.md#join-tokens)).
- **Invitations** ([Devices](admin/devices.md#invitations-without-a-token)): the invitation without a token of the
  network, as a link, a QR code and text to copy, and the fingerprint of the network to give with it. For an IdP,
  "Make the invitation" makes it, with the validity ("Valid for", default 365d).
- **Client settings** ([Client settings](admin/client-settings.md)): the client settings of all layers.
  - "Set a setting" has the layer, the profile, group or device, the priority of a group, the setting from the
    catalogue, the value and the override rule. "The settings" lists the catalogue, with the values of each setting
    that has a fixed set of values. Under "Actions", change or remove an entry (`magrathea admin setting set|clear`):
    for a setting with a fixed set of values, the value is a list with the current value selected.
  - "The effective settings of a device" shows the values of one device with their source and the conflicts
    (`setting list -device`).
- **Configuration** ([The network configuration as a document](admin/config.md)): the object types of the network
  document with their managed scope, and the last document with its drift (`magrathea config status`). "Save the
  managed scopes …" sets the managed types (`config manage`). "Download" exports the document (`config export`).
  "Plan" shows the plan of a document, and its review proposes it (`config plan` and `config propose`). The page
  also has the proposers, with "Create the proposer …" and "Revoke" (`magrathea admin proposer`).
- **Debug** (the read roles and the role `debugger`; [The debug mode](admin/debug.md)): the open debug sessions. A
  debugger can send a query of each scope and read its answer. For the scope state, the answer also has the
  configuration that the server node compiled for the device. An owner or admin also has the switch of the network
  (with its current value) and the debug session of a service device.
- **Monitor** (roles `owner`, `admin`, `viewer` and `monitor`; [Monitoring](admin/monitoring.md)): the server
  nodes, their logs and their traces (`magrathea monitor top|logs|traces`).
- **Advanced** (behind a warning). At the top: the warnings of the cluster and the list "Needs attention", with a
  link from each item to its section. Examples of items:
  - a recommendation of a voter, or the mass brake of SCIM;
  - a change of a backup target that waits, or a lowering of the approval requirements that waits;
  - a webhook that fails, or a device feature in its notice or grace period.

  Each section folds, and its title shows a summary of the current values. A section is open when it needs
  attention, or when a protection in it is off. The sections:

  - **Server nodes**: make a voter or a non-voter, relay, credential node, new keys, and remove. "Add a server node"
    takes the `MGN1:` request of the new node. A new CA of a node that waits for the offline root shows the CLI
    command.
  - **Cluster**: the voter management and target, the max staleness, the OTLP export, and the recommendation. The
    switches: server nodes as gateways and exit nodes, the view of the connected devices, the agreement of a second
    node, and the requirement of the entitlements. Each switch shows its current value and a button for the other
    value.
  - **Authentication**: the methods, the step-up of critical changes, and a step-up for each change set.
  - **Identity providers (OIDC)** ([Users](admin/users.md#identity-providers-oidc)): the IdPs, the SCIM token and
    the mass brake of an IdP, the settings `oidc.role_device` ("A new OIDC device of a user with a role") and
    `oidc.local_credentials` ("A password and TOTP for the users of an IdP"), and the identity rules. The test of
    the rules is in the GUI of the `magrathea` binary only (it needs CEL); the app gives the CLI command.
  - **The edge** ([The edge](admin/edge.md)): attach and detach.
  - **Versions and the feature gate**.
  - **Device features** ([Server nodes](admin/server-nodes.md#device-features)): the quota, the grace period, hold,
    and enable at once.
  - **Backup**: the recipients and the holders of the recipient keys ([Documents](admin/consent.md#the-backup-keys)).
    "Download a backup" needs an owner with a step-up. The automatic backups ([Backups](admin/backups.md)): the
    status, the targets, the policy, the cancel of a change that waits, and "Backup now".
  - **Approvals** ([Changes](admin/changes.md#approval-requirements)): the requirements of each risk class, a folded
    group "Change the requirements of a risk class" with a form for each class and its current values, and the cancel
    of a lowering.
  - **Webhook** ([Webhooks](admin/webhooks.md)): the URL, the events and the secret.
  - **Idle devices and network access** ([Devices](admin/devices.md#the-idle-limit-and-the-confirmation-limit)): the
    idle limit and the confirmation limit of the user devices and of the service devices.
  - **New devices**: the mode `auto-restricted`, the pending expiry, and the device limit of each user.
  - **Unmanaged devices** ([Unmanaged devices](admin/unmanaged-clients.md)): the gate, and add with the public key in
    PEM. Under "Actions": renew, and "Get the certificate" after an approval. The result has `host.crt`, `ca.crt` and `nebula.yml`
    to download.

The GUI is only ease of use: the server nodes check each change, as from the CLI. Some changes need the signature
of the offline root, for example a new node in a network with an offline root. For such a change, the GUI shows the
CLI command with `-root-key`. The key file stays offline.

Not in the GUI: the commands on a server node itself (`server init`, `prepare-join`, `join`, `recover`), the offline
root key, `root set` and `monitor serve`.

### Protections

- The link that `magrathea gui` prints (and gives to the browser) contains a secret, valid once and for 60 seconds.
  The browser changes it into a cookie for this browser session.
- The pages are below a random path (`/s/<random>/`), and the cookie is only for this path. Other web servers on
  `localhost` do not get it.
- The browser gets the link from a file of mode 0600, not from the arguments of a process. On Windows the file and its
  folder get a DACL instead of the mode: only your user, SYSTEM and the Administrators.
- On Windows, a command in a shell with "Run as administrator" opens no browser (the browser would run with the rights
  of the administrator): it prints the link, and you open it in your browser.
- When the link is used a second time, the GUI ends all its sessions and stops: another program possibly used the
  link first. Start the GUI again.
- The GUI refuses requests for other host names and form posts from other pages. It does not permit frames or
  scripts of other origins.
- `-no-browser` only prints the link. The GUI stops after 12 hours without a request (`-idle-stop`), or with
  `ctrl+c`. Text that you type into a field of an open page counts as a use, also before you send the form. A new
  browser session needs a new start of `magrathea gui`.
- The GUI uses a port only when it can bind it on 127.0.0.1 and on ::1 (on a host without the IPv6 loopback, only
  127.0.0.1). Thus a program of another user on ::1 can not get the link.
- The open pages of a stopped GUI do not use the answers of another program on the port. While it is visible, each
  page checks the GUI each 5 seconds and before each form post. The key of this check is only in the answers to the
  browser with the cookie of the GUI. After a stop, the page shows "The GUI stopped" and its forms send nothing: the
  buttons are disabled, and the fields are read-only, so that you can copy a long input. Then start `magrathea gui`
  again (the message of the tray and of the Android app names their step). A click on a link of a stopped page can
  still open a page of the other program.

Tested: the unit tests of the GUI, and the VM test `gui` with headless Chromium. The VM test covers the start with
the link, the login, "add device", the updates, the badge, the dashboard as the start page, and the navigation in a
wide and in a narrow window. It also covers the approval and the rename of a pending device, the policy edit, the
admin pages, a change on each daily admin page, a join token for a profile, a passkey with the virtual authenticator
of Chromium, and a used link. Not tested: other browsers, and a real security key.

## The tray

`magrathea tray` shows the state of this device as an icon in the tray of the desktop:

| Icon | State |
|------|-------|
| The app icon, grey | not connected: Nebula does not run, the agent does not answer, or no tunnel to a server node |
| The app icon, in color | connected: the operational certificate is in use, and a tunnel to a server node |
| With an amber "!" | something needs your attention (for example "log in on this device"; the menu says what) |

```sh
magrathea tray                       # in the desktop session of your user (not as root)
magrathea tray -install-autostart    # start it with each desktop session (~/.config/autostart; refer below)
magrathea tray -remove-autostart     # remove that entry again
```

On a host that did not join yet, the menu has only "Join a network…" (the page "Join a network" of the web GUI) and
"Quit the tray". After a join on that page, the menu of the joined device comes, and the GUI of the device opens in
a new window. Later, "Open Magrathea" opens it again.

`-install-autostart` keeps the other flags of the same command line in the entry. It uses `magrathea` of the `PATH`
when that is the same program, so the entry of a Nix profile stays valid after an update. The Linux package
`magrathea` starts the tray for each desktop user ([Installation](installation.md#the-desktop-the-package-magrathea)).
The entry of `-install-autostart` has the same name and replaces the entry of the package for your user.
`-remove-autostart` removes only your own entry. When the package (or `sudo magrathea install` on macOS) starts the
tray for all users, `-remove-autostart` tells how to stop that entry for your user.

When the agent refuses your user (polkit; for example, a remote session), the icon is grey and there are no
notifications. The menu then has only "This user can not use Magrathea on this computer: ask the admin of this
computer" and "Quit the tray".

- **The menu.** The tooltip and the first line of the menu give the state in words and the number of items that
  need your attention (for example "Connected to home – 1 item needs attention"). After a disconnect, the state is
  "Disconnected (by you)", or "Disconnected (by <user>)" when another user of the computer disconnected. With a
  confirmation limit of 24 hours or shorter, the first line also gives the end of the network access (for example
  "Connected to home · network access until 17:00"), and "Network access ended" after the end. The menu
  has these groups, with a separator between them. The items are always in the menu; an item that is not possible
  now is disabled. While an action runs, its item shows a busy text (for example "Disconnecting…") and is disabled;
  the icon and the other items continue to follow the state. An action has a time limit: 70 seconds for "Connect"
  and "Disconnect" (the password dialog of polkit), 40 seconds for a window, 10 or 20 seconds for the others. After
  the limit, the notification of the action says that it failed.
  1. The state, the items that need attention (they start with "⚠"), and the other information lines. A click opens
     their page.
  2. The connection:
     - "Connect" or "Disconnect", as `magrathea connect` and `magrathea disconnect`. When the device is always on,
       the item is disabled, with "(the network does not permit it)". When the agent does not answer, the item is
       disabled, with "(the agent does not answer)"; the items that need the agent are disabled too, and the first
       line tells how to start the agent.
     - "Exit node", as `magrathea exit use`. It needs the settings group. On Linux, the item is always in the menu,
       with "No exit node is offered" when the network offers none. When the network requires an exit node, the item
       has no choice "No exit node".
     - "Reconnect all tunnels", as `magrathea tunnel close -all`.
     - "End the debug session now" while an admin has a debug session on this device, else the disabled
       "No debug session". Under a debug grant without the end by the user, the disabled item says that only the
       withdrawal of the grant ends the session.
     - "Stop all services": stops each active service that this device published, as `magrathea services stop`
       for each one. It is disabled when the device published no active service. The line "This device offers N
       services in the network" is in the first group while a service of the device is in the overlay.
  3. Magrathea:
     - "Open Magrathea" (the web GUI) and "Log in". "Log in" starts with "⚠" when the network access ends soon or
       ended: the login on this device continues it, also when your login session is still valid.
     - "Changes": only for admins with a session, else disabled.
     - "Add a device…": opens the page "This device" with "Add a device" (a QR code for a new device of yours).
     - "Renew all my WireGuard peers…": opens the page WireGuard. Its button "Renew all my peers" needs a step-up.
     - "Desktop settings…": opens the page "Desktop".
  4. "Forget network…": opens the page "This device", where you type the name of the network.
  5. "Quit the tray": stops only the tray, not the agent.
- **Notifications** on these events, each with its key:
  - `connection`: the connection is lost (after 60 seconds), or it is back;
  - `bootstrap`: only the bootstrap certificate is in use;
  - `renewal`: the server nodes refuse new certificates;
  - `network-access`: the network access ends soon (in the last quarter of the confirmation limit, at most 14 days
    before the end), or it ended; one notification, not the loss of the connection;
  - `documents`: a document waits for your acceptance;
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

  Each notification comes once, until its condition ends or its text changes. The network access, the documents and the
  debug session of an admin come again each day. A notification of a read does not name the reader; a new reader
  gives a new notification. The title gives the event (for example "Magrathea: connection lost"). A new notification
  of the same event replaces the old one: "connected again" replaces "connection lost". When a condition ends, its
  notification closes. A lost connection, refused certificates and the end of the network access have the urgency
  "critical". When the agent does
  not answer, the text tells how to start it, and the error is in the log of the tray. A click opens the page.

  The page "Desktop" of the web GUI (only from the tray) has a switch for each event. The switches are in
  `~/.config/magrathea/tray.json` of your user, under `notify` with the key of the event (for example
  `{"notify": {"relay": true}}`). The "do not disturb" of the desktop applies too.
- **NetworkManager.** The tray adds the VPN connection "Magrathea <network>" for your user and keeps it equal to the
  state of the agent. Then the network menu of the desktop switches the device
  ([Daily use](user/daily-use.md#connect-and-disconnect)). The file `~/.config/magrathea/nm-profile` records the
  connection. When you delete the entry, the tray writes `off` into this file and does not add the entry again. To
  get the entry again, delete the file; a new join also adds it again. A sleep or a lost network device does not
  switch the agent off. With the choice "The network menu" on the page "Desktop", a disconnect in the network menu
  disconnects the device (the default) or only stops the entry. The preference is `nm_disconnect` in `tray.json`.
  After the end of the network access the entry is not connected ("login failed"), and its notification opens the
  login. After the login on this device, the tray connects the entry again.
- **The window.** When you open the window, the tray runs the web GUI in its own process, with the protections of
  `magrathea gui`. The tray stops the GUI after 30 minutes without use (text that you type into a field counts as a
  use). After the stop, open it again with "Open Magrathea". Each "Open" makes a new single-use link, through a file
  of mode 0600.
  - `-browser auto` (the default) uses a browser in the app mode (a window without tabs) when one is installed:
    Chromium, Chrome, Brave or Edge. Else it uses the default browser.
  - `-browser app` always uses the app mode, and fails when none of these browsers is installed.
  - `-browser default` always uses the default browser.

  When the web GUI or the browser does not start, the notification "Magrathea: the window did not open" comes. Run
  `magrathea gui` in a terminal for the details. When the agent does not answer, the notification tells how to start
  it.
- **The state** comes from the agent socket as a long-poll (`WatchStatus`), so the icon changes at once. With an
  agent older than 0.29, the tray asks each 5 seconds. With a session, the tray asks the server nodes each minute
  for the session, and each 2 minutes for the number of the proposals and of the devices that wait (one small call;
  server nodes older than 0.54 send the lists). When this call fails, the last numbers stay. After a login in its
  window, the tray asks at once. Without a session, it does not ask the server nodes.
- **Desktops**: KDE Plasma, Xfce, Cinnamon, sway with waybar, and others with StatusNotifierItem. GNOME shows the
  icon only with the AppIndicator extension; without it, the notifications still operate. On NixOS,
  `services.magrathea.tray.enable` starts the tray in the graphical session of each user in
  `services.magrathea.agent.users`.
- **Security**: the tray has no new rights. It uses the agent socket and the session file of your user, as the CLI,
  and has no listener of its own. Other programs of your user can call the menu through D-Bus without
  authentication. Thus the menu has only actions that you can do with the CLI without a step-up.
- **Tested**: the unit tests (the state, the events, the menu, the loop) and the VM test `tray`. The VM test runs the
  user unit of the NixOS module in the user manager of the user, with a fake desktop on a session bus. It covers the
  registration of the icon, the properties, the menu, and a notification after Nebula stops and after it starts
  again. It also covers "Reconnect all tunnels", and a click on a notification that opens the web GUI. Not tested:
  the real trays of the desktops.

On macOS, the icon is in the menu bar ([Installation](installation.md#macos)):

- `sudo magrathea install` starts the tray for all users (`/Library/LaunchAgents/org.magrathea.tray.plist`).
- `-install-autostart` writes a LaunchAgent with the flags of the command for your user
  (`~/Library/LaunchAgents/org.magrathea.tray.user.plist`). For your user, it replaces the tray of all users
  (`launchctl disable`). `-remove-autostart` enables the tray of all users again. This is not tested on a Mac.
- The item "Exit node" is not in the menu when the network offers no exit node to the Mac.
- The notifications come from "Script Editor", and a click on one does not open a page. There is no NetworkManager
  profile.

On Windows, the icon is in the notification area of the taskbar:

- A click on the icon opens the web GUI; a right click opens the menu.
- Before the join, only an administrator in a terminal as administrator can use the agent. Thus the tray does not
  offer "Join a network…": it says that this user can not use Magrathea, and tells you to run `magrathea join` in a
  terminal as administrator. After the join, the user who joined uses the tray without elevation.
- `-install-autostart` writes the value `Magrathea` of the key
  `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` with the flags of the command. `-remove-autostart` removes
  it.
- When the tray has its own console window (a start through the autostart or from Explorer), it closes that window
  and writes its log into `%LOCALAPPDATA%\magrathea\tray.log`. In a terminal, the log goes to the terminal.
- The notifications are messages of the icon (Windows 10 and 11 show them as notifications of the system); a click on
  one opens its page. The icon shows one message at a time: the most urgent open one. When its condition ends, the
  next open message shows.
- The item "Exit node" is not in the menu when the network offers no exit node (Windows has no exit node).
- The preferences are in `%APPDATA%\magrathea\tray.json`. There is no NetworkManager profile.
- The app mode of `-browser` finds a browser only through the `PATH`; usually the default browser opens.
- Other programs of your user can send messages to the window of the icon, as D-Bus on Linux.
- Tested: the menu as a Win32 menu (the Go tests on Windows) and the autostart (the Windows test `services`). Not
  tested: the icon and the notifications on a desktop.

## MCP

```sh
magrathea mcp                 # with the session of magrathea login
magrathea mcp -local          # only the state of this device and the documentation, without a login
magrathea mcp -show names     # also the display names and the claimed names of access requests
magrathea mcp -show email     # also the email addresses and the keys of the IdP accounts
```

`magrathea mcp` is an MCP server (stdio) for an AI tool on this device. It has the permissions of your user. The AI
reads and analyzes the network and proposes changes; a person approves each change in another frontend. The tools,
the privacy and the configuration of the MCP client are in [AI tools](admin/mcp.md).

## Only in the CLI

The CLI, the web GUI, the TUI and MCP have the same functions. The TUI runs each CLI command through
[the command palette](#the-command-palette). The exceptions:

- **The commands of the host** are only in the CLI: `install`, `uninstall`, `up`, `down`, `service`, `agent`, `nebula`,
  `hooks`, `server`, `signer`, `edge`, `k8s operator`, `k8s proxy`, `gateway`, `wgbridge`, `services supervise`,
  `services run`, `backup verify`, `monitor serve`, `completion`, `licenses`, `docs`, `help`, `version`, and the
  commands that start a frontend (`gui`, `tui`, `tray`, `mcp`). They change the host, start a service, or print local
  information.
- **The offline root key** stays on the machine of the admin: `root init`, `root pub`, `root sign`, `admin root set`
  and each command with `-root-key`. The web GUI shows the CLI command, and it does the part without the root key
  (`-root-detached`, or a network without an offline root).
- **The private key of an unmanaged device**: the web GUI does not make it or read it. `admin unmanaged create
  -make-key` and the flag `-key` of `admin unmanaged renew|issue` are only in the CLI (and in the TUI, which runs the
  CLI). The web GUI adds an unmanaged device with its public key.
- **The local consent of a service device** to its reports is a command of the host for root: `reports service on`
  and `reports service off`. The request of an owner (`admin report service`) is in each frontend; MCP has only its
  end.
- **A passkey** needs a browser: the TUI and the CLI use the password and the TOTP code; the web GUI can also use a
  passkey.
- **The local diagnostic capture** of a device is in the CLI, the TUI, the web GUI of the device and the Android app,
  not in MCP: its data never goes through the server nodes. `debug capture show` (an exported file as text) is only in
  the CLI and the TUI ([The debug mode](admin/debug.md#the-local-diagnostic-capture)).
- **MCP** proposes changes and does not apply them. The changes that it does not propose are in
  [AI tools](admin/mcp.md#what-mcp-does-not-propose).
