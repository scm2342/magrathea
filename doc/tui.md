# The TUI

`magrathea tui` is the frontend of Magrathea in a terminal, also through SSH. Read this page to use the TUI on a
device. The other frontends are in [Frontends](frontends.md).

## Start the TUI

```sh
magrathea tui
```

The TUI needs a terminal. It operates in a terminal with 80 columns. For small terminals and terminals without
colors, refer to [Small terminals and terminals without colors](#small-terminals-and-terminals-without-colors).

The TUI uses the agent socket and the session of the device: a login in another frontend is a login in the TUI too.

## Join a network

On a host that did not join yet, the TUI starts with the guided onboarding:

1. Answer the questions of [Join a device](user/join.md#the-guided-way). The TUI can also read a join file of your
   user.
2. To see the invitation without a token of the network, press `i`
   ([Invitations](admin/devices.md#invitations-without-a-token)).
3. After the join, the TUI continues with the joined device.

To stop the join after your first answer, press `esc` two times: the first `esc` asks, and another key continues.
`ctrl+c` stops the join at once.

In a small terminal, the lines of the onboarding wrap, and the older notices give way to the question.

## Log in

Without a session, the TUI asks for the password and the TOTP code. `ctrl+r` changes to a recovery code.

With an IdP:

- `ctrl+o` logs in with the IdP: you type a code in a browser.
- `ctrl+n` selects the next IdP.
- When you can log in only with the IdP ([Your account](user/account.md)), the form shows only the IdP, and `enter`
  starts the login. The header then shows `not logged in (L: log in with <IdP>)`, not `magrathea credential setup`.

## The screen

- **The header bar** shows the network, your login, your roles, and the remaining time of the session and of the
  step-up. `step-up none` means: no valid step-up. On the right, it shows the work that waits (for example
  `● 1 waiting device · 1 proposal`, else `nothing waits`).
- **The tabs** Devices and Changes show a counter (`●1`) of the waiting devices and of the proposals that wait for
  you.
- **The box below each list** shows the most important fields of the selected row. For a pending device, it shows
  the verification code. For a proposal, it shows the risk class, the effects and the approvals.
- **The status line** above the keys shows the result or the error of the last action. It stays until the next
  action or `r`; a refresh does not remove it. A long text wraps on up to 6 lines. The notices of This device also
  wrap.
- **The footer** shows the time of the data and the keys of the current screen. `? help` and `q quit` are always at
  the end. When the terminal is too narrow for all keys, the help shows the other keys. In Devices, the footer shows
  only the keys of the selected row (for example, `a approve` and `x reject` only for a device that waits).

When a view can not load its data (for example, the agent does not answer), it shows the error and the next step.
`r` tries again.

## The views

**This device** is for each user who can use the agent socket, also without a role. It shows:

- the connection: running with the number of tunnels, disconnected, or Nebula not reachable;
- the device, its certificates, Nebula and the tunnels, each with the name of the peer and the path (direct or
  through a relay);
- the line "Access:" with the network access of the device ([Daily use](user/daily-use.md#the-status-of-your-device)).
  It shows "(L: log in)" when a login on this device continues the network access;
- at the end, a box with the recommendations for owners and admins.

The roles `owner`, `admin`, `approver` and `viewer` also get these views:

| View | Content |
|------|---------|
| **Devices** | The pending devices first. The column SEEN shows which devices are connected. |
| **Users**, **Groups**, **Policy** | The users, the groups and the policy of the network. |
| **Certificates** | The earliest end first. |
| **Audit** | The last 24 hours. |
| **Changes** | The proposals. |
| **Features** | The versions of the server nodes and of the agents, the feature gate, the status of the automatic backups (with a change that waits), and the approval requirements of each risk class (with a lowering that waits). |
| **Paths** (key `0`) | The live paths as a table, as `magrathea admin paths`. A stale path is dim. The web GUI shows them on the page Topology. |

To change the backups and the approvals, use the command palette (`:`), the CLI or the web GUI.

These views have no number key. `tab` and `shift+tab` select them.

| View | Who | Content |
|------|-----|---------|
| **Monitor** | roles `owner`, `admin`, `viewer` and `monitor` | The server nodes, as `magrathea monitor top`. A node that does not answer shows the error. The role `monitor` reads only the names of the server nodes from the state. |
| **Debug** | roles `owner`, `admin`, `approver`, `viewer` and `debugger` | The open debug sessions, as `magrathea admin debug list`. |
| **Documents** | each user with a session | Your documents, with the deadline. With a read role, also the documents of the network, with the number of users who accepted and who wait. |
| **Configuration** | a read role | The status of each type of the configuration as a file, as `magrathea config status`. A type that changed outside the file shows `drift`. |
| **Settings** | each user who can use the agent socket, also without a login | The settings of this device, as `magrathea settings`. |

## Keys

### Keys in all views

- **Select a view**: `1` … `9`, `0` or `tab`. `tab` and `shift+tab` (also `l`/`h` and `right`/`left`) select the
  next or the previous view, also the views without a number key.
- **Move**: `j`/`k` move one row. `g`/`G` (`home`/`end`) go to the first or the last row. `pgup`/`pgdown`
  (`ctrl+u`/`ctrl+d`) move one half page.
- **Filter**: `/`.
- **Details**: `enter` shows all fields of a row. The keys of the row also work in the details. `esc` or `q` goes
  back. In Changes, `enter` shows the full review with the operations.
- **Refresh**: `r` (refer to [Updates](#updates)).
- **Help**: `?` shows the help, with the keys of the current view first. In the help, `j`/`k` scroll and `esc` closes
  it.
- **Command palette**: `:` opens [the command palette](#the-command-palette).
- **Quit**: `q`.

While an action waits for an answer (for example the review of a change, a connect or a debug query), the status
line shows what it waits for. The TUI ignores the other keys until the answer comes, so that a key does not go into
the next screen. `esc` stops the wait for a read or a review; nothing changes. You can not stop a change on this
device (for example a disconnect).

### Keys of a view

| View | Key | What it does |
|------|-----|--------------|
| Devices, Certificates | `s` | Changes the state filter: `current` (the default: without the revoked devices), `waiting`, `revoked`, `service` (the proxies of the Kubernetes Services and the instances of the workload classes) and `all`. The footer shows the number of hidden devices. |
| This device | `t` | Reconnects the tunnel to a peer ([Daily use](user/daily-use.md#reconnect-a-tunnel-magrathea-tunnel-close)). |
| This device | `T` | Reconnects all tunnels, except the tunnels to the server nodes. |
| This device | `C` | Connects the device, or disconnects it when the setting permits it ([Daily use](user/daily-use.md#connect-and-disconnect)). Before a disconnect, the TUI asks and tells the effect: the device stays disconnected also after a reboot, and a session through the overlay (for example SSH) ends. |
| This device | `F` | Forgets the network. It asks for the name of the network ([Daily use](user/daily-use.md#forget-network)). |
| Devices | `c` | Confirms an idle service device ([Idle devices and network access](admin/network-access.md#the-idle-limit-and-the-confirmation-limit)). |
| Groups | `c` | Sets the limits of the group: type two words, the idle limit and the confirmation limit (for example `inherit 8h`). The box below the list of Users and of Groups shows the limits ("Limits"). |
| Monitor | `o`, `t` | `o` shows the recent logs of all server nodes (level `warn` and higher), and `t` the recent traces: the newest first, at most 500 lines. `esc` closes them. |
| Debug | `Q` | Sends a query to the device of the selected session (role `debugger`). Type the scope (`state`, `network`, `logs` or `metrics`); for `logs` also the level, for example `logs warn` (default `info`). The TUI waits up to 60 seconds. The device sends the answer, so the TUI marks it as not trusted ([The debug mode](admin/debug.md)). |
| Documents | `enter`, `w`, `A` | `enter` shows the text of a document. `w` shows who accepted it and who waits. `A` accepts the document: it runs `magrathea consent accept` in the terminal. |
| Configuration | `p` | Asks for a file and shows its plan, as `magrathea config plan`. To propose the file, use `: config propose` in the command palette. |
| Settings | `e`, `u`, `v` | `e` and `u` open the form of `settings set` and `settings reset` with the selected setting. `v` opens the form of `settings advanced`. |

The keys of the actions are in [Actions](#actions).

## Updates

The TUI refreshes at the interval of `-interval` (default 5 seconds). `r` refreshes at once. With `-interval 0`, only
`r` and the actions refresh.

- The state of this device comes from the agent. It shows at once, also when no server node answers.
- After a failed refresh, the footer shows the time of the last good data.
- After a refresh, the selection stays on the same object, also when new rows come before it. When the object is
  gone, its details close.

## Actions

### The review of a change

Each action shows the review first:

1. The review shows the risk class (`· LOW`, `● MEDIUM`, `▲ HIGH`, `◆ CRITICAL`) and what the approval needs.
2. Then come the sections EFFECTS, NEW CONFIGURATION, NEW CERTIFICATES and WARNINGS. A proposal also has OPERATIONS
   and APPROVALS. `j`/`k` scroll a long review; the question stays at the bottom.
3. Press `y` to apply the change, or `n` to cancel it.

- **Step-up**: when the change needs a step-up, the TUI asks for the password and the TOTP code in a box below the
  review. It sends nothing before the step-up.
- **Step-up for this change set**: some changes need a step-up for the change set itself (the setting
  `step-up-each-change`, or the approval requirements of its risk class). Then `y` signs the change set first, the
  TUI asks for the step-up for this change set, and it sends the change set after it.
- **Second admin**: a change that needs a second admin becomes a proposal.
- **Typed name**: a change of risk critical needs the name of its object typed after `y` (for example the name of
  the device). This applies when no second approver and no step-up question confirm the change.

### Devices and users

- In Devices, `a` approves a pending or quarantined device. Compare the verification code first. When the network
  requires the attestation `device-approval`, type the code.
- In Devices, `x` rejects a device, `R` revokes a device, and `n` renames it.
- On a server node in Devices, `m` sets its groups, and `o` sets its strict outbound rules.
- In Groups, `u` sets the users of a group.
- In Users, `d` disables, `e` enables and `R` removes a user.

### Proposals

In Changes, `a` approves and `x` rejects a proposal of another user, after its review. A rejection of a proposal of
risk medium or higher also needs a step-up.

To withdraw your own proposal, use `magrathea change reject <ID>`. The TUI tells you this when you press `a` or `x`
on your own proposal.

### Edit the policy

1. In Policy, press `e`. The TUI opens the policy in `$VISUAL` or `$EDITOR` (default `vi`).
2. Save and close the editor. The TUI shows the review.
3. Press `y` to apply the change. To edit again, press `e` in the review, also after an error of the submit.

When the node refuses the text, the TUI shows the error: `e` edits again, and `esc` cancels. A cancel keeps the file
of your edit and shows its path. The file is in the cache directory of your user, with mode 0600. The next `e` in
Policy continues this edit.

### Add a device

1. In This device, press `a`. The TUI creates a token for one new device of your user, valid for 24 hours.
2. The TUI shows the token as a QR code and as `MGJ1:` text. To write it to a join file, press `w`. The file is
   `add-device-<time>.mgjoin` in the current directory, with mode 0600.
3. Use the token on the new device ([Join a device](user/join.md)).

**The token is a secret, and the TUI shows it only one time.** Only `esc` closes the screen. Without a join file,
only a second `esc` closes it.

- Owners and admins get the mode `auto`. A user without a role gets the mode `approval`: the new device waits until
  an admin approves it.
- The QR code needs a terminal with about 45 lines and 73 columns, and a dark background.
- "Add device" can not do a step-up for this change set. When the change needs one, use `: admin token create` in
  the command palette.

### The exit node

In This device, the section EXIT NODE shows the offer and the exit node in use.

1. Press `e`. The list of the choices opens: the default of the mode, each offered exit node, and off. The mode
   `required` has no choice off.
2. Press `enter` to select one, or `esc` to change nothing.

This is `magrathea exit use`. It needs the right to change the settings of the host.

### The debug mode

In This device, the section DEBUG MODE shows the debug session and the queries of the debuggers.

- When the debug mode is off, `D` asks, then turns the debug mode on for 4 hours, with all scopes and without MCP
  (`y` confirms).
- When the debug mode is on, `D` turns it off at once.
- During a session of an admin under the debug grant, `D` ends the session.

`D` needs the same right as `e`. For the other options, use `magrathea debug on` ([The debug mode](admin/debug.md)).

## The command palette

The command palette has the commands of the CLI, grouped by area (for example `admin user`, `admin idp`, `change`,
`config`). The commands of the host (for example `install`, `server`, `root`) are not in it.

1. Press `:`. When you open the palette in Devices, Users or Groups, the selected device, user or group is the
   argument.
2. Type words to filter the list (for example `user create`). The commands with these words in their name come first,
   then the commands that have them only in their arguments. Select a command with `↑`/`↓`.
3. Press `enter` to open its form.
4. Fill in the form. The field "Arguments" has the positional arguments; quotes keep spaces in one argument. Each flag
   has its field with its help. `tab` goes to the next field, and `space` turns a switch on or off.
5. Press `enter` to run the command line that the form shows. `esc` goes back to the list.

In a low terminal, the fields scroll with the focus. The help of the flag and the command line stay at the bottom.

The result:

- A read (`list`, `show`, `status`, `plan`, `test`, `descriptor`, `export`) runs in the TUI, which shows its output.
  `j`/`k` scroll, and `esc` closes it.
- A change runs as the CLI command in the terminal, with the review, the confirmation and the step-up of the CLI. At
  the end, `enter` goes back to the TUI. The status line shows the exit code (for example 3: the change waits for an
  approval; refer to [Exit codes](frontends.md#exit-codes)).

## Small terminals and terminals without colors

- When the tabs do not fit, the inactive tabs without a number show only their first three letters (for example
  `Mon`). Then the inactive tabs with a number show only their numbers.
- The tables cut the last columns.
- Without colors (for example with `NO_COLOR`), each risk class and each state also has a text and a sign. The active
  tab is in brackets (for example `[2 Devices]`).
- The colors follow the background of the terminal. Some terminals never tell their background (for example through
  `screen`). Until the terminal tells it, the TUI uses the base colors of the terminal.
- In the Linux console (`TERM=linux`), the signs and the frames are ASCII characters (for example `#` for
  `◆ CRITICAL`). `MAGRATHEA_TUI_ASCII=1` turns this on in each terminal, and `MAGRATHEA_TUI_ASCII=0` turns it off.

## Not tested

The scan of the QR code with a phone is not tested.

## Networks with older server nodes

- A server node older than release 0.43 refuses the view Monitor for the role `monitor`. The view shows the error.
