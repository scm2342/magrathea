# Frontends

Magrathea has four frontends on a Linux device: the command line, the TUI, the web GUI and the tray of the
desktop. The tray opens the web GUI as its window. All frontends use the agent socket of the device and the same
session: a login in one frontend is a login in all frontends. Each change shows the same review in each frontend.
The server nodes check each change again. On Android, the app is the frontend (refer to [Android](user/android.md)).
The app also shows the web GUI as an advanced function (refer to [The web GUI](#the-web-gui)).

## Command line

`magrathea` without arguments shows the commands. `magrathea admin` shows all admin commands and their flags.
`<command> -h` shows the flags of a command. The flags have one dash (`-name laptop`). A flag must come before the
arguments of its command. For the shell completion, refer to [Installation](installation.md#shell-completion).

## The TUI

```sh
magrathea tui
```

`magrathea tui` is a terminal frontend. It needs a terminal.

On a host that did not join yet, the TUI starts with the guided onboarding. It asks the questions of
[Join a device](user/join.md#the-guided-way). The TUI can read a join file of your user. After the join, it continues
with the joined device. The key `i` shows the invitation without a token of the network
([Invitations](admin/devices.md#invitations-without-a-token)).

The TUI operates in a terminal with 80 columns. When the tabs do not fit, the inactive tabs without a number show
only their first three letters (for example `Mon`), and then the inactive tabs with a number show only their
numbers. The tables cut the last columns. Without colors (for example with `NO_COLOR`), each risk class and each
state also has a text and a sign. The active tab is then in brackets (for example `[2 Devices]`).

### The screen

- The header bar shows the network, your login and your roles. It also shows the remaining time of the session and
  of the step-up (`step-up none`: there is no valid step-up). On the right, it shows the work that waits (for example
  `● 1 pending device · 1 proposal`, else `nothing waits`).
- The tabs Devices and Changes show a counter (`●1`) of the pending devices and of the proposals that wait for you.
- The footer shows the result of the last action, the time of the data, and the keys of the current screen.
  `? help` and `q quit` are always at the end. When the terminal is too narrow for all keys, the help shows the
  other keys. In Devices, the footer shows only the keys of the selected row. For example, `a approve` and
  `x reject` show only for a device that waits.
- When a view can not load its data (for example, the agent does not answer), the view shows the error and the next
  step. `r` tries again.
- Below each list, a box shows the most important fields of the selected row. For a pending device, it shows the
  verification code. For a proposal, it shows the risk class, the effects and the approvals. `enter` shows all
  fields. In Changes, `enter` shows the full review with the operations.

### The views

- **This device** is for each user who can use the agent socket, also without a role. The view shows the connection
  first: running with the number of tunnels, disconnected, or Nebula not reachable. Then it shows the device, its
  certificates, Nebula and the tunnels. Each tunnel shows the name of the peer and the path (direct or through a
  relay). The recommendations for owners and admins are in a box at the end of the view.
- With the role `owner`, `admin`, `approver` or `viewer`, the TUI also has these views:
  - **Devices**: the pending devices first. The column SEEN shows which devices are connected.
  - **Users**, **Groups** and **Policy**.
  - **Certificates**: the earliest end first.
  - **Audit**: the last 24 hours.
  - **Changes**: the proposals.
  - **Features**: the versions of the server nodes and of the agents, and the feature gate. The view also shows the
    status of the automatic backups, with the notice of a change that waits. It also shows the approval requirements
    of each risk class, with a lowering that waits. To change the backups and the approvals, use the command
    palette (`:`), the CLI or the web GUI.
  - **Paths** (the key `0`): the live paths as a table, as `magrathea admin paths`. A stale path is dim. The web GUI
    shows the live paths on the page Topology.
- These views have no number key. `tab` and `shift+tab` select them:
  - **Monitor** (the roles `owner`, `admin`, `viewer` and `monitor`): the server nodes, as `magrathea monitor top`.
    A node that does not answer shows the error. The role `monitor` reads only the names of the server nodes from the
    state; a server node older than release 0.43 refuses it, and the view shows the error.
  - **Debug** (the roles `owner`, `admin`, `approver`, `viewer` and `debugger`): the open debug sessions, as
    `magrathea admin debug list`.
  - **Documents** (each user with a session): your documents, with the deadline. With a read role, also the
    documents of the network, with the number of the users who accepted and who wait.
  - **Configuration** (a read role): the status of each type of the configuration as a file, as
    `magrathea config status`. A type that changed outside the file shows `drift`.
  - **Settings** (each user who can use the agent socket, also without a login): the settings of this device, as
    `magrathea settings`.

### Log in

Without a session, the TUI asks for the password and the TOTP code (`ctrl+r`: a recovery code). With an IdP,
`ctrl+o` logs in with it: you type a code in a browser. `ctrl+n` selects the next IdP. Sometimes you can log in only
with the IdP (refer to [Your account](user/account.md)). Then the form shows only the IdP, and `enter` starts the
login. The header then says `not logged in (L: log in with <IdP>)`, not `magrathea credential setup`.

### Keys

- `1` … `9`, `0` or `tab` select a view. `tab` and `shift+tab` also select the views without a number key. `j`/`k`
  move, and `/` filters. `q` quits.
- `r` refreshes. Else the TUI refreshes at the interval of `-interval` (default 5 seconds). With `-interval 0`, only
  `r` and the actions refresh.
- `?` shows the help, with the keys of the current view first. In the help, `j`/`k` scroll and `esc` closes it.
- `:` opens the command palette (refer to [The command palette](#the-command-palette)).
- In Devices and Certificates, `s` changes the state filter: `current` (the default: without the revoked devices),
  `waiting`, `revoked`, `service` (the proxies of the Kubernetes Services) and `all`. The footer shows the number of
  the hidden devices.
- In This device:
  - `t` reconnects the tunnel to a peer. `T` reconnects all tunnels but the ones to the server nodes (refer to
    [Daily use](user/daily-use.md#reconnect-a-tunnel-magrathea-tunnel-close)).
  - `C` connects or disconnects the device, when the setting permits it (refer to
    [Daily use](user/daily-use.md#connect-and-disconnect)).
  - `F` forgets the network. It asks for the name of the network
    ([Daily use](user/daily-use.md#forget-network)).
- In Devices, `c` confirms an idle service device (refer to
  [Devices](admin/devices.md#the-idle-limit-and-the-confirmation-limit)).
- In Monitor, `l` shows the recent logs of all server nodes (level `warn` and higher), and `t` shows the recent
  traces. The newest come first, at most 500 lines. `esc` closes them.
- In Debug, `Q` asks the device of the selected session (the role `debugger`). Type the scope (`state`, `network`,
  `logs` or `metrics`); for `logs` also the level, for example `logs warn` (default `info`). The TUI waits up to
  60 seconds for the answer. The device sends the answer, so the TUI marks it as not trusted (refer to
  [The debug mode](admin/debug.md)).
- In Documents, `enter` shows the text of a document. `w` shows who accepted the document and who waits. `A` accepts
  the document: it runs `magrathea consent accept` in the terminal.
- In Configuration, `p` asks for a file and shows its plan, as `magrathea config plan`. To propose the file, use
  `: config propose` in the command palette.
- In Settings, `e` and `x` open the form of `settings set` and `settings reset` with the selected setting. `v` opens
  the form of `settings advanced`.

### Actions

- In Devices, `a` approves a pending or quarantined device (compare the verification code; when the network requires
  the attestation `device-approval`, type the code), and `x` rejects it. `R` revokes a device, and `n` renames it. On
  a server node, `m` sets its groups, and `o` sets its strict outbound rules.
- In Groups, `u` sets the users of a group. In Users, `d` disables, `e` enables and `R` removes a user.
- Each action shows the review first: the risk class (`· LOW`, `● MEDIUM`, `▲ HIGH`, `◆ CRITICAL`) and what the
  approval needs. Then come the sections EFFECTS, NEW CONFIGURATION, NEW CERTIFICATES and WARNINGS. A proposal also
  has the sections OPERATIONS and APPROVALS. A long review scrolls with `j`/`k`, and the question stays at the bottom.
  `y` applies the change, and `n` cancels it.
- When the change needs a step-up, the TUI asks for the password and the TOTP code in a box below the review. It
  sends nothing before the step-up. A change that needs a second admin becomes a proposal.
- In Changes, `a` approves and `x` rejects a proposal of another user, after its review. A rejection of a proposal
  of risk medium or higher also needs a step-up. To withdraw your own proposal, use `magrathea change reject <ID>`.
  The TUI tells you this when you press `a` or `x` on your own proposal.
- In Policy, `e` opens the policy in `$VISUAL` or `$EDITOR` (default `vi`). After the editor, the TUI shows the
  review. When the node does not accept the text, the TUI shows the error. Then `e` edits again, and `esc` cancels.
- In This device, `a` adds a device. The TUI creates a token for one new device of your user, valid for 24 hours.
  It shows the token as a QR code and as `MGJ1:` text. `w` writes it to a join file (`add-device-<time>.mgjoin`,
  mode 0600, in the current directory). Owners and admins get the mode `auto`. A user without a role gets the mode
  `approval`: the new device waits until an admin approves it. The QR code needs a terminal with about 44 lines and
  73 columns, and a dark background.
- In This device, the section EXIT NODE shows the offer and the exit node in use. `e` selects the next one: the
  default of the mode, each offered exit node, and off (not for the mode `required`). This is the same as
  `magrathea exit use`. It needs the right to change the settings of the host.
- In This device, the section DEBUG MODE shows the debug session and the queries of the debuggers. `D` turns the
  debug mode on for 4 hours, with all scopes and without MCP. The TUI asks first, and `y` confirms. `D` turns it off
  at once. During a session of an admin under the debug grant, `D` ends the session. `magrathea debug on` has the
  other options (refer to [The debug mode](admin/debug.md)). `D` needs the same right as `e`.

### The command palette

`:` opens the command palette: the commands of the CLI, grouped by the area (for example `admin user`, `admin idp`,
`change`, `config`). Type words to filter the list, for example `user create`; `↑`/`↓` select a command, and `enter`
opens its form. The commands of the host (for example `install`, `server`, `root`) are not in the palette.

- The form has the field "Arguments" (the positional arguments; quotes keep spaces in one argument) and a field for
  each flag of the command, with its help. `tab` goes to the next field, and `space` turns a switch on or off. The
  form shows the command line that it runs. `enter` runs it, and `esc` goes back to the list.
- When you open the palette in Devices, Users or Groups, the selected device, user or group is the argument.
- A read (`list`, `show`, `status`, `plan`, `test`, `descriptor`, `export`) runs in the TUI, and the TUI shows its
  output. `j`/`k` scroll, and `esc` closes it.
- A change runs as the CLI command in the terminal: the review, the confirmation and the step-up are those of the CLI
  (refer to [Command line](#command-line)). At the end, `enter` goes back to the TUI, and the status line shows the
  exit code (for example 3: the change waits for an approval).

The VM test `tui` covers the login, "add device", the approval and the policy edit. The scan of the QR code with
a phone is not tested.

## The web GUI

```sh
magrathea gui
```

`magrathea gui` starts a local web server on `localhost` (127.0.0.1 and ::1, a random port) and opens the browser.
The GUI has the views and the actions of the TUI.

On a host that did not join yet, the GUI shows only the page "Join a network". This applies to the systemd or NixOS
installation, for a member of `magrathea-users` or the user of the desktop session. The page asks the questions of
the guided way ([Join a device](user/join.md#the-guided-way)), or it takes a join file as an upload. After the join,
it opens the GUI of the device with a new link.

### In the Android app

The app runs the same web GUI in its Go core, on `127.0.0.1` only (no `localhost`, no `::1`). It shows the GUI in a
screen of its own (refer to [Android](user/android.md#use)). The differences:

- There is no page "This device": the tabs of the app have it.
- There are no passkeys and no login with an IdP.
- The downloads go through the file picker of Android.
- The GUI stops after 15 minutes without use, and after 5 minutes in the background.

Another app on the phone can send any `Host` and `Origin`. These are the protections against it:

- The link with the single-use secret goes from the core to the screen in the same process. It never goes through
  an intent.
- Each path outside the random base gets HTTP 404 without text.
- The screen sends requests only to the base of this start, and not after the GUI stopped. Thus another app can not
  take the port and answer.
- The screen has `FLAG_SECURE`.

### The layout

A navigation on the left has these groups:

- "My device": This device, Desktop (only in the GUI of the tray), Account and Documents (both after a login).
- "Network": Dashboard, Devices, Topology, Policy, DNS, Routes, Exit nodes and Kubernetes.
- "People": Users, Groups, Profiles and tokens, and Invitations.
- "Security": Changes, Certificates and Audit.
- "Advanced": Client settings, Configuration, Advanced and Debug.

The navigation shows only the pages of your roles. On a screen narrower than approximately 800 pixels, the
navigation is a list above the page.

The header shows the network, your login and your roles. It also shows the end of the session and of the step-up
("no step-up" when there is none). The badge in the header shows the work that waits: the pending devices and the
proposals that wait for you.

The colors follow the light or dark mode of the system. A state and a risk class show as a word and as a color. Each
page has the link "Skip to the content" for the keyboard.

### Buttons, errors and updates

A button that ends with "…" (or the button "Review") shows the review page first. A button without "…" acts at
once.

When a server node refuses an action, the page shows the message of the node first. Then it shows the next step,
for example "Do a step-up on the page Account", "Log in again" or "ask an owner". The code of the API is at the end,
as a detail. The form stays open with your values, and the error is next to it.

Some pages update every 5 seconds. They do not update while you work on the page:

- while a field has the focus;
- while a panel ("Actions", "Details" or a form) that you opened is open;
- while a refused form shows its error;
- while you select text.

A notice, an error or a warning after an action stays on the page until you go to another page.

### The start page and the dashboard

The start page is the **Dashboard** for a user with a session and the role `owner`, `admin`, `approver` or `viewer`.
For all other users, the start page is **This device**.

The dashboard shows the counts: the proposals that wait for you, the pending devices, the server nodes, and the
certificates that end in the next 24 hours. The table "Pending work" has a link to the page of each item. A change of
a backup target or of the backup recipients that waits is pending work. A lowering of the approval requirements that
waits is pending work too. The dashboard also shows the server nodes with their warnings, and the counts of the
devices and users. It updates every 5 seconds. It has no actions: the actions are on the other pages.

### The pages

- **This device**: at the top, the device, its state and the connection. The connection is "connected", or
  "disconnected" with who disconnected it and when. Then the page shows:
  - the card "Connection" with "Connect" or "Disconnect" (when the setting permits the switch, or when the device is
    disconnected);
  - the certificates, DNS, and the exit node with the selection;
  - the debug mode: on (with the duration, the scopes and MCP), off, and the queries. A session of an admin under the
    debug grant has "End now". The page "The debug grant of the network" lets you read, accept or withdraw the grant.
  - the Nebula tunnels with their path (direct or through a relay), with "Reconnect" for each tunnel and
    "Reconnect all";
  - the card "Forget network".

  The page updates every 5 seconds.
- **Desktop** (only in the GUI of the tray): the switches of the notifications and "The network menu" (refer to
  [The tray](#the-tray)).
- **Log in**: with the password and the TOTP code, a recovery code, or a passkey.
- **Add a device**: the review, then the token as a QR code, as a join file to download, and as `MGJ1:` text (as in
  the TUI). When the change needs a step-up, the review page asks for the password and the TOTP code.
- **The review page** of each change. On the left: the risk class, the effects, the warnings apart, and for a
  proposal its operations. On the right: the panel "Your decision" with the notes and the step-up (when the change
  needs one). The panel has two buttons:
  - the action, for example "Approve", "Revoke" or "Remove", else "Apply". It is red for a removal, a revocation or a
    rejection.
  - "Cancel".

  On a narrow screen, the panel is below the effects. The operations show each field. A time shows as a date, and a
  duration shows complete ("30m", "1h30m", "2d"). Keys and pins show in base64.
- **Account**: register and remove passkeys (refer to [Your account](user/account.md#passkeys)), and log out on this
  device.
- **Documents** (after a login): read and accept the documents of the network, or withdraw an acceptance (refer to
  [Documents](user/documents.md)). An admin also sees the documents of the network and who accepted them (refer to
  [Documents](admin/consent.md)).
- **Credentials** (the login page links it). Without a session, it does the first setup: a password, the TOTP
  secret as a QR code and as text, and the confirmation with a code. Then it shows the recovery codes once. With a
  session and a step-up, it changes the password, and it makes a new TOTP secret and new recovery codes (refer to
  [Your account](user/account.md)).

With the role `owner`, `admin`, `approver` or `viewer` and a session, the GUI has these pages too. Each list has a
filter, and the actions of a row are under "Actions".

- **Devices**: approve or reject a pending device with its verification code. Revoke, rename, suspend and activate
  a device, and set its groups. Set the groups and the strict outbound rules of a server node (with the current
  value). "Promote" an auto-restricted device. The page also has the access requests and "Confirm the OIDC device".
- **Users**: "Add a user" (login, display name, roles), disable, enable and remove. Under "Actions": "Set the roles"
  and "Set the IdP account". These are the same as `magrathea admin user create`, `user roles` and `user idp` (refer
  to [Users](admin/users.md)). Then invite the user with a join token for the user. "Also the removed users" shows
  the removed users with the date of the removal, as `magrathea admin user list -removed`.
- **Groups**: the users of a group, and "Add a group".
- **Policy**: "Edit" opens the policy in a text area, and "Review the change" shows the review. When the node does
  not accept the text, the page shows the error with your text, so that you can correct it. "Without the canary
  phase" sends the change to all hosts at once (as `magrathea admin policy set -now`).
- **Certificates**: the earliest end first.
- Devices and Certificates also have a state filter. By default, they do not show the revoked devices ("Show all"
  shows them). The filter can also show only one state, or the devices that wait.
- **Audit**: the events of a span (by default the last 24 hours; the field "Span", for example 30d), and the
  retention.
- **Changes**: the proposals.
  - "Review" shows the effects, the operations and the approvals of a proposal. "Approve" and "Reject" show the review
    page first. With the step-up policy `webauthn`, the review page shows "Approve with a passkey".
  - A halted staged rollout has "Continue to all hosts".
  - Your change sets in conflict have "Rebase": it proposes them again at the current revision, as
    `magrathea change rebase`.
  - The newest 20 revisions show with the check of the hash chain, their operations and their undo operations. The
    field "Number of revisions" shows more (at most 1000), as `magrathea change list -n`.
    "Roll back" shows the review of the undo operations, as `magrathea change rollback`.
- **DNS**: the admin records of the overlay zone. "Add a record" (A, AAAA or CNAME) and "Remove" are the same as
  `magrathea admin dns record` (refer to [Overlay DNS](admin/dns.md)).
- **Routes**: the routes to site networks with their gateways. "Add a route" adds one. Under "Actions", you can
  change a route or remove it: the networks, the gateways as `name` or `name:weight`, routed or NAT, and new
  connections from the site. The gateways of the form are the complete list. This is the same as
  `magrathea admin route` (refer to [Routing](admin/routing.md#subnet-gateways)).
- **Exit nodes**: the exit nodes and the offers of the profiles and groups. "Add an exit node" adds one. "Set an
  offer" sets the mode, the exit nodes, the kill switch, the local network and the priority. Under "Actions", you can
  change or remove an entry. This is the same as `magrathea admin exit` (refer to
  [Routing](admin/routing.md#exit-nodes)).
- **Kubernetes**: the Kubernetes clusters, their published Services and the requests that wait. "Add a cluster"
  adds one. Under "Actions" of a cluster are the values of the Helm chart, the form to change it, and "Remove the
  cluster"; of a Service "Unpublish"; of a request "Approve". This is the same as `magrathea admin k8s` (refer to
  [Kubernetes Services](admin/kubernetes.md)).
- **Topology**: a drawing of the server nodes, the groups, the gateways and the exit nodes, and the hosts of each
  group. It shows the path between two hosts, as `magrathea admin topology` and `admin path`. It also shows the live
  paths as a graph, with filters by host and group, and the switch of the reports of the devices. These are the same
  as `admin paths` and `admin paths reports` (refer to
  [Policy](admin/policy.md#the-topology-and-the-path-between-two-hosts)).
- **Profiles and tokens**: the profiles, and "Add a profile".
  - Under "Actions", you can change a profile: outage budget, bootstrap lifetime, mode, groups, key rotation and
    strict outbound. The fields of the form are all fields, as `magrathea admin profile put`.
  - "Make a join token" has the options of `magrathea admin token create`. The token is for a profile or a user.
    The options are the mode, the uses (0: no limit), the validity, a fixed IPv4 address, or a device that the new
    device replaces. After the review, the page shows the token as a QR code, as a join file and as text.
  - The value of the token stays on this device. When the token needs a second approval, "Changes" shows the join
    text after the approval (refer to [Devices](admin/devices.md#join-tokens)).
- **Invitations**: the invitation without a token of the network, as a link, a QR code and text to copy. For an
  IdP, "Make the invitation" makes it, with the validity ("Valid for", by default 365d; refer to
  [Devices](admin/devices.md#invitations-without-a-token)).
- **Client settings**: the client settings of all layers.
  - "Set a setting" has the layer, the profile, group or device, the priority of a group, the setting from the
    catalogue, the value and the override rule. Under "Actions", you can change or remove an entry. This is the same
    as `magrathea admin setting set|clear`.
  - "The effective settings of a device" shows the values of one device with their source and the conflicts, as
    `setting list -device` (refer to [Client settings](admin/client-settings.md)).
- **Configuration**: the object types of the network document with their managed scope, and the last document with
  its drift (as `magrathea config status`). "Review" sets the managed types (as `config manage`). "Download" exports
  the document (as `config export`); "Plan" shows the plan of a document, and its review proposes it (as `config
  plan` and `config propose`). The page also has the proposers, with "Create a proposer" and "Revoke" (as
  `magrathea admin proposer`). Refer to [The network configuration as a document](admin/config.md).
- **Debug** (for the read roles and the role `debugger`): the open debug sessions. A debugger can send a query of
  each scope and read its answer. For the scope state, the answer also has the configuration that the server node
  compiled for the device. An owner or admin also has the switch of the network and the debug session of a service
  device (refer to [The debug mode](admin/debug.md)).
- **Monitor** (for the roles `owner`, `admin`, `viewer` and `monitor`): the server nodes, their logs and their
  traces, as `magrathea monitor top|logs|traces` (refer to [Monitoring](admin/monitoring.md)).
- **Advanced** (behind a warning). At the top, the page shows the warnings of the cluster and the list "Needs
  attention". Each item of the list links to its section. Examples of items:
  - a recommendation of a voter, or the mass brake of SCIM;
  - a change of a backup target that waits, or a lowering of the approval requirements that waits;
  - a webhook that fails, or a device feature in its notice or grace period.

  Then the page lists its sections. Each section folds, and its title shows a summary of the current values. A
  section is open when it needs attention, or when a protection in it is off. The sections:

  - **Server nodes**: make a voter or a non-voter, relay, credential node, new keys, and remove. "Add a server node"
    takes the `MGN1:` request of the new node. A new CA of a node that waits for the offline root shows the command
    of the CLI.
  - **Cluster**: the voter management and target, the max staleness, the OTLP export, and the recommendation. The
    switches: server nodes as gateways and exit nodes, the view of the connected devices, the agreement of a second
    node, and the requirement of the entitlements. Each switch shows its current value and a button for the other
    value.
  - **Authentication**: the methods, the step-up of critical changes, and a step-up for each change set.
  - **Identity providers (OIDC)**: the IdPs, the SCIM token and the mass brake of an IdP, the settings
    `oidc.role_device` and `oidc.local_credentials`, and the identity rules (refer to
    [Users](admin/users.md#identity-providers-oidc)).
  - **The edge**: attach and detach (refer to [The edge](admin/edge.md)).
  - **Versions and the feature gate**.
  - **Device features**: the quota, the grace period, hold, and enable at once (refer to
    [Server nodes](admin/server-nodes.md#device-features)).
  - **Backup**: the recipients and the holders of the recipient keys (refer to
    [Documents](admin/consent.md#the-backup-keys)). "Download a backup" needs an owner with a step-up. The automatic
    backups: the status, the targets, the policy, the cancel of a change that waits, and "Backup now" (refer to
    [Backups](admin/backups.md)).
  - **Approvals**: the requirements of each risk class, a folded form for each class with its current values, and
    the cancel of a lowering (refer to [Changes](admin/changes.md#approval-requirements)).
  - **Webhook**: the URL, the events and the secret (refer to [Webhooks](admin/webhooks.md)).
  - **Idle devices**: the idle limit and the confirmation limit of the user devices and of the service devices
    (refer to [Devices](admin/devices.md#the-idle-limit-and-the-confirmation-limit)).
  - **New devices**: the mode `auto-restricted` and the pending expiry.
  - **Unmanaged devices**: the gate, and add with the public key in PEM. Under "Actions": renew, and issue after an
    approval. The result has `host.crt`, `ca.crt` and `nebula.yml` to download (refer to
    [Unmanaged devices](admin/unmanaged-clients.md)).

The GUI is only ease of use: the server nodes check each change, as from the CLI. Some changes need the signature
of the offline root, for example a new node in a network with an offline root. For such a change, the GUI shows the
command of the CLI with `-root-key`. The key file stays offline.

These are not in the GUI: the commands on a server node itself (`server init`, `prepare-join`, `join`, `recover`),
the offline root key, `root set` and `monitor serve`.

### Protections

- The link that `magrathea gui` prints (and gives to the browser) contains a secret. The secret is valid once and
  for 60 seconds. The browser changes it into a cookie for this browser session.
- The pages are below a random path (`/s/<random>/`), and the cookie is only for this path. Other web servers on
  `localhost` do not get it.
- The browser gets the link from a file of mode 0600, not from the arguments of a process.
- When the link is used a second time, the GUI ends all its sessions and stops. Possibly another program used the
  link first. Start the GUI again.
- The GUI refuses requests for other host names and form posts from other pages. It does not permit frames or
  scripts of other origins.
- `-no-browser` only prints the link. The GUI stops after 12 hours without a request (`-idle-stop`), or with
  `ctrl+c`. A new browser session needs a new start of `magrathea gui`.
- The GUI uses a port only when it can bind it on 127.0.0.1 and on ::1. On a host without the IPv6 loopback, it
  binds only 127.0.0.1. Thus a program of another user on ::1 can not get the link.
- The open pages of a GUI that stopped do not use the answers of another program on the port. Each page checks the
  GUI each 5 seconds while it is visible, and before each form post. The key of this check is only in the answers to
  the browser that has the cookie of the GUI. After a stop, the page shows "The GUI stopped" and disables its forms.
  Do not use such a page: start `magrathea gui` again. A click on a link of a stopped page can still open a page of
  the other program.

Tested: the unit tests of the GUI, and the VM test `gui` with headless Chromium. The VM test covers the start with
the link, the login, "add device", the updates, the badge, the dashboard as the start page, and the navigation on a
wide and on a narrow window. It also covers the approval and the rename of a pending device, the policy edit, the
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
magrathea tray -install-autostart    # start it with each desktop session (~/.config/autostart)
magrathea tray -remove-autostart     # remove that entry again
```

On a host that did not join yet, the menu has only "Join a network…" (the page "Join a network" of the web GUI) and
"Quit the tray". After the join, "Open Magrathea" opens the GUI of the device.

`-install-autostart` keeps the other flags of the same command line in the entry. It uses `magrathea` of the `PATH`
when that is the same program. Thus the entry of a Nix profile stays valid after an update. The Linux package
`magrathea` starts the tray for each desktop user
([the installation](installation.md#the-desktop-the-package-magrathea)). The entry of `-install-autostart` has the
same name, and it replaces the entry of the package for your user. `-remove-autostart` removes only your own entry;
when the package (or `sudo magrathea install` on macOS) starts the tray for all users, it says how you stop that
entry for your user.

Sometimes the agent refuses your user (polkit: for example, a remote session). Then the icon is grey and there are no
notifications. The menu has only "This user may not use Magrathea on this computer: ask the admin of this computer"
and "Quit the tray".

- **The menu.** The tooltip and the first line of the menu say the state in words. They also say the number of the
  items that need your attention (for example "Connected to home – 1 item needs attention"). The menu has these
  groups, with a separator between them. The items are always in the menu. An item that is not possible now is
  disabled.
  1. The state, and the items that need attention. A click opens their page.
  2. The connection:
     - "Connect" or "Disconnect", as `magrathea connect` and `magrathea disconnect`. When the device is always on,
       the item is disabled, with "(the network does not permit it)".
     - "Exit node", as `magrathea exit use`. It needs the settings group. On Linux, the item is always in the menu,
       with "No exit node is offered" when the network offers none. When the network requires an exit node, the item
       has no choice "No exit node".
     - "Reconnect all tunnels", as `magrathea tunnel close -all`.
     - "End the debug session now" while an admin has a debug session on this device. Else the item is the disabled
       "No debug session".
  3. Magrathea:
     - "Open Magrathea" (the web GUI) and "Log in".
     - "Changes". It is only for admins with a session. Else it is disabled.
     - "Add a device…". It opens the page "This device" with "Add a device" (a QR code for a new device of yours).
     - "Desktop settings…". It opens the page "Desktop".
  4. "Forget network…". It opens the page "This device", where you type the name of the network.
  5. "Quit the tray". Only the tray stops, not the agent.
- **Notifications** on these events:
  - the connection is lost (after 60 seconds), or it is back;
  - only the bootstrap certificate is in use;
  - the server nodes refuse new certificates;
  - the confirmation of the device is due in 14 days;
  - a document waits for your acceptance;
  - an admin started a debug session on this device;
  - an update is necessary;
  - a configuration was rolled back;
  - the list of the server nodes is old;
  - the exit node is not reachable;
  - proposals or new devices wait (for admins with a session);
  - off by default: a tunnel through a relay, and the end of the session.

  Each notification comes once, until its condition ends or its text changes. The confirmation and the documents
  come again each day. The title says the event (for example "Magrathea: connection lost"). A new notification of
  the same event replaces the old one: "connected again" replaces "connection lost". When a condition ends, its
  notification closes. A lost connection and refused certificates have the urgency "critical". When the agent does
  not answer, the text says how to start it, and the error is in the log of the tray. A click opens the page.

  The page "Desktop" of the web GUI (only from the tray) has a switch for each event. The switches are in
  `~/.config/magrathea/tray.json` of your user. The "do not disturb" of the desktop applies too.
- **NetworkManager.** The tray adds the VPN connection "Magrathea <network>" for your user. It keeps the connection
  equal to the state of the agent. Then the menu of the desktop switches the device
  ([Daily use](user/daily-use.md#connect-and-disconnect)). The file `~/.config/magrathea/nm-profile` records the
  connection. A sleep or a lost network device does not switch the agent off. The page "Desktop" has the choice "The
  network menu". A disconnect in the menu of the desktop disconnects the device (the default), or it only stops the
  entry. The preference is `nm_disconnect` in `tray.json`.
- **The window.** When you open the window, the tray runs the web GUI in its own process, with the protections of
  `magrathea gui`. The tray stops the GUI after 30 minutes without use. Each "Open" makes a new single-use link,
  through a file of mode 0600.
  - `-browser auto` (the default) uses a browser in the app mode when one is installed: Chromium, Chrome, Brave or
    Edge. The app mode is a window without tabs. Without such a browser, it uses the default browser.
  - `-browser default` always uses the default browser.

  When the web GUI or the browser does not start, the notification "Magrathea: the window did not open" comes. Run
  `magrathea gui` in a terminal for the details.
- **The state** comes from the agent socket as a long-poll (`WatchStatus`): the icon changes at once. With an agent
  older than 0.29, the tray asks each 5 seconds.
- **Desktops**: KDE Plasma, Xfce, Cinnamon, sway with waybar, and others with StatusNotifierItem. GNOME shows the
  icon only with the AppIndicator extension. Without it, the notifications still operate. On NixOS,
  `services.magrathea.tray.enable` starts the tray in the graphical session of each user in
  `services.magrathea.agent.users`.
- **Security**: the tray has no new rights: it uses the agent socket and the session file of your user, as the CLI.
  It has no listener of its own. Other programs of your user can call the menu through D-Bus, without
  authentication. Thus the menu has only actions that you can do with the CLI without a step-up.
- **Tested**: the unit tests (the state, the events, the menu, the loop) and the VM test `tray`. The VM test runs the
  user unit of the NixOS module in the user manager of the user, with a fake desktop on a session bus. It covers the
  registration of the icon, the properties, the menu, and a notification after Nebula stops and after it starts
  again. It also covers "Reconnect all tunnels", and a click on a notification that opens the web GUI. Not tested:
  the real trays of the desktops.

On macOS, the icon is in the menu bar. `sudo magrathea install` starts the tray for all users
(`/Library/LaunchAgents/org.magrathea.tray.plist`). `-install-autostart` writes a LaunchAgent for one user
(`~/Library/LaunchAgents/org.magrathea.tray.user.plist`) instead of the autostart entry, with the flags of the
command; it replaces the tray of all users for this user (`launchctl disable`), and `-remove-autostart` enables the
tray of all users again (not tested on a Mac). The item "Exit node" is not in
the menu when the network offers no exit node to the Mac. The notifications of macOS come from "Script Editor", and
a click on one does not open a page. There is no profile of NetworkManager on macOS.

## Only in the CLI

The CLI, the web GUI, the TUI and MCP have the same functions. The TUI runs each command of the CLI through the
command palette (refer to [The command palette](#the-command-palette)). These exceptions stay:

- **The commands of the host** are only in the CLI: `install`, `uninstall`, `up`, `down`, `service`, `agent`,
  `nebula`, `hooks`, `server`, `signer`, `edge`, `k8s operator`, `k8s proxy`, `gateway`, `backup verify`,
  `monitor serve`, `completion`, `licenses`, `docs`, `help`, `version`, and the commands that start a frontend (`gui`,
  `tui`, `tray`, `mcp`). They change the host or start a service, or they print local information.
- **The offline root key** stays on the machine of the admin: `root init`, `root pub`, `root sign`, `admin root set`
  and each command with `-root-key`. The web GUI shows the command for the CLI, and it does the part without the
  root key (`-root-detached`, or a network without an offline root).
- **The private key of an unmanaged device:** the web GUI does not make it and does not read it. `admin unmanaged
  add -make-key` and the flag `-key` of `admin unmanaged renew|issue` are only in the CLI (and in the TUI, which runs
  the CLI). The web GUI adds an unmanaged device with its public key.
- **A passkey** needs a browser: the TUI and the CLI use the password and the TOTP code; the web GUI also uses a
  passkey.
- **MCP** proposes changes and does not apply them; the changes that it does not propose are in
  [AI tools](admin/mcp.md#what-mcp-does-not-propose).
