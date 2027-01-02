# Frontends

A device has several frontends. Use the one that fits your task. All frontends of a Linux device use the agent
socket of the device and the same session: a login in one frontend is a login in all of them.

| Frontend | Use it for |
|----------|------------|
| [Command line](#command-line) | scripts (`-json`), the commands of the host, and the [functions only in the CLI](#only-in-the-cli) |
| [TUI](tui.md) | the work in a terminal, also through SSH |
| [Web GUI](web-gui.md) | the daily work in a browser |
| [Tray](tray.md) | the state of this device on the desktop |
| [MCP](#mcp) | an AI tool that reads the state and proposes changes |
| [Android app](user/android.md) | a phone; the app also shows the web GUI |

**Each change shows the same review in the command line, the TUI and the web GUI, and the server nodes check each
change again.** MCP only proposes changes.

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

To get the output of a command for a script, add `-json`. With `-json`, stdout has one JSON object on one line at
the end:

```json
{"version":1,"command":"admin device list","exit_code":0,"result":{"devices":[{"name":"db","state":"DEVICE_STATE_ACTIVE"}]},"output":[]}
```

- `version`: the version of this shape, 1. A new field does not change it; a removed or changed field does.
- `command`: the words of the command. `exit_code`: the exit code of the command (the same as the exit code of the
  process, [Exit codes](#exit-codes)).
- `result`: the data of the command; absent when the command has no data. `output`: the text lines of the command.
  The text lines also go to stderr at once, with the errors, the questions and the review of a change.
- **A secret of a command is only in `output` on stdout.** A secret is a join text, a token, the configuration of a
  WireGuard peer, the TOTP secret or the recovery codes. In its place, stderr gets the line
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

These commands do not accept `-json`, because they are daemons, interactive programs or streams: `nebula`, `agent`,
`service`, `hooks`, `server run`, `signer`, `edge`, `k8s proxy`, `k8s operator`, `nm-plugin`, `wgbridge`,
`services supervise`, `services run`, `tui`, `gui`, `tray`, `mcp`, `monitor top`, `monitor traces` and
`monitor serve`. `monitor logs -json` prints one JSON object for each log line.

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

`magrathea tui` is the frontend in a terminal. It has the views and the actions of the web GUI, and it runs each CLI
command through its command palette. Refer to [The TUI](tui.md).

## The web GUI

`magrathea gui` starts a local web server on this device and opens the browser. Refer to [The web GUI](web-gui.md).
On Android, the app shows the same web GUI ([In the Android app](web-gui.md#in-the-android-app)).

## The tray

`magrathea tray` shows the state of this device as an icon on the desktop, with a menu and notifications. Its window
is the web GUI. Refer to [The tray](tray.md).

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
[the command palette](tui.md#the-command-palette). The exceptions:

- **The commands of the host** are only in the CLI: `install`, `uninstall`, `up`, `down`, `service`, `agent`, `nebula`,
  `hooks`, `server`, `signer`, `edge`, `k8s operator`, `k8s proxy`, `gateway`, `wgbridge`, `services supervise`,
  `services run`, `workload`, `backup verify`, `monitor serve`, `completion`, `licenses`, `docs`, `help`, `version`,
  and the commands that start a frontend (`gui`, `tui`, `tray`, `mcp`). They change the host, start a service or an
  instance of a workload class, or print local information.
- **The offline root key** stays on the machine of the admin: `root init`, `root pub`, `root sign`, `admin root set`
  and each command with `-root-key`. The web GUI shows the CLI command, and it does the part without the root key
  (`-root-detached`, or a network without an offline root).
- **The private key of an unmanaged device**: the web GUI does not make it or read it. `admin unmanaged create
  -make-key` and the flag `-key` of `admin unmanaged renew|issue` are only in the CLI (and in the TUI, which runs the
  CLI). The web GUI adds an unmanaged device with its public key.
- **The local consent of a service device** to its reports is a command of the host for root: `reports service on`
  and `reports service off`. The request of an owner (`admin report service`) is in each frontend; MCP has only its
  end.
- **The client of a gatekeeper** (`gatekeeper`) runs on the other system with the token of the gatekeeper, not with
  the login of a person ([Gatekeepers](admin/gatekeepers.md)).
- **The commands of the admins for the gatekeepers** are in the CLI and the TUI only: `admin gatekeeper create`,
  `admin gatekeeper list`, `admin gatekeeper show`, `admin gatekeeper set`, `admin gatekeeper rotate`,
  `admin gatekeeper pause`, `admin gatekeeper resume`, `admin gatekeeper revoke`, `admin gatekeeper held`,
  `admin gatekeeper decide`, `admin device exempt` and `admin device unexempt`.
- **A passkey** needs a browser: the TUI and the CLI use the password and the TOTP code; the web GUI can also use a
  passkey.
- **The local diagnostic capture** of a device is in the CLI, the TUI, the web GUI of the device and the Android app,
  not in MCP: its data never goes through the server nodes. `debug capture show` (an exported file as text) is only in
  the CLI and the TUI ([The local diagnostic capture](admin/capture.md)).
- **MCP** proposes changes and does not apply them. The changes that it does not propose are in
  [AI tools](admin/mcp.md#what-mcp-does-not-propose).
