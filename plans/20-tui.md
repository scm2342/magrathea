# 20 – The TUI (release 0.3)

The design of Phase 2, release 0.3 (question 79): `magrathea tui`, a terminal frontend on top of the governance of
release 0.2 (19). The TUI uses the same Go client library (`internal/admin`) and the same API as the CLI. It does
not add a new control: the server node and the FSM check each request and each change set (ADR-0014). The views
come from 05 (Phase 2) and 13; this document gives the scope and the technical defaults.

## Scope (question 83)

The TUI does the daily tasks. The rare setup tasks stay in the CLI in 0.3.

| In the TUI | Only in the CLI (0.3) |
|------------|-----------------------|
| Views: devices (pending and quarantined first), users, groups, policy, certificate expiry, audit log, change sets (proposals first) | user creation, roles |
| Devices: approve, reject, revoke, rename | tokens for other users, profiles, profile tokens |
| Users: disable, enable | rollback |
| Change sets: show the review, approve, reject | break-glass (offline root key) |
| Policy: edit in `$EDITOR`, then the review | credential setup |
| Client view: this device, the Nebula tunnels, "add device" (QR code with `MGJ1:`) | |

## Start (question 84)

- Only `magrathea tui [-dir <agent dir>] [-socket <agent socket>]`. A bare `magrathea` shows the help, as before.
- The TUI needs a terminal on stdin and stdout. Else it stops with an error that names the CLI.
- It uses the same agent socket and the same session file as the CLI (`magrathea login`, 13). A login in the TUI
  is also a login for the CLI, and the reverse.

## Screens

- **Header:** network, user and roles, the session (time until the end, step-up yes/no), and the **badge**: the
  number of pending devices and of proposals that wait for this user (question 80). The badge has a highlight
  when the number is not zero.
- **Tabs** (keys `1` … `8`, `tab`): This device, Devices, Users, Groups, Policy, Certificates, Audit, Changes. The
  TUI shows only the tabs that the roles of the user can read (`readRoles` of the server). A user without a role
  sees only "This device". The server checks each request again.
- **Lists:** cursor with the arrow keys or `j`/`k`, `/` to filter, `enter` for the details. The actions of a row
  are in the help line at the bottom (for example `a` approve, `x` reject, `R` revoke, `n` rename).
- **Review screen:** before each signature, the TUI shows the review of the change set: the risk class, the
  reachability diff, the changed hosts, the new certificates and the warnings (the same `Effects` as in the CLI,
  19). `y` signs, `n` or `esc` cancels. A proposal (four-eyes) shows its ID and the text "waits for a second
  approval".
- **Login and step-up:** without a valid session, the TUI shows a login form (password and TOTP code, or a
  recovery code). Before the signature of a change set of class `medium` or higher, the TUI asks for the step-up
  (password and TOTP code) when the step-up of the session is not valid. The password and a recovery code are not
  visible; the TOTP code is (it is valid only once and for 30 seconds; also in the CLI).
- **Help:** `?` shows all keys. `q` or `ctrl+c` stops the TUI.

## Client view: This device

- Device name, ID, network, device state; the operational and the bootstrap certificate with the end of the
  validity; which certificate is in use; Nebula running or not; the tunnels (peer name, overlay address, underlay
  address).
- The data comes from the agent through the local socket: a new local RPC `GetStatus` (`local.proto`). The agent
  reads the same files and the same Nebula control socket as `magrathea status`. Thus, a user in the group of the
  agent socket sees the status without sudo. A user without a role can not list the devices of the network.
- **Exit node** (release 0.7, plan 24, question 104): This device shows the offer and the exit node in use; the
  key `x` selects the next one (the default of the mode, the offered exit nodes, off; not off for `required`)
  through the agent socket (`SetExit`).
- **Add device** (key `a`, question 85): the TUI creates a single-use user token for the own user, valid for 24
  hours, and shows the `MGJ1:` text as a QR code (and as text, to copy). Owners and admins get the mode `auto`.
  A user without a role gets the mode `approval`: the new device waits for an admin, and it is in the badge.
  The FSM permits `CreateToken` by an active user without the role `owner` or `admin` only for these tokens
  (own user, `max_uses` 1, mode `approval`). Risk class: low (19).

## Policy edit

1. The TUI writes the current policy to a temporary file in the cache directory of the user (mode 0600).
2. It starts `$VISUAL`, else `$EDITOR`, else `vi`, and gives it the terminal.
3. After the editor, the TUI makes a preview (`PreviewChangeSet`). A syntax error or a rejection shows the
   message, with the choice "edit again" or "cancel". No change: nothing to do.
4. Else the review screen, then the signature (step-up if necessary) and the submit.
5. The TUI removes the temporary file.

## Technical defaults

- Package `internal/tui`, with bubbletea, bubbles and lipgloss (04, 13). The text input of bubbles also brings
  `atotto/clipboard` (paste; it calls `xclip`, `xsel` or `wl-paste` only when the user pastes). The QR code: `rsc.io/qr`
  (pure Go, no further dependencies), with half-block characters, so that a QR code of version 12 to 15 (13) fits on 80
  columns. The `MGJ1:` text is also shown, below the QR code.
- The TUI is in all builds (pure Go, no cgo). The release build reports the size of the binaries; the increase is
  written into the release notes.
- **Data:** the TUI asks the API again every 5 seconds for the visible tab and for the badge, and after each
  action. `r` asks at once. No new streaming API in 0.3. A failed request shows an error line; the old data stays
  visible with its age.
- **Colors:** lipgloss with adaptive colors (light and dark terminals); `NO_COLOR` turns colors off. The risk
  classes have the colors of the slides (low and medium: teal, high: sand, critical: coral) and also the name, so
  that the class is clear without colors.
- Keyboard only in 0.3 (no mouse).
- The TUI calls the client library through an interface, so that the tests can use a fake client.
- The list calls and the text of the review are in `internal/admin` (`Devices`, `Users`, `Groups`, `Policy`,
  `ReviewLines`, `Decode`); the CLI and the TUI use them. The Changes tab shows the logins of the users; for this,
  it also gets the users.
- Technical defaults (step 0.3b): `admin.Client.Prepare` makes the review (`PreviewChangeSet`), and
  `Prepared.Submit` signs it; the CLI `Submit` is both, with the `Confirm` hook between them. The TUI asks for the
  step-up when the step-up of the session ends in less than 30 seconds, so that it is still valid when the node
  applies the change set. "Reject" of a pending or quarantined device is `SetDeviceState` `revoked` (a device that
  waits has no other end state); the review says that it can not be rolled back.
- Technical defaults (step 0.3c): the review screen runs one function (sign and submit, or the decision), so that
  a change set and a decision on a proposal have the same screen. A rejection has no step-up (the FSM checks the
  step-up only for approvals). The author of a proposal and a user who decided already get a message instead of
  the review. The temporary file of the policy edit is `policy-*.mgpolicy` in `<cache directory>/magrathea`; the
  TUI removes it after the apply, the cancel, or when the text did not change.
- Technical defaults (step 0.3d): `MakeJoinDescriptor` gives a user without the role `owner` or `admin` only the
  descriptor of a token that this user created. The QR code has the light modules as full blocks (as `qrencode -t
  UTF8`), so it is correct on a dark terminal background; quiet zone of 2 modules; error correction level L. A
  typical `MGJ1:` text (about 600 characters) gives 73 columns and 37 lines; the TUI uses the whole screen for it,
  and says so when the terminal is too small. The text has no line breaks (base45 has a space), so `w` writes
  the join file `add-device-<time>.mgjoin` (mode 0600) into the current directory. "Add device" without a session
  opens the login form, also for a user without a role.
- The devshell sets `GOPATH` to `.cache/go`, so that `go get` can write the cache of the checksum database in the
  sandbox.

## Tests (14)

- Unit tests of the models: key events into `Update`, then checks of `View` (text without colors), with a fake
  client. Golden files for the review screen and the QR code.
- FSM tests for question 85: a user without a role can create only the permitted token.
- VM test `tui`: the TUI runs in `tmux` in a VM. The test sends keys (`tmux send-keys`) and writes the screen
  (`tmux capture-pane`) into the log. The story: Alice approves a pending device in the TUI; Bob (without a role)
  makes an "add device" token; his new device waits; Alice sees the badge and approves it.

## Steps of 0.3

- 0.3a: `magrathea tui`, login, the header with the badge, the read views; local RPC `GetStatus` and the client
  view.
- 0.3b: actions on devices and users, with the review screen and the step-up.
- 0.3c: change sets (proposals: approve, reject) and the policy edit.
- 0.3d: "add device" with the QR code; `CreateToken` for users without a role (question 85).
- 0.3e: VM test `tui`, documentation (README, slides), release 0.3.0.
