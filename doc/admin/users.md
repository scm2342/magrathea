# Users and authentication

The design is in [plan 13](../../plans/13-frontends-and-users.md) and [plan 19](../../plans/19-governance.md).

## Users and roles

```sh
magrathea admin user create -login bob -name "Bob" -roles admin
magrathea admin token create -user bob -out bob.mgjoin
magrathea admin user list
magrathea admin user roles bob approver viewer        # the complete list; no role: only the own devices
magrathea admin user disable bob
magrathea admin user enable bob
magrathea admin user remove bob                       # release 0.17: the login is free again
magrathea admin user list -removed                    # also the removed users
```

- The roles: `owner` (all, also the roles of users), `admin` (all except the roles), `approver` (approve a new
  device of a user that has no groups), `viewer` (read), `monitor` (only the telemetry of the server nodes),
  `debugger` (the queries of the open debug sessions of devices; only an owner gives it, refer to
  [The debug mode](debug.md); release 0.17). A user
  without a role manages only the own devices, and can make a token for one own device (it then waits for an
  approval).
- An invited user joins the first device with the token and then sets the credentials without a session
  (`magrathea credential setup`, refer to [Your account](../user/account.md)).
- A token for another user has the risk class high (from release 0.14).
- `user disable` suspends the active devices of the user; their certificates go on the blocklist, and the sessions
  of the user stop working. `user enable` makes these devices active again.
- Magrathea keeps at least one owner that is not disabled.
- `user remove` (release 0.17; risk high, with the step-up; in the web GUI "Remove …" in Users, in the TUI `R`)
  removes a user for ever: the devices of the user are revoked, the open tokens end, and the credentials, passkeys,
  roles and group memberships are deleted. The login is then free for a new user. The record stays as a tombstone
  (`user list -removed` shows it, with its ID): old change sets and audit events refer to it; a change set of a
  removed author shows the user ID. Magrathea refuses the removal while the policy names `user:<login>` (else a new
  user with the same login would get its access): change the policy first. You can not remove your own user, and
  there is no undo.

## Groups of users

```sh
magrathea admin group create admins
magrathea admin group members admins alice bob     # the complete list of users
magrathea admin group list
```

Each device of a member gets the group in its certificate. Use the group in the policy: `allow from group:admins
to group:servers tcp/22`. From release 0.14, the membership of a group that is a source in the policy has the
risk class high: it gives access.

## Authentication methods

```sh
magrathea admin auth show
magrathea admin auth methods password totp recovery webauthn      # critical
```

- The methods: `password` and `totp` (they always stay on: the first credentials of a user need them),
  `recovery` (recovery codes), `webauthn` (passkeys, the default of new networks). A method that is turned off
  loses the credentials of all users.
- A network of an older release turns passkeys on with the command above. A passkey works in the web GUI on the
  address `http://localhost:<port>` (the RP ID is `localhost`).
- The minimum length of a password (12 characters) is a check of the client: the client sends only the Argon2id
  hash, so the server can not check the length. A user with a changed client can set a shorter password for the own
  account; the second factor (TOTP) is still necessary. For admins, passkeys are the recommended method.

## Step-up policies

A change of the risk class medium or higher needs a step-up: a login in the last 10 minutes (refer to
[Changes and audit](changes.md)). Two settings make the step-up stronger:

```sh
magrathea admin auth step-up-critical webauthn         # or: any (default), webauthn-high; critical
magrathea admin auth step-up-each-change on            # or: off (default); critical
```

- `step-up-critical webauthn`: the critical changes need a step-up with a passkey. From release 0.14, the passkey
  is in the approval itself (a server node can not make it): the GUI shows "Approve with a passkey" on the review
  page; the CLI and the TUI send you to the GUI. `webauthn-high` also includes the high changes. Set it only when
  each owner and admin has a passkey. A passkey of 0.12 or 0.13 must be registered again for it (its public key
  goes into the state), and the policy works so only when all nodes have 0.14.
- `step-up-each-change on` (release 0.14): each change set needs the password and TOTP code (or a passkey) for
  this change set, also a low one. A program that has the session file of a user (for example an AI agent with a
  shell) can then not change the network alone. The CLI asks for them at each change (`MAGRATHEA_PASSWORD_FILE`
  and the code on stdin for scripts), the GUI on the review page; the TUI only for the approval of a proposal
  (make own changes in the GUI or the CLI then).

**The recommended setup for a network with more than one person** (from the security review of 2026-11-29):
`step-up-each-change on`, a passkey for each owner and admin with `step-up-critical webauthn-high`, and two or more
owners and admins (then each high and critical change needs the approval of a second one). A malware or an AI tool
with a shell in the account of an admin can otherwise use the session for 12 hours: changes of the risk low at any
time, higher ones in the 10 minutes after a login. The defaults stay as they are, for a home network with one
admin. From release 0.17.1, `auth show`, the web GUI (Account) and the TUI (This device) recommend
`step-up-each-change` when the network has two or more owners and admins.

## Sessions

A session is for 12 hours, for one device and one operating-system user. It is in a file of that user. The admin
of a host (root) can use the sessions of the users of that host: give admin roles only to users of hosts that you
trust.
