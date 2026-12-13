# Your account

You need an account (a login) for the admin functions, for the approval of changes, and to add your own devices.
To only use a device, you need no login.

## The first credentials

After your first device joined with an invitation for your user:

```sh
magrathea credential setup
magrathea login
magrathea whoami
```

- `credential setup`: asks for a new password (at least 12 characters; two times), shows a TOTP account for your
  authenticator app (`Magrathea`, account `<login>@<network>`; in a terminal as a QR code, and always as an
  `otpauth://` link and as a secret) and asks for a code from the app. The QR code needs a terminal with about 25
  lines and 50 columns, and a dark background. Then it shows 10 **recovery codes**: keep them offline; each one
  works once (`magrathea login -recovery`).
- `login`: asks for the password and a TOTP code, and starts a session for 12 hours on this device and for this
  operating-system user. The CLI, the TUI and the GUI use this session. By default, the login is the owner of this
  device; `magrathea login -user <login>` (in the web GUI: the field "User" of the login page) logs in another user
  on this device.
- `whoami`: shows the user, the roles, the device and the session.

In the web GUI: the login page links **Credentials**; there you set up the password, the TOTP
secret (a QR code for the authenticator) and the recovery codes, without the CLI. Secrets go through the browser
there: use a browser profile without extensions that you do not trust. The page is not stored by the browser, the
TOTP secret stays in the memory of `magrathea gui` for at most 10 minutes, and the recovery codes show only once.

## Log in with the account of your organization (OIDC)

When the admins connected an identity provider (IdP) and your account (`magrathea whoami` shows the names of the
identity providers):

```sh
magrathea login -idp corp              # opens the browser; the IdP asks for your login there
magrathea login -idp corp -no-browser  # only prints the link
magrathea login -idp corp -device      # a code to type in a browser on another device
magrathea login -idp corp -step-up     # a step-up: the IdP asks for your credentials again
magrathea login -idp corp -web         # a link for a browser on any device (with an edge)
```

- The browser goes back to `http://127.0.0.1:<port>/oidc/callback`: the CLI listens there for the time of the login.
  The page then shows the result.
- With `-device`, compare the code that the IdP shows with the code of the CLI. Type the code only at the address
  that the CLI shows, and only for a login that you started yourself.
- The session is for 12 hours, as with a password. The roles come from Magrathea, not from the IdP.
- When the IdP does not confirm your account any more (for example your password changed, or you did not log in
  for a long time), your devices get the state `lapsed`: they are off the network, and nothing is lost. Log in again
  (`magrathea login -idp corp`, also with `-device` on a device without a browser): all your devices are back.
- The web GUI: the login page has "Log in with <IdP>", the page Account "Step-up with <IdP>". The IdP sends the
  browser back to `http://127.0.0.1:<port of the GUI>/oidc/callback`, and the GUI then shows the page again. When
  you can log in only with the IdP (as in the TUI, below), the login page shows only the IdP of your account, and a
  link to the full form for another user of this device. When the network permits the local credentials and you have
  no password and TOTP code, the page also keeps the login with a passkey.
- The TUI: `ctrl+o` on the login form (and on the step-up form) starts the device grant with the IdP (`ctrl+n`: the
  next IdP); the TUI shows the address and the code. When you can not log in with a password and a TOTP code
  (refer to the next item, or you have none), the form shows only the IdP of your account, and `enter` starts the
  login.
- When your network accepts no password and TOTP of Magrathea for the users of an IdP (the setting
  `oidc.local_credentials refused`, the default of a new network), you log in only with the IdP: `credential setup`
  and the page Credentials refuse a password and say which IdP to use. A passkey (refer to "Passkeys") is still
  possible for the step-up after a login with the IdP.

## Step-up

A change of the risk class medium or higher needs a **step-up**: a login with the password and TOTP in the last 10
minutes. Renew it with `magrathea login -step-up`. The TUI and the GUI ask for it when necessary.

## Change the credentials, log out

```sh
magrathea credential password
magrathea credential totp
magrathea credential recovery     # new recovery codes
magrathea logout
```

`logout` revokes the session and removes the local session file, also when the server does not accept it.
In the web GUI, the page **Account** has the button "Log out on this device": it does the same.

The session file is `~/.cache/magrathea/session.pb`, one for your operating-system user, and a session is for one
device. After a change of the device (for example from `magrathea up` to the systemd or NixOS agent, a new join, or
another network), the commands do not use the old session: `whoami` operates without it, and a command that needs a
session says "your session is not valid on this device (…): magrathea login".

## Passkeys

In the web GUI (`magrathea gui`), page **Account**, a user with a session and a step-up registers a passkey (a
security key, or the passkey of a password manager) with a name, and removes it; at most 10. A passkey with a PIN or
a fingerprint (user verification) is a login alone ("Log in with a passkey") and a step-up ("Use a passkey" on the
review page). The password and TOTP stay as the fallback. Passkeys need the address `http://localhost:<port>` of
the GUI (the RP ID is `localhost`), and the method `webauthn` in the network (the default of new networks).

`magrathea login -webauthn` logs in with a passkey from a terminal: it opens the login page of the GUI in the
browser (`-no-browser`: it only prints the link) and stops after the login.

## Protect your session

The session is in a file of your operating-system user. Each program of your user can use it (for example an AI
agent with a shell). Log out when you do not need it, and ask your admin about the setting
`auth.step_up.each_change` (refer to [Users and authentication](../admin/users.md#step-up-policies)).
