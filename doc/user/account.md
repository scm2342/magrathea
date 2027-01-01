# Your account

You need a login for the admin functions, for approvals and to add your own devices. Your device also asks you to log
in from time to time ([Your network access](daily-use.md#your-network-access)). Thus set up your credentials after
the join.

A device asks for a login in these cases:

- after a long time without use: at the latest each 180 days by default;
- each time when your network access ends, when your admin set a confirmation limit of 24 hours or shorter.

A device of your admin without an owner user (a server of a profile) needs no login.

## The first credentials

You need: a device that joined with an invitation for your user, and an authenticator app (TOTP).

1. Run `magrathea credential setup`. Type a new password two times (at least 12 characters).
2. Add the TOTP account to your authenticator app. The command shows the account (`Magrathea`, account
   `<login>@<network>`) as a QR code in a terminal, and always as an `otpauth://` link and the secret. The QR code
   needs a terminal with a dark background.
3. Type a code from the app.
4. Write down the 10 **recovery codes** that the command shows. Keep them offline. Each code works once
   (`magrathea login -recovery`).
5. Run `magrathea login`. Type the password and a TOTP code.
6. Run `magrathea whoami`. It shows the user, the roles, the device and the session.

```sh
magrathea credential setup
magrathea login
magrathea whoami
```

About the login:

- `login` starts a 12-hour session for this device and this operating-system user. The CLI, the TUI and the GUI use
  this session.
- A login of the owner on the device also confirms the device. It continues the network access of the device and
  tells the result, for example `Network access until 17:30.`
- The session and the network access are different. The network access can end while the session is valid, and the
  reverse.
- The default login is the owner of this device. `-user <login>` logs in another user (web GUI: the field **User** of
  the login page).

### The credentials in the web GUI

The login page of the web GUI links **Credentials**. There you set the password, the TOTP secret (a QR code) and the
recovery codes without the CLI.

**The secrets go through the browser.** Use a browser profile without extensions that you do not trust. The browser
does not store the page. The TOTP secret stays in the memory of `magrathea gui` for at most 10 minutes. The recovery
codes show only once.

## Log in with the account of your organization (OIDC)

When the admins connected an identity provider (IdP) to your account, `magrathea whoami` shows its name. Log in
with it:

```sh
magrathea login -idp corp
```

The command opens the browser, and the IdP asks for your login there. The page shows the result. Without a browser on
this device, add `-device` (a code to type in a browser on another device) or `-web` (a link for a browser on any
device; it needs an edge). `-no-browser` only prints the link.

- With `-device`, compare the code of the IdP with the code of the CLI. **Type the code only at the address that the
  CLI shows, and only for a login that you started.**
- The session is for 12 hours. The roles come from Magrathea, not from the IdP.
- When the IdP does not confirm your account any more (for example, a new password, or no login for a long time),
  your devices get the state `lapsed`. They are off the network, and nothing is lost. Log in again
  (`magrathea login -idp corp`, with `-device` on a device without a browser), and all your devices come back.
- With `oidc.local_credentials refused` (the default of a new network), the network accepts no password and TOTP of
  Magrathea for the users of an IdP. Log in with the IdP. `credential setup` and the page **Credentials** refuse a
  password and name the IdP. A [passkey](#passkeys) is still possible for the step-up after a login with the IdP.

### A short confirmation limit

With a confirmation limit of 24 hours or shorter, the network access of the device starts at the time of the login at
the IdP. Thus the IdP can ask for your password again, also when you logged in there a short time before.

- With `-device` and `-web`, the IdP always asks again.
- When the IdP did not ask, `magrathea login -idp` (in the browser on this device) tries once more with a new login at
  the IdP.
- The web GUI, the TUI and the Android app do not try again. Use `magrathea login -idp`, or log out at the IdP and
  then log in again.

### OIDC in the web GUI and the TUI

- Web GUI: the login page has **Log in with <IdP>**, and the page **Account** has **Step-up with <IdP>**. When you can
  log in only with the IdP, the login page shows only the IdP of your account and a link to the full form for another
  user of this device. When the network permits local credentials and you have no password and TOTP code, the page
  also keeps the login with a passkey.
- TUI: refer to [The TUI](../tui.md#log-in).

## Step-up

A change of the risk class medium or higher needs a **step-up**: a login with the password and TOTP in the last 10
minutes. Renew it with `magrathea login -step-up`. The TUI and the GUI ask for it when necessary.

A login through an IdP is a step-up only when the IdP asked for your credentials in this login. When the IdP used a
session of the browser without a question, the login gives a session without a step-up. Then use
`magrathea login -idp corp -step-up`: the IdP asks for your credentials again.

## Change the credentials, log out

```sh
magrathea credential password
magrathea credential totp
magrathea credential recovery     # new recovery codes
magrathea logout
```

`logout` revokes the session and removes the local session file, also when the server does not accept it. In the web
GUI, the button **Log out on this device** on the page **Account** does the same. It also deletes the reviews and the
results of the GUI: a join text, a token or a key that a result page showed is not available after the logout. A
login of another user in the same GUI deletes them too.

## Lost credentials

**An admin can not reset your credentials.**

- You lost your TOTP app: log in with `magrathea login -recovery` (the password and a recovery code). Then run
  `magrathea credential totp` and `magrathea credential recovery`.
- You lost your password or all recovery codes, and you have an account at an IdP: log in with the IdP, then set new
  credentials.
- You have no password, no recovery code and no account at an IdP: you can not log in again. Ask your admin
  ([A lost passkey or TOTP device of a user](../admin/runbooks-devices.md#a-lost-passkey-or-totp-device-of-a-user)).
- You lost a passkey: remove it on the page **Account** of the web GUI ([Passkeys](#passkeys)).

## The session file

The session file is `~/.cache/magrathea/session.pb`, one for each operating-system user. The environment variable
`MAGRATHEA_SESSION_FILE` sets another file. A session is for one device.

After a change of the device (for example from `magrathea up` to the systemd or NixOS agent, a new join, or another
network), the commands do not use the old session. `whoami` operates without it. A command that needs a session says
`your session is not valid on this device (…): magrathea login`.

## Passkeys

Register a passkey (a security key, or the passkey of a password manager) in the web GUI (`magrathea gui`), page
**Account**. It needs a session and a step-up. Each passkey has a name. You can remove it (**Remove …** asks first).
A user has at most 10 passkeys.

- A passkey with a PIN or a fingerprint (user verification) is a login alone (**Log in with a passkey**) and a
  step-up (**Use a passkey** on the review page). The password and TOTP stay as the fallback.
- Passkeys work only at the address `http://localhost:<port>` of the GUI. The network needs the method `webauthn`
  (the default of new networks).

`magrathea login -webauthn` logs in with a passkey from a terminal. It opens the login page of the GUI in the browser
(`-no-browser`: it only prints the link) and stops after the login.

## Protect your session

**Each program of your operating-system user can use your session file** (for example, an AI agent with a shell). Log
out when you do not need the session. Ask your admin about the setting `auth.step_up.each_change`
([Users and authentication](../admin/users.md#step-up-policies)).
