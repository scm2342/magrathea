# 13 – Frontends, users and deployments without a public web presence

Refer to ADR-0024, ADR-0025 and ADR-0026.

## Two types of deployment

| Function | With a public web presence | Without a public web presence |
|----------|----------------------------|-------------------------------|
| Enrollment endpoint | HTTPS name with an ACME certificate (pins optional) | IP address or name, TLS with mandatory pins |
| Join channels | file, QR (join link), join link, domain, OIDC | file, QR (`MGJ1:`), OIDC if an IdP is available |
| Landing page | yes (ADR-0019) | no |
| `.well-known/magrathea` | yes | no |
| Admin and user frontends | TUI, local web GUI, Android; optional: web GUI on the nodes | TUI, local web GUI, Android |
| Users | local users and OIDC users | local users; OIDC users if an IdP is available |
| Android push (FCM or UnifiedPush) | optional | no; the app uses the overlay |

The two types use the same code. The admin enables each public part separately. Example:

```
magrathea server init --network home                          # no public web presence
magrathea admin public set --join-host join.example.org \
                           --well-known example.org --acme       # add the public parts at a later time
```

New devices must always reach at least one server node through the underlay network. This can be the
internet, a LAN or a VPN.

## Join without a public web presence

- `magrathea admin token create … --format file|qr|link`. Without a join host, `link` gives an error with a
  clear message. `qr` then gives the `MGJ1:` format.
- The `MGJ1:` QR code contains the signed descriptor (protobuf, refer to 16) in base45. Typical size: 250–300 bytes of
  data (approximately 400 bytes with the root signature over the node key, refer to 03), approximately QR
  version 12 to 15. A screen or a printout can show it.
- `magrathea join` accepts a file, a join link or the `MGJ1:` text. The Android app accepts a file (open with,
  share) and scans both QR formats with its own scanner.
- Magrathea signs each file and each `MGJ1:` QR code (refer to ADR-0024). The confirmation screen shows the
  organization (with an offline cluster root) or the fingerprint of the network.

## Frontends

```
 browser ──http://127.0.0.1:<port>#<secret>──► magrathea gui ─┐
 terminal ─────────────────────────────────► magrathea tui ─┤   Go client library
 Android UI (Kotlin) ──────────────────────► gomobile core ─┤   (API client, session, agent control, actions)
 desktop app (release 0.29: magrathea tray) ──────────────┘
                                                             │ Connect API through Nebula
                                                             ▼
                                                    Magrathea server nodes
```

- **Go client library** (proposal: package `client`): The API client (Connect), the session handling, the
  control of the local agent (Unix socket) and the actions. Each frontend uses it. The frontends contain only
  the presentation.
- **Command line**: the subcommands of `magrathea`. Shell completion (release 0.14, a request of the user):
  `magrathea completion bash|zsh|fish` prints a script; the script calls the hidden command `magrathea __complete`
  with the words of the command line. It completes the commands, the flags, the fixed values (for example
  `on|off`) and the file names. The binary has one command tree (`cmd/magrathea/command.go`; decision of the user:
  no CLI library, because they use GNU flags such as `--root-key`): each command has a setup function that
  registers its flags on a `flag.FlagSet` and returns its function. The dispatcher and the completion use the same
  tree, so the completion has each flag of the parser and only these; a flag of a path says `file` or `dir` in its
  usage. The dispatcher parses the flags of the whole chain before the work (a wrong flag or `-h` needs no agent;
  `-h` ends with 0). A test compares the usage texts of admin and monitor with the tree. No names from the network
  (devices, users): the completion needs no login and does not connect.
- **`magrathea tui`**: bubbletea. Admin views and the client view (refer to 05, Phase 2, and 20).
- **`magrathea gui`**: a local web server with pages from the Go server (embedded through `embed.FS`, ADR-0041).
  It listens only on `127.0.0.1` with a random port. It opens the browser with a random secret in the URL
  fragment. The GUI
  changes the secret into a session cookie. The server refuses requests without this cookie. It also checks the
  `Host` and `Origin` headers.
  - The command that opens the browser (for example, `xdg-open`) has the URL in its arguments. Other local users
    can read process arguments. Thus, the secret is **single-use** and expires after 60 seconds (ADR-0027).
  - The cookie is `HttpOnly`, `SameSite=Strict` and has the path of the GUI (a random path, refer to 29).
    The server also sets a strict Content Security Policy and `X-Frame-Options: DENY`.
- **Web GUI on the server nodes**: optional. Only with a TLS certificate that the browsers trust. By default,
  only through Nebula.
- **Android app**: the Kotlin UI uses the same library through gomobile.
- **Desktop apps** (release 0.29 for Linux, question 252, plan 37, ADR-0061): `magrathea tray`, a tray in pure Go in the
  binary; its window is the local web GUI in the browser. Wails or a helper only for macOS in Phase 8.

The local web server does not need the device to be an admin device. Each user can use it for their own status,
settings and "add device".

## Users and authentication

| Credential | TUI / CLI | local web GUI | web GUI on nodes | Android |
|------------|-----------|---------------|------------------|---------|
| password + TOTP | yes | yes | yes | yes |
| passkey / security key | through the local web GUI (see below) | yes (RP ID `localhost`) | yes (RP ID of the domain) | yes (Credential Manager) |
| OIDC | device grant | browser flow (loopback) | browser flow | browser flow |
| recovery codes | yes | yes | yes | yes |

- Local users: Magrathea keeps them in the replicated state. It keeps hashes (argon2id), public keys (passkeys)
  and TOTP seeds. A TOTP seed is a secret, not a hash. Each node has a copy (refer to 07). The server records the
  last used TOTP time step for each user. It refuses a code that it already accepted.
- Invitation: The admin makes a user and a user token. The user enrolls the first device with the token. Then
  the user sets a password and TOTP, or a passkey, on this device.
- Reset: An admin makes a new user token. The old credentials stay valid until the user sets new ones. An admin
  can also delete them immediately.
- Invariant: at least one local user with the role `owner`.
- **Removal of a user** (question 176, release 0.17.0): operation 56 `RemoveUser` (risk high, with the step-up;
  behind the gate of the operation). The user becomes a tombstone: `deleted_ms` set, the state `disabled`, the
  login moves into `removed_login`, and `login` becomes the user ID (a user ID is never a valid login; thus the
  login is free without a new table: seven tables refer to `users`, and a migration can not rebuild it). In the
  same operation: the devices of the user that are not revoked are revoked (their certificates go on the
  blocklist), the open tokens of the user end, the credentials and passkeys are deleted, and the roles and group
  memberships go. The rules stay: at least one owner (the invariant of the change set), and the removal is
  refused while the policy names `user:<login>` (an explicit check: the policy check runs only when a change set
  sets the policy, and a rule of a deleted name matches nothing; for a login that is free again, it would match
  the new user). Thus a new user with the same login does not get the access of the old one. The own user can not
  be removed; the removal of an owner needs an owner. The lists of the frontends do not show removed
  users (`admin user list -removed` shows them). Old audit events and change sets name the old login as text; the
  change sets of a removed author show the user ID. No real delete and no revive.
- Phase 1 (step 8a): `magrathea credential setup` sets the first password, TOTP and recovery codes on the enrolled
  device (no session is necessary for the first credentials). `magrathea login` (password and TOTP, or
  `-recovery`), `logout`, `whoami`. The session is in a file of the operating-system user (`$MAGRATHEA_SESSION_FILE`,
  else `<user cache directory>/magrathea/session.pb`, 0600). The admin commands need a session; credential changes
  need a step-up (`magrathea login -step-up`).
- Sessions: The frontend signs the session requests with the device identity key. The server binds the session
  to this key. A stolen session cookie or token does not operate on a different device.
- **The agent socket** (ADR-0027): The device key belongs to the agent (root or a service user). A frontend
  (`tui`, `gui`, `mcp --local`) runs as a normal user. It asks the agent through the local Unix socket to sign.
  Thus:
  - Only the members of a local group (for example, `magrathea`) can use the socket. The installer adds the user
    of the device to this group.
  - The agent reads the operating-system user of the caller (`SO_PEERCRED`). It puts this user into each
    signature. The server binds the session to the device **and** to the local user. Thus, a different local
    user on the same device cannot use the session.
  - The agent signs only session requests in a fixed format. It never signs data that it does not know.
  - Phase 1 (step 8b, `magrathea.local.v1.LocalAgentService`): the socket is `/run/magrathea-agent/agent.sock`
    (mode 0660, group `magrathea-users`; a separate directory, so that the members can not reach the Nebula
    control socket). Calls: `GetIdentity`, `SignRequestHeader` (only paths of the Magrathea API; the agent sets the
    node, the time, the nonce and the operating-system user; the frontend gives only the hash of the body), and
    `Sign` for the purposes `change-set` and `approval` (only with a session of the caller for the same user),
    `logout` (only the caller's own session) and `credential` (only for this device; with the caller's session,
    or without a session for the first credentials). The agent checks a session with the node keys of its
    verified manifest; the server also checks the revocations. A member of the group can thus not act as another
    user: the server and the agent bind each session to the operating-system user. Accepted: a member of the group
    can set the first credentials of an invited user before that user does (the group is trusted, as in this
    section).
- **Devices with more than one local user** (for example, a shared PC): The device has one owner (a user or a
  service profile). The certificate has the groups of the owner. Thus, the network access of the device is the
  access of the owner. Other local users can log in to the Magrathea UIs with their own accounts, for example for
  admin work. Their login does not change the certificate. Debug-mode requests go to the owner.
- **Sessions in the cluster**: A node issues a session token with a signature from its node key. Each node of the
  cluster accepts it. The token has a short life (default: 12 hours) and is bound to the device key and the local
  user. Thus, a login operates on any node, also without quorum. Logout and revocation of sessions replicate
  through Raft.
- **TOTP replay**: The node checks the last used time step locally and replicates it asynchronously. During a
  partition, an attacker who sees a code could use it once more on a different node within the same 30-second
  step. This is an accepted risk. Passkeys do not have this risk.
- Step-up for risky changes uses the same credentials (refer to 11).
- **The admin selects the permitted authentication methods** for the network (setting `auth.methods`: `password`,
  `totp`, `webauthn`, `recovery`, `oidc`; a critical change set):
  - When a method is turned off, Magrathea deletes its data from the replicated state (password hashes, TOTP
    seeds, passkey public keys, recovery code hashes). Example: without `totp`, a compromised node has no TOTP
    seeds (refer to 16).
  - Magrathea refuses the change if a user with the role `owner`, `admin` or `approver` would then have no way to
    log in or no step-up, and if no local `owner` could log in without the IdP (invariant, ADR-0026).
  - Methods that are not yet implemented (passkeys before Phase 6, OIDC before Phase 7) cannot be turned on.
  - Default: `password`, `totp`, `recovery` (and `webauthn` when it exists).
  - Release 0.12 (plan 29, `magrathea admin auth methods`): `password` and `totp` stay on, because the first
    credentials of a user need them (question 140); thus the invariant holds for each user who set credentials.
    `recovery` and `webauthn` can be turned off. New networks have `webauthn`; a network of an older release gets
    it with this change. The undo of a rollback exists only for an addition (the data of a method is gone).
- **The step-up for critical changes** (question 133, `magrathea admin auth step-up-critical any|webauthn`, a
  critical change set): with `webauthn`, the approval of a critical change set needs a session whose last login or
  step-up was with a passkey (`Session.step_up_auth`). Magrathea refuses `webauthn` while an owner or admin has no
  passkey, and refuses the removal of the last passkey of an owner or admin while it is on; the method `webauthn`
  can only go after the setting is `any` again. The GUI and the TUI recommend `webauthn` to the owners and admins
  when each of them has a passkey.
- **The passkey in the approval** (release 0.14, F21 of plan 30, question 150): a session is signed by a node; a
  compromised node can make one. Thus, with `webauthn`, the approval of a critical change set also contains a passkey
  assertion over the approval (its hash is the challenge), and the FSM checks it with the public key of the passkey
  in the state. A new value of the setting also includes the risk class high. The assertion needs the browser (the
  GUI, or a link that the CLI and the TUI show). Technical defaults (done): the field `Approval.webauthn_assertion`
  has a `PasskeyAssertion`; the challenge is the SHA-256 of the deterministic encoding of the approval without it;
  RP ID `localhost`, origin `http://localhost[:port]`, user verification; a new passkey has its credential ID and
  public key in plain text (`CredentialRecord.passkey_*`, table `passkey_keys`, state migration 18; the node checks
  them against the registration); a passkey of 0.12 or 0.13 must be registered again. A valid assertion is also the
  step-up of that approval (one touch). The value `webauthn-high`. The GUI: "Approve with a passkey" on the review
  page (the ceremony of the kind `approve`); the CLI and the TUI send the user to the GUI (no link yet). Feature gate
  `check/passkey-approval`; without it, the step-up with a passkey of 0.12 applies.
- **A step-up for each change set** (release 0.14, question 141): the setting `auth.step_up.each_change` (default
  off; `magrathea admin auth step-up-each-change on|off`, operation 40 `SetStepUpEachChange`, critical; state
  migration 19; `WhoAmI.step_up_each_change`). When it is on, each approval of a change set (also a low one) needs a
  step-up for this change set (`Session.step_up_change_set`, as for an MCP proposal, F31), or a passkey assertion in
  the approval. The setting before the change set applies (also to its own change). The clients: the client
  library makes the step-up for the change set before the signature of its approval (`Client.ChangeStepUp` gives
  the password and the code); the CLI asks in the terminal (`MAGRATHEA_PASSWORD_FILE` and the code on stdin for
  automation); the GUI asks on the review page; the TUI does it for the approval of a proposal, and sends the user to
  the GUI or the CLI for an own change set (a limit of 0.14).

Security keys in the TUI and the CLI: The binary has no cgo, and CTAP through USB HID usually needs cgo. Thus,
the TUI and the CLI use password + TOTP. For a passkey or a security key, `magrathea login --webauthn` opens the
login of the local web GUI in the browser. The local web server gives the session back to the TUI or the CLI.

### Passkeys with the RP ID `localhost`

Decision: passkeys with the RP ID `localhost` are permitted, with the mitigations below. They are weaker against
phishing than passkeys on a real domain, but much stronger than password + TOTP.

All local web GUIs on all devices use the same RP ID `localhost`. A different local web page on
`localhost` can thus ask for an assertion for Magrathea. This is weaker than a passkey for a real domain.

Mitigations:
- The server checks the `origin` in `clientDataJSON`. The local web server tells the server its port at the
  start of the session (signed with the device key).
- The session is bound to the device identity key. An attacker must also have access to this key.
- An attacker who runs code on the device can also attack the TUI. The remaining risk is a page in the browser
  of the user that only shows a false Magrathea login.

### OIDC

- The server is the OIDC client (confidential client). The device does not need access to the IdP.
- Device authorization grant: The device shows the user code and the URL, also as a QR code. The user completes
  the login on any device with a browser, for example a phone.
- Browser flow: The IdP sends the code to `http://127.0.0.1:<port>` of the local agent. The agent gives it to
  the server through the bootstrap connection.
  - The server makes the `state` value and the PKCE verifier. It binds `state` to the device keys. The server
    refuses a code with a `state` value from a different device (ADR-0027). Thus, an attacker cannot inject a
    code from a different login.
- Device authorization grant: refer to 03, *OIDC device authorization grant: phishing*.
- Enroll first, log in later: A device with a token in the mode `holding` can then log in through OIDC. The
  OIDC rules (refer to 03) then give the groups or the profile.
- Offboarding (question 164): a device renews without the IdP. Thus the server checks the refresh token of each
  OIDC user at the renewals (the IdP refuses it: the user and the devices are suspended), and an optional SCIM 2.0
  endpoint (with the public web presence) disables users and syncs the groups of the IdP at once. The details
  come with the design of Phase 7.
