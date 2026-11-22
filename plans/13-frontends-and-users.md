# 13 – Frontends, users and deployments without a public web presence

Refer to ADR-0024, ADR-0025 and ADR-0026.

## Two types of deployment

| Function | With a public web presence | Without a public web presence |
|----------|----------------------------|-------------------------------|
| Enrollment endpoint | HTTPS name with an ACME certificate (pins optional) | IP address or name, TLS with mandatory pins |
| Join channels | file, QR (join link), join link, domain, OIDC | file, QR (`MGJ1:`), OIDC if an IdP is available |
| Landing page, App Links | yes (ADR-0019) | no |
| `.well-known/magrathea` | yes | no |
| Admin and user frontends | TUI, local web GUI, Android; optional: web GUI on the nodes | TUI, local web GUI, Android |
| Users | local users and OIDC users | local users; OIDC users if an IdP is available |
| Android push | optional | no; the app uses the overlay |

The two types use the same code. The admin enables each public part separately. Example:

```
magrathea server init --network home                          # no public web presence
magrathea admin public set --join-host join.acme.org \
                           --well-known acme.org --acme       # add the public parts at a later time
```

New devices must always reach at least one server node through the underlay network. This can be the
internet, a LAN or a VPN.

## Join without a public web presence

- `magrathea admin token create … --format file|qr|link`. Without a join host, `link` gives an error with a
  clear message. `qr` then gives the `MGJ1:` format.
- The `MGJ1:` QR code contains the compact binary descriptor (CBOR) in base45. Typical size: 250–300 bytes of
  data, approximately QR version 12. A screen or a printout can show it.
- `magrathea join` accepts a file, a join link or the `MGJ1:` text. The Android app accepts a file (open with,
  share) and scans both QR formats with its own scanner.
- Magrathea signs each file and each `MGJ1:` QR code (refer to ADR-0024). The confirmation screen shows the
  organization (with an offline cluster root) or the fingerprint of the network.

## Frontends

```
 browser ──http://127.0.0.1:<port>#<secret>──► magrathea gui ─┐
 terminal ─────────────────────────────────► magrathea tui ─┤   Go client library
 Android UI (Kotlin) ──────────────────────► gomobile core ─┤   (API client, session, agent control, actions)
 desktop app (later, for example Wails) ───────────────────┘
                                                             │ Connect API through Nebula
                                                             ▼
                                                    Magrathea server nodes
```

- **Go client library** (proposal: package `client`): The API client (Connect), the session handling, the
  control of the local agent (Unix socket) and the actions. Each frontend uses it. The frontends contain only
  the presentation.
- **`magrathea tui`**: bubbletea. Admin views and the client view (refer to 05, Phase 2).
- **`magrathea gui`**: a local web server and the SPA (embedded through `embed.FS`). It listens only on
  `127.0.0.1` with a random port. It opens the browser with a random secret in the URL fragment. The SPA
  changes the secret into a session cookie. The server refuses requests without this cookie. It also checks the
  `Host` and `Origin` headers.
- **Web GUI on the server nodes**: optional. Only with a TLS certificate that the browsers trust. By default,
  only through Nebula.
- **Android app**: the Kotlin UI uses the same library through gomobile.
- **Desktop apps** (later): use the same library. A Wails app can show the same SPA.

The local web server does not need the device to be an admin device. Each user can use it for their own status,
settings and "add device".

## Users and authentication

| Credential | TUI / CLI | local web GUI | web GUI on nodes | Android |
|------------|-----------|---------------|------------------|---------|
| password + TOTP | yes | yes | yes | yes |
| passkey / security key | open (refer to 06, question 33) | yes (RP ID `localhost`) | yes (RP ID of the domain) | yes (Credential Manager) |
| OIDC | device grant | browser flow (loopback) | browser flow | browser flow |
| recovery codes | yes | yes | yes | yes |

- Local users: Magrathea keeps them in the replicated state. It keeps only hashes (argon2id) and public keys.
- Invitation: The admin makes a user and a user token. The user enrolls the first device with the token. Then
  the user sets a password and TOTP, or a passkey, on this device.
- Reset: An admin makes a new user token. The old credentials stay valid until the user sets new ones. An admin
  can also delete them immediately.
- Invariant: at least one local user with the role `owner`.
- Sessions: The frontend signs the session requests with the device identity key. The server binds the session
  to this key. A stolen session cookie or token does not operate on a different device.
- Step-up for risky changes uses the same credentials (refer to 11).

### Passkeys with the RP ID `localhost`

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
- Enroll first, log in later: A device with a token in the mode `holding` can then log in through OIDC. The
  OIDC rules (refer to 03) then give the groups or the profile.
