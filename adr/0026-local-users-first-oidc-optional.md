# ADR-0026: Local users first, OIDC optional

- Status: Accepted
- Date: 2026-11-22

## Context

Magrathea is not an identity provider. But without a public web presence (ADR-0024), OIDC is often not
available. The user management must also operate without OIDC.

OIDC has a second problem: before the enrollment, the new device is not in the overlay. If the identity
provider (IdP) is only in the overlay or in an internal network, the new device cannot reach it.

## Decision

- **Local users are a full function**, not only a break-glass account. A local user has roles, groups,
  devices and these credentials: password (argon2id), TOTP, passkeys or security keys, and recovery codes.
- An invitation for a local user is a user token (refer to 03). The user enrolls the first device with it.
  Then the user sets the credentials on this device.
- Magrathea always keeps at least one local user with the role `owner`. This is an invariant. Thus, the admin
  can log in when the IdP is not available.
- OIDC is optional, for each network. Each user is a local user or an OIDC user.
- **The Magrathea server is the OIDC client** (confidential client). The device never sends requests to the
  token endpoint of the IdP. Two flows are available:
  - *Device authorization grant*: The server starts the grant. The device shows the user code and the URL (also
    as a QR code). The user completes the login in a browser on any device that can reach the IdP.
  - *Browser flow*: The browser on the device opens the IdP. The IdP sends the code to a loopback address of
    the local agent. The agent gives the code to the server. The server exchanges the code (PKCE).
- **Enroll first, log in later:** A device can enroll with a token in the mode `holding`. Then the user logs in
  through OIDC. The server then gives the device the groups of the user. With the device authorization grant,
  the new device does not need access to the IdP.
- Admin sessions are bound to the device identity key. The frontend signs the session requests with this key.

## Consequences

- User management operates without OIDC and without a public web presence.
- The IdP can be an internal service. Only the server nodes and one browser of the user must reach it.
- Magrathea must implement credential storage, TOTP and WebAuthn securely. This is more work and a larger
  attack surface. The security review in Phase 9 must include it.
- A stolen session token is not sufficient on a different device.
- This decision answers question 8 in `plans/06-open-questions.md`.
- Refer to `plans/03-onboarding.md` and `plans/13-frontends-and-users.md`.

## Related ideas

- IDEA-0015 (an Android-only factor with a Keystore key): a new credential type for local users; it must follow the
  rules of this ADR (the invariant, the methods).
- IDEA-0017 (a desktop client app with a tray icon): the app starts the OIDC login through the browser for users
  who do not use a terminal.
- IDEA-0018 (MCP and the AI and API catalogs on the public web presence): more difficult: a hosted AI tool has no
  device key, so its session is not bound to a device.
- IDEA-0023 (the web GUI on the server nodes: browser sessions without a device key; question 220).
- IDEA-0055 (X.509 client certificates for services): more difficult: its part 3 gives the identity of a user to
  an application, and plan 01 says that Magrathea is not an identity provider. It needs a new decision.
