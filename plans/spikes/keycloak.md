# Spike: Keycloak as the IdP of Magrathea (S7-3)

- Date: 2026-11-30
- Nebula version: – (no Nebula); Keycloak 26.8.2 (nixpkgs 26.05)
- Test: `nix/tests/spike-keycloak.nix` (`vm-test spike-keycloak`; `legacyPackages.spikes`, not part of `check`)

## Question

How does Keycloak answer the flows and the checks of plan 32 (§2.3, §2.6, §2.10, §3): the loopback redirect with any
port, the device grant, the claims at a refresh, the rotation of refresh tokens and a second use, the refresh
after a logout and after a disable (online and offline tokens), `max_age` and `auth_time`, back-channel logout?

## Method

One VM: Keycloak over HTTP (port 8080) with a realm `corp` from JSON (the group `eng`, the user `alice`, the public
client `mg-native` with PKCE S256, the device grant, the redirect URI `http://127.0.0.1/*`, a group mapper, a
back-channel logout URL; the realm with `revokeRefreshToken` and `refreshTokenMaxReuse 0`), and a second public
client `mg-device` only with the device grant. curl and htmlq play the browser (the login form, the consent). A
small listener on port 9999 records the back-channel logout requests. The admin API makes the changes (a new group,
a logout of all sessions of the user, a disable).

## Result

| Check | Result |
|-------|--------|
| Loopback redirect with any port | yes: ports 54321 and 61000 with the registered `http://127.0.0.1/*` (302 to the port with the code) |
| Device grant | yes, also with PKCE: a client that requires PKCE needs `code_challenge` already in the device authorization request ("Missing parameter: code_challenge_method"), and `code_verifier` in the token request |
| Claims at a refresh | the refresh gives a new ID token with the groups; a new group at the IdP is in the claims of the next refresh (`["eng", "ops"]`) |
| Rotation | each refresh gives a new refresh token |
| A second use of an old refresh token | refused (`invalid_grant`, "Maximum allowed refresh token reuse exceeded"), and the new token of the same session is dead too ("Session doesn't have required client") |
| Online token after a logout of all sessions | refused (`invalid_grant`, "Session not active") |
| Offline token after a logout of all sessions | valid |
| Online token after a disable | refused (`invalid_grant`, "User disabled") |
| Offline token after a disable | refused (`invalid_grant`, "User disabled") |
| The same offline token after the user is enabled again | **valid again** |
| `max_age=0` and `auth_time` | the browser login sets `auth_time` in the ID token; the password grant has none |
| Back-channel logout | yes: a POST with a signed `logout_token` (`typ` Logout, `sub`, `sid`, `jti`, `aud` the client, the back-channel event) after the logout of the sessions |
| Offline tokens in a realm from JSON | not without the realm role `offline_access` for the user and the optional client scope `offline_access` ("Offline tokens not allowed for the user or client") |

## Decision

Keycloak supports all flows and signals of plan 32. Details for the implementation of release 0.21:

- Magrathea sends the PKCE challenge in each flow, also in the device authorization request.
- The coupling `account` (offline tokens): a logout at the IdP does not end the access (the offline token stays
  valid), a disable does (`invalid_grant`). The coupling `session` (online tokens): a logout and the end of the
  session end it. This is the behaviour that plan 32 §2.3 assumes.
- A refused token stays refused in Magrathea: the lapse `refused` needs a login of the user, also when the IdP
  accepts the old token again later (Keycloak does this after an enable). The refresher does not try a refused
  token again.
- One refresher (plan 32 §2.6) is necessary: a second use of a rotated token ends the session.
- The documentation for admins (Keycloak): the realm role `offline_access` and the client scope `offline_access` for
  the coupling `account`; `http://127.0.0.1/*` as the redirect URI; a group mapper for the claim `groups`.
- The test of release 0.21 (step e) can use this setup.

## Effect on ADRs and ideas

None: ADR-0053 assumed this behaviour. The table of plan 32 §2.10 gets the verified row of Keycloak.
