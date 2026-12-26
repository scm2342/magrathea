# 32 – Phase 7: OIDC, the edge, SCIM and the identity rules (releases 0.21 to 0.23)

Phase 7 (refer to 05) has this exit criterion: **an organization with SSO adds users without join files.** This plan
designs the parts that were not designed: the liveness of OIDC users without SCIM, OIDC without a central component,
the public component ("the edge"), the onboarding through a domain, SCIM, the hosting of the edge, and the access
from users, groups and claims. The user made the design draft and decided its questions on 2026-11-29 (questions
180 to 205; ADR-0053, ADR-0054, ADR-0055). The diagrams are in `diagrams/` (PlantUML sources and SVG; make the SVG
again with `nix shell nixpkgs#plantuml -c plantuml -tsvg plans/diagrams/32-*.puml`).

Decided before this plan:

- ADR-0024: the public web presence is optional; Magrathea must not depend on a central service that we operate.
- ADR-0026: local users first; the server is the OIDC client; the browser flow with a loopback redirect to the
  agent, and the device authorization grant; "enroll first, log in later".
- Question 164: a refresh check and optional SCIM 2.0 with the public web presence; SCIM manages only IdP users and
  IdP groups; a change that gives an admin role or a group with critical access is a proposal; actor `scim:<idp>`.
  This plan changes the place of the refresh (a background task for each user, not at the renewals; ADR-0053).
- Question 63: the `.well-known` descriptor has the signed manifest chain; a client without a fingerprint trusts the
  web PKI at its first join.
- Question 139: Android passkeys need the domain of the public web presence and Digital Asset Links.
- Plan 03: the phishing countermeasure for the device grant; the approval modes. This plan narrows "an OIDC rule
  operates without quorum" (§5.3).

## 1. The parts and the deployment variants

![The parts of a network with OIDC and the edge](diagrams/32-overview.svg)

| Function | A: no public parts | B: OIDC, no edge | C: OIDC and the edge |
|----------|--------------------|------------------|----------------------|
| Join channels | file, `MGJ1:` QR | file, QR, OIDC (loopback, device grant) | all, and the join link and the domain |
| OIDC redirect | – | the loopback of the agent only | the loopback, or an HTTPS URL on the edge (a path that the admin sets) |
| Offboarding signal | the admin only | the refresh check, the browser check | B, and back-channel logout and SCIM |
| Group sync | – | claims at the login and at the refresh | claims, or SCIM groups |
| Admin login in a browser on another host | – | only on the own device (local GUI) | also the web GUI on the nodes (an option of Phase 7) |
| Android | QR, file | Custom Tab and loopback, device grant | App Links, "Continue in app", passkeys |
| Inbound connections to the cluster from the IdP | none | none | none (the nodes pull) |

## 2. OIDC without SCIM: the liveness of the identity (ADR-0053)

### 2.1 The problem

OIDC gives only just-in-time provisioning: Magrathea learns about a user at the first login. OIDC gives no reliable
push signal when the IdP disables or deletes the user. Front-channel logout needs the browser of the user;
back-channel logout needs an endpoint that the IdP can reach, and many IdPs do not have it. A device renews its
certificates with its own keys (refer to 02), without the IdP. Thus a user that the IdP disabled keeps the network
until an admin acts in Magrathea.

The goal: Magrathea follows the live IdP account and, if the admin wants it, the live IdP session. A user who is not
live loses the network within a known time that the admin sets.

### 2.2 The model: an IdP proof for each user, not for each device

Each OIDC user gets a new record `idp_proof`:

| Field | Meaning |
|-------|---------|
| `account_at` | the last time that the IdP confirmed the account (a successful refresh, or a login) |
| `seen_at` | the last round trip through a browser of the user to the IdP (a login, or a silent renew with `prompt=none`): the user has a live IdP session |
| `auth_at` | the claim `auth_time` of the last ID token: the last time that the user gave the credentials to the IdP |
| `session` | optional: the IdP session ID (`sid`) of the last login, for back-channel logout |
| `lapsed` | empty, or the reason and the time of the lapse |

The proof belongs to the user. A login on any device of the user renews the proof for all devices of the user.
Thus a headless server of a user stays live when the user logs in on the laptop. A lost or stolen device is a
different problem: the admin or the user revokes the device.

**One writer, one flag.** Only the cluster decides that a user is not live, and it writes the decision into the
state as a lapse (§2.4). A renewal on a node reads only this flag from its replica:

```
the renewal of a device of an OIDC user is permitted  ⇔  the owner is not lapsed (and not disabled)
```

Thus the renewal needs no quorum and no IdP, as today (refer to 08, G2 and G3). The times of the proof are inputs
of the refresher (§2.6), not of the renewal. This is a conflict of security and resilience (ADR-0002; question
196): without quorum, no lapse can be written, and a user that the IdP disables keeps the access until the quorum
is back. The limits that exist apply: `max_replica_staleness` (default: the outage budget) stops the renewals on a
stale node, and `magrathea admin revoke --local` is the emergency procedure (refer to 08).

The default accepts the gap. An admin who wants security before resilience here has two settings:

- `max_replica_staleness` (refer to 08): a node with old data stops the renewals of all devices of a profile. A
  short value makes the renewals depend on a cluster that operates.
- `oidc.max_verdict_age` (new, default off): one time in each refresh interval, the refresher writes a mark for each
  IdP into the state: "each lapse that is due is written". A node refuses the renewal of a device of an OIDC user
  when the mark in its replica is older than this setting. An IdP that does not answer does not stop the mark (the
  refresher operates and applies the grace); only a loss of the quorum or a refresher that does not operate stops
  it. The devices of a profile are not affected.
- The limit of both settings: a refused renewal does not end the access at once. The device keeps its certificate
  until its end (at most the outage budget later); only the blocklist acts at once, and it needs quorum. A tight
  limit also needs a short outage budget in the profile of the OIDC users.

### 2.3 The signals, from weak to strong

| Signal | How | What it finds | Needs the edge |
|--------|-----|---------------|----------------|
| 1. Account (refresh check) | The server keeps a refresh token for each OIDC user and refreshes it every `oidc.refresh_interval` (default 1 h). It reads the new ID token or the userinfo. | disabled, deleted or locked accounts; revoked consent; revoked tokens; changed claims (groups) | no |
| 2. Session end | (a) A refresh token that the IdP binds to the SSO session (no `offline_access`): the refresh fails after a logout or the maximum lifetime of the session. (b) Back-channel logout: the IdP sends a signed logout token. | a logout, "sign out everywhere", the maximum lifetime of the session, a reset of the password at some IdPs | (a) no; (b) yes |
| 3. Browser check | The user must make a round trip through a browser to the IdP after `oidc.browser_max_age`. The agent asks for it in time (a notice 3 days before). With a live IdP session, the flow with `prompt=none` needs no input. If the IdP answers `login_required`, the agent starts the normal login; this answer is never a lapse. | a person who does not come back; an IdP that does not revoke refresh tokens | no |
| 4. Authentication age (optional) | `oidc.auth_max_age`: the server sends `max_age` and checks the claim `auth_time`. A silent renew is then not sufficient. | a live session whose last real authentication is too old | no |

What the refresh of the server does not prove: a refresh proves the account, not the presence of the person. At an
IdP that binds the refresh token to the session (for example Keycloak), the refresh of the server keeps the session
alive: the idle timeout of the IdP then never ends the session, and a refresh interval that is longer than the idle
timeout ends each session at once. Thus signal 2 (a) finds a logout and the maximum lifetime, not an idle user, and
the refresh interval must be shorter than the idle timeout of the IdP (the server shows a warning when the refresh
tokens fail at the first refresh). Only the signals 3 and 4 test the real session in the browser of the user.

The admin selects the coupling for each IdP:

| `oidc.coupling` | Signals | Effect for the user |
|-----------------|---------|---------------------|
| `account` (default) | 1 and 3 (scope `offline_access`) | A browser round trip about once in 30 days, silent when the IdP session is live. A lapse within the refresh interval after a disable at the IdP. |
| `session` | 1, 2 and 3 (no `offline_access`) | The network follows the IdP session: a logout at the IdP ends the network access of the user, and the maximum lifetime of the IdP session too. More logins. |
| `login-only` | 3 only | For IdPs that give no refresh token to this client. A disabled user keeps the access until the browser check. The review warns, and proposes a short `oidc.browser_max_age`. |

### 2.4 Lapse and resume

![The liveness states of an OIDC user](diagrams/32-liveness.svg)

A lapse is a command in the state. It has a reason:

| Reason | Cause | Resume |
|--------|-------|--------|
| `refused` | the IdP refused the refresh token of this user (`invalid_grant`) | a login |
| `logout` | a valid logout token, with `oidc.logout_effect devices` | a login |
| `max-age` | `browser_max_age` or `auth_max_age` passed | a login |
| `rules` | the identity rules give `deny` after a change of the claims or of the rules (§7) | a login that the rules permit |
| `scim` | SCIM set `active=false` | SCIM `active=true`, then a login |
| `restore` | a restore reset the credentials (ADR-0050) | a login |
| `unreachable` | the IdP did not answer for `oidc.unreachable_grace` (§2.5) | automatic: the next successful refresh; or a login |

- The devices of a lapsed user get a new device state: `lapsed` (question 182). The state `suspended` is not
  usable: a suspended device can not call the API (refer to 02; `callerStates` in `internal/server`), and its
  bootstrap certificate is not renewed. A device in the state `lapsed` is as a quarantined device: its operational
  certificates go on the blocklist at once, it keeps and renews the bootstrap certificate, and it can call only the
  agent service, the enrollment status and the OIDC login. Only the devices that were `active` change; the state
  has the mark for the resume (as `suspended_with_owner`, F34). A feature gate (refer to 23) opens the new state.
- The effect is in the network within the propagation of the blocklist, not at the end of the certificate.
- Resume: a login of the user that the IdP accepts, and that the identity rules still permit, clears the lapse and
  makes the marked devices `active` again. No admin is necessary. One login on one device resumes all devices of
  the user. An admin can also disable the user in Magrathea; then a login does not resume (the devices are
  `suspended`, as today).
- A refusal does not always mean that the account is disabled. An IdP also refuses a refresh token after a change
  of the password, after a time without use, after a change of a policy of the IdP, or when two nodes used the same
  token (§2.6). The server can not see the difference. Thus the lapse is a soft state: the user logs in again, and
  nothing is lost. The cost: the headless devices of the user are off the network until that login.

### 2.5 Errors of the IdP, and an IdP that is not available

The server must separate three cases: "the IdP says no to this user", "the IdP says no to Magrathea" and "the IdP
does not answer". This is a conflict of security and resilience (ADR-0002): an attacker who can block the path from
the server nodes to the IdP can delay the offboarding; a fault of the IdP or of the client registration must not
stop the network.

| Result of the refresh | Effect |
|-----------------------|--------|
| HTTP 200 with new tokens | `account_at` = now; the claims update (§2.7) |
| `invalid_grant` | a refusal for this user: lapse `refused` at once (with the brake below) |
| `invalid_client`, `unauthorized_client`, `invalid_scope`, `invalid_request`, HTTP 401 or 403, an ID token with a bad signature, no discovery document or JWKS | a fault of the client registration (for example an expired client secret, a deleted application): no lapse; the IdP gets the state `faulty`, with an alert, an audit event and a banner in all admin UIs; the same grace as the next line |
| timeout, TLS error, DNS error, HTTP 5xx, HTTP 429 | no lapse; retry with backoff; a metric and an audit event. After `oidc.unreachable_grace` (default 24 h, the secure default) without an answer, the users of this IdP lapse with the reason `unreachable`. The admin can set a longer time or `unlimited`. |
| the cluster has no quorum | no refresh and no lapse (§2.2, §2.6); the grace starts again when the quorum is back |

- The lapse `unreachable` resumes without the user (the default; question 197). The refresh tokens stay in the
  state, and the refresher continues. The first successful refresh of a user clears the lapse. Thus a long outage
  of the IdP stops the network of the OIDC users only for the time of the outage after the grace, and nobody logs
  in again. With `oidc.unreachable_resume login`, only a login of the user clears the lapse: a stronger proof that
  the person is there, but each user (and each headless device of the user) waits for that login.
- The brake for refusals: when more than `oidc.mass_refusal` of the users of one IdP (default 20 %, at least 5
  users) get `invalid_grant` in 1 hour, the cause is probably the IdP (for example, an admin revoked all tokens of
  the application). The refresher then stops the lapses for this IdP and makes an alert and a proposal: a human
  releases the lapses or rejects them (then these users must log in again before the browser check). The lapses
  before the limit stay.

### 2.6 The refresh in a distributed cluster

- Only credential nodes talk to the IdP (question 211): the client secret or the `private_key_jwt` key and the refresh
  tokens are in the state, encrypted with the credential key; a credential node exchanges the codes and refreshes;
  the other nodes forward the OIDC steps to a credential node. A refused token stays refused: the lapse needs a
  login, also when the IdP accepts the old token again later (Keycloak does this after an enable; spike S7-3).
- Refresh tokens are credentials: the state has them only encrypted with the credential key (ADR-0050). Each token
  has the client ID that it belongs to (§3). After a restore, the tokens are gone: the users lapse with the reason
  `restore` and log in again.
- One refresher. Many IdPs rotate refresh tokens and detect a second use: if two nodes use the same token, the IdP
  revokes the token family. Thus one node at a time refreshes: the state has a refresher lease for a credential
  node (the leader, if it is a credential node; if not, the leader gives the lease to one). A new holder waits for
  the end of the old lease before its first refresh.
- The refresher writes each new refresh token into the state before the next use. A failure between the answer of
  the IdP and the commit loses the token; a change of the holder at a bad time can use a token two times. Both give
  `invalid_grant` at the next refresh: the user lapses (`refused`) and logs in again. This is rare, and the lapse is
  soft (§2.4).
- Without quorum, the refresher stops: it can not write the new token, and a lost token is worse than a late check.
  The renewals continue (§2.2).
- The refreshes are spread over the interval (a hash of the user ID gives the offset). 1000 users with an interval
  of 1 h are about 0.3 requests each second, and the same number of small writes to the state.
- The access token is never used for the access to Magrathea. Only the ID token (from the refresh, if the IdP sends
  it) or the userinfo endpoint gives the claims.

### 2.7 Claims change at the refresh

At each refresh and each login, the server reads the claims again (the ID token or the userinfo), keeps only the
declared claims (`keep`, §7) and evaluates the identity rules again.

- A result with fewer groups applies at once (new certificates; the old ones go on the blocklist).
- A result `deny` is a lapse with the reason `rules`.
- A result with more groups applies at once, with two exceptions that become a proposal for an approver: a group
  with critical access (the same rule as for SCIM, question 164), and a group from a rule with the mark `approve`.
- The approval modes (`auto`, `approval`, …) are results of the enrollment of a device. A change of the claims never
  changes the state of a device that is enrolled, except through a lapse.

### 2.8 Devices without a browser, and profile devices

- Devices of a profile (service machines, a fleet) have no human owner. The liveness does not apply to them.
- A headless device of an OIDC user is live while its owner is live. The owner logs in on another device. The
  headless device can also do the device grant itself (`magrathea login`).
- A device that is offline needs nothing: the server checks the lapse only when the device renews.
- A device of a user with a profile (question 195): the user stays the owner, so the device follows the liveness,
  the groups and the offboarding of the user. The profile gives only the settings of the device (the outage budget,
  the lifetimes, the flags) and its groups. Plan 15 has an owner that is a user or a profile today: the device gets
  the two fields.

### 2.9 Settings and defaults

| Setting | Default | Note |
|---------|---------|------|
| `oidc.coupling` | `account` | `account`, `session`, `login-only` |
| `oidc.refresh_interval` | 1 h | minimum 5 min; shorter than the idle timeout of the IdP session with `session` |
| `oidc.browser_max_age` | 30 d | a browser round trip, silent or not; 0 = off (the review warns) |
| `oidc.auth_max_age` | off | the maximum age of `auth_time`; needs a real authentication |
| `oidc.unreachable_grace` | 24 h | the secure default; a longer time or `unlimited` |
| `oidc.unreachable_resume` | `auto` | `auto`: the next successful refresh clears the lapse `unreachable`; `login`: only a login of the user |
| `oidc.max_verdict_age` | off | the maximum age of the mark of the refresher at a renewal (§2.2); at least 2 × the refresh interval |
| `oidc.mass_refusal` | 20 %, at least 5 | more refusals in 1 h: a proposal, not lapses |
| `oidc.logout_effect` | `sessions` | `sessions`: a logout token ends the Magrathea sessions (admin, MCP) of the user; `devices`: also the network (a lapse). The coupling `session` sets `devices` (question 181). |
| `oidc.max_idp_groups` | 16 | the groups that a user gets from the IdP (§7.5; question 209) |
| `oidc.local_credentials` | `refused` (a new network) | `refused`: a user with an IdP account has no password, TOTP or recovery codes of Magrathea; `permitted`: as before release 0.36 (§2.11; question 349) |

### 2.10 IdP support (an assumption; the spike S7-3 checks it)

The row of Keycloak is verified (spike S7-3, `plans/spikes/keycloak.md`); the other cells are from memory, not from
a test.

| IdP | Device grant | Loopback with any port | Refresh fails after a disable | Session-bound refresh | Back-channel logout |
|-----|--------------|------------------------|-------------------------------|-----------------------|---------------------|
| Keycloak (verified, S7-3) | yes (PKCE also in the device request) | yes | yes (online and offline) | yes (without `offline_access`) | yes |
| Microsoft Entra ID | yes (public client flows) | yes for `localhost`; `127.0.0.1` verify | yes | no | no (front-channel only) |
| Okta | yes | verify | yes | verify | verify |
| Google Workspace | yes (own client type, limited scopes) | yes ("desktop" client type) | yes | no | no |
| Authentik, Zitadel, Dex | verify | verify | verify | verify | verify |

The spike also checks: which IdPs send an ID token with fresh claims at a refresh (the userinfo of Entra ID has no
groups), the claim `auth_time` and the parameter `max_age`, and the rotation of refresh tokens with its tolerance for
a second use. The Shared Signals Framework (CAEP; also a poll delivery, RFC 8936) gives security events of the IdP;
few IdPs give it to normal clients today: an idea for a later time, not Phase 7.

### 2.11 No local credentials for the users of an IdP (release 0.36; questions 349 to 352)

**The problem** (found on a phone, 2026-12-04): up to release 0.35, a user with an IdP account can also set up a
password, a TOTP secret and recovery codes of Magrathea (`magrathea credential setup`, the page Credentials of the
web GUI, the tab "Settings", Account, of the Android app). Then the user has a second login that does not go through
the IdP: the MFA and the password rules of the IdP do not apply to it, and the offboarding in the IdP does not end
it (a lapse stops the devices, §2.4, not the password). The Android app also offers the setup to each user without
credentials: also to a user of an IdP, and also to a user without a role, who needs no login (question 350).

**The decision of the owner** (question 349): the network setting `oidc.local_credentials`. The technical defaults
(decided by the agent, 2026-12-04):

- **The values**: `refused` and `permitted`. A new network (`server init`) has `refused` (ADR-0002). A network from an
  older release keeps the behaviour of its release: the state migration sets `permitted`, the review of the first
  change set after the update and the web GUI (Advanced, Authentication) recommend `refused`. Reason: `refused` at
  the update stops the logins of the users that use a password today, without a warning.
- **A user of an IdP**: a user with at least one IdP account (`magrathea admin user idp`; `WhoAmI` shows the names of
  the IdPs). A user without an IdP account (for example the first owner) is a local user: the setting does not apply.
- **What `refused` refuses**: the credential nodes (ADR-0014: not the client) refuse a `CredentialChange` with a
  password, a TOTP secret or recovery codes for a user of an IdP, and a login and a step-up with these factors. The
  error text names the IdP: "log in with <IdP> (`magrathea login -idp <IdP>`)". Passkeys (question 351, the owner):
  a user of an IdP keeps passkeys only for the step-up after a login with the IdP; the credential nodes refuse a
  login with a passkey of a user of an IdP. Thus the step-up policy `webauthn` stays usable.
- **The credentials that exist**: the change set to `refused` does not delete them; the logins with them stop at once.
  Thus `permitted` again makes them usable. The review shows how many users of an IdP have local credentials. A new
  operation removes the local credentials of one user (an admin or the user; the risk class medium): today no
  command removes them.
- **The operation**: as the other `oidc.*` settings (a change set). `refused` → `permitted` has the risk class high
  (it opens a login past the IdP); `permitted` → `refused` has the risk class medium.
- **The conflict of security and resilience** (ADR-0002): with `refused`, an outage of the IdP stops the admin logins
  of all users of the IdP. The way in then: a local user (for example an owner without an IdP account) or the offline
  root key (break-glass, ADR-0035). The review warns when no local user with the role `owner` exists. The admin can
  select `permitted`.
- **The frontends**: `credential setup` (CLI), the page Credentials (web GUI), the TUI and the app do not offer the
  setup to a user of an IdP when the setting is `refused`. They say how to log in instead.

**The Account screen of the Android app** (question 350): it shows the setup only when the user can log in with local
credentials: not for a user of an IdP with `refused`, and with the text "This device needs no login" first for a user
without a role (the setup then stays below "Set up a login anyway"). Today the screen only reads `hasCredentials`
(`AccountScreen.kt`). `WhoAmI` gives the setting to the frontends.

**The login of a user of an IdP in the app** (question 352): the app has no IdP login for its session (plan 46 §2.5).
With `refused`, a user of an IdP with a role can then not log in in the app (the tab Admin, the web GUI in the app).
The decision of the owner: release 0.36 adds the IdP login for the session of the app in a Custom Tab, the same flow
as the IdP login of the guided onboarding (plan 40); not in the WebView of the web GUI (many IdPs refuse an embedded
browser).

**Done (2026-12-04, without the app):** the column `networks.oidc_local_credentials` (migration 58: `permitted` for a
network of an older release; `InitNetwork.local_credentials`, from `server init`: `refused`), the operations
`SetOidcLocalCredentials` (82) and `RemoveLocalCredentials` (83; gates `op/82`, `op/83`). Technical defaults (the
agent): the first credential of a user of an IdP with `refused` can be a passkey, with a session with a step-up (the
login with the IdP; after S-545 of SR-2026-12-26 only a login in which the IdP asked for the credentials, or an explicit
step-up with the IdP), else the rule "the first credentials need a password and TOTP" makes the step-up of question 351
impossible; `RemoveLocalCredentials` only for a user with an IdP account (a local user needs the password); the
credential nodes refuse inside the limits of the login (as a wrong factor, no test of the logins without the limits);
`WhoAmI` has `local_credentials`, `idp_account` (from `users.idp_id`: `idp` needs a login with the IdP) and
`has_local_credentials` (`has_credentials` also counts passkeys); `ListIdps` has the setting and the number of the users
of an IdP with local credentials; the TUI offers the login also to a user with an IdP account and without credentials.
The recommendation of `refused` for a network of an older release is in the web GUI (Advanced) and in the documentation,
not in the review of each change set (the review warns at the change of the setting). The values and the error text are
in `internal/localcred` (the CLI on MIPS has no SQLite, `TestNoSQLiteOnMIPS`). Tests: `TestLocalCredentials`,
`TestLocalCredentialsInit` (fsm), `TestLocalCredentialsRefused` (admin, through the API), `TestCredentialsRefused`
(gui).

**Done (2026-12-05): the app** (questions 350 and 352). `Core.LoginIdp` (the loopback flow of `magrathea login -idp`
on the phone; the listener opens the link) and `CancelIdpLogin`; the Account screen: "Log in with <IdP>" in a Custom
Tab (`androidx.browser` 1.8.0; the owner updated the Gradle lock), no setup for a user of an IdP with `refused`, and
"This device needs no login" first for a user without a role ("Set up a login anyway"). The guided onboarding also
opens the login page in a Custom Tab now (plan 40; else the default browser). Tests: `TestCore` (the login with the
IdP of oidctest); the check `android-emulator`. A phone test with a real IdP waits for the owner (plan 14).

## 3. OIDC without a central component (variant B)

Magrathea supports OIDC without the edge; it is the default way of OIDC:

- Browser flow: the redirect URI is `http://127.0.0.1:<port>/oidc/callback` of the agent (RFC 8252, 7.3). The server
  makes `state`, `nonce` and the PKCE verifier and binds `state` to the device keys (ADR-0027). The agent gives the
  code to the server through the pinned connection. The server exchanges it.
- Device grant: for the TUI, the CLI, headless hosts and devices without a browser. With the phishing
  countermeasure of plan 03.
- Android: the device grant, or a Custom Tab with a loopback redirect to the app (the app listens on `127.0.0.1`).
  The loopback on Android is an assumption: Android can stop the listener of an app in the background (the spike
  S7-1). App Links need the edge. A custom URL scheme stays excluded (ADR-0024).
- Admin login: the local web GUI (on `127.0.0.1`) uses the same loopback flow. A web GUI on a server node for a
  browser on another host needs a real HTTPS redirect URI: variant C.

Many IdPs accept loopback redirects only for a public ("native", "desktop") client type. Thus the server supports
these client types (question 194):

| Client type at the IdP | Authentication at the token endpoint |
|------------------------|--------------------------------------|
| confidential (web) | `client_secret_basic` or `private_key_jwt` (preferred: the key is in the credential key, ADR-0050), and PKCE |
| public (native, desktop) | PKCE only. The server is still the only caller of the token endpoint. A "secret" of a desktop client (Google) is not a secret; the review says so. |

More than one client for each IdP: some IdPs need a different client registration for each flow (Google: one
client type for the device grant, one for the loopback, one for a web redirect URI). Thus an IdP in Magrathea has
one to three clients: `browser` (loopback), `device` and `web` (the edge). The server checks `aud` against the client
of the flow, and it keeps each refresh token with its client.

How a new device finds the network in variant B: through a descriptor without a token (a file, a QR code, MDM), or
through a static `.well-known/magrathea` file on a web server of the organization (§8, "static only"). Such a
descriptor is not a secret, and all users can share one.

What variant B can not do: back-channel logout, SCIM, App Links and passkeys on Android, the web GUI on the nodes for
other hosts, the self-service join with only a domain. The refresh check and the browser check (§2) work without the
edge: the offboarding gap closes within the refresh interval also without the edge.

## 4. The edge: the public component (ADR-0054)

### 4.1 Role

The edge is the optional public part of a Magrathea network (ADR-0024): one small Go web server, a subcommand of the
one binary: `magrathea edge` (ADR-0004, question 183; the same OCI image with another command). It serves:

| Endpoint | Function | Content from |
|----------|----------|--------------|
| `/.well-known/magrathea` | the discovery descriptor (signed, with the manifest chain, question 63) | the cluster (published) |
| `/j` | the static landing page of the join link (ADR-0019), "Continue in app" | the cluster (published) |
| `/n/<network>/j` | the invitation link without a token (§5.5) | the cluster (published) |
| `/.well-known/assetlinks.json` | Digital Asset Links for App Links and passkeys on Android (question 139) | the cluster (published) |
| `/n/<network>/oidc/callback` | the HTTPS redirect URI of the IdP | relay to the cluster |
| `/n/<network>/oidc/backchannel-logout` | logout tokens from the IdP | relay to the cluster |
| `/n/<network>/scim/v2/…` | SCIM 2.0 Users and Groups (§6) | relay to the cluster |
| `/n/<network>/access` | optional: a status page for access requests | relay to the cluster |

The paths of the relay have the name of the network (§4.4). The paths are settings: the edge can share its host name
with other applications (an ingress with routes by path), and an organization can have rules for its redirect URIs.

- The edge operator sets a path prefix for each host (default: none), and can set each path separately (for example
  `--oidc-callback-path /apps/magrathea/{network}/cb`; the network stays a part of it). The same applies to the relay
  API (`/edge/v1/…`).
- Two paths are fixed, because other parties read them at the root of the host: `/.well-known/magrathea` (the
  clients) and `/.well-known/assetlinks.json` (Android). An edge behind a shared host needs a route for them.
- One source for the redirect URI: the edge tells its real URLs to the nodes at the attachment (a small signed info
  document), and the network keeps them in the state. The server makes the `redirect_uri` of each authorization
  request from the state, and the admin registers exactly this URI at the IdP (`magrathea admin oidc show` prints
  it). An IdP compares the redirect URI exactly, so a difference is an error at the first login, not a silent fault.
- The loopback redirect of the agent has no collision. Its path is also a setting of the IdP entry (default
  `/oidc/callback`), because some organizations register a fixed pattern.

The enrollment endpoint stays on the server nodes (plan 03, pins). The edge does not proxy the enrollment and the
overlay. Thus the edge is not on the path of a running network: when the edge is down, the network operates, the
renewals and the refresh check operate. Only new logins through the HTTPS redirect, SCIM (the IdP retries) and the
domain discovery stop.

### 4.2 Least access

The principle: the edge keeps no secret of the network and makes no decision. Each message from the edge to the
cluster is untrusted input that the cluster checks itself. Three limits of this principle: the edge sees in transit
the SCIM bearer token and the personal data in the SCIM requests (TLS ends at the edge); the host name of the edge is
the origin of the passkeys of Android; and the edge serves the landing page that reads the token of a join link. For
these three functions, the operator of the edge is a trusted party.

| The edge has | The edge does not have |
|--------------|------------------------|
| its own TLS key (the built-in ACME or files; none behind a proxy that ends TLS, §8.1) | a CA key, the signer, the credential key, the state, a Raft membership, a token hash for the enrollment |
| for each network: the network fingerprint (the trust anchor) and the last published public bundle | an overlay certificate (it is not in the Nebula network), the OIDC client secret, the PKCE verifiers |
| in-flight requests (in memory, at most 60 s), with the SCIM bearer token of each request | a database; no data on disk except its configuration (and the ACME directory, §8.1) |

What a compromised edge can do, and the limit:

| Attack | Effect | Limit |
|--------|--------|-------|
| read OIDC codes | nothing: the code needs the PKCE verifier and the client authentication, both only on the server; `state` is bound to the device keys | – |
| drop or delay messages | no new logins through the edge; late SCIM changes; late logouts | the refresh check still offboards within the refresh interval; loopback and device grant still work |
| forge a logout token | not possible: the cluster checks the JWT signature with the JWKS of the IdP | – |
| steal the SCIM bearer token and forge SCIM requests | deactivations (denial of service), group changes of IdP users | the SCIM authority (question 164: only IdP users and groups; critical groups and roles are proposals); the mass brake (§6); the actor `scim:<idp>` in the audit log |
| serve a false `.well-known` | a client without a fingerprint goes to a false network | the same risk as the web PKI at the first join (question 63); a client with a fingerprint refuses it |
| change the landing page (scripts) | it can read the token in the fragment of a join link | the operator of the join host is trusted for join links (IDEA-0005); single-use tokens and the verification code limit the effect |
| use the passkey origin: a page on the host of the edge that asks for a passkey assertion, or a changed `assetlinks.json` for a false app | the attacker gets assertions of a user for the RP ID; a signature of the cluster on the file does not help (Android reads it from the host) | an assertion alone gives no session: the session is bound to the identity key of an enrolled device (ADR-0026). Accepted (question 198): with one edge for each organization, the operator is the organization; the documentation says it |

### 4.3 The channel to the cluster: a pull relay

| Way | For | Against |
|-----|-----|---------|
| (a) the edge calls the nodes | simple | the nodes need an inbound port for the edge and a credential of the edge; the edge has a network path into the cluster |
| (b) the nodes pull from the edge | only outbound HTTPS from the nodes; the edge has no credential of the network; nodes behind NAT work | a small latency (long poll); the edge must hold requests |
| (c) the edge is a Nebula host | the overlay protects the channel | the edge is in the overlay: lighthouse queries, a certificate, more attack surface |

Decision (questions 184, 204): (b). The relay is request and response, because the IdP and the browser wait for an
answer (SCIM needs the resource in the answer, back-channel logout needs HTTP 200, the callback shows a result page):

![The pull relay between the edge and the cluster](diagrams/32-relay.svg)

- The nodes sign each request with their node API key (`api_pubkey`). The edge knows the node keys from the
  published manifest chain, and checks the chain against the configured fingerprint. A node that is not in the
  current manifest gets HTTP 403.
- The nodes check the TLS key of the edge with the web PKI, and optionally with a pin in the state (`edge.spki`).
- More than one node polls (all credential nodes). The edge gives each request to one node (a lease of 10 s; then it
  gives it to another node). The answer has the request ID; the edge takes the first answer.
- Two nodes can thus get the same request. The request ID of the edge goes into the command of the state, and the FSM
  applies each request ID only one time (the second node gets the stored answer). Else a SCIM `POST` makes two users.
- The cluster keeps the `jti` of each logout token until its end, against a replay.
- Publish: the nodes put the public bundle (the descriptor, the data of the landing page, `assetlinks.json`, the
  hashes of the SCIM tokens for a pre-filter, the rate limits) with `PUT /edge/v1/bundle`, signed. The edge keeps the
  bundle with the highest revision that has a valid signature.
- A later optimization: one long-lived HTTP/2 stream instead of the long poll, with the same messages.

The relay address is a setting. The messages of the relay are signed by the node keys, and the nodes check each
request themselves; thus the relay does not depend on its transport:

- A separate listener for the relay API: the edge operator can bind `/edge/v1/…` to another address and port than
  the public endpoints (a private network, a Service only in the cluster). The public ingress then has no route to
  the relay API. This is the recommended hardened setup.
- A relay URL that is not the public URL: the network admin attaches the address that the nodes use
  (`magrathea admin edge attach <public URL> -relay <URL>`); it is in the state. The default is the public URL.
- Way (c) is then a deployment, not a function of the edge: an operator can run the edge on a host that is an
  enrolled device and use its overlay address as the relay URL. The edge process has no Nebula code and no
  certificate; the host has them. The cost must be in the documentation: the host is then a member of the overlay
  that the public internet can reach. If it is compromised, each policy rule with `from any` admits it, it reaches
  the API port of the server nodes, and it can ask the lighthouses for the underlay addresses; its own outbound
  rules do not protect the network. Thus: a profile without groups, a check of the policy for `from any`, and never
  one host in more than one network. On Kubernetes, Nebula in the pod needs a tunnel device and more rights than the
  chart gives; the chart does not support it.

### 4.4 More than one network, more than one domain

One edge instance belongs to one organization (question 199). It serves all networks of this organization (for
example `prod`, `dev`, `ops`) on one or more host names, also in different domains of the organization. An edge for
other organizations is a second instance: the edge has no data of a network on disk, so an instance is cheap, and a
fault in one instance does not go to another organization. A Kubernetes operator that makes one instance for each
organization is IDEA-0005.

- Three objects: the hosts of the edge, the networks, and the attachments (host, network name). A host can have more
  than one network. A network can be on more than one host (for example `join.example.org` and `magrathea.example.org`,
  §5.1). Each host has its own TLS certificate (§8.1).
- The network is always in the path: `https://join.example.org/n/prod/oidc/callback`,
  `https://join.example.org/n/prod/scim/v2/…`. A host with one network uses the same paths. Thus a second network
  changes no URL (the redirect URIs and the SCIM URLs are registered at the IdP, and a change there is expensive).
- The edge operator adds an attachment: `magrathea edge network add -host join.example.org -name prod -fingerprint <fp>`
  (or the Helm values). The network admin attaches the network: `magrathea admin edge attach
  https://join.example.org/n/prod` (a change set with the risk class high). Both must agree; the nodes then publish and
  poll.
- The discovery document of a host lists only the networks that opt in (question 200): the attachment has the flag
  `listed` (default off). A network that is not listed is reachable by its name (`magrathea join example.org/ops`) or
  by a descriptor. Thus the names of the networks of an organization are not public by default. A name is not a
  secret: the access control is the enrollment.
- One origin for all networks of a host: the edge serves only its own pages (from the binary). A network supplies
  data, never HTML or scripts, and the edge escapes each text of a network. A page of one network can thus not read
  the token or the code of another network.
- No mix-up between the networks: the redirect URI has the network, and the IdP compares it exactly; `state` is bound
  to the network and to the device keys; a node checks the SCIM token of its own network. The passkeys of the
  networks of one host have the same RP ID, but each network checks only its own credentials.
- Each network is its own client at the IdP (its own redirect URIs and its own SCIM target). One IdP application for
  more than one network is not supported: the networks are different trust domains.
- Isolation: a queue, a rate limit, a size limit and a limit of waiting connections for each network; a node of
  network N can poll only the requests of N. The TLS server name must be equal to the `Host` header. An unknown host
  or network gives the same answer (404). The edge logs no request bodies.

## 5. Onboarding through a domain

### 5.1 Discovery

The user enters `example.org` in the client (the app, `magrathea join example.org`, the GUI). The client (question 186):

1. downloads `https://example.org/.well-known/magrathea`. The web server of the organization can serve the file, or
   redirect to the edge (only to HTTPS; at most 3 redirects). If not found:
   `https://magrathea.example.org/.well-known/magrathea` (a convention: a CNAME to the edge). No discovery through DNS
   alone (no DNSSEC in most networks: weaker than the web PKI).
2. checks the descriptor: the signed manifest chain (question 63). With a known fingerprint (from a QR code, a file,
   MDM), the chain must start at it. Without one: trust on first use through the web PKI; the confirmation screen
   says "not verified – compare the fingerprint `XXXX-XXXX` with your IT".
3. shows the confirmation screen (plan 03: the organization, the endpoints, the effects such as DNS or an exit node)
   and the methods that the network offers: `oidc`, `request`, or both. With more than one listed network, the user
   selects the network first. `magrathea join example.org/prod` selects the network directly (also a network that is
   not listed).

The descriptor (no token):

```json
{
  "v": 2, "kind": "discovery", "domain": "example.org",
  "networks": [{
    "network": "acme-prod", "display": "ACME Corp",
    "fingerprint": "sha256/…", "manifest_chain": ["…"],
    "endpoints": ["https://lh1.example.org:4242", "https://lh2.example.org:4242"],
    "pins": ["sha256/…"],
    "methods": ["oidc", "request"],
    "oidc": { "display": "ACME SSO" },
    "edge": "https://join.example.org/n/acme-prod",
    "sig": "…"
  }]
}
```

Each network entry has its own signature (a node key of that network, as the other descriptors of plan 03); `oidc`
is for the display only (plan 03). The outer document has no signature: the networks are different trust domains,
and the edge has no key.

### 5.2 Without OIDC and without SCIM: request access

The default is off (question 187): the admin turns it on for each network (`well_known.request_access on`). Anybody
who knows the domain can send a request (ADR-0027).

1. The client makes its keys and sends `enroll(no token, public keys, proof of possession, device data, claimed name,
   claimed e-mail)`. The name and the e-mail are not verified; all UIs show them as "claimed".
2. The server records a pending access request: no IP, no certificate, a strict rate limit, the end after 7 days
   (plan 03).
3. The client shows the device code (`K7Q-2LM`) and "Tell this code to your IT". It polls with signed requests.
4. An approver sees the request (TUI, GUI, Android, MCP proposal) and compares the code through another channel. The
   approver selects: a new local user (the request becomes an invitation: a new user, the device, a mode), an
   existing user, a profile, or deny. A new local user is a change set (the risk as an invitation).
5. The server allocates the IP and issues the certificates. A new local user then sets the credentials on this
   device (ADR-0026).

### 5.3 With OIDC

![The enrollment with OIDC](diagrams/32-oidc-enroll.svg)

1. The client makes its keys and calls `BeginOidcEnroll(public keys, proof of possession, device data, flow)` on a
   node (pinned connection). The node makes `state` (bound to the device keys), `nonce` and the PKCE verifier.
2. The node answers with one of: the authorization URL with the redirect URI of the loopback of the agent (desktop,
   Android Custom Tab) or of the edge (by default `https://join.example.org/n/prod/oidc/callback`; Android App Links,
   browsers on other hosts); or a device grant: the user code, the verification URL and a QR code (TUI, CLI,
   headless).
3. The user logs in at the IdP. The code comes back through the agent (loopback) or through the relay of the edge.
   With the device grant, the node polls the token endpoint itself.
4. The node exchanges the code, checks the ID token (`iss`, `aud` against the client of this flow, `nonce`, the
   signature, `azp`) and keeps only the declared claims (`keep`, §7).
5. The node finds the user by the key (question 193): the issuer and one claim. The default claim is `sub` (the
   standard says that it is stable and never used again; the issuer of Entra ID has the tenant). The admin can select
   another claim for each IdP (`key`, for example `oid` of Entra ID or an employee number), to have the same key as
   SCIM or other applications. The claim must be there and must be a string, else the login is refused; the key of an
   IdP can not change while the IdP has users; the review warns for a claim that can change or move to another person
   (`email`, `preferred_username`). If the user does not exist: just-in-time provisioning (a new OIDC user; the login
   from a claim, made into a DNS label; on a collision, a suffix and a warning).
6. The node evaluates the identity rules (§7): a `deny`, the groups of the user, and for this new device the mode
   and the profile (`auto`, `auto-restricted`, `approval`, `holding`). With the device grant, the phishing
   countermeasure of plan 03 applies (the confirmation on another device of the user).
7. The node stores the refresh token (encrypted) and the IdP proof (§2), allocates the IP and issues the
   certificates.

Without quorum (question 210; this narrows plan 03 and plan 08, G3): a new device of a user that the state knows
and that is not lapsed gets only the bootstrap certificate and waits as pending. It becomes active when the quorum
is back and the voters signed its entitlement (ADR-0052). The devices that exist renew as before. The first login
of a new user, a resume after a lapse and the storage of a new refresh token are writes to the state: they need
quorum, and the client shows a clear error. The full enrollment without quorum (voter-signed entitlements of OIDC
users; the signer checks the ID token) is IDEA-0021.

"Enroll first, log in later" (ADR-0026) stays: a device enrolls with a `holding` token, then `magrathea login` does
the steps 1 to 7 for the device that exists.

### 5.4 With OIDC and SCIM

SCIM does not authenticate a person. Thus SCIM is only available together with OIDC (question 188). SCIM adds:

- Pre-provisioning: the IdP makes the users and the groups in Magrathea before their first login. The admin can set
  `oidc.require_provisioned on`: an OIDC login of a user that SCIM did not make is `deny`. Thus the assignment of the
  application in the IdP decides who can join.
- Matching: the SCIM user has an `externalId`. The admin configures the claim that has the same value
  (`scim.match_claim`, for example `oid` for Entra ID, `sub` for Okta). The first login connects the OIDC identity
  to the SCIM user.
- Groups: with SCIM, the IdP groups come from SCIM (authoritative), not from the claims. The identity rules use
  `user.idp_groups` in both cases (§7).
- Offboarding at once: `active=false` → the user lapses (§2.4, the reason `scim`); a resume needs SCIM `active=true`
  and a login. `DELETE` → the user is disabled; the removal follows the rules of question 176.

The onboarding flow is the same as §5.3.

### 5.5 Invitations

Question 203:

- The invitation link without a token: for a network with OIDC, an invitation needs no secret:
  `https://join.example.org/n/prod/j`. The organization puts it into a mail, the intranet or a QR code. The landing
  page is the page of the join link (ADR-0019), with a descriptor without a token. It also works for a network that
  is not listed.
- A phone with the app: the link opens the app (App Links), the app shows the confirmation screen (§5.1) and starts
  the OIDC login (§5.3). Without the app: the page shows the installation; then the user opens the same link again.
- A desktop: no link can open the client (no custom URL scheme, ADR-0024). The page shows the command
  `magrathea join example.org/prod` and gives a join file without a token.
- The link has no secret, so nobody can steal an access with it. It can be a pattern for phishing (a link to a
  network of an attacker with a similar name). The protection is the same as for each join: the client never enrolls
  automatically, and the confirmation screen shows the domain, the fingerprint and the effects.
- An invitation of a local user stays the join link with a token (plan 03): no IdP authenticates the person.
- Magrathea sends no mail. The admin UIs show the link, the QR code and a text to copy.
- No list of networks by the permissions of a user: it needs a login for the full organization and a decision
  outside the networks; the edge makes no decision, and no network trusts the login of another network. The
  invitation names the network, and the app portal of the IdP can show to each user the links of the networks that
  the IdP assigned (not verified for each IdP). A user who selects a network without access gets a clear message
  from the rules (`deny`).
- Not in Phase 7: the name of the network through the installation from an app store (IDEA-0019).

## 6. SCIM 2.0 (optional, with the edge)

- The endpoints: `/scim/v2/Users`, `/scim/v2/Groups`, `/ServiceProviderConfig`, `/ResourceTypes`, `/Schemas`
  (RFC 7643, RFC 7644). Filter: `userName eq` and `externalId eq` (what Entra ID and Okta send). PATCH for `active`
  and the members.
- A bearer token for each IdP; the state keeps its SHA-256 hash; the edge gets the hash for a pre-filter only; the
  node checks it again.
- Authority (question 164): only users of `kind=oidc` with the same IdP, and groups of `kind=idp`. SCIM never changes
  local users, roles, the policy, the identity rules, the server nodes or the settings.
- A change of low risk (a deactivation, a membership in a group without critical access) applies at once. A change
  that gives a group with critical access, or an admin role, becomes a proposal.
- The mass brake (question 192): more than `scim.mass_limit` deactivations (default: 10 % of the IdP users, at least
  20; the admin can change the two values and the time) in 1 h → the rest becomes one proposal for a human, and an
  alert. A false IdP configuration or a compromised edge then can not remove all users at once.
- The latency depends on the IdP: Okta sends at once; Entra ID sends in a cycle (about every 40 minutes). The refresh
  check stays the backstop in both cases.

## 7. Access control: users, groups, attributes (ADR-0055)

### 7.1 The layers

Nebula enforces only groups, host names and CIDRs in the certificates (ADR-0014: the control is on a host that the
client does not control). Thus the attributes never go into the firewall directly. They become groups when the
server issues a certificate:

![From attributes to the Nebula firewall](diagrams/32-layers.svg)

The policy language stays as it is (plan 17). The new part is the identity rules: they replace the "OIDC rules" of
plan 03 and they also make dynamic groups (a group that has the users whose attributes match). They are not only
allow rules as the policy: they have a `deny`.

### 7.2 The attributes

- `claims.*`: the claims of the last ID token or userinfo, only the claims that the line `keep` declares, each with a
  type (data minimization, and the types for the check of the expressions). Custom claims are normal claims: the
  admin adds them at the IdP (Entra optional claims or app roles, Keycloak mappers, Okta custom claims) and to
  `keep`. A claim with another type than the declared one is dropped, with a warning.
- `user.idp_groups`: the IdP-managed groups of the user (from a claim, §7.5, or from SCIM).
- `user.scim.*`: the SCIM attributes (for example the enterprise extension: `department`, `costCenter`).
- `user.login`, `user.kind`, `idp`: from Magrathea.
- Not available: device posture. It comes from the client (ADR-0014), so it must not give access.

Entra ID sends no `groups` claim when a user has more than 200 groups (it sends a reference to the Graph API).
Magrathea does not call the Graph API; the admin uses app roles, a group filter at the IdP, or SCIM.

### 7.3 The language

| Option | For | Against |
|--------|-----|---------|
| CEL (`cel-go`) | pure Go (no cgo, ADR-0004); not Turing complete; a cost limit; typed: the server checks an expression before the change set is proposed; deterministic without time functions; known from Kubernetes, Envoy, Google IAM conditions | a new dependency (about 1 MB); the syntax is new for some admins |
| Lua (`gopher-lua`) | known; flexible | Turing complete (an instruction limit is necessary); a sandbox is necessary; not deterministic (the order of `pairs`): the nodes can get different results; a review of a script is hard |
| own expression language | full control; small | more work and more bugs; each new function is a design task |
| Rego (OPA) | strong; known for policies | a large dependency; Datalog is hard for most admins; a full policy engine for a small task |
| Cedar (`cedar-go`) | analyzable; a schema; made for authorization | made for a decision at the time of the request; Magrathea needs a mapping to groups at the time of the issue; good for the admin API at a later time |

Decision (question 189): CEL for the expressions, in a small line format in the style of `.mgpolicy`. The server
type-checks each expression against the declared claims before it proposes the change set, and refuses functions
with time, random data or I/O. A cost limit for each evaluation. One node evaluates, and the result goes into the
state: the FSM does not run CEL, so two versions of the library in one cluster can not make two states.

The spike S7-4 (`plans/spikes/cel.md`) and the questions 208 and 209 add: CEL adds about 6.7 MB to the binary (not
1 MB as ADR-0055 assumed); it is behind a build tag, and the default build is one binary with CEL (ADR-0004). Only
typed claims (`string`, `bool`, `int`, `list(string)`; no `map` and no `dyn`, because a comprehension over a map has
a random order); each list result is sorted and without duplicates; a cost limit of 10⁵ for each evaluation; at
most 256 values in a list claim and 256 bytes in a string claim (for the static estimate of the cost).

### 7.4 The identity rules (draft syntax)

Three kinds of rules. `grant` and `deny` are continuous: the server evaluates them at each login, at each refresh
(§2.7) and at each SCIM change. `enroll` applies one time, to a new device.

```
# identity.mgrules
idp corp issuer "https://login.example.org" key sub login claims.preferred_username
keep corp email: string, groups: list(string), department: string, amr: list(string)

# deny: wins over all other rules
deny corp if '"blocked" in claims.groups'

# grant: which groups a user has (the union of all rules that match)
grant corp if '"eng" in claims.groups'                          give group:developers
grant corp if '"ops" in claims.groups && "mfa" in claims.amr'   give group:ops approve
grant corp if 'claims.email.endsWith("@contractors.example.org")'  give group:contractors

# grant: the groups directly from a claim (only groups that are IdP-managed, §7.5)
grant corp give groups from 'claims.groups.filter(g, g.startsWith("vpn-"))'

# enroll: the mode and the profile of a new device (the first rule that matches)
enroll corp if 'claims.department == "finance"'  mode auto-restricted profile office
enroll corp if '"eng" in claims.groups'          mode auto
enroll corp                                      mode approval

# dynamic groups: the members are the users whose attributes match (local users too)
group oncall = 'user.kind == "oidc" && "oncall" in user.idp_groups'
```

The meaning (question 191):

- `deny` wins: the user can not enroll, and a user that exists lapses (the reason `rules`, §2.4).
- `grant`: a user gets the union of the groups of all matching rules. The order has no effect. The mark `approve`
  makes the first membership of a user in this group a proposal for an approver (§2.7).
- `enroll`: the first matching rule gives the mode and the profile of a new device. These are the only rules with an
  order: a device has one mode and one profile. No matching `enroll` rule → the user can not enroll. The modes never
  change a device that is enrolled (§2.7).
- A missing claim never opens access. In CEL, an expression on a claim that is not there is an error, not `false`.
  An error in a `deny` rule denies; an error in a `grant` or `enroll` rule does not match. Each error makes a metric
  and a line in the audit log, and the review of a rule change shows the users with errors. Example: Entra ID sends
  no `groups` claim above 200 groups; the `deny` rule above then denies, and does not let the blocked user in.
- Without quorum (an enrollment by rule, §5.3): the node evaluates with the rules of its replica.
- A change of the rules is a change set. The review (plan 11, effects) evaluates the new rules against the stored
  attributes of all known users and shows the difference ("+12 users get `group:ops`", "3 users lapse"). Because the
  rules also act on future users, a rule that gives a group with critical access has the risk class high at least.
- Roles from claims, as a proposal (question 190): `grant corp if '<CEL>' give role:approver`. The rule never gives
  the role directly. The first time that it matches for a user and a role, the server makes a proposal with the risk
  class critical, and a human with the right to give this role approves it (plan 19). After that, the role has the
  source "IdP". When the rule does not match any more, the server removes the role at once (fewer rights need no
  approval), with an audit event. A new match needs a new proposal. A rejected proposal is not made again while the
  claims of the user stay the same. The role `owner` never comes from a claim: the invariant needs a local owner
  (ADR-0026), and the IdP must not get the full control of the network. The same applies to SCIM (question 164).

### 7.5 Groups directly from a claim

Question 205. A `grant` with `give groups from '<CEL>'` has an expression that gives a list of strings: the group
values of the IdP for this user. The admin does not write one rule for each group.

- The IdP fills only groups that the admin marked as IdP-managed. Such a group has two names: the name in Magrathea (a
  DNS label, plan 15) and the value that the IdP sends (`idp_value`: a name, a path, or an ID, as Entra ID sends by
  default). A value of the claim that matches no IdP-managed group gives nothing. Thus the IdP can never put a user
  into a local group (for example `ops`), also when a person makes a group with this name at the IdP. The policy can
  use the group before it has a member.
- The same model applies to SCIM (§6): a SCIM group has an ID and a display name, and it fills only a group of the
  kind `idp`. A group has one source: local, the claims of one IdP, or SCIM.
- The server makes no automatic change of a name (two values of the IdP could become one name). Reserved names are
  refused (plan 15). A membership in a group with critical access is a proposal (§2.7).
- A limit for the number of groups: the groups go into the certificate. A user gets at most `oidc.max_idp_groups`
  groups from the IdP (default 16, question 209); more is an error for this user, with an alert. The server also
  refuses a certificate above 1100 bytes (above it, the Nebula handshake is fragmented on many paths; spike S7-4),
  and the review warns for an IdP-managed group name longer than 32 characters.
- Each change of a membership from a claim is an audit event (the actor `idp:<idp>`). A change of a group at the IdP
  changes the access in the network within the refresh interval, without a review in Magrathea: this is the purpose,
  and the mark "IdP-managed" is the agreement of the admin.

Candidates: a value of the IdP that matches no IdP-managed group is a candidate. The candidate list is a view, not
new state: the server computes it from the values that it keeps for each user.

- The list shows the value, the IdP and the number of users that have it, with the highest number first, in pages.
  It is in the CLI (`magrathea admin idp groups -candidates`), the web GUI and MCP (read only).
- Adopt: the admin selects a candidate and gives the name in Magrathea. This is a change set; the review shows the
  users that become members, and the membership applies at once from the stored values. A new group has no policy
  rule, so the adoption alone gives no access. An AI tool can propose an adoption through MCP; a human approves it.
- The values come from outside. Where users can make groups at the IdP, a user can put a text before an admin (for
  example a group `ops-admins`). The UIs escape the text and limit its length, and the number of users shows a group
  of one person.
- Data minimization: the server keeps for each user only the result of the expression, after its filter, not the
  full claim. Without a filter, the state has each group of each user (also groups without a relation to the
  network), on each node and in the backups, and the candidate list is the full directory. Thus the documentation
  recommends a filter, and the review warns when a rule has none.

### 7.6 Where the decisions are enforced

| Decision | Enforced by |
|----------|-------------|
| network access (which host to which host, port) | Nebula, from the groups in the certificate (plan 17) |
| which groups a user gets | the server, at the issue of the certificate (identity rules) |
| whether a user is live | the server: the lapse in the state, read at the renewal (§2.2), and the blocklist (§2.4) |
| admin functions | the server, with the roles and the session (plan 13); OIDC only gives the login |

## 8. The hosting of the edge

The edge has no data of a network on disk. Thus all targets are simple.

| Target | Content |
|--------|---------|
| systemd (`magrathea install`) | the same procedure as for the agent and the server: `magrathea install` with the edge role writes the unit (embedded, from `contrib/`), the user and the directories. Not tested on a host that is not NixOS until a test exists |
| NixOS module | `services.magrathea.edge`, the same unit as `contrib/` (keep them equal), systemd hardening; TLS: the built-in ACME, or the files of `security.acme` |
| Kubernetes (Helm chart) | a Deployment with 1 replica, a Service, and one of: an `HTTPRoute` (Gateway API; it attaches to a Gateway that exists, and the chart never owns the Gateway) or an `Ingress` (class name, TLS secret, annotations of the user; nothing for one specific controller). The hosts and the networks in a ConfigMap; a strict CSP header; a NetworkPolicy without egress (the nodes come to the edge). A release needs only the rights of its namespace: no CRD, no cluster role |
| OCI image | the same image as the server, the command `magrathea edge`, for Docker or Podman |
| on a server node | for small networks: `magrathea edge` as a second process on the host of a server node, with its own user and its own systemd unit, and the same pull relay through `localhost`. Not a flag of the server process: a parser for the public internet does not go into the process that has the state (the same reason as the separate signer, ADR-0045) |
| static only | `magrathea admin public export` (IDEA-0005): only the descriptor and the landing page as files for any web server; no OIDC callback, no SCIM |
| Kubernetes operator | not in Phase 7 (question 202): IDEA-0005. An operator has nothing to reconcile (the data that changes comes from the nodes through the relay), it needs CRDs and rights in the full cluster, and it is a second program |

### 8.1 TLS: three modes

Question 201:

| `tls.mode` | For | How |
|------------|-----|-----|
| `acme` | systemd, NixOS, one container | The edge gets its certificates itself. Optional. Challenges: TLS-ALPN-01 (port 443) and HTTP-01 (port 80) only; no DNS-01 (it needs code for each DNS provider, and the hosts are a fixed list). Each ACME CA: the directory URL is a setting (default Let's Encrypt), and the admin accepts the terms of the CA with a flag. Certificates only for the configured hosts. |
| `files` | cert-manager, certbot, `security.acme` | The certificate and the key from files; the edge reads them again after a change. |
| `proxy` | Kubernetes behind a Gateway or an Ingress (the default of the chart) | The edge speaks HTTP; the proxy ends TLS, usually with a certificate from cert-manager. |

- `acme` needs a state directory: the account key, the certificates and their keys must stay after a restart, else
  the rate limits of the CA stop the issue. This is the one exception to "no data on disk"; the directory has no data
  of a network. `acme` is for one instance only, and it is off in the Helm chart.
- `proxy` makes the proxy a trusted party: it sees what the edge sees (§4.2), also the SCIM tokens. The connection
  from the proxy to the edge is HTTP in the cluster. The hardened setup is a TLS passthrough with `files`; it is
  optional, because the support depends on the controller.
- In the mode `proxy`, the edge can not compare the TLS server name with the `Host` header (§4.4): the proxy matches
  the hosts. The edge takes the address of the client from the forwarded header only when the request comes from a
  configured address of the proxy; else its rate limits have no effect.
- Each proxy must: wait 60 seconds or more for an answer (the long poll of the nodes), route the two fixed
  `.well-known` paths and the paths of the relay, and not change the body of an answer.

High availability (question 185): a request must reach a replica that a node polls. With 1 replica and a fast
restart, an outage stops only new logins through the edge and delays SCIM (the IdP retries). This is acceptable for
the first release. The edge keeps the waiting requests behind one internal interface.

More replicas (**changed by ADR-0064, release 0.31:** the replicas share the requests between them, without an external
queue; plan 38 §2.6; the rest of this paragraph is the earlier plan): the replicas share the requests through NATS. Its
request and reply with a timeout is the model that the relay needs, and its Go client is small. The Helm chart can
deploy NATS, or use a NATS that exists. NATS then sees each request (with the SCIM bearer tokens and the personal data):
it is a trusted party as a proxy that ends TLS, it needs TLS and authentication, and it runs without persistence. Kafka
and Redis as the queue are not planned: IDEA-0020.

ADR-0024: we do not operate a central service. The edge is software that each organization runs (or a provider, with
one instance for each organization). A hosted edge by the Magrathea project is not part of Phase 7.

## 9. The other items of Phase 7

- The signed manifest chain in `.well-known`: §5.1 (question 63).
- Android passkeys: the RP ID is the host of the edge (`join.example.org`); `assetlinks.json` from the edge; the server
  makes the challenge and checks the assertion. The edge is then a trusted party for the passkeys: §4.2 (question
  198).
- "Continue in app": the landing page `/j` on the edge; the spike for the intent URL first (plan 05).
- The web GUI on the server nodes: needs a TLS certificate that browsers trust and an HTTPS redirect URI. The redirect
  URI is on the node itself (ACME). A redirect through the edge is not designed: a browser on another host has no
  device key that `state` can be bound to.
- MCP through Streamable HTTP with OAuth 2.1: the MCP endpoint stays on the server nodes (the relay is not for
  streams). The authorization server is the Magrathea server; the login there is local or OIDC. A spike for MCP
  clients and TLS first (plan 05). MCP through the edge for hosted AI tools, and the AI and API catalogs: IDEA-0018.
- Push (FCM, UnifiedPush): only a signal, never data (ADR-0024). It does not use the edge.

## 10. Releases

| Release | Content |
|---------|---------|
| spikes | S7-1 the "Continue in app" intent URL, and the loopback redirect in an Android app; S7-2 MCP clients and TLS; S7-3 the IdP matrix of §2.10 (Keycloak in a VM test; Entra ID, Google and Okta by hand); S7-4 CEL: the determinism, the cost limit, the size of the binary; the number of groups that a Nebula certificate can have |
| 0.21 | OIDC without the edge: the IdP configuration, the client types, the login for admins (CLI, TUI, local GUI, MCP over stdio), the enrollment (loopback, device grant, Android Custom Tab), just-in-time users, the identity rules with CEL, the liveness (the refresh check, the browser check, the device state `lapsed`, lapse and resume). A VM test with Keycloak. |
| 0.22 | The edge: `magrathea edge`, the pull relay, the networks and the domains of one organization, `.well-known` with the signed chain, the discovery by domain, request access, the HTTPS redirect URI, back-channel logout, the Helm chart, the NixOS module. |
| 0.23 | SCIM 2.0 through the edge (with the mass brake); the Helm parts of §8. The Android parts (App Links, "Continue in app", the invitation link without a token, passkeys) are IDEA-0022 (question 218). |
| 0.24 | Not planned (questions 219 to 221): push is in IDEA-0022, the web GUI on the server nodes is IDEA-0023, MCP through Streamable HTTP is IDEA-0024. Phase 7 ends with release 0.23. |
| 0.31 | More than one replica of the edge; the replicas share the requests between them (ADR-0064, plan 38; earlier: NATS, §8.1). Not necessary for the exit of Phase 7. |

Each new function gets a feature gate (plan 23), because 0.15 and later run in a network that is in use.

## 11. Release 0.21: the steps and the technical defaults

The spikes S7-3 and S7-4 and the questions 208 to 211 are done. The steps of release 0.21, each one commit (or a few),
each new operation and command behind the feature gate (plan 23):

- (a) The IdP configuration and the login of admins with OIDC.
- (b) The enrollment with OIDC (loopback, device grant) and the users that the first login makes.
- (c) The identity rules in CEL (`grant`, `deny`, `enroll`, groups from a claim, dynamic groups).
- (d) The liveness: the refresher, the lapse and the resume, the device state `lapsed`, the browser check.
- (e) A VM test with Keycloak (the setup of the spike S7-3), the documentation, the status.

### 11.1 Step (a): technical defaults (decided by the agent, 2026-11-30)

- **The state** (a new state migration): the table `idps` (the ID, the name, the issuer, the claim of the user key
  (default `sub`), the claim of the login (default `preferred_username`), the coupling, the settings of §2.9 as
  JSON) and `idp_clients` (the IdP, the kind `browser`, `device` or `web`, the client ID, the authentication
  `none`, `secret` or `private_key_jwt`, and the secret sealed to the credential key). The users get the columns
  `idp_id` and `idp_key` (unique for each IdP); `users.kind` has `oidc` already.
- **The operations** (59 to 61, behind the gate): `PutIdp` and `RemoveIdp` (risk critical: a new way to log in;
  `RemoveIdp` only without users of the IdP; the issuer of an IdP with users does not change), and `SetUserIdp`
  (critical: the account of an IdP for a user, unique for each IdP; for a user with a role only an owner, as
  `SetUserRoles`; `RemoveUser` frees the account). The roles: owner or admin. The frontend seals the client secret
  to the public credential key (`GetCredentialKey`), as the credentials of the users (ADR-0050): the secret is
  never in plain text in a change set, a review or the audit log. The client auth is `none` or `secret` in this
  release; `private_key_jwt` is later.
- **Discovery and keys**: a credential node fetches the discovery document and the JWKS of the issuer (HTTPS, the web
  PKI) when it needs them and keeps them in memory (at most 1 hour; again at an unknown `kid`). They are not in the
  state: the state machine never verifies an ID token.
- **The login** (new RPCs of the auth service, only on credential nodes, question 211): `BeginOidcLogin` (the IdP,
  the flow `loopback` with the port of the frontend, or `device`) gives the authorization URL or the user code of the
  device grant, and a challenge; `CompleteOidcLogin` (the challenge, the `state` and the code, or a poll of the
  device grant) gives the session. The node seals `state`, `nonce`, the PKCE verifier and the device code to the
  credential key in the challenge, and signs it (purpose `oidc`; as the passkey challenges): each credential node
  accepts it for 10 minutes, also after a failover of the frontend; the frontend can not read the secret part. The
  challenge is bound to the device key and the operating-system user of the request (ADR-0027); a node completes a
  login only once (the state in memory until its end). PKCE (S256) in each flow, also in the device request (spike
  S7-3). The node checks the ID token (`iss`, `aud`, `azp`, `nonce`, the signature, `exp`) and finds the user by
  (`idp_id`, the key claim): only a user that exists and is active; the first login that makes a user is step (b).
  The redirect URI is `http://127.0.0.1:<port>/oidc/callback`; the frontend completes the login in the handler of
  the redirect and shows the result in the browser. `WhoAmI` gives the names of the IdPs.
- **The session**: as a password login, with the method `oidc:<idp>`; a step-up is a new OIDC login with `max_age=0`
  (`auth_time` must be newer than the request). The roles come only from Magrathea (plan 32 §7.4). Changed by S-545
  of SR-2026-12-26 (plan 30): a new login through an IdP gives the step-up of 10 minutes only when `auth_time` is at
  or after the begin of the flow (the same check as the step-up, `authInFlow`); a login with a live IdP session and an
  older `auth_time` gives a session without a step-up.
- **The frontends**: `magrathea login -idp <name>` (the loopback flow: the CLI listens on `127.0.0.1` on a random port
  and opens the URL, or prints it with `-no-browser`; `-device` for the device grant); the TUI and the local web GUI
  offer the same; MCP over stdio uses the session of the CLI. `magrathea admin idp put|list|show|remove`,
  `magrathea admin user idp <login> [<idp> <key>]` and the GUI (Advanced) configure the IdPs and the accounts;
  `admin idp show <name>` prints the redirect URI to register at the IdP.
- **Libraries**: `github.com/coreos/go-oidc/v3` (the ID token and the discovery) and `golang.org/x/oauth2` (the code
  exchange, PKCE, the device grant; already a dependency): pure Go (ADR-0004).

### 11.2 Step (c) before step (b): the identity rules (decided by the agent, 2026-11-30)

Step (c) comes before step (b): an enrollment with OIDC needs an `enroll` rule (§7.4: without a matching rule, the
user can not enroll), and the users that the first login makes get their groups from the `grant` rules.

- **The text**: the line format of §7.4 without the line `idp`: the operation `PutIdp` configures the IdPs (step a).
  The lines are `keep`, `deny`, `grant` and `enroll`; `give role:` and the dynamic groups (`group … = '…'`) are refused
  in this release. An expression is in single quotes (CEL uses double quotes for the strings). A claim name is a CEL
  identifier. Limits: 64 KiB of text, 500 rules, 1024 bytes for each expression, 32 kept claims for each IdP.
- **The operation** 62 `SetIdentityRules` (critical; owner or admin; state migration 38, `networks.identity_rules`).
  The state machine parses the lines (the package `identity`, without CEL) and checks the names: each IdP, each group
  and each profile exists; an IdP that the rules name can not be removed. The server node type-checks the CEL
  expressions in the preview and at the submit (the package `identity/rules`); the state machine does not run CEL.
- **The build tag**: `identity/rules` has CEL without the tag `nocel`, and not in the builds without the server (the
  MIPS targets, as `cmd/magrathea/server_unsupported.go`); there `Compile` refuses the rules.
- **The evaluation** (question 209): only the kept claims with their types (a wrong type or a value above the limits
  is dropped, with a warning); the variables `claims.<name>`, `user.login`, `user.kind` and `idp`; a cost limit of
  10⁵; the list results sorted and without duplicates; at most 16 groups from the IdP. In step (c), a `deny` rule
  refuses the login with OIDC; the groups and the enrollment use the rules in step (b).
- **The frontends**: `magrathea admin idp rules show|set|test` (`test` evaluates a file for the claims of an ID token
  on this device, without the network), the web GUI (Advanced, "Identity rules").

### 11.3 Step (b): the enrollment with OIDC (decided by the agent, 2026-11-30)

- **The descriptor**: a join descriptor without a token (`Descriptor.token_hash` empty, `oidc_display` the name of
  the IdP), signed by the node as each descriptor; `MakeJoinDescriptor` with `idp` (an owner or admin; valid 365
  days, at most 3 years). Not a secret. `magrathea admin idp descriptor`, the web GUI (a download).
- **The client**: `magrathea join` and `magrathea up` with a descriptor without a token enroll with the IdP (`-idp`
  selects another IdP, `-device` the device grant, `-no-browser`). The body (`EnrollBody.idp`, no token) is signed
  by the new device key; the challenge is bound to the hash of the signed body (no device yet). The node that began
  the flow completes it. The package `oidcflow` has the loopback listener and the poll of the device grant for the
  login and the enrollment.
- **The RPCs** `BeginOidcEnroll` and `CompleteOidcEnroll` of the enrollment service (without a device signature, with
  the rate limits of the enrollment), only on a credential node.
- **The command** 40 `EnrollOidcDevice` (node-signed, only a credential node): the device as `EnrollDevice` (the same
  checks of the name, the keys and the address), the IdP, the account, and the user: an existing active user of the
  account, or a new user (kind `oidc`; the state machine gives the first free login from the base: `base`,
  `base-2`, … `base-99`; the groups of the `grant` rules without `approve`). The server makes the base from the login
  claim (the part before `@`, lower case, other characters as `-`), else `user-<key>`; the display name from the claim
  `name`, the email from `email`.
- **The rules**: without rules, or without a matching `enroll` rule, no enrollment; a `deny` refuses. A profile in an
  `enroll` rule is refused in this step: today a device belongs to a user or to a profile; the device with both (the
  user as the owner, the profile for the settings and the groups; question 195, §2.8) is a later step.
- **Open in release 0.21**: the enrollment without quorum of question 210 (a pending device with the bootstrap
  certificate until the quorum is back): in this step, the enrollment without quorum ends with an error. The groups
  with `approve`, the groups at each login, and the IdP-managed groups (`give groups from`) come with the liveness
  (step d) or later.

### 11.4 Step (d): the liveness (decided by the agent, 2026-11-30)

Step (d) has three parts, each one commit or more.

**(d1) The proof and the refresh tokens.**

- The state (a new state migration): the table `idp_proofs` (for each OIDC user: the IdP, the client kind of the
  refresh token, the refresh token sealed to the credential key as a `CredentialSecret` with the user ID and the
  credential ID `idp-refresh`, `account_at`, `seen_at`, `auth_at`, the lapse: its reason and time). The settings of
  §2.9 are columns of `idps` (each with the default of §2.9); `PutIdp` gets them.
- The scopes: `offline_access` with the coupling `account` (spike S7-3: the realm role and the client scope at
  Keycloak); none with `session`; with `login-only` the node does not keep a refresh token.
- The node command 41 `RecordIdpLogin` (a credential node): after each login, step-up or enrollment with OIDC (the
  enrollment: in the same entry as the device, `EnrollOidcDevice` gets the proof). It sets the proof (all three times
  to the time of the login; `auth_at` from `auth_time`) and the new refresh token, and it resumes a lapse whose
  reason a login resumes (§2.4).

**(d2) The lapse and the device state `lapsed`.**

- The device state `lapsed` (question 182) behind the feature gate: a state migration permits it, with the mark
  `lapsed_with_owner` (as `suspended_with_owner`). At a lapse, the `active` devices of the user become `lapsed` with
  the mark; the blocklist has their operational certificates; the entitlement is only the bootstrap one; the device
  can call the agent service, the enrollment status and the OIDC login (`callerStates`). The resume makes the marked
  devices `active` again. A disable of the user in Magrathea wins (the devices are `suspended`).
- The node command 42 `RecordIdpRefresh` (a credential node, the holder of the refresher lease): a batch of results
  for each user: a new refresh token and `account_at`, or a lapse with its reason (`refused`, `unreachable`,
  `max-age`, `rules`), or the resume of `unreachable` (with `oidc.unreachable_resume auto`).

**(d3) The refresher.**

- The refresher lease: the node command 43 `TakeRefresherLease` (a credential node; the state machine gives the lease
  when it is free or expired, for 5 minutes; the holder renews it each minute). Only the holder refreshes. A new
  holder waits until the end of the old lease.
- The loop: every minute, the users whose next refresh is due (the interval, with an offset from a hash of the user
  ID); the result of §2.5 for each answer; the brake of `oidc.mass_refusal`; the faulty state of an IdP (an alert and
  a metric); the browser check (`seen_at` + `browser_max_age`) and `auth_max_age`. Without quorum, no refresh.
- The agent: `magrathea status` and the frontends show "a login with the IdP is due in N days" 3 days before the end
  of `browser_max_age`.
- Not in step (d): back-channel logout (it needs the edge, release 0.22) and `oidc.max_verdict_age`.
- As built (d3): the refresh is due when `account_at` is older than the interval (the logins spread the times; no
  hash offset); at most 100 refreshes each minute. The brake of mass refusals and the faulty state of an IdP are in
  the memory of the refresher node: an alert (log, metric, audit event `alert.idp_faulty`), no proposal yet; after
  the brake, a restart of the node releases it. The notice of the browser check is in `whoami` and in the web GUI
  (Account), not yet in `magrathea status` and the TUI.

### 11.5 Step (e): the VM test and the status (2026-11-30)

- The VM test `oidc` (in `check`): Keycloak (the realm of the spike S7-3), a server node, the device of the owner and
  the laptop of a user of the IdP. The refresher runs every 10 s in this test (`MAGRATHEA_OIDC_REFRESH_INTERVAL`,
  only for the VM tests; the setting has at least 5 minutes).
- Found by the test: a Keycloak client needs the client scopes `profile` and `email` (Magrathea asks for them;
  Keycloak refuses unknown scopes), and a realm without TLS needs `sslRequired none` for clients that are not
  local. The documentation for admins says it.
- Question 210, as built: a new device of a known, active user that is not lapsed goes into the local queue (an
  `EnrollOidcDevice` with an address of the IP pool lease, without the proof), pending with only the bootstrap
  certificate until the replay; the replay gives it the mode of the rules. Only on a node without the guard of the
  signer: the guard (ADR-0052) accepts a queued device only with the entitlement of its token. A rule for queued
  OIDC devices in the guard would weaken ADR-0052: no such rule (question 212).
- Still in release 0.21 (question 213): the profile in an `enroll` rule (question 195), the groups with `approve`,
  and the IdP-managed groups. Later: the proposal of the brake of mass refusals.

### 11.6 The groups of the rules, approve and the IdP-managed groups (decided by the agent, 2026-11-30; question 213)

- **The groups at each login and refresh** (§2.7): the node writes the result of the `grant` rules with the IdP proof
  (`RecordIdpLogin`, the results of `RecordIdpRefresh` with new claims, and the enrollment): the groups, the groups
  with `approve`, and the values of `give groups from` (after the filter; the only stored claim values, §7.5). The
  state machine keeps the memberships that the rules made apart (the table `rule_memberships`: member, proposed or
  rejected): a group that the rules do not give any more is removed at once; a membership that an admin made stays.
  Without rules, the rules give nothing.
- **approve**: the first membership of a user in such a group is a proposal (`proposed`), not a membership. An owner
  or admin decides with the operation `DecideRuleMembership` (risk high); a rejection stays while the rule gives the
  group; when the rule stops, the record goes, and a new match is a new proposal. `magrathea admin idp memberships`
  lists the proposals; `admin idp membership approve|reject <login> <group>`; the web GUI (Advanced).
- **IdP-managed groups**: a group gets an IdP and a value (`SetGroupIdp`, risk high; the value is unique for each IdP;
  only a group without user members). Its members are the users of the IdP whose stored values have the value; an
  admin does not set them. `magrathea admin idp candidates <idp>` lists the values without a group, with the number
  of users (the most first); `admin group idp <group> <idp> <value>` marks a group (also a new one: the adoption).
- **A profile in an `enroll` rule** (question 195): the device has the user as the owner and the profile: the profile
  gives the settings (the lifetimes, the outage budget, the flags) and its groups, the user the liveness and the user
  groups.

## 12. Release 0.22: the steps and the technical defaults

The design of the edge is decided (§4, §5.1, §5.2, §8; questions 183 to 187, 198 to 204). The steps of release 0.22,
each one commit (or a few), each new operation and command behind the feature gate:

- (a) `magrathea edge`: the configuration (the hosts, the attachments, the paths, the TLS modes `files` and
  `proxy`), the public endpoints from the published bundle, and the relay API with the checks of §4.3.
- (b) The cluster side of the relay: the attachment (`magrathea admin edge attach`), the publish of the bundle, the
  poll of the credential nodes, the request IDs in the state (each one applied one time).
- (c) OIDC through the edge: the HTTPS redirect URI (the client `web`), back-channel logout (the `jti` against a
  replay, `oidc.logout_effect`).
- (d) The discovery by domain (`magrathea join example.org[/network]`, the descriptor of §5.1) and the access request
  (§5.2).
- (e) The hosting: the NixOS module, the unit in `contrib/` and `magrathea install`, the Helm chart, the TLS mode
  `acme`; the VM tests, the documentation, the status.

### 12.1 Step (a): technical defaults (decided by the agent, 2026-11-30)

- **The configuration**: a YAML file (`magrathea edge -config <file>`), as the configuration of a server node: the
  hosts (`name`, the TLS mode and its files, a path prefix), the attachments (`host`, `network`, `fingerprint`,
  `listed`), the paths of §4.1 (with `{network}`), the listener of the relay API (default: the public listener), the
  addresses of a trusted proxy (`proxy.trusted`), and the limits. The edge reads it at the start and at SIGHUP.
- **The relay API** (`/edge/v1/<host>/<network>/…`, protobuf over HTTPS (`magrathea.edge.v1`); each request of a node
  signed with its node key, the signed request of plan 16 with the node field `edge:<host>/<network>`, so a request
  for one attachment is not valid for another): `PUT bundle` (the bundle, signed by a node key of the network:
  the edge keeps the bundle with the highest revision and a valid signature (purpose `edge-bundle`), and it checks the
  manifest chain against the fingerprint of the attachment), `POST poll` (a long poll of at most 55 s: the waiting
  requests, each with an ID and a lease of 10 s), `POST answer/<id>` (the first answer wins). A node that is
  not in the current manifest of the bundle gets 403; before the first bundle, the edge accepts a bundle whose chain
  starts at the fingerprint.
- **The public endpoints** in (a): `/.well-known/magrathea` (the networks of the host with `listed`, each entry with
  the signature of the bundle), `/n/<network>/.well-known/magrathea` (one network, also a network that is not listed),
  `/j` and `/n/<network>/j` (the static landing page from the binary), `/.well-known/assetlinks.json` (from the bundle;
  empty before release 0.23). The relay endpoints of OIDC and SCIM follow in (c) and in release 0.23.
- **The limits** (each network): at most 100 waiting requests, a body of at most 64 KiB, a rate limit for each client
  address (20 requests each second, burst 40); the answer to a request that no node takes in 30 s is HTTP 503.
- **No disk**: the edge keeps the bundles and the waiting requests only in memory; after a restart, the nodes publish
  again (each minute, and at each change).

### 12.2 Step (b): technical defaults (decided by the agent, 2026-11-30)

- **The attachment**: operation 65 `SetEdgeAttachment` (risk high; owner or admin; state migration 44,
  `edge_attachments`): the public URL `https://<host>[<prefix>]/n/<network>`, the relay URL `https://<host>[:<port>]`
  (no path; default: the origin of the public URL), an optional pin of the TLS key of the edge (the SHA-256 of the
  SPKI; then the nodes check only the pin, else the web PKI). `magrathea admin edge list|attach|detach`, the web GUI
  (Advanced).
- **The relay of a node**: each credential node runs, for each attachment, a publisher (the bundle each minute: the
  manifest chain, a descriptor without a token for 30 days, the methods) and a poller (the long poll, a pause of 10 s
  after an error). The node key signs the requests and the bundle: the signer permits the purposes `request` and
  `edge-bundle` for the node key. A request of a kind without a handler gets 404 (the handlers: steps c and d).
- **The request IDs in the state** (each one applied one time, §4.3) come with the first request that writes to the
  state (the access request, step d; SCIM, release 0.23).

### 12.3 Step (c): technical defaults (decided by the agent, 2026-11-30)

- **The flow `web`** (the HTTPS redirect URI of §3): `BeginOidcLogin` and `BeginOidcEnroll` with the flow `web` use
  the client `web` of the IdP and the redirect URI `<public URL of the edge>/oidc/callback` (the first attachment of
  the network; the edge path `paths.oidc_callback` must be the default). The browser can be on any device. The edge
  relays the callback to a credential node; the node seals the code to the credential key and writes it with the
  hash of `state` into the state (node command 44 `RecordWebCode`, at most 10 minutes); the browser gets a page "the
  login continues on your device". The frontend polls `CompleteOidc…` with the challenge, as for the device grant; a
  credential node finds the code by the hash of the `state` of the challenge and completes the login as in the
  loopback flow. `magrathea login -idp <name> -web` prints the link.
- **Back-channel logout** (§2.3, signal 2b): the edge relays the POST to a credential node; the node checks the logout
  token (the signature with the keys of the IdP of its `iss`, an `aud` that is a client of the IdP, the event, no
  `nonce`, `exp`, `jti`), finds the users by `sub` (the account key), and writes node command 45 `RecordLogout`: the
  `jti` is kept until its end, and a second use is refused (HTTP 400); the sessions of the users issued before the
  logout end (`users.sessions_after_ms`, checked at each request); with `oidc.logout_effect devices` (the coupling
  `session`), the users lapse with the reason `logout`. A logout token with only `sid` does nothing in this release
  (the node does not keep the IdP session ID); the answer is HTTP 200.
- State migration 45: `oidc_web_codes`, `logout_tokens`, `users.sessions_after_ms`.

### 12.4 Step (d): technical defaults (decided by the agent, 2026-11-30)

- **The discovery** (§5.1): `magrathea join example.org` (and `up`) reads `https://example.org/.well-known/magrathea`
  (HTTPS only, at most 3 redirects, at most 1 MiB), else `https://magrathea.example.org/.well-known/magrathea`;
  `example.org/prod` reads `https://example.org/n/prod/.well-known/magrathea`, else the same on `magrathea.example.org`.
  With more than one listed network and no name, the command lists them and stops. The descriptor of the entry (without
  a token) then goes the normal way: the client verifies it against the manifest chain of the server nodes (the
  network fingerprint on the confirmation screen; `-fingerprint` for a check without a question).
- **The access request** (§5.2): a network setting `request_access` (operation 66 `SetRequestAccess`, risk high,
  default off; the bundle then has the method `request`). `magrathea join -request [-name] [-claim-name <text>]
  [-claim-email <text>]` with a descriptor without a token sends the signed body (no token, no IdP) to
  `RequestAccess` (the rate limit of the enrollment; at most 50 open requests in the network); the node writes node
  command 46 `RecordAccessRequest` (the keys, the device name, the claimed name and e-mail, the verification code; the
  end after 7 days). The client shows the verification code and polls `GetAccessRequest` (signed with the new device
  key: the key of the request). An approver decides with operation 67 `DecideAccessRequest` (risk as an invitation:
  high; with a new user critical when it has roles): a new local user (login, display name), an existing user, a
  profile, or a denial, and the mode; the state machine allocates the lowest free address itself and makes the device.
  Then the poll gives the certificates. `magrathea admin access list|on|off|approve|deny`, the web GUI (Devices).
- **Access requests, details of the implementation** (decided by the agent, 2026-11-30): the poll is an `AccessPoll`
  (the ID and the time, ±5 minutes) signed with the device key with the new purpose `access-poll`, not a signed
  request of plans/16 (the device does not exist yet). `magrathea up -request` gives the flags to the join. `access
  off` and a denial are low; off deletes the open requests and is not reversible. A request goes to the API of the
  server nodes of the descriptor; the path `/n/<network>/access` of the edge stays reserved (the node answers 404).
  The poll of an approved request gives the enrollment until the request ends (7 days), not for a revoked device.

### 12.5 Step (e): technical defaults (decided by the agent, 2026-11-30)

- **The TLS mode `acme`** (§8.1): `golang.org/x/crypto/acme/autocert` with the challenges TLS-ALPN-01 (the public
  listener) and HTTP-01 (`tls.acme.http_listen`, default `:80`, `off`: none; it also redirects to HTTPS). The settings
  `tls.acme.directory` (default Let's Encrypt, only `https`), `email`, `accept_terms` (necessary) and `state_dir`
  (necessary; 0700). Certificates only for the configured hosts.
- **The units**: the user `magrathea-edge` (sysusers and the NixOS module), the unit `magrathea-edge` with the sandbox
  of all units and only `CAP_NET_BIND_SERVICE`, `StateDirectory=magrathea-edge` (0700), SIGHUP as the reload. The
  configuration of the systemd installation is `/etc/magrathea/edge.yaml` (the unit starts only when it exists);
  `magrathea install -edge` installs the user and the unit. The NixOS module: `services.magrathea.edge` with
  `settings` (Nix to YAML) or `configFile`, `openFirewall` (443 and 80) and `extraGroups`.
- **The Helm chart** `contrib/helm/magrathea-edge`: one replica (the waiting requests are in memory: a second replica
  loses requests; strategy `Recreate`), the mode `proxy` on port 8080, a ConfigMap from `values.config`, an optional
  Ingress (the timeouts of ingress-nginx: 90 s), a non-root user, a read-only root file system. The image
  (`nix build .#edge-image`, only the binary) has no public registry: the admin pushes it. The check `helm-lint` runs
  `helm lint` and `helm template`; a cluster is not tested.
- **The VM test `edge`**: Pebble as the ACME CA; the module with the mode `acme`; the attachment with the pin; the
  discovery by domain and an access request (`join -request`) from the request to the active device.

## 13. Release 0.23: the steps and the technical defaults

Questions 214 to 218 (2026-11-30): SCIM pre-creates users, `externalId` is the IdP key, an unknown SCIM group is a
candidate; the Android parts are not in Phase 7 (IDEA-0022). The steps, each one commit (or a few), each new
operation and command behind the feature gate:

- (a) The SCIM token and the relay: the bearer token of an IdP, the pre-filter of the edge, the relay of the SCIM
  paths, the settings of the mass brake.
- (b) SCIM on the server nodes: the resources Users and Groups, the discovery resources, the filters, PATCH; the
  pre-created users, the deactivation, the SCIM groups and the IdP-managed groups.
- (c) The mass brake and the proposals: the held deactivations, the decision of a human, the alert; the mark
  `approve` of an IdP-managed group.
- (d) The frontends, the VM test (a SCIM client through the edge), the documentation.
- (e) The Helm chart of §8: the `HTTPRoute` (Gateway API) as an option, and the NetworkPolicy without egress.
- The Android parts (App Links, "Continue in app", the invitation link without a token, passkeys) are not in Phase 7
  (question 218): IDEA-0022.

### 13.1 Steps (a) to (c): technical defaults (decided by the agent, 2026-11-30)

- **The token**: operation 68 `SetScimToken` (the IdP, the SHA-256 of the token, or remove; risk critical: a new way
  to change users). `magrathea admin idp scim-token <idp>` makes a random token (32 bytes, base64url, the prefix
  `mgscim_`), shows it one time with the SCIM URL (`https://<edge>/n/<network>/scim/v2`), and submits only the hash.
  One token for each IdP; a new token replaces the old one at once.
- **The edge**: the bundle has the hashes of the tokens (field 10); the edge relays `/n/{network}/scim/v2/…` (all
  methods; the path setting `scim`) only with a bearer token whose hash is in the bundle, else HTTP 401 without a
  relay. The relay request has the token (field 10 of `RelayRequest`, only for the kind `scim`). The node checks the
  hash again and finds the IdP by it.
- **The resources** (RFC 7643, RFC 7644, the subset that Entra ID and Okta use): `ServiceProviderConfig`,
  `ResourceTypes`, `Schemas`; `Users` (GET with `filter=userName eq "…"` or `externalId eq "…"`, `startIndex`,
  `count` (at most 100); GET, POST, PUT, PATCH, DELETE of one user); `Groups` (the same, with `displayName eq` and
  `excludedAttributes=members`). PATCH: `replace`, `add`, `remove` of `active`, `displayName`, `name`, `emails`,
  `externalId`, `members`; also the form of Entra ID without a path (a value object). JSON `application/scim+json`;
  errors with the SCIM error schema. The SCIM `id` of a user is the user ID of Magrathea; of a group, the ID of the
  SCIM group (`scg_…`).
- **The users**: only users with `kind=oidc` of the IdP of the token (question 164). POST with an `externalId` that
  an OIDC user of this IdP has: HTTP 409 (`uniqueness`); else a new user (question 214): the login from `userName`
  (the part before `@`, as a DNS label, the first free login as at the first OIDC login), the display name, the
  e-mail, no devices, the IdP key = `externalId` (question 215; without `externalId`: HTTP 400). The first login with
  the same account binds to this user. A local user is never in a SCIM answer.
- **The deactivation**: `active=false` (PATCH, PUT) and DELETE are a lapse with the reason `scim` (§2.4); the user
  keeps its devices in the state `lapsed`. `active=true` clears the mark; then a login resumes (§2.4). DELETE does not
  remove the user: an admin removes it (`admin user remove`). The audit actor is `scim:<idp>`.
- **The groups** (question 216): a SCIM group is a record (`scim_groups`: the IdP, the display name, the external ID,
  the members). Its display name is an IdP value of its members, as a value of `give groups from` (§7.5): it is a
  candidate, and an adopted IdP-managed group (`SetGroupIdp` with this value) gets its members. A membership of a
  user who is not an OIDC user of the IdP is ignored. The values of the claims and the SCIM values are separate: a
  login does not remove a SCIM membership, and SCIM does not remove a value of the claims.
- **The commands**: a credential node applies each SCIM change as node command 47 `ApplyScim` (the IdP, the request
  ID of the relay, the change). The state machine checks the authority again; it applies each request ID one time
  (the stored answer for a second node, §4.3).
- **A group with critical access** (§2.7, §6): an IdP-managed group with the mark `approve` (a field of
  `SetGroupIdp`, default off). A membership through it, from the claims or from SCIM, is a proposal for an approver
  (`DecideRuleMembership`, as the groups with `approve` of the rules). SCIM never gives a role.
- **The mass brake** (question 192): the settings of the IdP `scim_mass_percent` (default 10), `scim_mass_min`
  (default 20) and `scim_mass_window` (default 1 h), with `admin idp put`. A deactivation over the limit in the window
  is held (the table `scim_held`), with an alert and an audit event; SCIM answers as for a success (the IdP must not
  retry). Operation 69 `DecideScimHold` (the IdP, approve or reject; risk high) applies the held deactivations, or
  drops them. The refresh check stays the backstop.
