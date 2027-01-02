# Users and authentication

For owners and admins: users and roles, groups of users, the authentication methods, identity providers, SCIM, the
step-up policies and the sessions.

## Users and roles

### Invite a user

You need: the role owner or admin. A token for another user has the risk class high.

1. Make the user. Without `-name`, the display name is the login:

   ```sh
   magrathea admin user create -login bob -name "Bob" -roles admin
   ```

2. Make the join token of the user:

   ```sh
   magrathea admin token create -user bob -out bob.mgjoin
   ```

3. Give `bob.mgjoin` to bob through a safe channel. **The token is a secret: who has it can join a device as bob.**
4. Bob joins the first device with the token, then sets the credentials without a session (`magrathea credential
   setup`, refer to [Your account](../user/account.md)).

Check: `magrathea admin user list` shows bob as active after bob set the credentials (before: invited).

### The roles

| Role | What it permits |
|------|-----------------|
| `owner` | all, also the roles of users |
| `admin` | all, except the roles of users |
| `approver` | approve a new device of a user that has no groups; confirm a new OIDC device |
| `viewer` | read |
| `monitor` | only the telemetry of the server nodes |
| `debugger` | the queries of the open debug sessions of devices (refer to [The debug mode](debug.md)). Only an owner gives this role |

A user without a role manages only the own devices. Such a user can make a token for one own device; that device then
waits for an approval.

Magrathea keeps at least one owner that is not disabled.

A role can wait for the attestation of its holder, and an access review can let it lapse: then it does not act (it
still counts for four-eyes). Refer to [The attestation of a role](governance-documents.md#the-attestation-of-a-role) and
[The access review](governance-documents.md#the-access-review).

A **proposer** (a CI job that proposes network documents) is not a user: it has no role, no session and no device.
Refer to [The network configuration as a document](config.md#a-proposer-documents-from-a-ci-job).

### Manage users

```sh
magrathea admin user list
magrathea admin user roles bob approver viewer        # the complete list; no role: only the own devices
magrathea admin user disable bob
magrathea admin user enable bob
magrathea admin user list -removed                    # also the removed users
```

- `user disable` suspends the active devices of the user: their certificates go on the blocklist, and the sessions of
  the user stop working.
- `user enable` makes these devices active again.

### Remove a user

```sh
magrathea admin user remove bob                       # high, with the step-up; the login is free again
```

The web GUI: Users, "Remove …"; the TUI: `R`. **The removal is for ever. There is no undo.**

- The devices of the user are revoked, the open tokens end, and the credentials, passkeys, roles and group memberships
  are deleted. The login is free for a new user.
- Magrathea refuses the removal while the policy names `user:<login>` (else a new user with the same login gets its
  access): change the policy first.
- You can not remove your own user.
- The record stays as a tombstone (`user list -removed` shows it, with its ID), because old change sets and audit
  events refer to it. A change set of a removed author shows the user ID.
- The revoked devices of a removed user stay in `device list -state revoked` (and `all`), with the owner
  `<login> (removed)`.
- Magrathea refuses each change of a removed user ("user … is removed"): its state, roles, groups, and an unmanaged
  device for it.

## Groups of users

```sh
magrathea admin group create admins
magrathea admin group members admins alice bob     # the complete list of users
magrathea admin group list
```

To delete a group, remove it from `groups` in the network document ([Network configuration as a file](config.md)).

Each device of a member gets the group in its certificate. Use the group in the policy: `allow from group:admins
to group:servers tcp/22`. A membership of a group that is a source in the policy gives access: it has the risk class
high.

A group can also have the idle limit and the confirmation limit of the devices of its users (`magrathea admin group idle
<group> -confirm 8h`): the shortest value of the groups of a user applies, and a value of the user or the device applies
before it. Refer to [Idle devices and network access](network-access.md#the-idle-limit-and-the-confirmation-limit).
`magrathea admin user list` shows the effective confirmation limit of the devices of each user and its layer (the column
`CONFIRMATION`).

## Authentication methods

```sh
magrathea admin auth show
magrathea admin auth methods password totp recovery webauthn      # critical
```

- The methods: `password` and `totp` (always on: the first credentials of a user need them), `recovery` (recovery
  codes), `webauthn` (passkeys, the default of new networks). When you turn a method off, all users lose its
  credentials.
- A passkey works in the web GUI at `http://localhost:<port>` (the RP ID is `localhost`).
- The password: when a user sets it, the client sends only an Argon2id verifier (sealed to the credential key), and
  the state keeps it. At each login and step-up, the client sends the password through TLS to a credential node, which
  checks it against the verifier. Thus a credential node sees the passwords of the logins that it serves, and a
  compromised credential node can collect them.
- The minimum password length (12 characters) is a check of the client: the server gets only the Argon2id hash and can
  not check the length. A user with a changed client can set a shorter password for the own account; the second factor
  (TOTP) is still necessary.
- Passkeys do not have these limits. They are the recommended method for the users with a role.

## Identity providers (OIDC)

A user can log in with an account of an OIDC identity provider (IdP) of your organization, for example Keycloak. Only
the credential nodes talk to the IdP. The state keeps the IdP, its clients and, for each user, the account at the IdP.
**The roles come only from Magrathea, never from the IdP.**

### Add an identity provider

```sh
magrathea admin idp put -name corp -issuer https://idp.example.com/realms/corp -browser-client magrathea   # critical
magrathea admin idp show corp            # the settings, and the redirect URI to register at the IdP
magrathea admin user idp alice corp 6c1f…   # the account of alice: the value of the key claim (default sub); critical
magrathea admin idp list
magrathea admin user idp alice           # alice has no account at an IdP any more
magrathea admin idp remove corp          # only without users
```

The web GUI: Advanced, "Identity providers (OIDC)" (the list, add or change, remove); Users, "Set the IdP account".
`magrathea admin user list` shows the account of each user.

- **The clients**: `-browser-client` is the client for the login in the browser (the CLI listens on `127.0.0.1` on a
  random port). Register the redirect URI `http://127.0.0.1/oidc/callback` with any port (RFC 8252); at Keycloak,
  `http://127.0.0.1/*`. `-device-client` is the client for the device grant (`magrathea login -idp corp -device`);
  without it, the device grant uses the browser client. `-web-client` is for the edge.
- A command with client flags sets all clients of the IdP. Without client flags, the clients stay.
- **Public or confidential**: a public client (the type "native" or "desktop") needs no secret; Magrathea sends PKCE
  (S256) in each flow, also in the device request. A confidential client needs `-browser-secret-file <file>` (or
  `-device-`, `-web-`): the CLI seals the secret to the credential key of the network. **The secret is never in plain
  text in a change set, the review or the audit log.** A later `idp put` without the file keeps the secret.
- **The key claim** (`-key-claim`, default `sub`) identifies the account. Use a claim that does not change (not the
  email address). The issuer of an IdP with users can not change (remove the links first).
- **The coupling** (`-coupling`, default `account`):
  - `account`: Magrathea asks for an offline token (the scope `offline_access`). A logout at the IdP does not end it;
    a disable at the IdP does. At Keycloak, `account` needs the realm role `offline_access` for the users and the
    client scope `offline_access` for the client.
  - `session`: a logout at the IdP also ends the access.
  - `login-only`: Magrathea keeps no refresh token.

  The node keeps the refresh token of each user sealed to the credential key.
- An existing user with an account logs in with `magrathea login -idp`. An invited user with a linked account becomes
  active at the first OIDC login (as with the first credentials).

**At Keycloak**: a public client with the standard flow and the device grant ("OAuth 2.0 Device Authorization
Grant"), PKCE S256, the redirect URI `http://127.0.0.1/*`, the client scopes `profile` and `email` (Magrathea asks
for `openid profile email`; Keycloak refuses unknown scopes), and a group mapper for the claim `groups` when the
identity rules use it. One public client can have both flows.

The connection to the IdP:

- Each endpoint of the discovery document of the IdP must be HTTPS. Else the login fails with "the IdP is not
  available", and the node log names the endpoint.
- `-insecure-http` permits an issuer and endpoints over plain HTTP, only for tests: **an attacker on the path can then
  log in as each linked user.** The review warns.
- `magrathea server run -oidc-public-only` (NixOS: `services.magrathea.server.oidcPublicOnly`): the node connects to an
  IdP only at a public address. It does not connect to the loopback, a private, link-local or shared address
  (100.64.0.0/10), or through a proxy. Use it when the IdP is on the internet: then a changed discovery document can
  not send the node to an internal service. It is off by default, because many IdPs (for example a Keycloak in the
  LAN) have a private address.

Tested: the VM test `oidc` tests the enrollment, the lapse and the resume with a real Keycloak; the unit tests use an
IdP of the tests.

### The liveness settings

These settings of `admin idp put` decide when a user of the IdP lapses. `magrathea admin idp show` prints the current
values, also the limits of the SCIM brake. In the web GUI, the form "Add or change an identity provider" (Advanced) has
the same settings (empty: no change), and "Actions" of an IdP shows them.

| Flag | Default | Effect |
|------|---------|--------|
| `-refresh-interval` | `1h` (at least `5m`) | how often the node refreshes the token of each user |
| `-browser-max-age` | `720h` (`off`: no limit) | a user without a browser login for this time lapses (`max-age`) |
| `-auth-max-age` | `off` | a user with an older `auth_time` lapses (`max-age`) |
| `-unreachable-grace` | `24h` (or `unlimited`) | the users lapse when the IdP did not answer for this time |
| `-unreachable-resume` | `auto` | `auto`: the next refresh that the IdP accepts ends a lapse `unreachable`; `login`: only a login |
| `-mass-refusal-percent`, `-mass-refusal-min` | `20`, `5` | the brake: more refusals in one hour stop the lapses |
| `-logout-effect` | `sessions` | what a back-channel logout of the IdP ends: `sessions` or `devices`. The coupling `session` sets `devices` |
| `-max-idp-groups` | `16` | the most groups that a user gets from the IdP |

`magrathea whoami` and the web GUI (Account) show a due browser login 3 days before. The node records the IdP proof of
each login: `magrathea admin user list` shows "last login at the IdP".

With a confirmation limit of 24 hours or shorter for the devices of a user, a login of the user through the IdP asks
for a fresh authentication (`max_age`, and `prompt=login` for `-device` and `-web`). The network access of the device
then starts at the `auth_time` of the IdP. Refer to
[The confirmation limit and the liveness of an IdP](#the-confirmation-limit-and-the-liveness-of-an-idp).

### The refresher and the lapse

One credential node at a time refreshes the token of each user after the refresh interval, at most 100 users each
minute. It reads the claims of the new ID token again: a `deny` of the identity rules is a lapse `rules`. Without
quorum, the refresher stops.

| What happens | The result |
|--------------|------------|
| The IdP refuses the token (`invalid_grant`) | a lapse `refused` at once |
| The IdP does not answer (a timeout, HTTP 5xx or 429) | no lapse until `-unreachable-grace` ends, then the lapse `unreachable` |
| An error of the client registration (`invalid_client`, HTTP 401 or 403) | an alert (the log, the metric `magrathea_security_alerts_total{kind="idp_faulty"}`, the audit event `alert.idp_faulty`), and the same grace |
| More refusals in one hour than the brake permits | the refresher stops the lapses of this IdP, with the alert `idp_mass_refusal`. Check the IdP, then restart the node |
| No browser login for `-browser-max-age`, or an `auth_time` older than `-auth-max-age` | a lapse `max-age` |

A lapse:

- The active devices of the user get the state `lapsed`: they keep only the bootstrap certificate. **The operational
  certificates go on the blocklist at once.**
- An OIDC login of the user on any device resumes all these devices. No admin is necessary.
- A lapse `unreachable` also ends with the next refresh that the IdP accepts (`-unreachable-resume auto`).
- A user that you disable in Magrathea stays disabled. An enable gives the lapsed devices back as `lapsed`.

### The enrollment with OIDC

```sh
magrathea admin idp descriptor corp -out corp.mgjoin
```

The command makes a join file without a token. It is valid for 365 days (`-valid`, at most 3 years; the web GUI:
Advanced, "Valid for" and "Join descriptor"). **The file is not a secret: each user of the IdP can enroll a device with
it** ([Join a device](../user/join.md)). The identity rules decide (below): without a matching `enroll` rule, nobody
enrolls.

- The first enrollment of an account makes the user (just-in-time, the kind `oidc`) with the groups of the `grant`
  rules. The login comes from the login claim: for example `Dave.Smith@example.org` gives `dave-smith`, with `-2` and
  so on when the login is in use.
- A device of an OIDC user belongs to the user.
- The first login of a user, and a lapsed user, need quorum.
- Without quorum, a new device of a known user that is not lapsed is enrolled from the IP pool lease of the node into
  its local queue. It is pending, with only the bootstrap certificate, until the cluster has it. This works only on a
  node without the guard of the signer: the guard accepts a queued device only with the entitlement of its token, and
  an OIDC enrollment has none.

### The OIDC devices of users with a role

At an OIDC enrollment, the state machine trusts one credential node for the check of the ID token. **Thus one
compromised server process can enroll a device for an OIDC user and get a session for it.** A majority check of the
ID token is not available. The setting `oidc.role_device` limits the effect:

```sh
magrathea admin idp role-device                  # the setting
magrathea admin idp role-device device-waits     # critical
magrathea admin device confirm-oidc laptop-anna  # high: the roles of the user count on this OIDC device
```

- `role-waits` (the default): a new OIDC device is active with the mode of the identity rules. While its user has a
  role (owner, admin, approver, debugger, viewer), the sessions of this device do not count until an approver
  confirms the device: no change sets, approvals, admin reads or debug queries from it. `device list` marks the
  device; the web GUI: Devices, "Confirm the OIDC device". Confirm only a device that the user enrolled.
- `device-waits`: a new OIDC device of a user with a role (or of a new user whose rules give a group with critical
  access) waits in the mode `approval`.
- `none`: no limit. The review warns (critical).

### No password and TOTP of Magrathea for the users of an IdP

A password and TOTP of Magrathea give a user with an IdP account a second login past the IdP: the MFA and the
password rules of the IdP do not apply, and the offboarding at the IdP does not end it. The setting
`oidc.local_credentials` decides:

```sh
magrathea admin idp local-credentials                    # the setting, and the users of an IdP with a password or TOTP
magrathea admin idp local-credentials refused            # medium
magrathea admin idp local-credentials permitted          # high: a login past the IdP
magrathea admin user remove-credentials anna             # medium: the password, TOTP and recovery codes of anna go
```

- `refused` (the default of a new network): a user with an IdP account logs in only with the IdP. The credential
  nodes refuse the password, the TOTP code, the recovery codes and the login with a passkey of such a user, and the
  setup of a password and TOTP. After a correct password and code, the error names the IdP; a wrong one is a failed
  login, with the delays of the login limits. Passkeys stay for the step-up after a login with the IdP (also for the
  step-up policy `webauthn`). A local user (no IdP account) is not affected.
- `permitted`: the users of an IdP can also have a password and TOTP of Magrathea.
- When you set `refused`, the review says how many users of an IdP have a password or TOTP. Their logins with it, and
  their sessions, stop at once. The session of the admin who makes the change ends at its normal end.
- The change does not delete the credentials, so `permitted` makes them usable again. `user remove-credentials`
  deletes them (the passkeys stay). A user can also delete the own.
- **If the IdP fails, its users can not log in to Magrathea.** Keep a local user with the role `owner` (the review
  warns when there is none). Else the way in is the offline root key.
- The web GUI: Advanced, "A password and TOTP for the users of an IdP"; Users, "Remove the password and TOTP".

### The confirmation limit and the liveness of an IdP

The [confirmation limit](network-access.md#the-idle-limit-and-the-confirmation-limit) of a device and the liveness
settings of an IdP are different limits:

| Limit | For | Its end | A login starts it again |
|-------|-----|---------|-------------------------|
| The confirmation limit (`-confirm` of `admin device idle-defaults`, `admin group idle`, `admin user idle`, `admin device idle`) | each device of each user, also of a local user | the certificates of the device end at the due time; the device keeps its bootstrap certificate | a login of the owner on this device (also through the IdP; with a limit of 24 hours or shorter, from its `auth_time`, else from the time of the login) |
| `-auth-max-age` of the IdP | each user of the IdP | the user lapses (`max-age`): all devices of the user | a login through the IdP with a newer `auth_time`, on any device |
| `-browser-max-age` of the IdP | each user of the IdP | the user lapses (`max-age`): all devices of the user | a login through the IdP in the browser, on any device |

- A login through the IdP renews both: the network access of the device and the liveness of the user.
- The frontends show both: the network access of the device (`magrathea status`, the TUI, the web GUI, the tray, the
  Android app) and, 3 days before, the due login at the IdP (`magrathea whoami`, the page Account of the web GUI).
- A lapse needs the quorum (the blocklist). The end of a network access needs no server node: the certificate ends.
- The node checks the `auth_time` of each login against the parameters that it sent. An IdP that does not ask for
  the login again (it ignores `max_age` or `prompt=login`), or that sends no `auth_time`, can not start a network
  access with a confirmation limit of 24 hours or shorter. The login itself works. The node writes the audit event
  `idp.auth_time` (once for each IdP and day). `magrathea admin idp list` shows for each IdP how many users had no
  `auth_time` in their last login, and the review of a short limit names the IdP and the users.
- Keycloak sends `auth_time` and uses `prompt=login`, also in the device grant (the VM test `oidc`). That Keycloak
  uses `max_age` is not tested: the test shows only that the node sends it.

## Identity rules

The identity rules decide for the users of an IdP: which claims Magrathea keeps, who is denied, which groups a user
gets, and the mode and the profile of a new device. The expressions are CEL.

```sh
magrathea admin idp rules show
magrathea admin idp rules test -idp corp -claims token.json rules.txt   # on this device, without the network
magrathea admin idp rules set rules.txt                                  # critical
```

The web GUI (Advanced, "Identity rules") sets the rules, and tests them with the claims of an ID token ("Test", on
this device). The Android app has no CEL, so it can not test them.

An example:

```
keep corp email: string, groups: list(string), department: string

# deny: wins over all other rules
deny corp if '"blocked" in claims.groups'

# grant: the union of the groups of all matching rules; approve: the first membership is a proposal
grant corp if '"eng" in claims.groups'                          give group:developers
grant corp if 'claims.email.endsWith("@contractors.example.org")'  give group:contractors approve

# grant: the groups directly from a claim (IdP-managed groups; use a filter)
grant corp give groups from 'claims.groups.filter(g, g.startsWith("vpn-"))'

# enroll: the mode and the profile of a new device (the first rule that matches)
enroll corp if 'claims.department == "finance"'  mode auto-restricted profile office
enroll corp                                      mode approval
```

- `keep <idp> <claim>: <type>, …` declares the claims of the ID token that the rules can use, with their types:
  `string`, `bool`, `int` or `list(string)`. Magrathea keeps only these claims. It drops a claim with another type, a
  string longer than 256 bytes or a list with more than 256 values, with a warning. A claim name is a CEL identifier
  (letters, digits, `_`).
- The expressions are in single quotes; use double quotes for the strings in CEL. They can use `claims.<claim>`,
  `user.login`, `user.kind` and `idp`. Before the change set, the node type-checks each expression against the
  declared claims: `claims.department == 1` or an undeclared claim is an error.
- A missing claim never opens access: an expression on a missing claim is an error. An error in a `deny` rule denies;
  an error in a `grant` or `enroll` rule does not match. For example, without the claim `groups`, the `deny` rule
  above denies each login.
- Each evaluation has a cost limit (100 000); an expensive expression stops with an error. Each list result is sorted
  and without duplicates. A user gets at most 16 groups from the IdP (`give groups from`).
- Without a matching `enroll` rule, the user can not enroll a device with OIDC. With `profile`, the device belongs to
  the user (the liveness, the user groups) and gets the settings and the groups of the profile (the lifetimes, the
  outage budget, the flags).
- The identity rules name only IdPs, groups and profiles that exist. An IdP that the rules name can not be removed.
- A `deny` rule refuses the login and the OIDC enrollment. The `grant` rules give the groups at each login, enrollment
  and refresh (with the claims of a new ID token). A group that the rules do not give any more goes at once; a
  membership that an admin made stays.
- A group with `approve`: the first membership is a proposal (`magrathea admin idp memberships`; `admin idp membership
  approve|reject <login> <group>`; the web GUI, Advanced). A rejection stays while the rule gives the group.
- **IdP-managed groups** (`give groups from`): the node keeps for each user only the values after the filter.
  `magrathea admin idp candidates corp` lists the values without a group, the most users first. `magrathea admin
  group idp <group> corp <value>` makes a group IdP-managed (only a group without user members; high): its users are
  the users of the IdP with the value, at once. The web GUI (Advanced, "Groups of the IdP") adopts a candidate as a
  new group. A new group has no policy rule, so it gives no access alone.
- The node refuses roles from claims (`give role:`) and dynamic groups (`group … = '…'`).

## SCIM

SCIM 2.0 lets the IdP create, change and deactivate the OIDC users of the network, and send its groups. It needs
[an edge](edge.md): the IdP sends the SCIM requests to the edge, and the credential nodes poll them.

```sh
magrathea admin idp scim-token corp          # critical; shows the token one time, and the SCIM URL
magrathea admin idp scim-token -remove corp
```

- The token is a bearer token for the IdP: give the token and the SCIM URL (`https://<edge>/n/<network>/scim/v2`) to
  the SCIM application of the IdP. The state keeps only its SHA-256; the edge gets the hash and refuses other tokens
  without a relay. A new token replaces the old one at once.
- **The key claim**: the SCIM `externalId` of a user must be the value of the key claim of the IdP. Entra ID sends the
  object ID: set `-key-claim oid` (`admin idp put`). Okta sends the user ID: the key claim `sub`. The login of a new
  user comes from `userName` (the part before `@`, as a DNS label; the first free login).
- **Users**: SCIM can create an OIDC user before the first login (no devices, no credentials); the first login with
  the same IdP account binds to it. `POST /Users` with the same `externalId` adopts an OIDC user who logged in before
  SCIM. SCIM sees and changes only the OIDC users of its IdP: never local users, roles, the policy or the settings.
- **The attribute `active`**: a boolean, or the strings `"True"` and `"False"` of Entra ID. Another value gives HTTP
  400 and changes nothing. A PUT without `active` does not change it; a new user without it is active.
- **Deactivation**: `active=false` (PATCH or PUT) and `DELETE` lapse the user (the reason `scim`): the devices go to
  the state `lapsed`, a login and a step-up are refused, and the sessions of the user end. After `active=true`, the
  next login of the user resumes the devices; the sessions from before the deactivation stay invalid. SCIM does not
  remove a user; use `magrathea admin user remove`.
- **Groups**: a SCIM group is a value of the IdP for its members, as a value of `give groups from`. It is a candidate
  (`magrathea admin idp candidates corp`) until an admin adopts it (`admin group idp <group> corp <displayName>`);
  then the group gets the members from SCIM at once. Only OIDC users of the IdP are members. When the group is the
  scope of a gatekeeper, a change of the members starts or ends restrictions: refer to
  [A scope from an identity provider](gatekeepers.md#a-scope-from-an-identity-provider).
- The audit log has each change with the actor `scim:<idp>`.
- The supported part of SCIM: `/Users`, `/Groups` (filters `userName`, `externalId`, `displayName` with `eq`; at most
  100 results), PATCH (`add`, `replace`, `remove`, in the order of the request; also the form of Entra ID without a
  path), `/ServiceProviderConfig`, `/ResourceTypes`, `/Schemas`. No bulk, no sort, no ETags.
- **The mass brake**: SCIM can deactivate in `-scim-mass-window` (default 1h) at most the larger of
  `-scim-mass-percent` (default 10) of the OIDC users of the IdP and `-scim-mass-min` (default 20); these are settings
  of `admin idp put`. The server node holds the deactivations above this limit: the users stay active, SCIM gets a
  success, and the node makes an alert (`magrathea_security_alerts_total{kind="scim_mass"}` and the audit event
  `alert.scim_mass`). A human decides:

  ```sh
  magrathea admin idp scim-held corp            # the token, the counts, the held deactivations
  magrathea admin idp scim-hold approve corp    # apply them (high)
  magrathea admin idp scim-hold reject corp     # drop them: the users stay active (the IdP was wrong)
  ```

- **A group with critical access**: `magrathea admin group idp -approve <group> corp <value>` marks an IdP-managed
  group. Each membership from the IdP (the claims or SCIM) is then a proposal for an approver (`admin idp
  memberships`, `admin idp membership approve|reject`), not a membership at once. SCIM never gives a role.
- The web GUI: Advanced, "Groups of the IdP": the SCIM state, a new token (the review shows it one time), the held
  deactivations; Groups: "Critical access" at the IdP value.
- Tested: the unit tests, and the VM test `edge` with a SCIM client (curl) through the edge: a wrong token, a new
  user, a group with a member into an adopted IdP-managed group, a deactivation in the form of Entra ID. Not tested
  with a real Entra ID or Okta tenant.

## Step-up policies

A change of the risk class medium or higher needs a step-up: a login in the last 10 minutes (refer to
[Changes and audit](changes.md)). Two settings make the step-up stronger.

**The recommended setup for a network with more than one person**: `step-up-each-change on`, a passkey for each owner
and admin with `step-up-critical webauthn-high`, and two or more owners and admins (then each high and critical change
needs the approval of a second one). Else malware or an AI tool with a shell in the account of an admin can use the
session for 12 hours: changes of the risk low at any time, higher ones in the 10 minutes after a login. The defaults
are for a home network with one admin. `auth show`, the web GUI (Account) and the TUI (This device) recommend
`step-up-each-change` when the network has two or more owners and admins.

```sh
magrathea admin auth step-up-critical webauthn         # or: any (default), webauthn-high; critical
magrathea admin auth step-up-each-change on            # or: off (default); critical
```

- `step-up-critical webauthn`: the critical changes need a step-up with a passkey. The passkey is in the approval
  itself, so a server node can not make it. The GUI shows "Approve with a passkey" on the review page. The CLI and the
  TUI send you to the GUI: an admin command of the CLI makes such a change a proposal and prints its ID; approve it in
  the GUI (page Changes). `webauthn-high` also includes the high changes. Set it only when each owner and admin has a
  passkey.
- `step-up-each-change on`: each change set, also a low one, needs the password and TOTP code (or a passkey) for this
  change set. **A program that has the session file of a user (for example an AI agent with a shell) can then not
  change the network alone.** The CLI asks at each change (for scripts: `MAGRATHEA_PASSWORD_FILE` and the code on
  stdin), the GUI on the review page. The TUI asks only for the approval of a proposal: then make own changes in the
  GUI or the CLI.
- Both settings set the step-up parts of the [approval requirements](changes.md#approval-requirements) of all risk
  classes. To turn a setting off (or from `webauthn-high` to `webauthn`) makes the requirements weaker: the change
  waits for the waiting time of the table (default 72 hours), and each owner or admin can cancel it.

## Sessions

A session is for 12 hours, for one device and one operating-system user, in a file of that user (refer to
[Concepts](../concepts.md#users-and-governance)). The admin of a host (root) can use the sessions of the users of that
host: give admin roles only to users of hosts that you trust.

## Networks with older server nodes

- A server node older than 0.33.2: the device list fails for all users after the removal of a user with a device
  (the error `pki: invalid certificate request: login "usr_…"`). Update the server nodes.
- The refusal of each change of a removed user needs 0.34 or later on all server nodes (the gate `check/fixes-0.34`).
  With older nodes, an admin can set a removed user active again, and a new device of that user stops the changes of
  all admins.
- The setting `oidc.role_device` needs 0.24 or later on all server nodes. With older nodes, keep the owners and the
  admins as local users, and give OIDC devices the mode `approval` or `holding`.
- A network that you update from a release older than 0.36 keeps `oidc.local_credentials permitted`.
- A network of an older release turns passkeys on with `magrathea admin auth methods … webauthn`.
- A passkey that was registered with 0.12 or 0.13 must be registered again (its public key goes into the state). The
  step-up policy `webauthn` works only when all server nodes have 0.14 or later.
