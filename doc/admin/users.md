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
  there is no undo. The revoked devices of a removed user stay in `device list -state revoked` (and `all`), with the
  owner `<login> (removed)`. Before release 0.33.2, the device list failed for all users after the removal of a user
  with a device (the error `pki: invalid certificate request: login "usr_…"`); update the server nodes to fix it.
  From release 0.34 (when all server nodes have it: the gate `check/fixes-0.34`), Magrathea refuses each change of a
  removed user ("user … is removed"): its state, its roles, its groups and an unmanaged device for it. Before, an
  admin could set a removed user active again, and a new device of it stopped the changes of all admins.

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
- The password: when a user sets it, the client sends only an Argon2id verifier (sealed to the credential key), and
  the state keeps it. At each login and step-up, the client sends the password through TLS to a credential node,
  and that node checks it with the verifier. Thus a credential node sees the passwords of the logins that it serves:
  a compromised credential node can collect them. Passkeys do not have this limit (the recommended method for users
  with a role).
- The minimum length of a password (12 characters) is a check of the client: the client sends only the Argon2id
  hash, so the server can not check the length. A user with a changed client can set a shorter password for the own
  account; the second factor (TOTP) is still necessary. For admins, passkeys are the recommended method.

## Identity providers (OIDC)

From release 0.21, a user can log in with an account of an OIDC identity provider (IdP) of your organization, for
example Keycloak (plan 32). Only the credential nodes talk to the IdP; the state keeps the IdP, its clients and, for
each user, the account at the IdP. The roles come only from Magrathea, never from the IdP.

A limit (H-1 of the assessment of 2026-12-01): the state machine trusts one credential node for the check of the ID
token at an OIDC enrollment. One compromised server process can thus enroll a device for an OIDC user and get a
session for it. From release 0.24 (S-16, ADR-0057), the setting `oidc.role_device` limits it, when all server nodes
have release 0.24:

```sh
magrathea admin idp role-device                  # the setting
magrathea admin idp role-device device-waits     # critical
magrathea admin device confirm-oidc laptop-anna  # high: the roles of the user count on this OIDC device
```

- `role-waits` (the default): a new OIDC device is active with the mode of the identity rules, but while its user
  has a role (owner, admin, approver, debugger, viewer), the sessions of this device do not count: no change sets,
  approvals, admin reads or debug queries from it, until an approver confirms the device (`device list` marks it;
  the web GUI: Devices, "Confirm the OIDC device"). Confirm only a device that the user enrolled.
- `device-waits`: a new OIDC device of a user with a role (or of a new user whose rules give a group with critical
  access) waits in the mode `approval`.
- `none`: no limit; the review warns (critical).

The full fix (a majority of the credential nodes checks the ID token) is IDEA-0025. In release 0.23 and before, keep
the owners and the admins as local users, and give OIDC devices the mode `approval` or `holding`.

```sh
magrathea admin idp put -name corp -issuer https://idp.example.com/realms/corp -browser-client magrathea   # critical
magrathea admin idp show corp            # the settings, and the redirect URI to register at the IdP
magrathea admin user idp alice corp 6c1f…   # the account of alice: the value of the key claim (default sub); critical
magrathea admin idp list
magrathea admin user idp alice           # alice has no account at an IdP any more
magrathea admin idp remove corp          # only without users
```

- **The clients**: `-browser-client` is the client for the login in the browser (the CLI listens on `127.0.0.1` on
  a random port). Register the redirect URI `http://127.0.0.1/oidc/callback` with any port (RFC 8252); at Keycloak,
  `http://127.0.0.1/*`. `-device-client` is the client for the device grant (`magrathea login -idp corp -device`);
  without it, the device grant uses the browser client (at Keycloak, one public client can have both flows).
  `-web-client` is for the edge (from release 0.22). A command with client flags gives all clients of the IdP;
  without client flags, the clients stay.
- **Public or confidential**: a public client (the type "native" or "desktop") needs no secret; Magrathea sends
  PKCE (S256) in each flow, also in the device request. A confidential client needs `-browser-secret-file <file>`
  (or `-device-`, `-web-`): the CLI seals the secret to the credential key of the network. The secret is never in
  plain text in a change set, the review or the audit log. A later `idp put` without the file keeps the secret.
- **The key claim** (`-key-claim`, default `sub`) identifies the account. Use a claim that does not change: not the
  email address. The issuer of an IdP with users does not change.
- **The coupling** (`-coupling`, default `account`; plan 32 §2.3): with `account`, Magrathea asks for an offline
  token (the scope `offline_access`): a logout at the IdP does not end it, a disable does. With `session`, a logout at
  the IdP ends the access too. With `login-only`, Magrathea keeps no refresh token. The node keeps the refresh token
  of each user sealed to the credential key. At Keycloak, `account` needs the realm role `offline_access` for the
  users and the client scope `offline_access` for the client.
- **The liveness settings** (plan 32 §2.9): `-refresh-interval` (default `1h`), `-browser-max-age` (`720h`, or
  `off`), `-auth-max-age` (`off`), `-unreachable-grace` (`24h`, or `unlimited`), `-unreachable-resume` (`auto` or
  `login`), `-mass-refusal-percent` (`20`) and `-mass-refusal-min` (`5`), `-logout-effect` (`sessions`; the coupling
  `session` sets `devices`), `-max-idp-groups` (`16`). `idp show` prints them. The node records the IdP proof of
  each login (`magrathea admin user list` shows "last login at the IdP").
- **The refresher** (plan 32 §2.6): one credential node at a time (a lease in the state, 5 minutes; the leader
  first) refreshes the token of each user after the refresh interval, at most 100 users each minute, and reads the
  claims of the new ID token again (a `deny` of the identity rules is a lapse `rules`). The IdP refuses the token
  (`invalid_grant`): a lapse `refused` at once. The IdP does not answer (a timeout, HTTP 5xx or 429): no lapse until
  the grace ends, then the lapse `unreachable`. An error of the client registration (`invalid_client`, HTTP 401 or
  403): an alert (the log, the metric `magrathea_security_alerts_total{kind="idp_faulty"}`, the audit event
  `alert.idp_faulty`) and the same grace. More refusals in one hour than the brake permits: the refresher stops
  the lapses of this IdP, with the alert `idp_mass_refusal`; check the IdP, then restart the node. The browser
  check: a user without a browser login for `-browser-max-age` (or an `auth_time` older than `-auth-max-age`)
  lapses with the reason `max-age`. `magrathea whoami` and the web GUI (Account) show the login that is due 3
  days before. Without quorum, the refresher stops.
- **The lapse** (plan 32 §2.4): when the IdP refuses the refresh token of a user (or does not answer for the grace,
  or the browser login is too old), the user lapses: the active devices of the user get the state `lapsed` (only
  the bootstrap certificate; the operational certificates go on the blocklist at once). A login of the user with
  OIDC on any device resumes all these devices; no admin is necessary. A lapse `unreachable` also ends with the
  next refresh that the IdP accepts (`-unreachable-resume auto`). A user that you disable in Magrathea stays
  disabled; an enable gives the lapsed devices back as `lapsed`.
- An invited user with a linked account becomes active at the first login with OIDC (as with the first
  credentials).
- `-insecure-http` permits an issuer over plain HTTP: only for tests. An attacker on the path can then log in as each
  linked user; the review warns.
- Each endpoint of the discovery document of the IdP must be HTTPS (plain HTTP only with `-insecure-http`); else the
  login fails with "the IdP is not available", and the log of the node tells the endpoint (release 0.26).
- `magrathea server run -oidc-public-only` (NixOS: `services.magrathea.server.oidcPublicOnly`): the node connects to
  an IdP only at a public address, not to the loopback, a private, link-local or shared address (100.64.0.0/10),
  and not through a proxy. Use it when the IdP is on the internet: a changed discovery document can then not send
  the node to an internal service. Off by default, because many IdPs (for example a Keycloak in the LAN) have a
  private address.
- **At Keycloak**: a public client with the standard flow and the device grant ("OAuth 2.0 Device Authorization
  Grant"), PKCE S256, the redirect URI `http://127.0.0.1/*`, the client scopes `profile` and `email` (Magrathea asks
  for `openid profile email`; Keycloak refuses unknown scopes), and a group mapper for the claim `groups` when the
  identity rules use it.
- The web GUI: Advanced, "Identity providers (OIDC)" (the list, add or change, remove), and Users, "Set the IdP
  account". `magrathea admin user list` shows the account of each user.
- **The enrollment with OIDC**: `magrathea admin idp descriptor corp -out corp.mgjoin` makes a join file without a
  token (valid 365 days, `-valid` at most 3 years; the web GUI: Advanced, "Join descriptor"). It is not a secret: each
  user of the IdP can enroll a device with it (refer to [Join a device](../user/join.md)). The identity rules decide
  (below): without an `enroll` rule that matches, nobody enrolls. The first enrollment of an account makes the user
  (just-in-time: the kind `oidc`, the login from the login claim, for example `Dave.Smith@acme.org` gives
  `dave-smith`, with `-2` and so on when the login is in use; the groups of the `grant` rules). A device of an OIDC
  user belongs to the user. Without quorum (question 210), a new device of a known user that is not lapsed is
  enrolled from the IP pool lease of the node into its local queue: pending, only the bootstrap certificate, until
  the cluster has it. Only on a node without the guard of the signer (ADR-0052): the guard accepts a queued device
  only with the entitlement of its token, and an enrollment with OIDC has none. The first login of a user, and a
  lapsed user, need quorum.
- A user that exists and has the account logs in with `magrathea login -idp`; an admin can also link an account to
  a user that exists (`admin user idp`). The VM test `oidc` tests the enrollment, the lapse and the resume with a
  real Keycloak; the unit tests use an IdP of the tests.

## Identity rules

The identity rules decide for the users of an IdP (from release 0.21; plan 32 §7.4): which claims Magrathea keeps,
who is denied, which groups a user gets, and the mode and the profile of a new device. The expressions are CEL.

```sh
magrathea admin idp rules show
magrathea admin idp rules test -idp corp -claims token.json rules.txt   # on this device, without the network
magrathea admin idp rules set rules.txt                                  # critical
```

An example:

```
keep corp email: string, groups: list(string), department: string

# deny: wins over all other rules
deny corp if '"blocked" in claims.groups'

# grant: the union of the groups of all matching rules; approve: the first membership is a proposal
grant corp if '"eng" in claims.groups'                          give group:developers
grant corp if 'claims.email.endsWith("@contractors.acme.org")'  give group:contractors approve

# grant: the groups directly from a claim (IdP-managed groups; use a filter)
grant corp give groups from 'claims.groups.filter(g, g.startsWith("vpn-"))'

# enroll: the mode and the profile of a new device (the first rule that matches)
enroll corp if 'claims.department == "finance"'  mode auto-restricted profile office
enroll corp                                      mode approval
```

- `keep <idp> <claim>: <type>, …` declares the claims of the ID token that the rules can use, with their types:
  `string`, `bool`, `int` or `list(string)`. Only these claims are kept. A claim with another type, a string longer
  than 256 bytes or a list with more than 256 values is dropped, with a warning. A claim name is a CEL identifier
  (letters, digits, `_`).
- The expressions are in single quotes; use double quotes for the strings in CEL. They can use `claims.<claim>`,
  `user.login`, `user.kind` and `idp`. The node type-checks each expression against the declared claims before the
  change set: `claims.department == 1` or an undeclared claim is an error.
- A missing claim never opens access: an expression on a claim that is not there is an error. An error in a `deny`
  rule denies; an error in a `grant` or `enroll` rule does not match. For example, without the claim `groups`, the
  `deny` rule above denies each login.
- Each evaluation has a cost limit (100 000); an expensive expression stops with an error. Each list result is
  sorted and without duplicates. A user gets at most 16 groups from the IdP (`give groups from`).
- Without an `enroll` rule that matches, the user can not enroll a device with OIDC. With `profile`, the device
  belongs to the user (the liveness, the user groups) and gets the settings and the groups of the profile (the
  lifetimes, the outage budget, the flags).
- The identity rules name only IdPs, groups and profiles that exist. An IdP that the rules name can not be removed.
- A `deny` rule refuses the login and the enrollment with OIDC. The `grant` rules give the groups at each login,
  enrollment and refresh (with the claims of a new ID token): a group that the rules do not give any more goes at
  once; a membership that an admin made stays. A group with `approve`: the first membership is a proposal
  (`magrathea admin idp memberships`; `admin idp membership approve|reject <login> <group>`; the web GUI, Advanced);
  a rejection stays while the rule gives the group.
- **IdP-managed groups** (`give groups from`): the node keeps for each user only the values after the filter.
  `magrathea admin idp candidates corp` lists the values without a group, the most users first;
  `magrathea admin group idp <group> corp <value>` makes a group IdP-managed (only a group without user members;
  high): its users are the users of the IdP with the value, at once. The web GUI (Advanced, "Groups of the IdP")
  adopts a candidate as a new group. A new group has no policy rule, so it gives no access alone. Not in this
  release: roles from claims (`give role:`) and dynamic groups (`group … = '…'`).
- The web GUI: Advanced, "Identity rules".

## SCIM (release 0.23)

SCIM 2.0 lets the IdP create, change and deactivate the OIDC users of the network, and send its groups (plan 32 §6,
§13). It needs [an edge](edge.md): the IdP sends the SCIM requests to the edge, and the credential nodes poll them.

```sh
magrathea admin idp scim-token corp          # critical; shows the token one time, and the SCIM URL
magrathea admin idp scim-token -remove corp
```

- The token is a bearer token for the IdP: give the token and the SCIM URL (`https://<edge>/n/<network>/scim/v2`)
  to the SCIM application of the IdP. The state keeps only its SHA-256; the edge gets the hash and refuses other
  tokens without a relay. A new token replaces the old one at once.
- **The key claim**: the SCIM `externalId` of a user must be the value of the key claim of the IdP (question 215).
  Entra ID sends the object ID: set `-key-claim oid` (`admin idp put`). Okta sends the user ID: the key claim `sub`.
  The login of a new user comes from `userName` (the part before `@`, as a DNS label; the first free login).
- **Users** (question 214): SCIM can create an OIDC user before the first login (no devices, no credentials); the
  first login with the same account of the IdP binds to it. An OIDC user who logged in before SCIM gets adopted by
  `POST /Users` with the same `externalId`. SCIM sees and changes only the OIDC users of its IdP, never local users,
  roles, the policy or the settings.
- **The attribute `active`**: a boolean, or the strings `"True"` and `"False"` of Entra ID. Another value is HTTP 400
  and changes nothing (release 0.23.1). A PUT without `active` does not change it; a new user without it is active.
- **Deactivation**: `active=false` (PATCH or PUT) and `DELETE` lapse the user (the reason `scim`): the devices go to
  the state `lapsed`, a login and a step-up are refused, and the sessions of the user end (release 0.23.1; before,
  a session and a login on another device were still possible). After `active=true`, the next login of the user
  resumes the devices; the sessions from before the deactivation stay invalid.
  SCIM does not remove a user: `magrathea admin user remove`.
- **Groups** (question 216): a SCIM group is a value of the IdP for its members, as a value of `give groups from`:
  it is a candidate (`magrathea admin idp candidates corp`) until an admin adopts it (`admin group idp <group> corp
  <displayName>`); then the group gets the members from SCIM at once. Only OIDC users of the IdP are members.
- The audit log has each change with the actor `scim:<idp>`. The supported part of SCIM: `/Users`, `/Groups` (filters
  `userName`, `externalId`, `displayName` with `eq`; at most 100 results), PATCH (`add`, `replace`, `remove`, in the
  order of the request from release 0.23.1; also the form of Entra ID without a path), `/ServiceProviderConfig`,
  `/ResourceTypes`, `/Schemas`. No bulk, no sort, no ETags.
- **The mass brake** (question 192): when SCIM deactivates more users in the window than the larger of
  `-scim-mass-percent` (default 10) of the OIDC users of the IdP and `-scim-mass-min` (default 20), in
  `-scim-mass-window` (default 1h; the settings of `admin idp put`), the next deactivations are held: the users stay
  active, SCIM gets a success, and the server node makes an alert (`magrathea_security_alerts_total{kind="scim_mass"}`
  and the audit event `alert.scim_mass`). A human decides:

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
[Changes and audit](changes.md)). Two settings make the step-up stronger:

```sh
magrathea admin auth step-up-critical webauthn         # or: any (default), webauthn-high; critical
magrathea admin auth step-up-each-change on            # or: off (default); critical
```

- `step-up-critical webauthn`: the critical changes need a step-up with a passkey. From release 0.14, the passkey
  is in the approval itself (a server node can not make it): the GUI shows "Approve with a passkey" on the review
  page; the CLI and the TUI send you to the GUI. From release 0.30, an admin command of the CLI makes such a change a
  proposal and prints its ID: approve it in the GUI (page Changes). `webauthn-high` also includes the high changes. Set it only when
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
