# 29 – Frontends on more devices (Phase 6)

Phase 6 of the roadmap (05): an admin can do all tasks without the CLI. The foundations are in ADR-0025 (the
frontends in the binary), ADR-0041 (the web GUI is pages from the Go server), ADR-0026 (local users first), plan
13 (the local web GUI, passkeys with the RP ID `localhost`, the agent socket), plan 11 (the change review, the debug
mode) and plan 03 (the approval modes). Questions 131 to 137 (06).

## Decisions (questions 131 to 137)

- 131: three releases. **0.11** the local web GUI; **0.12** passkeys; **0.17** (first planned as 0.13, then 0.15,
  then 0.16) the Android admin functions, the debug mode and `auto-restricted`; releases 0.13 and 0.14 fix the
  findings of the security review (plan 30; questions 142, 147); **0.16** has all admin functions in the web GUI
  (question 157; 0.15 is the migration of plan 31, question 173). The exit test of the phase comes after 0.17.
- 132: the web GUI is pages that the Go server makes (`html/template`), with a small JavaScript file of our own and
  no JavaScript toolchain (ADR-0041; supersedes question 10).
- 133: the network setting `auth.step_up.critical` = `any` (default: password + TOTP or a passkey) or `webauthn`
  (only a passkey). To set `webauthn` is a critical change; Magrathea refuses it while an owner or an admin has no
  passkey. The GUI and the TUI recommend `webauthn` when all owners and admins have a passkey (question 69).
- 134: the Android app gets the approver functions (pending devices: approve or deny), the review and approval of
  change proposals and the "add device" QR codes; the passkey login comes with Phase 7 (question 139). The policy stays
  in the web GUI, the TUI and the CLI.
- 135: the debug mode exists on Android too, the same as on Linux.
- 136: when `auto-restricted` ends without a promotion (7 days, configurable), the device becomes pending: only the
  bootstrap certificate, a notification to the approvers, expiry after 30 days (plan 03).
- 137: release 0.11 has all admin views and the client view of the TUI, and the review of change proposals.

## Already decided before (plan 13, ADR-0025, ADR-0027)

- `magrathea gui` listens only on `127.0.0.1`, on a random port. It opens the browser with a single-use secret in
  the URL fragment (valid 60 s), which the GUI changes into a cookie (`HttpOnly`, `SameSite=Strict`, the path of
  the GUI). The server checks `Host` and `Origin`, and sets a strict Content Security Policy and
  `X-Frame-Options: DENY`.
- The GUI runs as the operating-system user and signs through the agent socket, as the TUI does. The server binds
  the session to the device and to the operating-system user.
- Passkeys in the local web GUI use the RP ID `localhost`, with the mitigations of plan 13. The TUI and the CLI
  have no cgo: `magrathea login --webauthn` opens the login of the local web GUI, which gives the session back.
- The web GUI on the server nodes stays optional, only with a TLS certificate that the browsers trust (Phase 7).
- The debug mode (plan 11): the user of the device turns it on (an admin can only request it); limited time
  (default 4 h, maximum 7 days); read-only; no keys, tokens, traffic or remote commands; each query in the audit
  log.

## Small technical defaults (decided by the agent)

- WebAuthn on the server: `github.com/go-webauthn/webauthn` (pure Go, no cgo).
- The browser tests in `check`: a NixOS VM test with headless Chromium, driven by Selenium (Python, in the VM;
  `nix/tests/gui-driver.py`), not by a Go library: the test needs no new dependency of the Go module. WebAuthn
  with the virtual authenticator of WebDriver (plan 14, step 6).
- The URL of the GUI is `http://localhost:<port>/` (the RP ID of the passkeys); the GUI listens on 127.0.0.1 and,
  if possible, on ::1 with the same port. `Referrer-Policy: same-origin`, not `no-referrer`: with `no-referrer`,
  a browser sends `Origin: null` on a form POST, and the Origin check refuses it.
- The GUI is in English only. Translations later.
- The GUI uses the session file of the operating-system user, the same as the CLI and the TUI: a login in one of
  them is a login in all (plan 13, plan 20).

## Design of the web GUI (0.11)

- **Package** `internal/gui`: the local web server, the templates, the CSS and the JavaScript file (`embed.FS`). It
  uses `internal/admin` (the actions) and the agent socket (`GetStatus`, `SetExit`, the signatures), as
  `internal/tui` does.
- **Start:** `magrathea gui [-dir …] [-socket …] [-no-browser]`. It prints the URL and opens the browser
  (`xdg-open` of a file of mode 0600 that sends the browser to the URL: the URL is not in the arguments of a
  process; release 0.13, F41 of plan 30); with `-no-browser`, it only prints the URL.
- **The path of the pages** (release 0.13, F40 of plan 30): all pages are below a random path `/s/<random>/` (new
  at each start), and the cookie has this path ("the path of the GUI", plan 13). A browser sends a cookie of
  `localhost` to each port; thus another local web server gets the cookie only when it knows the path. The origin
  stays `http://localhost:<port>` (the RP ID of the passkeys). A second use of the secret is a theft: the GUI ends
  all sessions, logs an alert and stops. It stops with `ctrl+c`, or after 12 hours without a
  request.
- **Pages:** a page for each tab of the TUI (plan 20): This device, Devices, Users, Groups, Policy, Certificates,
  Audit, Changes. The header has the network, the user and the roles, the session and the badge (pending devices,
  proposals that wait for this user). The GUI shows only the pages that the roles of the user can read; the server
  checks each request again.
- **Actions:** HTML forms with `POST`. Each `POST` needs the cookie and an `Origin` that is the GUI itself (CSRF;
  `SameSite=Strict` too). The actions are the same as in the TUI: approve, reject, revoke and rename a device;
  disable and enable a user; approve and reject a change set; the exit node; "add device" (the QR code as an SVG
  that Go makes).
- **Review:** before each signature, the review page shows the `Effects` of the change set (the risk class, the
  reachability diff, the changed hosts, the new certificates, the warnings), as in the TUI and the CLI. The step-up
  form comes before the signature when the class needs it.
- **Policy edit:** a text area with the current policy; "preview" shows the errors or the review; then the
  signature.
- **Updates:** the JavaScript file asks the GUI again every 5 seconds for the visible list and the badge (as the
  TUI does) and replaces a part of the page. Without JavaScript, the pages operate with a reload.
- **Security headers:** `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self';
  img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.

## Steps of 0.11

- 0.11a: `magrathea gui`: the local web server (the secret, the cookie, `Host`, `Origin`, the headers, the idle
  stop), the layout, the login and step-up forms, "This device" (with the exit node and "add device"). Unit tests
  of the security properties (`httptest`). Done; the browser test (VM test `gui`) also, earlier than planned: only
  a real browser tests the start script.
- 0.11b: the admin pages (Devices, Users, Groups, Certificates, Audit), the badge, the updates. Done: the actions of
  a row are forms under "Actions" (no script); each action goes through the review page.
- 0.11c: Changes (the review, approve, reject) and the policy edit (preview, review, signature). Done.
- 0.11d: the VM test `gui` for all pages (approve a device, edit the policy), the documentation (README), release
  0.11.0. Done; a proposal of a second admin is tested in the unit tests only.

## Release 0.12: passkeys (questions 138 to 140)

- 138: a passkey alone is a login when it does user verification (`userVerification: required`); else the server
  refuses it. A passkey is also a step-up.
- 139: no passkeys on Android before Phase 7: Credential Manager needs a domain with Digital Asset Links. The app
  keeps the password and TOTP; the Android-only factor is IDEA-0015.
- 140: the registration in the web GUI with a session and a valid step-up; a name; more than one per user; list and
  remove (with a step-up). The first credentials stay password and TOTP, as the fallback. No attestation.

### Design (0.12)

- **Challenge:** a new call `BeginWebAuthn` on a credential node (kinds: `register`, `login`, `step-up`). It returns
  the options for the browser (`navigator.credentials.create` or `.get`) and a challenge token that the node signs
  with its key (purpose `webauthn`): the random challenge, the kind, the user, the device, the operating-system
  user, the origin and the end of the validity (5 minutes). Each node of the cluster accepts the token (no state
  between the two calls). A node accepts a token only once (in memory, until it expires); on another node a second
  use is possible within the 5 minutes, for the same device and the same operating-system user only. This is the
  accepted risk of the TOTP replay (plans/13).
- **Origin:** only `http://localhost:<port>`. The device signs each request (the agent), thus the origin is bound to
  the device (the mitigation of plans/13). RP ID `localhost`.
- **Registration:** `SetOwnCredential` with a record of the type `webauthn` (`CredentialSecret.webauthn`: the
  credential ID, the COSE public key, the name, the time; encrypted to the credential key, as the other records)
  and the registration (the challenge token and the response of the browser). The credential node verifies the
  response (`go-webauthn`; attestation `none`; user verification required; the RP ID and the origin) and compares it
  with the record. The FSM adds `webauthn` records (it does not replace them; at most 10 for each user), removes
  them by ID (`CredentialChange.remove_ids`, only `webauthn`; never the password or TOTP), and needs a session with a
  step-up and the method `webauthn` in `auth.methods`.
- **Login and step-up:** `LoginRequest.webauthn` and `StepUpRequest.webauthn` (the challenge token and the response
  of the browser); the session has the factor `webauthn`. The same rate limits as for a password.
- **No sign counter:** synced passkeys report 0, and a check needs a write through Raft at each login. Magrathea does
  not record the counter (no detection of a cloned key).
- **Feature gate:** `credential/webauthn` (all nodes must have it; plans/23), as for the P-256 device keys.
- **`auth.methods`:** a new network has `webauthn` in the default list. An existing network keeps its setting; the
  GUI shows the command for the admin to add `webauthn`.
- **The GUI:** a page "Account": the passkeys of the user (register with a name, list, remove); the login page: "Log
  in with a passkey"; the review page: the step-up with a passkey. The script of the GUI calls the WebAuthn API of
  the browser and posts the result to the GUI; the Go server of the GUI calls the API of the node.
- **`magrathea login -webauthn`:** starts the GUI for the login only, opens the browser, and stops after the login
  (the session file is the same).
- **Tests:** unit tests with a software authenticator in Go (ES256, user verification); the VM test `gui` with the
  virtual authenticator of WebDriver (Chromium).

### Steps of 0.12

- 0.12a: the server and the FSM: `BeginWebAuthn`, the registration, the login, the step-up, the removal, the
  feature gate, `auth.methods`; unit tests with the software authenticator. Done; the methods of a new network are
  in `InitNetwork.auth_methods` (an entry without them keeps password, totp and recovery: the FSM gives the same
  result on each node); `ListOwnCredentials` gives the names of the passkeys.
- 0.12b: the GUI (Account, the passkey login, the step-up with a passkey), `magrathea login -webauthn`, the VM test.
  Done; the GUI drops a session that the node refuses (for example after `magrathea logout` in a terminal).
- 0.12c: `auth.step_up.critical` (question 133), the documentation, release 0.12.0. Done: the operations
  `SetAuthMethods` and `SetStepUpCritical` (critical; plan 13 has the rules: password and totp stay on), state
  migration 13, `Session.step_up_auth`, the check in the approval of a critical change set, `WhoAmI` with the
  methods, the policy and the recommendation; the GUI offers only the passkey step-up for such a change; the TUI
  names `magrathea login -webauthn`.

## Later releases

- 0.12: passkeys: the registration and the login in the web GUI (RP ID `localhost`), `magrathea login --webauthn`,
  `auth.methods` with `webauthn`, the step-up setting (question 133). Android: with Phase 7 (question 139).
- 0.16 (question 157; moved from 0.15 by question 173): all admin functions in the web GUI (refer to the section of
  0.16).
- 0.17 (was 0.13, then 0.15, then 0.16; plan 30, questions 142, 147, 157, 173): the Android admin functions (question
  134), the debug mode on Linux and Android with the queries in the CLI, the TUI, the GUI and MCP (plan 11; the role
  `debugger`, the consent of the user for MCP, questions 143, 144, 146), `auto-restricted` (questions 136, 145).

## Release 0.16 (was 0.15): all admin functions in the web GUI (decision of the user, 2026-11-27; question 157)

The exit of Phase 6 (05) is "an admin can do all tasks without the CLI". The web GUI of 0.11 has the functions of
the TUI; the other admin functions are only in the CLI. They come into the GUI in two steps, in release 0.15
(after 0.14; the other functions of this plan move to 0.16):

1. **The daily admin work, on the normal pages:** profiles and join tokens (all options of `token create`), users
   (create, roles), DNS records, routes, exit nodes and their offers, the client settings in their layers, the
   revisions with rollback, and rebase of a proposal in conflict.
2. **"Advanced"** (a section of its own, behind a warning): the server nodes (add, promote, demote, remove,
   groups, strict outbound, routing, credential nodes, settings, the recommendation), the authentication settings
   (`auth methods`, `step-up-critical`, `step-up-each-change`) and the unmanaged devices.

- "Advanced" is ease of use, not a control: the server nodes check the roles, the risk class, the step-up, the
  four-eyes rule and the passkey approval of each change, from each frontend (ADR-0014). The GUI shows each change
  with the same review page as today.
- Not in the GUI: the commands on a server node itself (`server init`, `prepare-join`, `join`, `recover`,
  `rejoin`, `revoke-local`), the offline root key (break-glass and `-root-key`: a file that stays offline; the GUI
  shows the CLI command), and `monitor serve`. A change that needs the root key shows the command of the CLI.
- Each new form uses the actions of `internal/admin` that the CLI uses; the VM test `gui` gets each page.
- Step 1 done (2026-11-29): the pages DNS, Routes, Exit nodes, Profiles and tokens, Settings; users (add, roles);
  Changes (revisions with rollback, rebase). Technical defaults: the forms of a row have its current values, and a
  list of a form is the complete list (as the CLI); a join token of the GUI keeps its value in the token directory
  of the device (the join text after a four-eyes approval on "Changes"); the list responses got the fields of the
  forms (the priority of an offer; the groups, strict outbound and key rotation of a profile).
- Step 2 done (2026-11-29): "Advanced" with the server nodes (voter or non-voter, relay, credential node, new keys,
  remove, add), the cluster settings, the authentication settings, the device features (question 174) and the
  unmanaged devices (gate, add with the public key in PEM, renew, issue; the files to download). Technical defaults:
  without an offline root, the GUI makes the next manifest itself (the voters sign it; the result says that the
  change set waits for them); with an offline root, a change of the manifest shows the CLI command with
  `-root-key`. The key of an unmanaged device is not made in the GUI (`-make-key` only in the CLI, ADR-0036).
  `node endpoints` stays in the CLI (it is rare, and the overlap needs care).
- Release 0.16.1 (a report of the migration of a network, decisions of the user 2026-11-29): the functions that 0.16
  missed on the pages of 0.11: create a group, the groups of a device, suspend and activate, the retention of the
  audit log, the staged rollout (status and continue), `rotate-ca` (with an offline root: the CLI command), the
  backup recipients and the backup as a download in Advanced (the file is encrypted to the recipients). The test
  `TestGUICoversAdmin` (cmd/magrathea) keeps the list complete: each command of `magrathea admin` is in the GUI or in
  the list of the CLI-only commands (`node endpoints`, `root set`). The credentials of the user (the first setup,
  password, TOTP, recovery codes) come to the Account page too, with mitigations: `Cache-Control: no-store`,
  `autocomplete="new-password"`, no secret in a URL, the TOTP secret only in the memory of the GUI until the
  confirmation, the recovery codes shown once, and a note about browser extensions.


## Release 0.17: `auto-restricted` (questions 136, 145)

Technical defaults (decided by the agent, 2026-11-29):

- **The device.** A join with the mode `auto-restricted` makes an active device with `restricted_until_ms` (the
  time of the join plus the restricted period, migration 30). Its operational certificate has only the group
  `mg:new-device`: not `mg:member`, not the groups of the owner or the profile, not `u:<owner>`. Thus `any` in the
  policy (the group `mg:member`) does not select it, as source or as destination. The compiler gives each server
  node an inbound rule for `mg:new-device` at the API port (as for `mg:member` and `mg:bootstrap`) while the gate
  is open (the ratchet records it), also without a restricted device: a promoted device renews with its restricted
  certificate (the VM test found it; before the gate, all nodes compile the same configuration), and the device
  gets its zone view for the overlay DNS (the stub resolver on the device answers it: no firewall rule). The
  policy can select the device with `group:mg:new-device`, for example to an exit node; no other `mg:` group is
  possible in the policy.
- **Who.** A token or a profile with the mode needs the role owner or admin of the author (question 145). A user
  without a role can use it for the own devices (the token of "add device") when the network setting
  `devices.restricted_for_users` is on (default off); then "add device" makes `auto-restricted` instead of
  `approval`.
- **Promote.** `ApproveDevice` of an active restricted device ends the restriction: the device gets the groups of
  its owner or profile, and the agent renews at once (its certificate has other groups). Risk class medium, as the
  approval of a pending device. The device lists show "restricted until <date>", and the approve action of the
  CLI, the TUI and the GUI promotes it.
- **The end.** A node command `DeviceExpiryStep` (command 34) of the leader with each new freshness statement of
  the voters (as `DeviceFeatureStep`: the time of a majority of the voters, not of one node): a restricted device
  after `restricted_until_ms` becomes pending (only the bootstrap certificate; the badge of the approvers counts
  it), and a pending or quarantined device that waits longer than the pending expiry (default 30 days, plans/03)
  is revoked (its certificates go on the blocklist; the address is free after their expiry). The time of the
  state change is `state_since_ms` (migration 30; for the devices before it, `created_ms`).
- **Settings of the network** (operation 53 `SetDeviceLifecycle`, risk high): `restricted_ms` (default 7 days, 1
  hour to 90 days), `pending_expiry_ms` (default 30 days, at least 1 day), `restricted_for_users` (default off).
  CLI: `magrathea admin device settings [-restricted 7d] [-pending-expiry 30d] [-restricted-for-users on|off]`;
  the GUI: Advanced.
- **Gates:** `check/auto-restricted` (the mode in tokens, profiles and joins, the groups of the compiler, the
  promotion), the command 34 and the operation 53.
- **Tests:** the FSM (the mode, the roles, the promotion, the end, the expiry, the gate), the compiler (the
  groups, the API invariant, `group:mg:new-device`), the server (the certificate groups), the CLI flow, and a VM
  test: a restricted device reaches only the API; after the promotion, its service.

## Release 0.17: the debug mode (plan 11, questions 135, 143, 144, 146)

Technical defaults (decided by the agent, 2026-11-29):

- **The debug session of a device.** The user turns it on on the device: `magrathea debug on [-for 4h] [-scope
  state,network,logs,metrics] [-mcp]` (the TUI, the web GUI "This device", the Android app); `debug off` ends it,
  `debug status` shows it and the queries. The agent signs a `DebugSession` with the device key (the end, at most 7
  days; the scopes; the MCP consent) and reports it; the server node submits it as the node command
  `DeviceDebugSession` (command 35); the state machine checks the device signature and keeps the session of each
  device. `magrathea debug mcp-always on|off` is the permanent consent of question 144: a local setting of the
  agent (in `agent.json`), not a client setting, because the admin layers must not give the consent of the user
  (decided in step 1).
- **A service device** (a device of a profile, question 146): operation 54 `SetDebugSession` (risk medium, with the
  step-up), only when its profile permits it (`PutProfile.debug_permitted`, default off). Operation 55
  `SetDebugAllowed` (default on; `admin debug allowed on|off`) can forbid all debug sessions and ends them (on: high).
- **Who queries** (question 143): the role `debugger`; only an owner gives it (`SetUserRoles` with `debugger` needs
  the role owner); it is not part of owner or admin. A query of an MCP session (the origin of the request) needs
  the MCP consent of the session of the device.
- **The transport.** The queries and the answers go through the replicated state, so that a debugger at one server
  node and a device at another one work: node command 36 `DebugQuery` (the node submits the query of the session of
  the debugger: the device, the scope, the origin) and node command 37 `DebugAnswer` (the node submits the answer of
  the device, signed by the device key). The answer has at most 256 KiB (logs: the newest lines). The state machine
  checks the session of the debugger again (an active user), the role, the open session, the scope and the consent.
  The server node writes an audit event for each query (`debug.query`, also a refused one) and for each session
  (`device.debug_session`) into its audit log, which goes into the state (plan 11). Queries and answers go after 1
  hour. The agent gets the open queries of its device in its long-poll (`WatchConfig` returns at a query that is not
  in `known_debug_queries`), answers them through `ReportDebug` (an agent RPC), and keeps the newest 50 for `debug
  status`. Rate limits: the sessions of a device as the renewals, the queries of a debugger as a token.
- **The data** (read-only; never keys, tokens, traffic or remote commands): `state` (the versions, the platform,
  the configuration version and hash, the effective settings and the overrides, the certificate metadata),
  `network` (the Nebula tunnels with their underlay addresses, the DNS status, the exit node), `logs` (the
  newest lines of the agent, from a ring buffer of 2000 lines; the level of the query), `metrics` (the Prometheus
  text of the agent). The data comes from the client: untrusted (ADR-0014), for diagnosis only.
- **The debugger side:** `magrathea admin debug list` (the devices with an open session), `admin debug
  state|network|logs|metrics <device>` (a query; the CLI waits up to 60 s for the answer), the MCP tools
  `debug_list_clients`, `debug_get_state`, `debug_get_network`, `debug_get_logs`, `debug_get_metrics` and
  `debug_compare_with_expected` (the configuration version and hash of the device against the compiled
  configuration), and a page "Debug" in the web GUI.
- **Steps:** (1) the state machine, the server, the agent, the CLI of both sides, a VM test (a device turns on the
  debug mode; a debugger reads its state and logs; a query without a session or the role is refused; each query is
  in the audit log); (2) MCP, the TUI and the web GUI; (3) Android. Decided in step 2: the TUI has only the device
  side ("This device", key `D`: on for 4 hours with all scopes, or off); the debugger side is in the CLI, the web
  GUI (the page "Debug", also for a user with only the role `debugger`) and MCP. The answer of the scope state has
  the configuration version and hash that the server node compiled for the device (`debug_compare_with_expected`).
  The origin of a query has at most 64 bytes (the node shortens the name of an MCP client). Step 3: the Android
  app has the device side ("This device", "Debug mode": 1, 4 or 24 hours, the scopes, MCP; off; the newest queries)
  through the Go core (`Debug`, `SetDebug`, `SetDebugMCPAlways`); the agent of Android exports no metrics, so a
  query of the scope metrics gets a refusal of the device.

## Release 0.17: the Android admin functions (question 134)

Note (release 0.35, plan 46): question 134 kept the other admin functions "in the web GUI, the TUI and the CLI". From
release 0.35 the web GUI is also in the app, as an advanced function behind a warning; the native screens do not
change.

Technical defaults (decided by the agent, 2026-11-29):

- The screen "Admin" of the app (a button on "This device"): "Add a device" (a single-use token of the own user,
  valid 24 hours; its QR code with zxing, error correction M, and the `MGJ1:` text), "Devices that wait" (pending,
  quarantined and auto-restricted devices: approve or promote, reject, with the verification code), and "Proposed
  change sets" (the operations, the review, approve or reject). The policy and the other admin functions stay in the
  web GUI, the TUI and the CLI.
- The Go core has the functions: `Devices`, `Proposals`, `ReviewDevice`, `ReviewAddDevice`, `ReviewDecision` and
  `Confirm`. A review asks the server node for the effects and keeps the prepared change for 10 minutes; `Confirm`
  signs and submits it once. The step-up rule is the rule of the TUI: risk medium and higher without a valid
  step-up, or each change set with `auth.step_up.each_change`; then the app asks for the password and the TOTP code
  (passkeys on Android come with Phase 7, question 139). The author rejects the own proposal without a step-up.
- Tests: the Go test of the core ("add device" with its review and its join text, the lists, a confirmation
  without a review); the screen on a phone is not tested yet.
