# 41 – Release 0.33: the switch, "Forget network", webhooks, runbooks and a minimal agent (before Phase 8)

The owner decided the scope and the details of this plan on 2026-12-02 (questions 281 to 289); the owner added
polkit for the agent socket on the same day (questions 290 and 291), reviewed the ADRs (question 292), and decided
the fixes of a security review of this plan (questions 293 to 296, ADR-0070, §2.8). Release 0.33 has:

- the user switch "connected / disconnected" in the CLI, the TUI, the web GUI and the tray (Android has it), silent
  (no contact with the nodes while disconnected), with an admin setting that keeps a device always on (ADR-0066);
- "Forget network" in all frontends and in the Android app: the device revokes itself, else the user can delete the
  network locally (ADR-0066);
- webhook notifications (IDEA-0009, ADR-0068);
- runbooks and an incident procedure (E-05 of SR-2026-12-02b: incident response and operability did not go up);
- a minimal build of the agent (IDEA-0029, ADR-0067);
- the backlog of SR-2026-12-02b: the code part of S-64, and the info items E-03, E-04 and E-07 (plan 30).
- polkit decides the calls of the agent socket, so that a desktop user needs no group and no new login after the
  installation (ADR-0069).

Phase 8 starts after this release.

## 1. Goals

- A user can turn the overlay off and on without root, and can remove the device from a network without an admin;
  an admin can forbid the first, and the second leaves a record in the audit log.
- An admin learns of the events that wait for a human without Prometheus (a chat through a webhook).
- An admin who has an incident finds the steps in one place.
- No plain key file on a host with key protection, also not for seconds (S-64).
- The maturity levels incident response (2) and operability (3) go up; no level goes down.

## 2. The parts

### 2.1 The switch "connected / disconnected" (ADR-0066, questions 282, 283 and 292; amended: 2.8)

- **The meaning.** "Disconnect" stops Nebula of the device: no tunnels, no overlay DNS, no routes, no exit node. It
  is silent (question 292): the agent sends one last report "disconnected by the user", then it does not contact the
  server nodes (no renewal, no configuration, no presence) until the user connects again. The agent process keeps
  running for the socket. The state stays after a restart and a reboot, until the user connects again. The agent
  writes the state into its data directory (`disconnected`, with the time and the user).
- **The connect.** The agent renews first (the certificates can be expired), gets the configuration, then starts
  Nebula. After the idle limit (ADR-0059), the owner must log in on the device, as for each idle device.
- **Linux, the systemd installation and the NixOS module.** The agent (the user `magrathea`) starts and stops the
  unit `magrathea-nebula` through systemd: a polkit rule permits only these two actions on this one unit for the user
  `magrathea` (as the rule of `magrathea-nebula` for resolved, plans/21). The unit has
  `ConditionPathExists=!<dir>/disconnected`, so that its path unit does not start it again.
- **`magrathea up`.** The agent runs Nebula itself: it stops and starts it.
- **Android.** The app has "Connect" and "Disconnect" (plan 28). It reports and stops as the Linux agent does, and it
  obeys the admin setting (below).
- **The frontends.** `magrathea status` reads the state through the socket (today it reads the files of the agent, which
  a user outside the group can not read). `magrathea connect` and `magrathea disconnect` (CLI); a key in the TUI; a
  switch on the page of the device in the web GUI; a check item "Connected" in the tray menu. Each frontend shows the
  state.
- **Who may switch (question 283).** Polkit (ADR-0069, §2.7): the user of the active local session, the members of
  `magrathea-users`, and root, through the agent socket.
- **The admin setting "always on".** A new setting of the catalogue (plan 24): `connection.user_disconnect`, the
  values `allow` (the default) and `deny`, the rule `Simple`. An admin can lock it to `deny` for a network, a group or
  a profile. The agent then refuses "disconnect" and connects again when the state says "disconnected". The agent
  knows the setting from its last configuration: a lock that comes while the device is disconnected applies at the
  next connect. This is not a security control (ADR-0014): root on the device can always stop Nebula. The
  documentation says so.
- **The report.** The last report has the state "disconnected by the user" with the time; the admin sees it in the
  device list, the TUI and the web GUI, and the presence shows it, not "offline". A disconnected device can get idle
  (ADR-0059), because it does not renew (question 292; this changes the decision of question 289).
- **Tests.** Unit tests of the agent (the state, no call to a node while disconnected, the setting `deny`, the
  restart); a VM test: disconnect from the CLI of a user, a reboot, the device stays disconnected and sends nothing
  to the nodes, connect (the renewal); the admin locks `deny`, and the agent connects again at its next connect.
- **Done (2026-12-03), the agent, the CLI and the systemd installation:** the socket call `SetConnected`; the state
  file `disconnected`; the order: the state, then the stop of the path unit and the service (else the path unit
  starts Nebula again), then the last report; the loop stops a running step and waits; the connect: a short step
  (the renewal, the configuration), then the start of the service and its path unit, then a report; the setting
  `connection.user_disconnect` (gate `setting/user-disconnect`); `magrathea connect`, `magrathea disconnect`,
  `magrathea status` through the socket; the admin sees "disconnected by the user"; the unit and the path unit have
  the condition; the polkit rule for the two units. Tests: TestSwitch, TestPermitsDisconnect, TestSwitchRight,
  TestPresenceDisconnected, TestSettingSinceFeatures, the VM test `switch`.
- **Done (2026-12-03), the frontends:** the TUI (the key `C` in This device), the web GUI (the card "Connection",
  `POST /device/connection`), the tray (the item "Connect" or "Disconnect"; a disconnect of the user is not a lost
  connection); `magrathea up` (the agent gets `-nebula-pid`: it stops Nebula with a signal, and `up` does not start
  Nebula while the file `disconnected` exists; a connect waits for the next check of `up`, at most 5 seconds);
  Android (`Core.Disconnect`: the same checks, state and last report; the start of the VPN ends a disconnect; the
  app has no "Disconnect" when the device is always on; a stop by Android is not a disconnect). Tests:
  TestConnectionSwitch, TestMenuSwitch, TestConnectTUI, TestProcessSwitcher, TestCore (mobile), the VM test
  `up-mode`.

### 2.2 "Forget network" (ADR-0066, question 284; amended: 2.8)

- **The flow.** The user selects "Forget network" (CLI `magrathea forget`, a key in the TUI, a button in the web GUI
  and in the tray menu, a button in the Android app). The frontend shows the network name and the effects, and the
  user must type the network name. Then:
  1. The agent sends a self-revocation: a request that the device signs with its signing key, through the API of a
     server node. The state machine revokes the device (as `admin device revoke`), with the reason "left by the
     device" in the audit log. It is a new operation of the state machine: it needs a feature gate (plan 23).
  2. When the revocation succeeds, the agent deletes its local state (the keys, the credentials, the generations,
     the state file) and goes into the mode "not joined" (ADR-0065).
  3. When the revocation fails (no node reachable, the device is already revoked, an old cluster without the
     feature), the frontend says why and asks again: "Delete the network on this device only? The device stays in the
     network until an admin revokes it." Only a second confirmation deletes the local state.
- **The guard.** The typed network name; on Linux, the members of `magrathea-users` and root; on Android, also the
  lock of the phone (PIN, pattern or biometric, `BiometricPrompt` with the device credential). Not a step-up of the
  user (question 284): "forget" must also work when the network is not reachable.
- **A gateway or an exit node (question 288).** "Forget" is permitted; the confirmation warns that the routes of the
  other devices through this device stop. The revocation removes the role.
- **Not for server nodes.** A server node uses `magrathea uninstall -server` (it has the checks of the last node).
- **The self-revocation of a stolen device.** The request needs the key of the device: a thief who has the device
  can revoke it, which is not a risk (the device is lost). The revocation does not need a user session.
- **Tests.** The state machine (a device revokes itself; it can not revoke another device; the gate); the agent (the
  two paths, the deletion of all files, the mode "not joined" after it); a VM test: forget with a reachable node, and
  forget without a node (the second confirmation).
- **Done (2026-12-03), with these small defaults:** the body `DeviceSelfRevocation` (purpose `device-leave`); the
  command `REVOKE_DEVICE_SELF` (50; the gate `cmd/50/1`): a node submits it, the state machine checks the key of the
  device, the time of the node counts (an old text of P-12 is valid), a revoked device stays revoked, not for an
  unmanaged client; the call `LeaveNetwork` of the `EnrollService` (no session, the rate limit of the enrollment, the
  audit event `device.left` with the reason and the OS user); the socket call `Forget` (the action `forget`, the
  handler asks `forget-other`; `SignRequestHeader` refuses the path of `LeaveNetwork`). The deletion: the agent stops
  Nebula, writes the marker `forgotten`, deletes all files of its directory but the wrapping credentials of the host
  (`*.cred`, `key-protection`, ADR-0062), starts the path unit of Nebula again, and ends; systemd starts it in the
  mode "not joined" (`Restart=always`). `magrathea up` stops after it. A new join removes the marker. The text of
  P-12 starts with `MGL1:`; `magrathea admin device left <text>` and the web GUI (Devices) send it. The confirmation
  always warns about the routes through the host (the agent does not know whether the host routes for others). The
  frontends: `magrathea forget [-network] [-local]`, the TUI key `F`, the card of the web GUI (`GET /device/forget`
  opens it for the tray), the tray item, Android (Settings; `BiometricPrompt` with the device credential; a phone
  without a screen lock: only the name). Tests: TestRevokeDeviceSelf, TestForget (agent, with a node),
  TestForgetNetwork (GUI), TestForgetTUI, TestMenuSwitch (tray), TestCore (mobile), the VM test `forget`.

### 2.3 Webhook notifications (IDEA-0009, ADR-0068, questions 285 and 286; amended: 2.8)

- **The setting.** An owner sets a webhook for the network: an HTTPS URL, the events, and a secret. It is a change
  set of the risk class high (the receiver gets metadata, ADR-0002). The secret is in the state (encrypted like the
  other secrets of the state); the receiver can check the signature of each body (an HMAC-SHA-256 in a header).
- **The events.** A device waits for an approval; a change set waits for a second admin; an access request waits; the
  SCIM brake holds a mass deactivation; security alerts (a certificate that is not in an issue log; a server node that
  refuses a log that differs, S-45; an old voter; a device that reports a rollback).
- **The sender.** An alert that only one node sees (a log that differs, an old voter, a signer that refuses) is sent
  by that node. The leader sends each other event after the commit of the entry (at least once: a new leader sends the
  events of the last 15 minutes that have no record of their delivery; each event has an ID, so that a receiver can
  remove duplicates). Retries with a backoff for 1 hour, then a log entry and a metric.
- **The receiver address (question 292).** The nodes refuse a loopback or link-local address (also after DNS: the
  check is on the address of the connection); private ranges are permitted.
- **The body.** A JSON object with the event, the ID, the time, the network, the objects (IDs and names, question 285)
  and a field `text` with one line for a chat (question 286).
- **Tests.** The state (the setting, the risk class); the sender (the signature, the retry, one sender, the
  duplicates after a leader change) with a test receiver; a VM test with a receiver on a host.
- **Done (2026-12-03), with these small defaults:** the operation `SetWebhook` (77, high, the role owner; the URL
  https without user information; a literal address checked by the rule of P-10; the events sorted; the secret sealed
  by the frontend with `credential.SealBytes`). The state machine makes the event rows in the entry of the event
  (IDs from the index of the entry): `device.pending` (the modes approval and holding), `change_set.proposed`,
  `access.requested`, `scim.held`, `alert.unlogged_certificate` (a new anomaly), `alert.signer_refused` (the signer
  state of a node changes from empty), and the alerts of one node through `RECORD_ALERT` (52): `alert.log_diverged`,
  `alert.old_voter`, `alert.config_rollback` (at most once an hour for one kind and object; without quorum: none).
  `WEBHOOK_STEP` (51): the lease of the sender (5 minutes; only a credential node) and the delivered and failed
  events. The sender: each 5 seconds; one post for the waiting events of one kind with a count; backoff from 10
  seconds to 10 minutes; failed after 1 hour; the state keeps them one day (waiting ones one week). The headers
  `Magrathea-Signature: sha256=…` and `Magrathea-Event`. The text: fixed words, the count and the network name
  (letters, digits, `._-`); the names only in the objects, with `verified`. A new credential key makes the secret
  unreadable: the sender logs it, and the owner sets the webhook again (the documentation says so). Frontends:
  `magrathea admin webhook set|show|remove`, the web GUI (Advanced: Webhook). Tests: TestWebhook,
  TestWebhookAddrRule (fsm), TestWebhookSender, TestWebhookText (server), TestWebhookGUI, the VM test `webhook`.

### 2.4 Runbooks and the incident procedure (E-05)

- `doc/admin/runbooks.md`: one section for each incident, with the signs (the alert or the log line), the steps, the
  commands, and the check at the end: a lost or stolen device; a compromised device; a compromised server node; the
  loss of the quorum (`server recover`); an old voter (the marker `stale-voter`); a lost offline root key; a lost or
  stolen admin device (passkey, TOTP); the expiry of a CA (the rotation); the edge or the IdP is down; a full disk; a
  device that was revoked by mistake.
- Each alert rule of `contrib/` and of the NixOS module gets the annotation `runbook_url` with the section (the
  check of the alert rules tests the links).
- `SECURITY.md` and `release/README.md`: the procedure for a reported vulnerability (the triage with the
  classification of the security rounds, the patch release, the advisory, the time limits).
- A tabletop test: the steps of three runbooks run in a VM test (a lost device, a compromised node, an old voter).

### 2.5 A minimal build of the agent (IDEA-0029, ADR-0067, question 287; amended: 2.8)

- First, measure the size of the binary with and without each part (the server, the frontends, the edge, MCP) and
  write the result into this plan. **The result (2026-12-02, linux/amd64, `-trimpath -ldflags="-s -w"`, release
  0.33.0-dev):** the full binary 59.6 MB; a probe with only the agent, Nebula (`nebularun`) and the onboarding engine
  17.4 MB (about 71 % less). Its internal packages: the agent, `nebularun`, `nebulactl`, `onboard`, `oidcflow`,
  `joindesc`, `manifest`, `sign`, `tlspin`, `pki`, `keystore`, `generation`, `apiclient`, `policy`, `settings`,
  `zone`, `gateway`, `resolved`, `nebulacfg`, `freshness`, `devfeature`, `syscmd`, `textsafe`; not the server, the
  state machine, SQLite, the admin client, the GUI, the TUI or MCP. The commands of the device add little to it.
- Then a build `magrathea-agent` with build tags: the agent, Nebula in-process or separate, `magrathea status`, the
  local commands (`exit`, `tunnel close`, `settings`, `connect`, `disconnect`, `forget`, `join`). No web GUI, no TUI,
  no tray, no MCP, no admin commands, no server, no edge.
- The release has the tarballs of `magrathea-agent` for each platform; the NixOS module accepts it as the package of
  the agent; `magrathea install` works with it.
- A check: the build tags leave no dead references, and the device features of the gate are the same as in the full
  binary (plan 23). A VM test: a device with `magrathea-agent` joins, renews, and runs the switch.
- **Done (2026-12-03):** the build tag `magrathea_agent`, only in `cmd/magrathea`: `variant_full.go` adds the
  commands of the full build; the files of those commands and their tests have `//go:build !magrathea_agent`; the
  shared helpers are in `common.go`. Two package splits keep the minimal build small (no build tags): the client of
  the agent socket and the status helpers in `internal/devclient` (`internal/admin` keeps aliases), and the
  OpenTelemetry export in `internal/tracing`. The result: 20.8 MB against 60.3 MB (linux/amd64, `-s -w`); no admin
  client, SQLite, TUI, GUI, MCP or OpenTelemetry SDK. `magrathea version` names the build; the agent reports its
  version with `+minimal` (the device list); `install -server` and `-edge` are refused; the usage lists only its
  commands. Nix: the package `magrathea-agent`; the checks `go-test`, `golangci-lint` and `govulncheck` also run
  `cmd/magrathea` with the tag; the release has its tarballs and its SBOM, and `release sign` stops without them;
  the NixOS module accepts it as `services.magrathea.package` (an assertion refuses the server, the edge and the
  tray). Tests: TestVariant and TestNoBuildTagsInInternal (in both builds), the VM test `agent-minimal`.

### 2.6 The backlog of SR-2026-12-02b (plan 30)

- **S-64, the code part.** `magrathea-join` and the unit `magrathea-agent-join` join through the agent socket when the
  agent runs in the mode "not joined" (the agent makes the keys encrypted at once, ADR-0065); the join file goes as
  the input text of the session. Without the agent, the old path stays, with a warning. Test: the VM test
  `device-keys` checks that no plain key file is made at the join.
- **E-03.** `update-vulndb` writes the date of the database (`modified` of its index) into `nix/vulndb.nix`; the
  check `govulncheck` prints it; `release sign` refuses a pin older than 30 days. The documentation says that the
  upstream file can change and that `update-vulndb` then makes a new pin.
- **E-04.** Plan 39 gets the parts that it does not have: the backup and the restore, the overlay DNS, the gateways
  and the exit nodes, the relays, the migration of a plain Nebula network; and the new parts of this release (the
  switch, "forget", the webhooks). `adr/template.md` gets the line "the attackers of plan 39 that the decision
  changes".
- **E-07.** `fuzz-long` keeps the new inputs of the corpus (the minimized ones, at most 50 for each target) in
  `testdata/fuzz/<target>/` for the owner to commit; the five targets that run only their seeds in `check` then have
  a corpus. Fuzz targets for the parsers that have none (the reviewer list of E-07).

### 2.7 Polkit for the agent socket (ADR-0069, questions 290 and 291; amended: 2.8)

- **The check.** The socket of the installation gets the mode 0666. For each call, the agent takes the caller from
  `SO_PEERCRED` and asks polkit through D-Bus (`CheckAuthorization`, the subject `unix-process` with the PID and its
  start time) for the action of the call. A cache for each connection, PID and action keeps the calls small. Root
  may always. Without D-Bus or polkit, the agent uses the groups as before.
- **The actions and the defaults.** `org.magrathea.agent.use`, `.join`, `.switch` and `.forget`: yes for the user of
  the active local session; `.settings`: the password of an admin. A remote or inactive session: the password of an
  admin (question 291). The installation ships the policy file (`contrib/polkit/`, the NixOS module) and a rule that
  keeps the groups `magrathea-users` and `magrathea-settings` (question 290).
- **The frontends.** A refused call says what polkit decided; the tray and the web GUI show the polkit dialog of the
  desktop when polkit asks for a password (`AllowUserInteraction`).
- **The documentation.** `doc/installation.md` (no `usermod` for a desktop user), `doc/admin/devices.md` (who can
  join a host), plan 39 (A4, A7a).
- **Tests.** Unit tests of the mapping call to action, for each call of the service; a fake polkit on a test D-Bus
  (the decisions yes, no, password); a VM test: a user of a local session (logind) joins without the group, a user
  of an ssh session is refused, a member of the group joins over ssh.
- **Done (2026-12-02).** `internal/polkit` (the D-Bus call; one connection for the life of the agent),
  `internal/agent/authz.go` (the table of the calls, the groups first, the start time of the caller at the accept, the
  cache, at most 4 checks for each user; a probe at the start: without polkit or its actions, the mode 0660 and the
  groups only), `contrib/polkit/org.magrathea.agent.policy` (with the owner annotation), the flag `-polkit` of the
  agent (contrib, the module option `agent.polkit`, `magrathea install` copies the policy file), the header
  `Magrathea-Interactive` of the frontends. Two defaults of the agent: the subject is the process with its start time
  (polkit compares it itself; the variant with a pidfd adds nothing to it); `magrathea status` reads the files of the
  agent and fails for a user outside the group: it reads the socket with the switch (§2.1). Tests: TestAuthorize,
  TestAuthorizeGroups, TestAuthorizeCalls, TestCallActionsCoverService, TestProbePolkit, the VM test `polkit` (bob in
  the active session: yes; carol with `su`: refused; alice in the group: yes; the socket 0666).

### 2.8 The amendments of the security review (ADR-0070, questions 293 to 296)

A security review of this plan (2026-12-02, P-01 to P-15) changed these points. Where they differ from 2.1 to 2.7,
this section applies.

- **2.2, the proof (P-01).** The self-revocation is a body `DeviceSelfRevocation{version, network_id, device_id,
  time_ms, os_user}`, signed by the signing key of the device with its own purpose and verified by the state machine
  against the key of the device; the agent signs it only in the socket call `Forget`, and `Sign` and
  `SignRequestHeader` refuse its purpose and path. Refused for a server node and an unmanaged client; a repeated body
  changes nothing. Tests: an entry of a node without the signature of the device; the body of device A for device B;
  `SignRequestHeader` with the path.
- **2.1, 2.2 and 2.7, who (P-02, question 293).** The agent records the user who joined the host. That user, root and
  the members of `magrathea-users` may switch and forget; "forget" asks that user for their own password (polkit
  `auth_self`). Another user of an active session needs the password of an admin (`org.magrathea.agent.forget-other`
  and the same for the switch). `doc/admin/devices.md` and plan 39 (A4, A7a) say it, with an example rule for a host
  of many users.
- **2.2, without a node (P-12).** The agent signs the body first; the frontend offers it as a text or a QR code, and
  each node accepts it later from any sender. The body and the audit record carry the OS user. The documentation says
  that the admin must revoke the device after a local "forget" that was not sent.
- **2.2, the declarative join (P-07).** "Forget" writes a marker `forgotten`; the unit `magrathea-agent-join` (and the
  NixOS module) has the condition that it does not exist; the result names the join file for root to delete. The VM
  test runs "forget" on a host with a join file and reboots it.
- **2.1, a required exit (P-09, question 294).** When `exit.mode` is `required` or the kill switch is on, the default of
  `connection.user_disconnect` is `deny`, unless an admin sets it (the release notes and `doc/admin/routing.md`).
  Disconnect: write the state, stop Nebula, check that it stopped, send the report; an error removes the state and
  leaves the device connected (the state first: else the path unit of Nebula starts it again). Connect: renew and get
  the configuration with the agreement of a second node (ADR-0043) before the start. Without polkit, a switch of another
  user is refused with a clear text.
- **2.1, the path unit (P-13).** The VM test checks after the reboot that the path unit is not failed and does not
  loop; else the agent keeps the state itself (the path unit also gets the condition).
- **2.3, the secret (P-06, question 295).** The secret has its own key, readable only by the credential nodes (as the
  refresh tokens, plan 32). A credential node sends the events of the state, with a lease of the leader. A node-local
  alert of another node goes to a credential node, which signs and sends it.
- **2.3, the text (P-05).** `text` has fixed words and IDs; a name in it is cleaned (`textsafe`), the markup of chats
  is escaped, at most 64 characters, and no text of a requester is a link. The names are in `objects`, marked as not
  verified. Events of one kind in a short time are one post with a count. Test: a hostile claimed name.
- **2.3, the receiver (P-10).** No redirects, no proxy; the dialer refuses loopback, link-local, unspecified and
  multicast addresses (after `Unmap`) and the addresses of the node; a timeout of 10 s; at most 4 KiB of the answer
  are read and never shown; only the web PKI. A table test or a fuzz target of the address rule.
- **2.5, the build (P-14).** Build tags only in `cmd/magrathea`; a check refuses them below `internal/`; the linter,
  `govulncheck` and the unit tests also run with the tag; each tarball of `magrathea-agent` has its minisign signature
  and its SBOM, and `release sign` refuses a release without them; the version text and the device list name the
  variant.
- **2.7, the table (P-03).** A table maps each call of the socket to an action; a call without an entry is refused
  (a test for each call). The debug consent maps to `settings` (root or `magrathea-settings`), not to `use`.
- **2.7, the groups first (P-08).** The agent decides root, its own UID and the members of the two groups itself, as
  today, without D-Bus; polkit only for the other callers. Each error of polkit or D-Bus is a refusal. The policy file
  has the owner annotation; the NixOS module turns polkit on for the agent.
- **2.7, the caller (P-04).** The agent takes the caller at the accept: `SO_PEERPIDFD` (Linux 6.5) and the polkit
  subject `pidfd` (polkit 124 or later) when they exist; else the PID, the UID and the start time at the accept, and
  a refusal when the process changed or the UID of `/proc/<pid>` differs. A unit test with a reused PID.
- **2.7, the cache and the load (P-15).** Only a "yes" without a password is kept, at most 5 minutes, and it ends at
  the polkit signal `Changed`. At most 4 checks at once for one UID; a timeout of 60 s with a password dialog, 5 s
  without; `AllowUserInteraction` only when the frontend asks for it.

## 3. Order

1. The backlog (2.6), the runbooks (2.4), the measurement of 2.5.
2. Polkit for the agent socket (2.7), then the switch (2.1), then "Forget network" (2.2), then the webhooks (2.3).
3. The minimal agent (2.5).
4. A security round before the release (the skill `security-round`); the long tests (plan 14).

## 4. Compatibility

- Feature gates (plan 23, P-11): the self-revocation, the webhook setting and the records of its deliveries, and the
  new key `connection.user_disconnect` of the catalogue (`Since`, else a voter of 0.32 refuses a change set that a
  voter of 0.33 accepts during a rolling update). The test of the gate covers them.
- The setting `connection.user_disconnect` is new: an older agent ignores it (it does not know the switch).
- The units change (the condition of `magrathea-nebula`, the polkit rules, the mode of the socket): `magrathea
  install` writes them again at the update. The groups keep working (question 290).

## 5. Open questions

None (questions 281 to 296 are decided).
