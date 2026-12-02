# 41 – Release 0.33: the switch, "Forget network", webhooks, runbooks and a minimal agent (before Phase 8)

The owner decided the scope and the details of this plan on 2026-12-02 (questions 281 to 289); the owner added
polkit for the agent socket on the same day (questions 290 and 291), and reviewed the ADRs (question 292). Release
0.33 has:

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

### 2.1 The switch "connected / disconnected" (ADR-0066, questions 282, 283 and 292)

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
- **The frontends.** `magrathea connect` and `magrathea disconnect` (CLI); a key in the TUI; a switch on the page of
  the device in the web GUI; a check item "Connected" in the tray menu. Each frontend shows the state.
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

### 2.2 "Forget network" (ADR-0066, question 284)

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
- **Not for server nodes.** A server node uses `magrathea install -uninstall` (it has the checks of the last node).
- **The self-revocation of a stolen device.** The request needs the key of the device: a thief who has the device
  can revoke it, which is not a risk (the device is lost). The revocation does not need a user session.
- **Tests.** The state machine (a device revokes itself; it can not revoke another device; the gate); the agent (the
  two paths, the deletion of all files, the mode "not joined" after it); a VM test: forget with a reachable node, and
  forget without a node (the second confirmation).

### 2.3 Webhook notifications (IDEA-0009, ADR-0068, questions 285 and 286)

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

### 2.5 A minimal build of the agent (IDEA-0029, ADR-0067, question 287)

- First, measure the size of the binary with and without each part (the server, the frontends, the edge, MCP) and
  write the result into this plan.
- Then a build `magrathea-agent` with build tags: the agent, Nebula in-process or separate, `magrathea status`, the
  local commands (`exit`, `tunnel close`, `settings`, `connect`, `disconnect`, `forget`, `join`). No web GUI, no TUI,
  no tray, no MCP, no admin commands, no server, no edge.
- The release has the tarballs of `magrathea-agent` for each platform; the NixOS module accepts it as the package of
  the agent; `magrathea install` works with it.
- A check: the build tags leave no dead references, and the device features of the gate are the same as in the full
  binary (plan 23). A VM test: a device with `magrathea-agent` joins, renews, and runs the switch.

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

### 2.7 Polkit for the agent socket (ADR-0069, questions 290 and 291)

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

## 3. Order

1. The backlog (2.6), the runbooks (2.4), the measurement of 2.5.
2. Polkit for the agent socket (2.7), then the switch (2.1), then "Forget network" (2.2), then the webhooks (2.3).
3. The minimal agent (2.5).
4. A security round before the release (the skill `security-round`); the long tests (plan 14).

## 4. Compatibility

- The self-revocation and the webhook setting are new operations of the state machine: feature gates (plan 23).
- The setting `connection.user_disconnect` is new: an older agent ignores it (it does not know the switch).
- The units change (the condition of `magrathea-nebula`, the polkit rules, the mode of the socket): `magrathea
  install` writes them again at the update. The groups keep working (question 290).

## 5. Open questions

None (questions 281 to 292 are decided).
