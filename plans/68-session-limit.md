# 68. The session limit: short confirmation limits for user devices

Status: draft (2026-12-25), for release 0.55 (the owner); questions 590 to 596 decided by the owner, question 597 by
the agent (ADR-0099).
Related: IDEA-0064 (promoted), ADR-0059 and plan 35 (the idle limit and the confirmation limit), ADR-0099 (the
amendment), ADR-0014 (the control is on the node), ADR-0002 (the conflict of security and resilience), ADR-0053 (the
liveness of an IdP), plan 58 (the WireGuard bridge), plan 55 (the parity of the frontends).

## 1. The goal

An admin can make the users log in again after some hours: "log in each work day", or "the contractors log in each 8
hours". A stolen or lost user device that nobody revoked loses its access at the end of the session, not after days.

A login at each connect is not a control: a device with a valid certificate connects without the server nodes, and
security does not depend on the client (ADR-0014). The server nodes enforce the session through the certificates
that they sign.

## 2. The decisions (questions 590 to 597)

| Question | Decision |
|----------|----------|
| 590 The concept | One limit: the confirmation limit of ADR-0059 permits hours for user devices. No second setting. The texts of the frontends call a limit under 1 day a "session". |
| 591 The minimum | 1 hour for user devices. Service devices keep the minimum of ADR-0059 (7 days and two operational lifetimes). |
| 592 A layer for groups | Yes, for user devices: device, then user, then the groups of the user (the shortest value of these groups), then the network. The same layers for the idle limit. |
| 593 The end of the certificate | For all confirmation limits: no operational certificate is valid after the time when the confirmation is due. |
| 594 IdP users | A confirmation login through an IdP asks the IdP for a fresh authentication (`max_age`); the node checks `auth_time`. |
| 595 A disconnect | A client setting "end the session at a disconnect" (default off, the admin can lock it). It is not a control. |
| 596 WireGuard peers | The end of a peer is not after the time when the confirmation of its owner is due; `wireguard renew` (with its step-up) starts a new session for the peer. |
| 597 The default (the agent) | The default does not change (user devices: 180 days, no session); the review of a value under 1 day warns about the outage (§6). |

## 3. Facts of the current code

- `statemodel.DeviceIdle` computes the effective limits of a device from the layers (device, user or profile,
  network) and the times `IdleAtMs` and `ConfirmDueMs`. The minimum is `max(7 days, 2 × operational lifetime)`, and a
  confirmation limit is at least the idle limit (`d.Confirm = max(d.Confirm, least, d.Idle)`).
- `server.checkIdle` refuses an operational certificate at each renewal (`agent.go`, `enroll.go`, `services.go`)
  when the device is idle or its confirmation is due. The device keeps its bootstrap certificate (default 90 days):
  it can still reach the server nodes and log in.
- `server.confirmLogin` (a password, passkey or OIDC login of the owner on the device, `auth.go`, `oidc.go`) writes
  `ConfirmDeviceLogin` into the state, at most once in `confirmEvery` (1 hour).
- `server.issue` signs the operational certificate with `operationalLifetime(outage budget)` = 4/3 × (B + 2 min),
  about 32 hours with the default budget. The signer accepts each lifetime up to `max_lifetime_ms` of the
  entitlement (`signer.withinLifetime`): a shorter certificate needs no change of the signer or of the entitlements.
- The step-up through an IdP already sends `max_age=0` and `prompt=login` and checks `auth_time`
  (`oidc.go`, `oidcAuthTimeSkew`).
- A WireGuard peer has `end_ms` (1 to 90 days after its last renewal) and `confirmed_ms`; the state machine sets
  them at the creation and at each renewal; the bridge removes a peer at its end.
- The agent renews after about 1/4 of the lifetime of its certificate; a refused renewal goes into the audit log once
  a day for each device.

## 4. The design

### 4.1 The values and the layers

- The confirmation limit of a **user device** is at least 1 hour and at most 10 years, or `off`. The idle limit
  keeps its minimum (7 days and two operational lifetimes). A confirmation limit can be shorter than the idle limit
  (the rule of ADR-0059 "not shorter than the idle limit" goes away): then the idle limit has no effect.
- **Service devices** keep the minimum of ADR-0059 for both limits: a server must not stop because nobody logged
  in.
- **The group layer** (user devices only): `admin group idle <group> [-idle <d>] [-confirm <d>]`. The effective value
  of a user device: the device, else the user, else the shortest value of the groups of the owner (the user groups
  and the IdP groups), else the network. `inherit` takes the value of the next layer. The group layer has the same
  risk classes as the user layer: a value longer than the network default, or `off` under a duration, is high; a
  shorter value is low.
- The frontends show the layer of the effective value, also the group (`group:contractors`).

### 4.2 The end of the certificate (question 593)

- `server.issue`: the operational certificate of a device with a confirmation limit ends at
  `min(now + operational lifetime, ConfirmDueMs)`. When less than 10 minutes remain, the node refuses the renewal
  with the text of the due confirmation, as after the due time.
- Thus the tunnels end at the due time, also for the long limits (today: up to one operational lifetime after it).
- The agent renews after 1/4 of the lifetime of the certificate; a capped certificate makes the agent ask more often
  near the end. The refusal after the due time stays in the audit log once a day.

### 4.3 The confirmation

- A login of the owner on the device confirms it (as now). `confirmEvery` becomes `min(1 hour, limit / 8)`, so that
  a login during a short session always starts a new session when less than 7/8 of the session remains.
- **IdP users (question 594):** when the effective confirmation limit of the device is shorter than one day, the
  OIDC login on the device sends `max_age` = the limit in seconds. The node checks `auth_time`: an `auth_time` older
  than the limit (with `oidcAuthTimeSkew`), or no `auth_time`, gives a login without a confirmation; the frontend
  tells the user "Your identity provider did not ask for your login again; the session did not start" and the next
  step. For limits of 1 day and longer the IdP login stays as now.
- The confirmation of a service device by an admin (`confirm-idle`) does not change.

### 4.4 The warning

- The warning starts at `min(14 days, limit / 4)` before the due time: 2 hours before the end of a session of 8
  hours.
- `magrathea status`, the TUI, the web GUI, the tray and the Android app show "Session ends at 17:30. Log in to
  continue." (a limit under 1 day) or "Confirmation due at …" (longer limits), with the login action.
- The tray and the Android app send one notification at the start of the warning and one 10 minutes before the end.
- After the end: "Session ended. Log in to connect again." The agent keeps the bootstrap certificate and the login
  works through it.

### 4.5 The disconnect (question 595)

- A client setting `connection.end_session` (boolean, default off, the admin can lock it, plan 24). With it, the
  agent deletes its operational certificate at a disconnect when the effective confirmation limit is shorter than
  one day. The next connect needs a login (the confirmation renews the certificate within a minute).
- `doc/` states that this setting is not a control: a modified client keeps its certificate until the end of the
  session.

### 4.6 WireGuard peers (question 596)

- The state machine sets the end of a peer to `min(now + peer lifetime, now + effective confirmation limit of the
  owner)` at the creation and at each renewal (the renewal is the confirmation of the peer, with its step-up).
- A change of a limit (`SetIdleLimit`, `SetNetworkIdle`, the group layer) and a change of the groups of a user set
  the end of the open peers of the affected users to the new due time when it is earlier. The bridge removes the peer
  at its end, as now.
- `magrathea wireguard list` shows the end; the warning of §4.4 also names the peers.

### 4.7 The state and the gate

- The state: `groups.idle_ms` and `groups.confirm_ms` (NULL: no value), a migration. The values of the user devices
  in hours need no new column (milliseconds).
- The feature gate `device/session` (plan 23): before it, the state machine refuses a confirmation limit under the
  old minimum and the group layer, and the nodes do not cap the certificates. All server nodes must have the
  release. The agent needs no version: the cap is in the certificate; an older agent shows the warning only from the
  data that it knows (the due time) and has no `connection.end_session`.
- The entitlements of the voters do not change (ADR-0059: the node that renews checks the limits). A compromised
  server node can still renew a device after its due time; this helps only an attacker who also has the signing key
  of the device (ADR-0059, consequences).

## 5. The frontends (plan 55)

- **CLI:** `admin group idle`; the values in hours (`-confirm 8h`); `admin device list` shows `session ends: …` for
  a limit under 1 day; `magrathea status` (§4.4); `magrathea login` after the end of a session.
- **Web GUI:** the form "Set the limits" on the group page; Account and the device page show the end of the session
  and the login; the defaults on "Advanced" permit hours.
- **TUI:** the key `c` on a group; the device tab shows the end of the session.
- **MCP:** `propose_group_idle`; `device_status` and `list_devices` give the due time.
- **Tray and Android:** the notifications of §4.4; the login action; the client setting of §4.5.

## 6. Security and resilience (ADR-0002)

- **The conflict:** a device with a session operates only until the end of the session when no server node is
  reachable, and a login needs a server node. The default stays the resilient option (no session; the confirmation
  limit of 180 days). The review of a value under 1 day warns: "During an outage of the server nodes these users can
  not connect after the end of their session." `doc/admin/devices.md` states it.
- **The load:** a session of N hours gives more renewals near its end (§4.2) and a login for each session. With 2000
  users and a session of 8 hours: about 250 logins per hour and the renewals of these devices. Measure the renewals
  in the unit test of the server (a fake clock); record it in plan 14.
- **The threat model (plan 39):** a new entry: the session limit limits a stolen user device to the rest of the
  session (with an unlocked device and an IdP session within `max_age`, the attacker can log in).

## 7. Tests

- Unit (`internal/statemodel`): the layers with groups (the shortest group value, `inherit`, the user value wins),
  the minimum of 1 hour only for user devices, a confirmation limit shorter than the idle limit.
- Unit (`internal/server`, a fake clock): the capped certificate (`NotAfter` = the due time), the refusal 10 minutes
  before the end, the confirmation of a login after 1/8 of a session, the IdP login with an old `auth_time` (no
  confirmation) and with `max_age` in the authorization URL (`internal/oidctest`).
- Unit (`internal/fsm`): the gate refuses the hours and the group layer; the risk classes of the group layer; the end
  of the WireGuard peers after a limit change and after a group change.
- Unit (`internal/agent`): `connection.end_session` deletes the operational certificate only with a limit under 1 day.
- VM test `auto-restricted` (it has the idle limit of plan 35): a group with `-confirm 1h`; the certificate of the
  laptop ends at the due time; the warning in `magrathea status`; a login starts a new session. A VM test can not
  wait one hour: the refusal after the end is a unit test (as in plan 35).
- VM test `wireguard`: the end of a peer of a user with a session.
- The frontends: the tests of the web GUI and the TUI (the texts of §4.4), MCP `TestParity`.

## 8. Steps (release 0.55)

- [x] (a) ADR-0099, this plan, the questions 590 to 597, the promotion of IDEA-0064.
- [ ] (a2) A design review by Fable reviewers (security and resilience, usability, consistency with the design); the
  changes of the plan and the questions for the owner.
- [ ] (b) The state and the gate: the group layer, the new minimum, the rule "not shorter than the idle limit" goes
  away (`internal/fsm`, `internal/statemodel`, the migration).
- [ ] (c) The server: the cap of the certificate, the refusal before the end, `confirmEvery`, `max_age` and
  `auth_time` for the IdP login.
- [ ] (d) WireGuard peers: the end at creation and renewal, the update after a limit or group change.
- [ ] (e) The agent and the frontends: the warning, the texts, `connection.end_session`, the group commands in the CLI,
  the web GUI, the TUI, MCP; the tray and the Android notifications.
- [ ] (f) The documentation (`doc/admin/devices.md`, `doc/admin/users.md`, `doc/user/daily-use.md`,
  `doc/frontends.md`, the client settings), plan 39, the VM tests.
- [ ] (g) A security round before the tag, then the full check and the status.
