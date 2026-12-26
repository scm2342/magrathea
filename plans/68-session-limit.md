# 68. The network access limit: short confirmation limits for user devices

Status: done (2026-12-26), release 0.55 (the owner); questions 590 to 596 and 598 to 605 decided by the owner,
question 597 by the agent (ADR-0099); revised after the design review of 2026-12-25 (§9).
Related: IDEA-0064 (promoted), ADR-0059 and plan 35 (the idle limit and the confirmation limit), ADR-0099 (the
amendment), ADR-0014 (the control is on the node), ADR-0002 (the conflict of security and resilience), ADR-0053 (the
liveness of an IdP), plan 58 (the WireGuard bridge), plan 55 (the parity of the frontends), plan 43 (the network
document), plan 47 (the locked settings), plan 24 (the client settings), plans 08 and 18 (G4, the renewal), plan 39
(the threat model), plan 67 (the terms of the frontends).

## 1. The goal

An admin can make the users log in again after some hours: "log in each work day", or "the contractors log in each 8
hours". A stolen or lost user device that nobody revoked loses its network access at the end of the limit, not after
days.

A login at each connect is not a control: a device with a valid certificate connects without the server nodes, and
security does not depend on the client (ADR-0014). The server nodes enforce the limit through the certificates that
they sign.

## 2. The decisions (questions 590 to 605)

| Question | Decision |
|----------|----------|
| 590 The concept | One limit: the confirmation limit of ADR-0059 permits hours for user devices. No second setting. (The term: refer to 598.) |
| 591 The minimum | 1 hour for user devices. Service devices keep the minimum of ADR-0059 (7 days and two operational lifetimes). |
| 592 A layer for groups | Yes, for user devices: device, then user, then the groups of the user, then the network. The same layers for the idle limit. The rules of the group layer: §4.1. |
| 593 The end of the certificate | For all confirmation limits: no operational certificate is valid after the time when the confirmation is due. |
| 594 IdP users | A confirmation login through an IdP asks the IdP for a fresh authentication (`max_age`); the node checks `auth_time`. Made exact by 599 and 600. |
| 595 A disconnect | A client setting `connection.end_session` (default off, the admin can lock it). It is not a control. The design: §4.6 (CON-01). |
| 596 WireGuard peers | The end of a peer is not after the end of the network access of the peer; `wireguard renew` (with its step-up) starts it again. |
| 597 The default (the agent) | The default does not change (user devices: 180 days, no short limit); the review of a short limit warns about the dependency on the quorum (§6). |
| 598 The term | The texts for users say "network access": "Network access until 17:30. Log in to continue." and "Network access ended. Log in to connect again." The admins keep the term "confirmation limit". The word "session" is not used for this limit; the texts of the login session do not change. The texts of network access apply to a limit of 24 hours or shorter. |
| 599 `auth_time` | The network access of an IdP login starts at `auth_time` (end = `auth_time` + the limit), not at the time of the login on the device. |
| 600 The IdP flows `web` and `device` | With a limit of 24 hours or shorter, these two flows send `prompt=login` (and `max_age`); the node checks `auth_time`; an IdP that ignores it can not confirm, and the device names the browser flow on the same device. |
| 601 No quorum | A confirmation needs the Raft quorum; no local queue. The login tells the user "The server nodes can not start your network access now (no quorum). Try again later." The docs say "no quorum", not "an outage". |
| 602 The transition | A change that makes the limit shorter gives each affected device a due time of at least "the time of the change + the warning time" (1/4 of the limit, at most 14 days); the review shows the number of these devices; the risk class stays low. |
| 603 Users without credentials | The review of a short limit lists the affected users without credentials (no password, no passkey, no IdP account); the state machine refuses the change set until each of them has credentials or a user or device value. The devices of such users warn them to set credentials. |
| 604 WireGuard peers | Decision 596 stays; each frontend gets one action "Renew all my peers" with one step-up; the login offers it when peers end with the network access. |
| 605 Devices without a person | No new concept. The review of a short limit lists the affected user devices that never had a login on the device; the docs tell the admin to give them a device value or to move them to a profile (a service device). |

### 2.1 The terms of this plan

- **A short limit:** an effective confirmation limit of a user device of 24 hours or shorter (598). Each rule of this
  plan that names a short limit applies only to it. A limit of more than 24 hours behaves as in plan 35, with the cap
  of §4.2.
- **The network access** of a device: the time from its confirmation to its due time. The texts for users use this
  term for a short limit. The admin texts, the commands and the API use "confirmation limit" and "due time".
- **The login session** (12 hours, the admin functions), **the IdP session** (the browser of the user at the IdP)
  and **the liveness of an IdP** (ADR-0053) are other things. This plan does not change them.

## 3. Facts of the current code

- `statemodel.DeviceIdle` computes the effective limits of a device from the layers (device, user or profile,
  network) and the times `IdleAtMs` and `ConfirmDueMs`. The minimum is `max(7 days, 2 × operational lifetime)`, and a
  confirmation limit is at least the idle limit (`d.Confirm = max(d.Confirm, least, d.Idle)`). The rule "a
  confirmation limit is not shorter than the idle limit of the same layer" is in the code (`internal/fsm/idle.go`,
  `confirmNotShorter`, and `internal/statemodel/idle.go`) and in `doc/admin/devices.md`, not in ADR-0059 or plan 35.
- `DeviceIdle` returns nil for an unmanaged device and for a device that is not in the state (a device of the local
  queue).
- `server.checkIdle` refuses an operational certificate at each renewal (`agent.go`, `enroll.go`, `services.go`,
  `wireguard.go`) when the device is idle or its confirmation is due. The device keeps its bootstrap certificate
  (default 90 days): it can still reach the server nodes and log in. The rate limit of the renewal (burst 10, one
  renewal in 6 minutes for each node) is before `checkIdle`: a refused renewal takes a token.
- Four paths issue a certificate for a device: `server.issue` (`Renew`, `GetEnrollmentStatus`, `RotateKeys`,
  `Enroll`, `CompleteOidcEnroll`), `bridgeCert` (`internal/server/wireguard.go`), `serviceCert`
  (`internal/server/services.go`) and the proxies and publications of Kubernetes (`internal/server/k8s.go`).
- `server.confirmLogin` (a password, passkey or OIDC login of the owner on the device, `auth.go`, `oidc.go`) submits
  `ConfirmDeviceLogin` to Raft, at most once in `confirmEvery` (1 hour). Without quorum the command fails, and the
  login succeeds without a message. A step-up does not confirm.
- The state machine accepts a `ConfirmDeviceLogin` when its time is fresh (`a.fresh`) and sets
  `confirmed_ms = max(confirmed_ms, time_ms)`. It has no upper limit for the time.
- `server.issue` signs the operational certificate with `operationalLifetime(outage budget)` = 4/3 × (B + 2 min),
  about 32 hours with the default budget. The signer accepts each lifetime up to `max_lifetime_ms` of the
  entitlement (`signer.withinLifetime`): a shorter certificate needs no change of the signer or of the entitlements.
- The step-up through an IdP already sends `max_age=0` and `prompt=login` and checks `auth_time` (`oidc.go`,
  `oidcAuthTimeSkew`). The node keeps the `auth_time` of each IdP login (`AuthAtMs`). The login and the enrollment
  through an IdP send no `max_age` and no `prompt`. The device grant (RFC 8628) has no `max_age` in the standard.
- A WireGuard peer has `end_ms` (1 to 90 days after its last renewal) and `confirmed_ms`. The node computes the idle
  time of a peer (`statemodel.PeerIdleAt`, without a group layer) when it builds the configuration of the bridge, and
  gives the bridge the earlier of the two times; the bridge removes a peer at its end with its own clock.
- The agent renews after about 1/4 of the lifetime of its certificate; a refused renewal goes into the audit log once
  a day for each device. Each error other than `FailedPrecondition` (also `ResourceExhausted`) ends the step before
  the configuration step. The local API has no call that starts a renewal.
- The admin texts use `statemodel.Days` and `admin.LimitText`: 8 hours prints as "8h0m0s". The times show only a
  date. `admin.ParseLimit` reads "30 days" and "8h" (`admin.ParseDuration`, commit 1d08205b).
- The Android core formats the times with `.Local()`; Go has no local time zone on Android, so the time is in UTC.
- The NetworkManager plugin reports "connected" when Nebula runs, also with only the bootstrap certificate.

## 4. The design

### 4.1 The values and the layers

- The confirmation limit of a **user device** is at least 1 hour and at most 10 years, or `off`. The idle limit
  keeps its minimum (7 days and two operational lifetimes). A confirmation limit can be shorter than the idle limit:
  the rule of the code "not shorter than the idle limit of the same layer" (§3) goes away; then the idle limit has no
  effect.
- **Service devices** keep the minimum of ADR-0059 for both limits: a server must not stop because nobody logged
  in. The proxies and the publications of Kubernetes are service devices: no limit by default (§4.2).
- **Unmanaged devices** (plan 25) have no confirmation limit and no network access limit, also when they have an
  owner user (SEC-14). The review of a short limit lists the unmanaged devices of the affected users, so that the
  admin sees this gap.
- **The group layer** (user devices only): `admin group idle <group> [-idle <d>] [-confirm <d>]`. The effective value
  of a user device: the device, else the user, else the group layer, else the network. `inherit` takes the value of
  the next layer. The rules of the group layer (agent, CON-06, CON-07, SEC-06):
  - It uses only the active memberships of the owner in `user_groups` (the local groups, the groups of the identity
    rules and of SCIM). A proposed membership (`idp_approve`) gives no value until an approver decides. A group of
    devices (a device as a member, without its owner) gives no value: the review of `admin group idle` warns when the
    group has no users.
  - The shortest duration of the groups wins (ADR-0002: the secure value). `off` on a group counts only when no other
    group of the user has a duration. The idle limit and the confirmation limit are resolved separately.
  - A value of the user or of the device wins over the groups.
  - The group layer has the rule "the shortest value"; the group layer of the client settings has a priority (plan
    24). `doc/admin/devices.md` explains both in one paragraph.
- **The risk classes.** A user or device value that is longer than the effective value of the layer above (now with
  the groups) is high, as in plan 35; `setIdleLimit` computes the layer above with the group layer. A group value that
  is longer than the network default, or `off` under a duration, is high; a shorter value is low. A change set that
  makes an effective limit of a user device longer through the groups (a user leaves a group, a group is deleted, a
  group value gets longer) is high, with a warning ("bob leaves the limit of 8 hours of group:contractors").
  `SetUserGroups`, `DeleteGroup` and the group operation set `c.idleRisk` from the effects, as `SetPolicy`.
- **The memberships of an IdP.** A membership change by the identity rules or by SCIM is not a change set. When it
  makes the effective limit of a device longer, the node writes an audit event (`device.limit-longer`) and counts it
  in a metric (SEC-06). The IdP is trusted for the groups, as for the groups of the policy; plan 39 states it.
  `doc/admin/devices.md` recommends the fail-closed pattern: the short limit on the network layer, and a longer value
  on a group of trusted users.
- **The review of a group value** lists the members and the devices with a longer value of their own (USE-15).
- **User devices without a person** (605, CON-14): a user device with a profile, or a home server of a user, gets the
  short limit of its owner. No new concept: the review lists the affected user devices that never had a login on the
  device (§4.4), and `doc/admin/devices.md` tells the admin to give them a device value (`admin device idle <device>
  -confirm 180d`, risk high) or to move them to a profile (a service device).

### 4.2 The end of the certificate (question 593)

- **One helper** (agent, CON-02, SEC-02) caps the lifetime of each certificate of a device with a confirmation
  limit: `lifetime = min(lifetime, ConfirmDueMs − now)`. All paths use it: `server.issue`, the certificate of a bridge
  (`internal/server/wireguard.go`, the group `mg:wireguard-bridge`) and of the services of a device
  (`internal/server/services.go`, `mg:device-service`). The Kubernetes proxies and the publications
  (`internal/server/k8s.go`) are service devices without a limit by default; with a limit of their profile the same
  helper applies. A unit test fails when a call of `ca.Issue` for a device does not use the helper.
- **The local queue** (agent, CON-15, SEC-13): the cap reads the view with the local queue. The caller gives the
  `Idle` value to the issue functions; `enrolled` computes it from the view too. A queued user device gets the
  effective limits of the layers of its owner, and its confirmation time is its creation.
- **The margin of 10 minutes** (agent, SEC-10): `checkIdle` (through `Idle.Refusal`) refuses the operational
  certificate when less than 10 minutes remain before the due time, with a machine-readable reason `access-ending`
  (not the text "confirmation due"). Each path calls `checkIdle` before a change of the state (for example before the
  rotation of `RotateKeys`). `issue` only caps and never refuses for this reason. It issues the bootstrap certificate
  in each case. A remaining lifetime under 1 minute gives no operational certificate.
- Thus the tunnels end at the due time, also for the long limits (before: up to one operational lifetime after it).
- **An exception to G4** (agent, CON-13): plans 08 and 18 state that a renewed certificate is valid for at least the
  outage budget. In the last operational lifetime before the due time, this is not true for a device with a
  confirmation limit. Plans 08 and 18 get a reference to this plan. The review of a confirmation limit of a profile
  warns that its service devices stop at the due time.
- **The number of renewals:** the agent renews after 1/4 of the remaining lifetime, so one network access gives about
  `log(limit / 10 min) / log(4/3)` renewals: about 13 to 14 for 8 hours. The agent timing does not change; an older
  agent has the same behavior. The issue log and `issued_certs` get one entry for each renewal (§6).
- **A shorter limit** (SEC-11) has its effect on the certificates that exist only at their end, up to one operational
  lifetime later. A node without contact to the cluster issues with the old limit for up to the outage budget. A
  revocation stops a device at once. The review states it ("in effect for all devices after at most 32 hours").
- **The bootstrap certificate** (SEC-10): a device whose confirmation is due can not renew its bootstrap certificate
  (as now). A device that stays on for 45 to 90 days without a login must join again. This is correct for a lost
  device; `doc/user/daily-use.md` states it.

### 4.3 The confirmation

- A login of the owner on the device confirms it (as now): `Login` (a password with TOTP or a recovery code, or a
  passkey) and `CompleteOidcLogin`. A step-up does not confirm (SEC-17, USE-17): a step-up is a proof for one admin
  function, not a login. A login of another user on the device does not confirm (plan 35).
- **The time of the confirmation** (agent, SEC-05): the state machine takes `min(time of the login, c.now)` as the
  confirmation time, so a credential node with a clock ahead can not make an access longer. For an IdP login the
  start is `auth_time` (599): `ConfirmDeviceLogin` gets a new field `auth_ms`; the freshness check applies to the time
  of the login, and the confirmation time is `min(auth_ms, time of the login, c.now)`. The end of the network access
  is never after `auth_time` + the limit.
- `confirmEvery` becomes `min(1 hour, limit / 8)`. A login in the first part of a network access does not start it
  again; the answer says so (below).
- **The result in the login answer** (CON-08, USE-06): `LoginResponse` and `CompleteOidcLoginResponse` get the result
  of the confirmation: `confirmed` (with the new due time), `not-necessary` (the access started less than
  `confirmEvery` ago), or `failed` with a reason (`no-quorum`, `auth-time`, `not-owner`). All login kinds give it,
  and all frontends show it: "Network access until 01:30." or "The network access did not change (it started less
  than 1 hour ago)." A metric counts the failed confirmations (SEC-07).
- **No quorum** (601): a confirmation needs the Raft quorum. There is no local queue for it: a node alone could make
  an access longer (CON-08). Without quorum the login answer has `failed: no-quorum`, and the frontend shows "The
  server nodes can not start your network access now (no quorum). Try again later."
- **IdP users with a short limit** (594, 599, 600):
  - The flow `loopback` (the browser is on the device) sends `max_age` = 1/2 of the limit (agent, SEC-03): an IdP
    session that is younger gives at least 1/2 of the limit (the access starts at `auth_time`); else the IdP asks
    again.
  - The flows `web` and `device` send `prompt=login` and `max_age` (600). A thief who sends the link or the user code
    to the owner then needs the owner to type the credentials (SEC-04).
  - The node checks `auth_time` with `oidcAuthTimeSkew`. An `auth_time` older than the `max_age` of the flow, or no
    `auth_time`, gives a login without a confirmation (`failed: auth-time`). The frontend then starts the flow
    `loopback` once more with `prompt=login` (USE-11). When this also fails, the text is "Your identity provider did
    not ask for your login again. Tell your admin." With the flow `device`, the text names the browser flow on the
    same device (`magrathea login -idp <name>`, without `-device`). The node writes one audit event for each IdP and
    day, not for each try.
  - The node keeps the `auth_time` of the logins for each IdP and flow (SEC-15, USE-11). The review of a short limit
    warns when the IdP of an affected user did not send `auth_time` in its last logins ("The IdP corp did not send
    auth_time: its users can not start their network access"). `magrathea admin idp` shows it.
  - For limits of more than 24 hours the IdP login stays as now.
- **The enrollment through an IdP** (agent, SEC-01): a user with a short limit can make a new device with
  `magrathea join` and the IdP. The same rules apply: `BeginOidcEnroll` sends the parameters of the flow for the
  shortest short limit of the network (any layer), because the node does not know the user at the begin;
  `CompleteOidcEnroll` computes the effective limit of the new device, checks `auth_time`, and the network access of
  the new device starts at `auth_time`. A failed check refuses the enrollment with a text that starts the flow again.
  Step (c) also checks whether a login session can make a join token for an own device without a step-up, and closes
  it if so.
- The confirmation of a service device by an admin (`confirm-idle`) does not change.

### 4.4 The review of a change of a limit

The review of a change set that gives devices a short limit, or that makes a limit shorter, shows:

- **The transition** (602): the number of affected devices whose due time is before "the time of the change + the
  warning time". The state machine gives each of these devices a due time of at least that time: it writes
  `devices.confirm_floor_ms = now + warning time` for each affected device whose old due time is in the future and
  whose new due time is earlier (agent; a device that ended stays ended). The same for a user who comes into a group
  with a shorter limit, also through the IdP or SCIM. A path that does not write the floor fails closed (no grace).
  The next confirmation clears the floor. The risk class stays low. The text: "42 devices of 30 users are over this
  limit: their network access ends at 16:00 unless the users log in."
- **Users without credentials** (603): the affected users without a password, a passkey and an IdP account, up to
  10 names and the count. The state machine refuses the change set until each of them has credentials or a user or
  device value. Their devices warn them: "Set up your credentials before 17:30 (magrathea credential setup)."
- **Devices without a person** (605): the affected user devices that never had a login of the owner on the device.
  The state keeps the time of the first confirmation by a login (`devices.login_confirmed_ms`, a new column).
- **IdP users** (§4.3): the IdPs of the affected users without `auth_time`.
- **WireGuard peers** (604): the number of peers that end with the network access.
- **The unmanaged devices** of the affected users (§4.1).
- **The effect** (SEC-11): "In effect for all devices after at most 32 hours"; and the dependency on the quorum
  (§6). One sentence says that an admin with credentials is not locked out while the server nodes have a quorum
  (USE-23).
- A value of more than 24 hours and at most 48 hours: "This is not a short limit: the texts of network access, the
  fresh IdP login and `connection.end_session` do not apply. Use 24h or less." (USE-10)

### 4.5 The states and the texts

- **The three states** (agent, USE-07), computed from the due time and the limit, not from the refusal:
  - Before the warning: a short limit shows "Network access until 17:30" as information, without a warning mark
    (USE-19); a long limit shows nothing.
  - The warning: from `min(14 days, limit / 4)` before the due time (2 hours for 8 hours), also in the last 10
    minutes: "Network access until 17:30. Log in to continue." (a short limit) or "Confirmation due on 2027-01-08.
    Log in on this device before this date." (a long limit).
  - Ended: "Network access ended. Log in to connect again." The agent keeps the bootstrap certificate and the login
    works through it.
- When the user of the frontend is not the owner (USE-18): "The network access of this device ends at 17:30. Its
  owner <login> must log in on it." A login of another user in this state says that the device did not change.
- When no server node answers after the end (USE-21): "Network access ended, and no server node answers. You can not
  log in now. Tell your admin."
- **The format** (agent, CON-16, USE-09): the limits use `admin.DurationText` for the display ("8 h", "2 days") and
  `admin.ParseDuration` for the input. The times of a short limit show the time of day, and the day when it is not
  today ("tomorrow 02:30"). MCP gives the times in UTC (plan 67 §3). The help texts give one example in hours ("for
  example 30d, or 8h").
- **The refusal** has a machine-readable reason (`access-ending`, `access-ended`, `confirmation-due`, `idle`) in the
  status of the agent, so that the frontends do not parse the English text (USE-07, CON-12).
- **One due time for the user** (agent, CON-05): the frontends show the earlier one of the end of the network access
  and the due login of the IdP (ADR-0053), with the same "Log in" action (§4.8).
- The texts go into the label table and the shared error texts (plan 67), not into each frontend (USE-22).
- **An older agent** (before 0.55) shows "The confirmation of this device is due on …" for the whole network access
  of a short limit (due in less than 14 days). This is a limit of the gate (§4.10); `doc/admin/devices.md` states it.

### 4.6 The agent

- **After a refusal** (agent, SEC-08, USE-06): the node does not take a token of the rate limit for a renewal that it
  refuses because the confirmation is due. The agent keeps the refusal and the due time, and asks again at most each
  10 minutes, and at once after a login on the device. A rate-limited renewal does not skip the configuration step.
- **A login on the device** starts the renewal at once: a new call of the local API (`RenewNow`, it uses `wake()`).
  The frontends call it after a login with the result `confirmed` or `not-necessary`, and show "Renewing the network
  access …" until the operational certificate is in use.
- **The disconnect** (595; agent, CON-01, USE-13): the client setting `connection.end_session` (boolean, default off,
  the admin can lock it, plan 24 and plan 47). With it and a short limit, the agent writes a local mark "network
  access ended by a disconnect" into its state directory at a disconnect. With the mark, the agent does not ask for an
  operational certificate. A login on the device clears the mark (the `RenewNow` call after a login with the result
  `confirmed` or `not-necessary`) and starts the renewal at once.
  - "A disconnect" is an explicit disconnect of the user: the CLI, the TUI, the tray, the web GUI, the NetworkManager
    menu, the Android app (the same sources that write "disconnected by <user>" today). A sleep, a reboot, a loss of
    the network and a stop by the operating system (also NetworkManager before a sleep, and Android when another VPN
    starts) do not count.
  - The agent does it, not the frontend, so all frontends behave the same.
  - The confirmation text of the disconnect says "You must log in at the next connect."
  - The label: "End the network access at a disconnect"; the description: "Only with a confirmation limit of 24
    hours or shorter. Not a control: a modified client keeps its certificate."
  - It stays a function for an honest client, not a control. `doc/` states that a modified client keeps its
    certificate until the due time.
  - The setting key gets `Since: "setting/end-session"` in the settings catalogue (CON-03). An older agent ignores the
    unknown key. A locked value goes into the generated document of plan 47 (`internal/agent/devicegrant.go`).

### 4.7 WireGuard peers (questions 596 and 604)

- The end of a peer (agent, CON-10, SEC-12): one function of `statemodel` computes `min(end_ms, confirmed_ms +
  effective confirmation limit of the owner)` (user, groups, network) when the node builds the configuration of the
  bridge, as `PeerIdleAt` now. The state machine uses the same function where it reads `end_ms` (`peerOf`,
  `endExpiredPeers`, the address reuse in `freePeerHost`); step (d) changed this: the end of the network access does
  not end the peer, a renewal starts it again (§8.3). A change of a limit or of a group needs no state write.
  `PeerIdleAt` gets the group layer (592).
- The time of a peer is its own `confirmed_ms`: the creation, `ApproveWireGuardPeer` and each renewal (with its
  step-up, `max_age=0`) set it. A user has no due time.
- `PeerIdleAt` uses the day, so the configuration of a bridge changed at most once a day for each peer. With a short
  limit it changes at each renewal of the peer.
- A bridge that does not get the new configuration keeps the old end (as now).
- **One action** (604, USE-20): "Renew all my peers" in each frontend (CLI `magrathea wireguard renew -all`, the web
  GUI, the TUI, the tray, the Android app, MCP), with one step-up for all peers of the user. The login offers it when
  peers end with the network access. `magrathea wireguard list` shows the end. `doc/user/wireguard.md` says that a
  peer needs this action at each network access, and that the admin can give a user with peers a longer value.

### 4.8 The login action in the frontends

- The web GUI, the tray and the Android app show the action "Log in" when the network access is in the warning or
  ended, also while the login session of 12 hours is valid (agent, USE-02, USE-17). "Log in" is a full login with the
  credentials, which confirms the device. The web GUI and the tray open `/login?next=/device`; the Android app shows
  the login form in the card or on Account, in the native screen (the in-app web GUI has no IdP login, USE-22).
- The login session does not end with the network access (USE-02 proposed it; §9).

### 4.9 The liveness of an IdP (CON-05)

- The liveness of an IdP (ADR-0053: `browser-max-age`, `auth-max-age`, the lapse) stays separate: it is for each
  user, and its end is a lapse (the blocklist, it needs a quorum). The confirmation limit is for each device, and its
  end is the end of the certificate.
- A login through the IdP renews both (`recordLogin`).
- The frontends show one due time to the user (§4.5). `doc/admin/users.md` explains the two, with a short table: the
  confirmation limit, `-auth-max-age` and `-browser-max-age` (what each one ends, and for whom).

### 4.10 The state, the API and the gate

- **The state:** `groups.idle_ms` and `groups.confirm_ms` (NULL: no value), `devices.confirm_floor_ms` (§4.4),
  `devices.login_confirmed_ms` (§4.4), the field `auth_ms` of `ConfirmDeviceLogin`; a migration. The values in hours
  need no new column (milliseconds).
- **The group operation** (agent, CON-12): a `grp_` subject of `SetIdleLimit` behind the gate, not a new operation.
  The review and the risk code of `setIdleLimit` then apply to the group layer too. An older node rejects the
  subject, so the gate must be on before the first change set with it.
- **The API** (CON-12):
  - `RenewResponse` and `GetStatusResponse` (local) get the limit (`confirm_limit_ms`) and its layer, next to the due
    time: the agent needs the limit for the texts, the warning time and `connection.end_session`.
  - The status of the agent gets the machine-readable reason of the refusal (§4.5).
  - `LoginResponse` and `CompleteOidcLoginResponse` get the result of the confirmation (§4.3).
  - `apiv1.Group` gets the two limits; the admin user list gets the effective limit and its layer (§5).
  - The local API gets `RenewNow` (§4.6).
  - MCP gets each new field (`TestParity`).
  - The network document of plan 43 (`internal/netdoc`): `idle` and `confirm` in `netdoc.Group`, with export, diff,
    plan and propose, and the tests of plan 43.
- **The gate** (agent, CON-03): `check/session-limit` (plan 23), a node gate for the state machine and the nodes, not
  `device/…` (that name space is for the device features). Before the gate, the state machine refuses a confirmation
  limit under the old minimum, a confirmation limit shorter than the idle limit, and the `grp_` subject, and the nodes
  do not cap the certificates. All server nodes must have the release. The agent needs no version: the cap is in the
  certificate. An older agent shows the warning only from the data that it knows (§4.5) and has no
  `connection.end_session`.
- **The entitlements** of the voters do not change (ADR-0059: the node that renews checks the limits). A confirmation
  is a statement of one credential node (SEC-16). A compromised server node can still renew a device after its due
  time, and a compromised credential node can confirm each device; this helps only an attacker who also has the
  signing key of the device (ADR-0059, consequences). An entitlement with the due time needs the signatures of the
  voters at each login: not worth its cost. An old node can not issue after the gate, because the gate needs all
  nodes.

## 5. The frontends (plan 55)

- **CLI:** `admin group idle`; the values in hours (`-confirm 8h`); `admin group list` shows the limits of each group;
  `admin user idle <user>` and the admin user list show the effective limit and its layer ("confirmation 8 h
  (group:contractors, the shortest of 2 groups)"); `admin device list` gets a filter for the devices with a short
  limit and shows the end only in the warning or after the end; `magrathea status` shows the state of §4.5;
  `magrathea login` gives the result of §4.3; `magrathea wireguard renew -all`. The help lines of `admin
  user|group|device idle` and `idle-defaults` say "(-confirm 8h: the users log in again after 8 hours)" (USE-16).
  `cmd/magrathea/frontends.txt` gets the row `admin group idle`.
- **Web GUI:** the form "Set the limits" on the group page, and the limits in the group list; the user page shows
  the effective limit and its layer; Account, "This device" and the device page show the state of §4.5 and the
  "Log in" action (§4.8); the defaults on "Advanced" permit hours. The label: "Confirmation limit (24 hours or
  shorter: the users see the end of their network access)". The section "Idle devices" becomes "Idle devices and
  network access" (USE-16).
- **TUI:** the key `c` on a group; the user list shows the effective limit; the device tab shows the state of §4.5.
- **MCP:** `propose_group_idle`; `device_status` and `list_devices` give the due time, the limit and its layer;
  `list_users` and the group tools give the effective limits (USE-14).
- **Tray (Linux, macOS):** the state of §4.5 in the first line of the menu; the "Log in" action; a new event key
  `network-access` (not `session`). Two notifications: one at the start of the warning, one at the end. At the end
  the tray shows one condition and one notification, not the three conditions `connection`, `bootstrap` and
  `renewal` (USE-07).
- **Android:** the Home card and the notifications as the tray; the app gets the due time in milliseconds and formats
  it in the local time zone with Kotlin (USE-08); the login in the native Account screen; the client setting of
  §4.6. The text "This device needs no login" changes to "You need a login when your network has a confirmation limit
  of 24 hours or shorter" (USE-03).
- **NetworkManager** (USE-12): after the end the plugin shows the connection as not connected, with the reason
  (`FailureLoginFailed`); the notification of the tray gets the action "Log in", and after the login the tray
  activates the profile again.
- **Windows, OpenBSD, FreeBSD:** `magrathea status` and the CLI login (no tray).
- **The metric and the lists** (CON-16, SEC-09): `magrathea_device_idle` counts an ended network access of a user
  device with a short limit with its own label (`kind="access-ended"`), not as `kind="user"`; the filter `waiting` of
  the device lists does not count it; the dashboard separates the two.

## 6. Security and resilience (ADR-0002)

- **The conflict:** a device with a short limit operates only until its due time when the server nodes have no
  quorum, and a new network access needs the quorum, a credential node, and for IdP users the IdP (and the edge for
  the flow `web`) (601, SEC-07). The default stays the resilient option (no short limit; the confirmation limit of 180
  days). The review of a short limit warns: "When the server nodes have no quorum, these users can not start their
  network access after its end." `doc/admin/devices.md` and `doc/admin/runbooks.md` state it, and say that another
  channel (a status page) must tell the users.
- **The bound for a stolen device:** a stolen user device keeps its access for at most the rest of its network
  access. With an unlocked device and an IdP session younger than 1/2 of the limit (the flow `loopback`), the
  attacker can log in; the access then ends at `auth_time` + the limit (599). With the flows `web` and `device`, the
  attacker needs the owner to type the credentials at the IdP (a phishing link with `prompt=login`). A new device
  through an IdP enrollment has the same bound (SEC-01). A revocation stops a device at once.
- **The clock:** a confirmation time is never after `c.now` (SEC-05). The accepted error is the tolerance of the seal
  (10 minutes). A credential node whose clock is more than 10 minutes behind can not confirm: the login gives
  `failed`. The clock of the node that renews does not extend a certificate: the node computes `due − now`, and its
  signer adds it to the same clock.
- **The load** (SEC-09, CON-13): the peak is at the start of the work day: with 2000 users, about 2000 logins
  (argon2id, or the IdP) and 2000 confirmations in less than one hour. Each network access of 8 hours gives about 13
  to 14 renewals: about 28000 signatures and issue log entries a day. The audit log gets one `device.confirmed` for
  each login and, for a device that stays on after its end, at most one `device.idle` a day (the end itself is not an
  audit event; the metric counts it). Measure the peak in the unit test of the server (a fake clock); record it in
  plan 14.
- **The threat model (plan 39):** a new entry: the confirmation limit limits a stolen user device to the rest of its
  network access (the residual risks above); the phishing case of the flows `web` and `device`; a confirmation is a
  statement of one credential node (SEC-16); the IdP is trusted for the group memberships (§4.1).

## 7. Tests

- Unit (`internal/statemodel`): the layers with groups (the shortest group value, `off` in one group beside a
  duration, `off` alone, `inherit`, the user value wins, a proposed membership gives no value), the minimum of 1 hour
  only for user devices, a confirmation limit shorter than the idle limit, the floor of the transition, the end of a
  WireGuard peer with the group layer.
- Unit (`internal/server`, a fake clock): the capped certificate (`NotAfter` = the due time) on each path (`issue`,
  `bridgeCert`, `serviceCert`, a Kubernetes proxy with a profile limit, a queued device); the test that fails when a
  call of `ca.Issue` does not use the helper; the refusal 10 minutes before the end in `checkIdle`, with the bootstrap
  certificate; no token of the rate limit for this refusal; `confirmEvery` = limit / 8; the result of the confirmation
  in the login answer (also `no-quorum`); the IdP login with an old `auth_time` (no confirmation), with `max_age` and
  `prompt=login` in the authorization URL of each flow, the device grant (`internal/oidctest`); the access starts at
  `auth_time`; the enrollment through an IdP with an old `auth_time`; the load at the peak.
- Unit (`internal/fsm`): the gate refuses the hours, the rule "shorter than the idle limit" and the `grp_` subject;
  the risk classes of the group layer and of the membership changes; `setIdleLimit` with the groups as the layer
  above; the confirmation time `min(login, auth, c.now)` (a clock ahead, a clock behind); the floor of the transition
  (a device that ended stays ended); the refusal of a change set with users without credentials (603); the audit
  event of a longer limit through an IdP membership.
- Unit (`internal/agent`, a fake clock): an ended network access of 12 hours, then a login and `RenewNow`, then a
  certificate in one step; the agent asks at most each 10 minutes after a refusal; a rate-limited renewal runs the
  configuration step; `connection.end_session` writes the mark only with a short limit and only at a disconnect of
  the user (not at a sleep or a stop by the system); the mark stops the renewal; a login clears it.
- Unit (frontends): the three states and their texts (web GUI, TUI, tray, `devclient`); a valid login session and an
  access in the warning show "Log in"; the tray sends one notification at the end; no frontend text uses "session"
  for this limit; the formats of §4.5; the Android time zone (an emulator test with a zone that is not UTC); MCP
  `TestParity`.
- Unit (`internal/netdoc`): the group limits in export, diff and propose.
- VM test `auto-restricted` (it has the idle limit of plan 35): a group with `-confirm 1h`; the certificate of the
  laptop ends at the due time; the state in `magrathea status`; a login starts a new network access;
  `connection.end_session` and a disconnect. A VM test can not wait one hour: the refusal after the end is a unit
  test (as in plan 35).
- VM test `wireguard`: the end of a peer of a user with a short limit; "Renew all my peers".
- VM test `oidc`: the flows with `prompt=login` and the device grant against Keycloak.
- VM test `nm-plugin`: the state after the end, the "Log in" action.
- VM test `upgrade-v0.53.1` (or its successor): an old node keeps the gate closed; an old agent with a capped
  certificate. `TestReleasedMigrationsFrozen`, `TestUpgradeFromLastRelease` and the schema copy in
  `internal/store/testdata/`.
- `check-darwin`, `check-bsd` and `check-windows` for the change of the agent (the mark, `RenewNow`).
- The web GUI gallery (the skill gui-review) for the new forms and the states.

## 8. Steps (release 0.55)

- [x] (a) ADR-0099, this plan, the questions 590 to 597, the promotion of IDEA-0064.
- [x] (a2) A design review by Fable reviewers (security and resilience, usability, consistency with the design); the
  changes of the plan and the questions 598 to 605 for the owner (§9).
- [x] (b) The state and the gate: the group layer and its rules, the new minimum, the rule "not shorter than the idle
  limit" goes away, the floor of the transition, the confirmation time, the risk classes, the review texts of §4.4,
  the refusal of 603 (`internal/fsm`, `internal/statemodel`); the migration with `TestReleasedMigrationsFrozen`,
  `TestUpgradeFromLastRelease` and the schema copy; `internal/netdoc` (plan 43). Done: cf0d107b (the gate, the group
  layer, the floor, the risk classes, 603, the review texts, migration 90), 66062308 (the confirmation time, the first
  login on a device), fbfb2c66 (the group limits in the network document). The decisions of the agent and the parts
  for the next steps: §8.1.
- [x] (c) The server: the cap helper on all paths and the local queue, the margin in `checkIdle`, no rate token for
  the refusal, `confirmEvery`, the result of the confirmation, `max_age`, `prompt=login` and `auth_time` for the
  login and the enrollment through an IdP, the record of `auth_time` for each IdP; the check of the join token path
  (SEC-01). Done: 2c981d28 (the cap, the margin, no rate token, the local queue), b374be52 (the result of the
  confirmation, `confirmEvery`, no quorum, `auth_ms`), ced535d9 (`max_age`, `prompt=login`, `auth_time` for the login
  and the enrollment, SEC-15), 8d98a847 (SEC-01: the join token), e94a67b0 (the audit event of a longer limit through
  an IdP). The decisions of the agent and the parts for the next steps: §8.2.
- [x] (d) WireGuard peers: the computed end with the group layer, "Renew all my peers". Done: beb51cc4 (the end of
  the network access of a peer, the group layer of the idle time, the review, "Renew all my peers" in the CLI, the web
  GUI, the TUI and MCP, `doc/admin/wireguard.md` and `doc/user/wireguard.md`). The decisions of the agent and the open
  parts: §8.3.
- [ ] (e) The agent and the frontends: the three states and the texts, the formats, the "Log in" action, `RenewNow`,
  the agent after a refusal, `connection.end_session` and its mark, the locked settings of plan 47, the group
  commands in the CLI, the web GUI, the TUI, MCP; the tray, NetworkManager and the Android app (the time zone);
  the platforms Linux, macOS, Windows, OpenBSD and FreeBSD (`check-darwin`, `check-bsd`, `check-windows`). Done (the
  Go part): d9cacd59 (the API: the limit in the renewal and the status, `RenewNow`, the group limits, the effective
  limits of a user, the IdPs without `auth_time`), 0356ff00 and 8c65494e (the agent: `RenewNow`, the refusal at most
  each 10 minutes, `connection.end_session` and its mark), e815e8f8 (the texts of §4.5 in `devclient`, the CLI:
  `status`, `login`, `disconnect`, `admin group idle`, the lists), ec0fb0e1 (MCP), 8c9e7a98 and 48c00124 (the web
  GUI), 20774489 and aead07c8 (the TUI), 60d99c7b (NetworkManager), f655a9ab (the tray), ea233cc7 (the Go core of
  the Android app), d41159d6 (the metric `kind="access-ended"`). The Android app: bc0bcb81 (the Go core:
  `DisconnectNote`, `LoginRenews`), cc97fc03 (the Kotlin UI: the Home card, the notifications, the login on Account,
  the result, the disconnect question, USE-03, USE-08). Open: the checks of the other platforms (§8.4), the
  emulator test and a phone (§8.5). In step (g), `check-bsd` and `check-windows` passed (plan 14); still open:
  `check-darwin`, the emulator test and a phone.
- [x] (f) The documentation: `doc/admin/devices.md`, `doc/admin/users.md`, `doc/admin/client-settings.md`,
  `doc/admin/wireguard.md`, `doc/admin/runbooks.md`, `doc/user/account.md`, `doc/user/daily-use.md`,
  `doc/user/wireguard.md`, `doc/user/security.md`, `doc/user/problems.md` ("the connection ends each evening"),
  `doc/frontends.md` (also the tray events), the `-h` of each new command; the tutorial `doc/getting-started.md`
  needs no change (the default does not change). Plan 39. Plans 35, 58, 08, 18, 15 and 24 where they state the old
  behavior (CON-17). The VM tests of §7. Done: 209cba44 and f168baeb (two findings of the VM tests: the review text
  of the lifetime, the text "renewed" of `magrathea login`), 01975ee9 (the load at the peak, the Kubernetes proxy),
  d47f246b (plans 39, 08, 15, 18, 24, 35, 58), 8e49c2a4 (the VM tests `auto-restricted`, `wireguard`, `oidc`,
  `nm-plugin`; plan 14), b6264bbf (`doc/`). The `-h` of the commands of step (e) was already correct. The decisions
  of the agent and the open parts: §8.6.
- [x] (g) A security round before the tag; the web GUI gallery; then the full check; `CHANGELOG.md`, the status of
  `README.md` and AGENTS.md, and the presentation (the lifetimes slide: "at least 1 hour for user devices"; the ADR
  list) in the status commit.
  The security round: SR-2026-12-26 (plan 30, question 606); the changed statements of this plan are in §8.7.
  Done: the security round 385b9ffa and the fix merges 56f81157, b4085a9f, a10d391c, e067e796 (S-545 to S-570, all
  fixed in 0.55); the web GUI gallery 69d37b1c and its review (H1, M1 to M7, L1 to L6; 322ae0c9, 3a27de2c);
  `check-windows` (level A) passed on 322ae0c9 (94 packages) after 61723845 and d8f12376 (two findings of the first
  run); `check-bsd` passed (the two OpenBSD level B tests failed once under load and passed alone; plan 14); the full
  check runs before the tag; the status (`CHANGELOG.md`, README, AGENTS.md, plan 05, the slides).

### 8.1 Step (b): the decisions of the agent and the open parts

The decisions (small technical defaults):

- **The comparison.** Each change set (version 1 and version 2, also `Preview`) after the gate compares the limits of
  all managed devices of the network that are not revoked before and after its operations (`statemodel.NetworkIdle`,
  one resolution with `DeviceIdle`). Thus each path writes the floor and finds a longer limit: `SetGroupMembers`,
  `DeleteGroup`, `RemoveUser`, the documents. A login with the identity rules and a change of SCIM compare the
  devices of the user.
- **The floor** is the time of the change plus the warning time, but at most the old due time: a transition never
  makes a network access longer. A change that does not make the due time earlier keeps the floor. The floor also
  applies to a service device whose profile value gets shorter; `confirm-idle` clears it, as a login clears it.
- **The confirmation time** is `min(time of the login, max(time of the state, time of the seal − 10 minutes))`, as
  S-195 does for the rollout. The time of the state alone is not sufficient: in a quiet cluster it can be hours old,
  and the network access would start too early. The leader refuses a seal that is more than 10 minutes ahead
  (`SealAhead`). The proto field `auth_ms` (§4.3) is step (c).
- **`devices.login_confirmed_ms`** keeps the time of the first login of the owner on the device (§4.4). An approval
  does not set it.
- **A longer limit through the groups** is high also when a user comes into a group with a longer value (the
  fail-closed pattern of §4.1), not only when a user leaves a group. The review gives one warning for each user and
  limit ("bob leaves the confirmation limit of 8 hours of group:contractors (now: 180 days)"; "bob gets the
  confirmation limit of 180 days of group:trusted (before: 10 hours)"). A new value of a user or a device has the risk
  of `setIdleLimit` only.
- **The refusal of 603** applies to the user devices that get a short limit, or a shorter short limit, in the change
  set, from the group layer or the network. A user without devices is not affected.
- **The review texts** give the times in UTC ("2026-12-26 16:00 UTC") and the limits as "8 hours"; the frontends
  format them in step (e). `statemodel.Days` does not change.
- **A document** can set the limits of a group or a profile that an earlier operation of the same document makes
  (after the gate: an older node refuses it).
- **The tests of the layers** are in `internal/fsm` (`statemodel.DeviceIdle` through the state of the fixture):
  `internal/statemodel` has no test state.

The open parts (with the reason):

- The audit event `device.limit-longer` and the metric of a longer limit through a membership of an IdP (§4.1,
  SEC-06): the state machine does not write audit events (the nodes write them with `RecordAuditEvents`). Step (c):
  the node that submits `RecordIdpLogin` or `ApplyScim` compares the limits (`statemodel.NetworkIdle` of the user).
  Done in step (c) (§8.2).
- The warning about an IdP without `auth_time` (§4.4): the state does not have the data (`idp_proofs.auth_at_ms` is
  the time of the login when the IdP sends no `auth_time`). Step (c) keeps it (SEC-15), then the review gets the
  warning. Done in step (c) (§8.2).
- The number of WireGuard peers that end with the network access (§4.4) and the group layer of `PeerIdleAt`: step
  (d) (the peers end with the network access only after it).
- `apiv1.Group` with the two limits, the effective limit in the admin user list, MCP: step (e). No API field changed
  in this step (`TestParity` passes).

### 8.2 Step (c): the decisions of the agent and the open parts

The decisions (small technical defaults):

- **One helper.** `issueCert` (`internal/server/access.go`) is the only call of the CA for a device. Each issue
  function reads the limits itself from the view with the local queue (`issue`, `serviceCert`, `bridgeCert`,
  `issueK8sProxy`), so that no caller can forget them. `TestAccessCapOnePath` fails when another function of the
  package calls `Issue` of a CA; the only exception is the certificate of the server node. An unmanaged device goes
  through the helper without limits (SEC-14).
- **The bootstrap certificate** is not capped. When less than 1 minute of the network access remains, `issue` gives
  only the bootstrap certificate; the other paths refuse with `access-ended`.
- **The refusal texts** start with a machine-readable word: `idle`, `confirmation due` (as before), `access-ending`
  (the margin of 10 minutes) and `access-ended`. The reason field of the agent status is step (e).
- **No rate token** for a refusal by the limits: the node gives the token back (`ratelimit.Bucket.Refund`) on
  `Renew`, `RotateKeys`, `RenewService` and `RenewWireGuardBridge`.
- **`confirmEvery`** compares with `devices.confirmed_ms`. The first login on a device always confirms it, so that
  `devices.login_confirmed_ms` is set (question 605).
- **The result of the confirmation** (`DeviceConfirmation`) is not set when the device has no confirmation limit or
  the limits did not start. The reasons of `failed`: `no-quorum`, `auth-time`, `not-owner` and `refused` (another
  refusal of the state machine). The metric is `magrathea_device_confirmations_total{result, reason}`.
- **The parameters of the IdP:** `max_age` = 1/2 of the limit for all flows; `prompt=login` also for `web` and
  `device`, and for `loopback` when the frontend asks for it (`prompt_login` in `BeginOidcLoginRequest` and
  `BeginOidcEnrollRequest`, USE-11). The signed challenge keeps the parameters (`max_age_ms`, `prompt_login`), and
  the node checks `auth_time` against them. A device with a short limit and a challenge without parameters does not
  confirm. The audit event is `idp.auth_time`.
- **The enrollment through an IdP:** the state machine checks `auth_time`, because only it knows the limit of the new
  device after the groups of the identity rules. `EnrollOidcDevice` gets `oidc_begun_ms` and `prompt_login`. The
  network access of the new device starts at `auth_time` (`devices.access_from_ms`, migration 90). Each enrollment
  through an IdP after the gate is the first login on the device (`devices.login_confirmed_ms`).
- **SEC-15:** `idp_proofs.auth_time_ms` keeps the `auth_time` of the last IdP login of a user (0: the IdP sent none;
  NULL: a login before the gate). The review of a short limit names the IdP and its users.
- **SEC-01, the join token:** a login session could make a single-use join token for the own user without a step-up
  (the risk class low). After the gate, a user token for a user whose new device gets a short limit is medium (a
  step-up), with a review text. A token in the mode `approval` is also medium: the approval starts a new network
  access without a login of the user.
- **The audit event of a longer limit** is `device.limit_longer` (the names of the audit events of the code use `_`),
  with the metric `magrathea_device_limit_longer_total{by}`. The node compares the limits before and after
  `RecordIdpLogin`, `EnrollOidcDevice`, `RecordIdpRefresh` (the identity rules) and `ApplyScim` (of the network). A
  change set that the cluster applies at the same time can give an event too; it is an audit event only.
- **The confirmation time of a leader** (the follow-up of §8.1): not changed. When the credential node is the leader,
  the seal has its own clock, and a confirmation can be up to "its clock minus 10 minutes" ahead (as S-195). The only
  other time is the time of the state, which can be hours old in a quiet cluster: then each network access would
  start too early. The accepted error: the network access ends later by the error of the clock of that node, minus
  10 minutes. A node with a wrong clock also has the other errors of S-195.

The open parts (with the reason):

- `RenewResponse` and `GetStatusResponse` with the limit and its layer, the reason field of the agent status,
  `RenewNow`, and the agent after a refusal (at most each 10 minutes): step (e), the agent uses them. The server
  refuses each operational certificate after the due time, also when the agent has none (CON-01).
- `magrathea admin idp` shows the IdPs without `auth_time`: step (e) (a frontend).
- A test of a Kubernetes proxy with a limit of its profile through the API: not done (a second enrollment of a proxy
  with a new token in the test). `TestAccessCapOnePath` and the code path of `issueK8sProxy` cover it; step (f) adds
  it to the VM test `k8s` or to a unit test.
- The load at the peak (§6, the unit test with a fake clock, plan 14): step (f), with the tests of §7.
- The new metrics and audit events in `doc/admin/monitoring.md` and `doc/admin/users.md`: step (f).

### 8.3 Step (d): the decisions of the agent and the open parts

The decisions (small technical defaults; the first one is a change of §4.7, the owner can say no):

- **The end of the network access does not end the peer** (a change of §4.7). §4.7 names `peerOf`, `endExpiredPeers`
  and `freePeerHost` for the computed end. Then a peer would be `ended` in the state after its network access, and an
  ended peer can not be renewed: the owner would need a new peer, a new key and a new configuration on the phone each
  day, and each ended peer holds its address for 30 days (the quota plus 3 on a bridge). This is against ADR-0099 ("a
  renewal of the peer starts it again") and question 604. Thus the end of the network access acts as the idle time of
  plan 58 §6: the bridge removes the peer at that time (with its own clock), the state stays `active`, the view gives
  the state `access-ended`, and a renewal starts a new network access. `peerOf`, `endExpiredPeers`, `freePeerHost` and
  the quota keep `end_ms`. The security is the same: the bridge does not accept the peer after the end, and only a
  renewal (high: a step-up) starts it again.
- **The function:** `statemodel.PeerAccessEnds` (all peers of a network) and `PeerAccessEnd` (one peer): `max(
  confirmed_ms, the start of the limits) + the confirmation limit of the owner` (`UserDeviceIdle`: the user, the groups,
  the network; at least 1 hour), only for an active peer of a user, after the gate and the start of the limits. A peer
  of a profile has no network access limit (a service). Each confirmation limit applies, not only a short one (question
  593); the default of 180 days is longer than the longest lifetime of a peer (90 days).
- **No floor of the transition for peers** (§4.7: no state write): a shorter limit ends the network access of a peer
  whose confirmation is older at once. The owner renews it; the review gives the number.
- **The review** (§4.4): "N WireGuard peers of M users end with the network access of their owners, the first at
  <UTC>: the owners must renew them at each network access (magrathea wireguard renew -all)". It counts the active
  peers whose network access gets earlier in the change set and ends before the end of the peer, also a new peer.
- **The idle time of a peer** (`PeerIdleAt`): the user value, else the group layer (after the gate), else the network.
- **The view:** `WireGuardPeerInfo.access_end_ms` (only when it is before `end_ms`) and the state `access-ended`
  (after `ended` and `stopped`, before `idle`). `admin.WireGuardPeerState` gives "network access until 2026-12-26
  17:30" and "network access ended at … (renew it)" in the local time; MCP gives `access_end` in UTC.
- **"Renew all my peers"** needs no new call of the API: the frontend makes one change set with a `RenewWireGuardPeer`
  for each own peer that is not pending and not ended (`admin.RenewAllWireGuardPeers`): risk high, one step-up. An
  admin renews only the own peers with it. A renewal or an approval by an admin or an approver also starts a new
  network access of the peer (as before: they set `confirmed_ms`). The CLI: `magrathea wireguard renew -all`; the web
  GUI: the button "Renew all my peers" on the page WireGuard; the TUI: the switch `-all` in the palette; MCP: the action
  `renew_all` of `propose_wireguard_peer` (no new tool: the names of plan 67 §6).

The open parts (with the reason):

- The login offers "Renew all my peers" when peers end with the network access (604), the action in the tray and in
  the Android app, and the texts of §4.5 for the peers (a short limit or a long limit, the time of day): step (e), with
  the other frontend texts.
- The VM test `wireguard` (§7: the end of a peer of a user with a short limit, "Renew all my peers"): step (f).
- A unit test of the CLI command `wireguard renew -all` itself: not done (it needs a client); the helper
  `admin.RenewAllWireGuardPeers` and the server have the tests, and the TUI catalog reads the flag from the CLI.

### 8.4 Step (e): the decisions of the agent and the open parts

The decisions (small technical defaults; the owner can say no to each one):

- **The mark removes the operational certificate** (§4.6). At a disconnect with `connection.end_session` and a short
  limit, the agent writes the mark and a new generation without the operational certificate. Else the next connect
  uses the old certificate until its end, and the network access continues without a login. The bootstrap certificate
  stays: the device reaches the server nodes and the login.
- **`RenewNow` clears the mark only for the joiner rule** (the same right as the switch, without polkit). Another
  user of the computer starts the renewal, but the mark stays. The app of Android clears the mark in the state
  directory (`agent.ClearAccessMark`), also while the VPN is off. Changed by SR-2026-12-26 (plan 30): the agent takes
  at most one `RenewNow` of the socket in 30 seconds and does not stop the running step for it (S-548, S-549); a login
  without a confirmation result also clears the mark, the mark applies only with the setting and a short limit, and
  with the mark the agent asks the node for the limit once an hour (S-550); a key rotation obeys the mark (S-555).
- **The refusal reasons come from the prefixes of the text of the node** (`idle: `, `confirmation due: `,
  `access-ending: `, `access-ended: `). The status of the agent has `refused_reason` and `refused_ms`. The idle limit
  stays the condition "renewal" (the tray, NetworkManager); only the confirmation limit and the mark are the network
  access.
- **USE-21 without a new call:** after the due time plus the retry time of 10 minutes, without a refusal since the due
  time and without a disconnect, the text says "Network access ended, and no server node answers. You can not log in
  now. Tell your admin." Changed by S-556 (plan 30): the status has `renew_failed_ms`, and the text needs a renewal try
  without an answer after the due time and 2 minutes of failed tries.
- **The texts of a limit in hours:** `LimitText` gives "8 h", "30 days", "off", "inherit" (`DurationText`). The status
  line of `magrathea status` is "Access:" (it was "Confirm:"); the VM test `auto-restricted` checks the new label.
- **The fresh IdP login is only in the CLI:** when the IdP gives an old `auth_time`, `magrathea login -idp` asks once
  again with `prompt=login`. The web GUI, the TUI and the app show the text of the result (`auth-time`); a second
  browser window in these frontends is more confusing than the text.
- **The effective limits of a user do not need the start of the limits:** `list_users`, the web GUI and the TUI show
  them also before the gate (the values that apply after the start).
- **The TUI shows the effective limits in the preview of a user**, not in a column of the list (the list has no room).
  The key `c` on a group opens a prompt with two words (the idle limit and the confirmation limit).
- **The tray event `network-access` replaces `confirm`** (a saved switch of `confirm` does not apply). The item
  "Renew all my WireGuard peers…" opens the page WireGuard: the renewal needs a step-up, and the menu has no actions
  with a step-up (ADR-0061). The item is always in the menu (question 428: a stable structure).
- **NetworkManager:** `nmplugin.AccessEnded` (the confirmation limit or the mark, not the idle limit) gives
  `FailureLoginFailed`; the tray does not activate the profile while the network access ended, and activates it
  again after the login.
- **The locked settings of plan 47** need no change: the lock of `connection.end_session` is a normal lock of a
  setting (the generated text of `consent.LockedText` and the effective settings of the agent).

The open parts (with the reason):

- The Kotlin UI of the Android app: the Go core gives `NetworkAccess(status)` (the state, the due time in
  milliseconds, the text, "Log in"), `LoginResult()` after `Login` and `LoginIdp`, and the texts of `IdleNotices`.
  The app needs the Home card and the notifications as the tray (the event at the start of the warning and at the
  end), the time in the local time zone with Kotlin (USE-08), the login in the native Account screen also with a
  valid session, the client setting `connection.end_session` in the settings screen, and the text of USE-03. It
  needs a person with the Android build and a phone: not done by the agent.
- `check-darwin`, `check-bsd` and `check-windows`: not run by the agent (the caller asked for `go vet` with GOOS
  darwin, windows, openbsd and freebsd; they pass). The code of these platforms has no own part: the agent and the
  CLI are the same code.
- The warning of question 603 on the device (a user without credentials and an IdP that does not give `auth_time`):
  not done. The device does not know if its user has credentials; `magrathea admin idp list` names the logins without
  `auth_time`.
- The full documentation: step (f). Step (e) changed only the statements that became wrong (`doc/frontends.md`,
  `doc/user/daily-use.md`, `doc/admin/devices.md`, `doc/admin/client-settings.md`, `doc/admin/mcp.md`).

### 8.5 Step (e), the Android app: the decisions of the agent and the open parts

The decisions (small technical defaults; the owner can say no to each one):

- **USE-08, the time of the phone.** The app sets the time zone of the core at the start and now also at each change
  of the time zone of the phone (`ACTION_TIMEZONE_CHANGED`). The app then puts the time of `dueMs` in the format of
  the phone (`DateFormat.SHORT`, for example "5:30 PM") in place of the time of the core in the text ("until 17:30",
  "ends at tomorrow 02:30"; `localTimes` in `Access.kt`). The texts stay the texts of `devclient` (one text in all
  frontends); when the text does not have the time of the core, it stays as it is. The date of a long limit
  ("Confirmation due on 2027-01-08") and the result of the login (`LoginResult`) keep the format of the core.
- **The Home card** replaces the card "Confirm this device" of `IdleNotices` (it gave the same text): the warning
  and the end are a card with "Log in" (it opens Account); its title is "Network access" for a short limit and for
  the end, else "Confirm this device"; the information state of a short limit is a line without a warning mark
  (USE-19). After a login that renews, the card shows "Renewing the network access …" instead of "Log in", until
  the warning or the end goes, at most 2 minutes.
- **The notifications** (the channel "The network access of this phone"): one at the start of the warning and one at
  the end, as the tray. The key is the state and the due time, in the preferences of the app: a new start of the VPN
  does not notify again, and a new confirmation (a new due time) notifies again at its warning. A state without a
  warning closes the notification. "Log in" of the notification opens Account. The watcher of the service makes
  them, so only while the VPN runs (also after the end: the bootstrap certificate keeps the VPN). The app asks for
  the permission of the notifications when the phone has a short limit.
- **Account:** with a valid login session and a network access in the warning or ended, Account shows the card of
  the network access and the login again (the password and TOTP, and "Log in with <IdP>"). The result of the
  confirmation (`LoginResult`) shows after each login, with "Renewing the network access …" while the agent renews.
- **USE-03:** a user without a role and without credentials reads "You have no role in the network. You need a login
  for the admin functions, and when your network has a confirmation limit of 24 hours or shorter." With a short limit
  on the phone, Account shows the setup of the credentials at once (part of the warning of question 603 on the
  phone).
- **The disconnect question** shows also with `connection.end_session` and a short limit, with "You must log in at the
  next connect." (`DisconnectNote` of the core); "VPN settings" shows only when "Block connections without VPN" is on.
- **`connection.end_session` in the settings screen** needs no code of the app: the screen lists the catalogue of the
  core with the rule of each setting, and a locked setting has no input, as the other settings.

The open parts (with the reason):

- The emulator test `android-emulator` and a test on a phone: not run by the agent (KVM and an emulator; the caller
  asked for the build only). The emulator test does not check the new texts yet: a network with a short limit needs
  a change set with the gate `check/session-limit` in the test. The app has no unit tests (no JUnit in the
  dependencies of Gradle), so `localTimes` has no test of its own.
- "Renew all my peers" (§4.7) is not in the native app: the app has no WireGuard screen; the web GUI in the app (plan
  46) has the page WireGuard for the users with a role of the web GUI.
- The fresh IdP login after an old `auth_time` (§8.4): the app shows the text of the result, as the web GUI and the
  TUI.
### 8.6 Step (f): the decisions of the agent and the open parts

The decisions (small technical defaults; the owner can say no to each one):

- **One topic, one page.** The admin topic is in `doc/admin/devices.md` (the section of the limits and a new
  subsection "A short limit: a login each work day": the group layer, the fail-closed pattern, the transition, the
  review, IdP users, the quorum, the bound, the load). The user topic is in `doc/user/daily-use.md` (a new subsection
  "Your network access" with the three states). The other pages link to them: `doc/admin/users.md` (the table of the
  confirmation limit and the liveness of an IdP, §4.9), `doc/admin/monitoring.md` (a new section with the metrics and
  the audit events), `doc/admin/runbooks.md` (the quorum and the IdP), `doc/admin/client-settings.md`,
  `doc/admin/wireguard.md`, `doc/user/account.md` (USE-03: a device needs a login from time to time),
  `doc/user/problems.md` (the results of a login and "The connection ends each evening"), `doc/user/wireguard.md`,
  `doc/frontends.md` (the TUI, the web GUI; the tray events were already in step e), `doc/user/security.md` (a lost
  device, the lock of the screen, the phishing case of §6).
- **The version 0.55 stays** in two statements of `doc/`: an older agent shows the old text, and an older agent
  ignores `connection.end_session` (the reader compares it with the agents of the own network).
- **The VM tests** extend the tests of §7 (no new test): `auto-restricted`, `wireguard`, `oidc` and `nm-plugin`
  (§7 names the state after the end: the test uses the end at a disconnect with `connection.end_session`, because a VM
  test can not wait one hour; the same code path in the plugin and the tray). `plans/14-testing.md` has a section.
- **The cap of a certificate in the VM test:** the certificate ends up to about 1.5 s after the due time. The node
  computes `due − now` and the signer adds it to its own clock a moment later, and the certificate has whole seconds.
  Accepted (§6: "the clock of the node that renews does not extend a certificate" is true up to the time between the
  node and its signer); the test accepts 3 s.
- **Two findings of the VM tests, fixed in this step** (each with a failing unit test first):
  - the review of a short limit gave the operational lifetime in the format of Go ("after at most 32h3m0s"); now
    "32 h 3 min" (`internal/fsm`, `hoursText`);
  - `magrathea login` printed "The network access is renewed." while the old certificate of the last network access
    was still in use; now only when the agent has the due time and the limit of the confirmation
    (`admin.RenewedAfterLogin`; a new group limit with the result not-necessary comes to the agent only with its
    renewal).
- **The load at the peak** (§6): `TestAccessLoadAtPeak` of `internal/server` measures a confirmation and a capped
  renewal on one node; plan 14 has the result. The test fails only above 1 s for each operation (a guard, not a
  benchmark).
- **The Kubernetes proxy with a limit of its profile** (the open part of §8.2): a unit test in `TestK8sService` (an
  enrollment of the proxy after its confirmation is due in 30 minutes: the certificate ends at the due time).

The open parts (with the reason):

- **CON-05 (one due time for the user, §4.5 and §4.9) is not in the code:** the frontends show the network access
  of the device and, separately, the due login at the IdP (`magrathea whoami`, the page Account). `doc/admin/users.md`
  describes this. It is a change of the frontends: step (g) or a later release (the owner decides).
- **The VM test `upgrade-v0.54.0`** (§7: an old node keeps the gate closed; an old agent with a capped certificate):
  not extended. The test has one server node, so it can not have an old node beside a new one; the gate needs all
  nodes, and `internal/fsm` tests the gate. An old agent with a capped certificate needs a renewal of the old agent
  after the change, and the old agent renews only after 1/4 of the lifetime (no `RenewNow`); the cap is in the
  certificate, and Nebula of each version checks `NotAfter`. The cost of a second server node in the heaviest VM
  test is higher than the value.
- **The Android app** (the Kotlin UI, another agent): `doc/user/daily-use.md` keeps the name of the card "Confirm
  this device" and `doc/user/android.md` does not change; the agent of the Android UI corrects them with its texts.
- **The emulator test, the web GUI gallery, `check-darwin`, `check-bsd`, `check-windows`:** step (e) and (g).
- **The dashboard** (§5: "the dashboard separates the two"): `contrib/monitoring/grafana` has no panel of
  `magrathea_device_idle`, so nothing mixes the two kinds; no new panel.

### 8.7 The fixes of SR-2026-12-26

The security round of step (g) (plan 30, "The security round of 2026-12-26", question 606) changed these statements
of this plan. The design stays; the plan 30 items have the tests.

- **§4.3, the login through an IdP** (S-545, 5151dc13): a new IdP login gives the step-up of 10 minutes only when
  `auth_time` is at or after the begin of the flow (`authInFlow`, the same check as the step-up). A login with a live
  IdP session gives a session without a step-up, so a thief at an unlocked device can not make a join token for a new
  device without the credentials at the IdP (§6, the bound).
- **§4.3, a long limit** (S-546, a25e8a5f): `confirmLogin` sends `auth_ms` only for a short limit. A limit of more
  than 24 hours confirms at the time of the login, as before this plan.
- **§4.3, an enrollment through an IdP:** without a fresh `auth_time` the state machine refuses the join (not "the
  device stays as it was"). Only `magrathea login -idp` tries again with `prompt=login`; the join does not (§8.4).
  `doc/admin/devices.md`, `doc/user/join.md` and `doc/user/problems.md` say it (S-562).
- **§4.3 and §4.9, the count of an IdP** (S-563): `admin idp list` and the review count only the logins without
  `auth_time`, not an old `auth_time`. The alert `MagratheaIdpAuthTime`, the audit event `idp.auth_time` and the
  counter of the confirmations show both cases (`doc/admin/runbooks.md`).
- **§4.1 and §4.4, the risk classes** (S-547, 9ff1572f): a change that makes the effective limit of a user device
  longer is high on each layer (also `inherit` on a user or a device under a longer layer), not only through the
  groups. Only a change of the network default alone keeps its class.
- **§4.4, the review** (S-551, 7fe62486; S-560, 63208358): the review of a short limit also names the devices of IdP
  users with `exit.mode required` or the kill switch (the browser can not reach the IdP after the end), and the
  WireGuard bridges, exit nodes and subnet gateways on the user devices of the change. The change of the kill switch
  for the IdP is IDEA-0065.
- **§4.2, no rate token for a refusal** (S-554, 021e37ee): a refusal by the limits gives the token back only from a
  separate bucket of each device (20, then one each 30 seconds).
- **§4.5, the warning time:** the device warns `WarningTime(limit)` = min(14 days, limit / 4) before the due time for
  each limit; `admin device list` keeps 14 days for a long limit. The docs said 14 days for each long limit (S-561).
- **§4.5, USE-21** (S-556, 15b34ce1): the text "no server node answers" needs a failed renewal try after the due time
  (`renew_failed_ms`) and 2 minutes of failed tries (§8.4).
- **§4.6, the agent** (S-548, e185ba64; S-549, 95afc4fd; S-550, 90bc9c53; S-555, 9abeaa9e; S-557, 40713c6f): at
  most one `RenewNow` of the socket in 30 seconds, and it ends only the long-poll of the configuration, not a running
  step (the dead-man check); a login without a confirmation result clears the mark; the mark applies only with the
  setting and a short limit, and with the mark the agent asks for the limit once an hour; a key rotation obeys the
  mark; a refusal time in the future counts as now.
- **§4.10, the gate** (S-553, bdede87c): the rejection texts of `SetIdleLimit` and `SetNetworkIdle` keep the format of
  0.54 before the gate (the replicated table `command_rejections`).
- **§5, the alerts** (S-552, 9992ed31; S-567, 2421fd89): the fleet metric leaves out the devices that the limits
  refuse or whose certificate ends at the end of the network access; a refusal by the limits has the result label
  `limit`, and `MagratheaRenewalFailures` excludes it. New: the alert rules `MagratheaLimitLonger` and
  `MagratheaIdpAuthTime` and the webhook events `alert.limit_longer` and `alert.idp_auth_time`.
- **§6, the audit event `device.idle`** (S-565, 4afd17a5): once for each network access of a short limit (other
  devices: once a day).
- **§6, the load** (S-559, 05269a4c): SCIM and the IdP refresh compute the limits only of the affected users (above
  100 users one query of the network).
- **§6, the quorum** (S-570): without quorum the devices of the admins stop too. `doc/admin/runbooks.md` says to keep
  a path outside the overlay, has a step that sets the longer values back after the outage, and marks the recovery
  steps without a test.
- **§7, the tests** (S-569): the Android UI of the network access did not run (no phone, no emulator test), and
  `check-darwin`, `check-bsd` and `check-windows` did not run for this code. The docs mark these parts as not tested;
  the platform checks run before the tag.
- The other fixes of the round: the Android activity accepts only the screen "account" (S-558, 715558cb); the
  overflow of `admin.ParseDuration` (S-568, 5ac0b881); the docs of the network document (S-564) and four small
  statements (S-566).
- **§4.4, the times of the review** (the GUI review of 2026-12-26, M7, a decision of the owner): the warnings keep UTC
  (`timeText`; the CLI and MCP show them so); the web GUI and the TUI show these times in the local time.

## 9. The design review (2026-12-25)

Three Fable reviewers examined the plan and ADR-0099 against the code of 961c6775: security and resilience (SEC),
usability (USE), consistency with the design (CON). The lead agent checked the findings against the code. The
owner decided questions 598 to 605; the other decisions are of the agent.

| Finding | Severity | Decision |
|---------|----------|----------|
| SEC-01 enrollment through an IdP without a fresh authentication | high | Taken: §4.3 (the enrollment), step (c) checks the join token path. |
| SEC-02 certificates of services, bridges and Kubernetes proxies | medium | Taken: one helper on all paths, §4.2. |
| SEC-03 the bound is 2 × the limit | medium | Question 599: the access starts at `auth_time`; `max_age` = 1/2 of the limit for `loopback`, §4.3. |
| SEC-04 the flows `web` and `device` and phishing | medium | Question 600: `prompt=login`, §4.3; the residual risk in §6 and plan 39. |
| SEC-05 a clock ahead makes the access longer | medium | Taken: `min(login, c.now)`, §4.3; the accepted error in §6. |
| SEC-06 the group layer fails open | medium | Taken: the rules and the risk classes of §4.1; the audit event of an IdP membership; the fail-closed pattern in the docs. |
| SEC-07 a confirmation needs more than a server node | medium | Question 601: no quorum, no local queue; the result in the login answer, a metric, §4.3 and §6. |
| SEC-08 the agent drains the rate limit | medium | Taken: no token for the refusal, at most each 10 minutes, `RenewNow`, §4.6. |
| SEC-09 useless renewals, the load at the peak | low | Partly: the peak and the volume in §6; the end is not an audit event; its own metric label (§5). Not taken: the agent does not skip a renewal of a capped certificate, because the renewal also carries the changes of the groups and of the configuration, and older agents renew anyway. |
| SEC-10 the margin of 10 minutes in the wrong function | low | Taken: in `checkIdle`, `issue` only caps, §4.2; the bootstrap certificate after the end, §4.2. |
| SEC-11 a shorter limit acts at the end of the certificates | low | Taken: a consequence, §4.2 and the review, §4.4. |
| SEC-12 WireGuard peers: compute the end | low | Taken: §4.7. |
| SEC-13 the cap and the local queue | low | Taken: §4.2. |
| SEC-14 unmanaged devices | low | Taken: outside the limits, listed in the review, §4.1. |
| SEC-15 an IdP without `auth_time` | low | Taken: the node keeps it, the review warns, §4.3. |
| SEC-16 a compromised or old server node | note | Taken: §4.10 and plan 39. |
| SEC-17 verified: only a login confirms | note | Kept: a step-up does not confirm, §4.3. |
| USE-01 "session" has three meanings | high | Question 598: "network access" for users, §2.1. |
| USE-02 the login is hidden during the login session | high | Taken: the "Log in" action, §4.8. Not taken: the login session that ends with the network access; the action is sufficient, and the login session is for the admin functions. |
| USE-03 users without credentials | high | Question 603: §4.4; the texts of the Android app and of `doc/user/account.md`, §5 and step (f). |
| USE-04 the access ends at once for all devices | high | Question 602: the floor, §4.4. |
| USE-05 devices without a person | high | Question 605: §4.1 and §4.4. Not taken: a confirmation from another device (a new function; an idea if the owner wants it). |
| USE-06 no feedback after a login | medium | Taken: the result in the login answer, `RenewNow`, "Renewing the network access …", §4.3 and §4.6. |
| USE-07 the last 10 minutes and three notifications | medium | Taken: three states, one notification at the end, a machine-readable reason, §4.5 and §5. |
| USE-08 the Android time in UTC | medium | Taken: Kotlin formats the time, §5. |
| USE-09 the formats of the values and the times | medium | Taken: `DurationText`, `ParseDuration`, the time of day, §4.5. |
| USE-10 the border "under 1 day" | medium | Question 598: 24 hours or shorter; the review text for 24 to 48 hours, §4.4; the docs recommend 10 to 12 hours for one login each work day. Not taken: an end at a fixed time of day (a new function). |
| USE-11 an IdP that does not ask again | medium | Taken: the next step, the audit event for each IdP, the review warning, the table in `doc/admin/users.md`, §4.3 and §4.9. |
| USE-12 NetworkManager shows "connected" | medium | Taken: §5. |
| USE-13 `connection.end_session` is not specified | medium | Taken: the local mark, the sources of a disconnect, the texts, §4.6. Not taken: the due time on the node at a disconnect (it needs a quorum at each disconnect; 595 says it is not a control). |
| USE-14 the admin can not see who has a short limit | medium | Taken: the effective limit and its layer for users and groups, §5. |
| USE-15 open cases of the group layer | medium | Taken: §4.1 (a group without users, `off`, the user value, the review of members). |
| USE-16 the command names hide the function | low | Partly: the help lines and the GUI labels, §5. Not taken: an alias `limits` for `idle` (two names for one command). |
| USE-17 a step-up does not start an access | low | Not taken (SEC-17): a step-up is a proof for one admin function; the "Log in" action is visible, §4.8. |
| USE-18 the texts lose "the owner" | low | Taken: §4.5. |
| USE-19 the end before the warning | low | Taken: the information state, §4.5. |
| USE-20 WireGuard peers need a second action | medium | Question 604: "Renew all my peers", §4.7. |
| USE-21 an outage gives a login without the reason | low | Taken: §4.5 and the text of 601. |
| USE-22 the docs and the parity list | note | Taken: step (f), `frontends.txt`, the label table, the native Android login. |
| USE-23 an admin is not locked out | note | Taken: one sentence in the review, §4.4. |
| CON-01 `connection.end_session` has no effect | high | Taken: the local mark, §4.6. |
| CON-02 the cap only in `server.issue` | high | Taken: §4.2. |
| CON-03 the gate name `device/session` | medium | Taken: `check/session-limit` and `setting/end-session`, §4.6 and §4.10. |
| CON-04 "session" has other meanings | medium | Question 598. |
| CON-05 the relation to the IdP liveness | medium | Taken: §4.9. |
| CON-06 the rules of the group layer | medium | Taken: §4.1. |
| CON-07 a membership change makes a limit longer | medium | Taken: risk high, `setIdleLimit` with the groups, §4.1. |
| CON-08 no quorum | medium | Question 601, §4.3. |
| CON-09 the device grant has no `max_age` | medium | Question 600, §4.3; the VM test `oidc`. |
| CON-10 WireGuard: write or compute | medium | Taken: compute, §4.7. |
| CON-11 the devices that are due at once | medium | Question 602, §4.4. |
| CON-12 the API and the network document | medium | Taken: §4.10. |
| CON-13 an exception to G4 | medium | Taken: §4.2, plans 08 and 18 in step (f). |
| CON-14 a headless device of a user | low | Question 605, §4.1. |
| CON-15 the local queue | low | Taken: §4.2. |
| CON-16 texts in days | low | Taken: §4.5 and §5; the older agent is a limit of the gate. |
| CON-17 the ADR and the plans around it | low | Taken: the citation of the rule (§3, ADR-0099), step (f). The status line of ADR-0059 is not in this change. |
| CON-18 missing steps | low | Taken: §7 and §8. |
| CON-19 two accesses with one authentication | note | Question 599. |
| CON-20 verified points | note | Kept. |
