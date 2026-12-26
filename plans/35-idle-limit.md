# 35 – The idle limit and the confirmation limit of devices (release 0.28)

A bug report of 2026-12-01 (the Android app did not connect after its operational certificate expired while the VPN
was off; fixed in release 0.27, IDEA-0027) started a discussion with the owner: can a device be offline for a long
time, and when must its owner confirm it again? This plan has the answer: the idle limit and the confirmation
limit. ADR-0059 has the decision. Questions 238 to 243.

**Amended by plan 68 (ADR-0099, release 0.55, after the gate `check/session-limit`):** the confirmation limit of a
user device is at least 1 hour and can be shorter than the idle limit; a group layer for user devices (the shortest
value of the groups of the owner); no certificate of a device is valid after its due time (the tunnels end at the due
time, not up to L later); the floor of the transition; the refusal of a short limit for users without credentials. The
sections below describe release 0.28; plan 68 has the changes.

## 1. The facts today

- The certificate is not the credential of a device; the device signing key is (ADR-0027). A renewal is a request
  that this key signs. The node checks the signature and the state of the device (`active`), not the old
  certificate (`internal/server/server.go`, `authenticate`).
- The operational certificate has a short lifetime: L = 4/3 × (outage budget + fallback margin) (plans/08 G4); with
  the default outage budget of 24 h, L is approximately 1.4 days. The bootstrap certificate has 90 days (plans/02).
  The short lifetime limits the time that a revoked device keeps its access.
- Thus a device can be offline for a long time: it renews without a user action when it runs again (Linux: the VM
  test `resilience-single`; Android from 0.27: at the connect). A new join is necessary only when the device lost
  its identity (§5).
- The gap: an active device renews without limit. A lost or stolen device that nobody revoked keeps its access for
  all time. Only OIDC users have a check of the owner (the refresher and SCIM, the state `lapsed`; ADR-0053).
- A device that stays on with a network renews every few hours: an idle limit alone does not stop it. Thus a second
  limit (§2.1, question 242).

## 2. The idle limit

A device that did not renew for longer than its idle limit needs a confirmation before its next renewal. Then it
continues without a new join:

- **A user device:** a login of its owner on this device (password and TOTP code, a passkey, or OIDC).
- **A service device** (a device of a profile): the confirmation of an admin or an approver.

The node measures the idle time, not the device (ADR-0014): from the time of the last certificate that the
cluster issued to the device (`issued_certs`), but not before the time when the feature gate switched on. Thus no
device is idle at the update, and a default that is not `off` does not lock out devices.

### 2.1 The confirmation limit (question 242)

A device needs a confirmation (the same as in §2) at the latest after its confirmation limit, also when it renews
all the time. The node measures the time from the last confirmation of the device: a login of its owner on the
device, the confirmation of an admin, or the approval of the device; not before the time when the feature gate
switched on.

- A confirmation ends an idle period and starts the two times again. One confirmation is enough for both limits.
- **The warning:** 14 days before the end, the device shows "log in on this device before <date>" (`magrathea
  status`, the TUI, the web GUI "This device", the Android Home tab), and the lists of the admins show the date.
  An owner who uses the CLI, the TUI, the web GUI or the admin functions of the app on the device logs in more often
  than the limit, so the limit is nearly invisible.
- When the limit ends, the node refuses the renewal as for an idle device (§4) with the reason `confirmation due`.

### 2.2 Which devices (defaults by the agent)

- **A user device** is a device with an owner user (`owner_user_id`), also when it has a profile too (the schema
  permits both). **A service device** has only a profile. Its layers follow this: a user device uses the user, a
  service device the profile.
- Not included: the server nodes (their own renewal, plan 23), the unmanaged devices (their authorization has a
  lifetime, plan 25), the devices that are not active (pending, quarantined, suspended, revoked, lapsed).

## 3. The value and its layers (question 238)

The most specific value applies:

| Layer | User device | Service device |
|-------|-------------|----------------|
| 1. Network default, idle | `idle.user_devices`: 30 days | `idle.service_devices`: `off` |
| 1. Network default, confirmation | `confirm.user_devices`: 180 days | `confirm.service_devices`: `off` |
| 2. Group of devices | the user of the device | the profile of the device |
| 3. Device | the device | the device |

The two limits have separate values in each layer. Each layer under the network has the value `inherit` (the
default), a duration, or `off`. The risk classes and the minimum below apply to both limits; the confirmation limit
is at least as long as the idle limit of the same layer (else the state machine refuses it; after the gate of plan 68
only for service devices). After the gate of plan 68, a user device has the group layer between the network and the
user (plan 68 §4.1).

- **The risk class (question 239):** a value that is longer than the effective value of the layer above, or `off`
  under a layer with a duration, is a change of the risk class high (the step-up; with two or more owners and
  admins, a second one). A shorter value, and `inherit`, are risk low. A change of the network default: longer or
  `off` is critical, shorter is medium. The review of the network warns about each layer with a longer value or
  `off` under a duration.
- **The minimum (question 240):** the effective value must be at least 2 × the operational lifetime of the device
  (of its outage budget), and at least 7 days. The state machine refuses a smaller value; for a profile, it uses the
  outage budget of the profile. After the gate of plan 68: the confirmation limit of a user device is at least 1
  hour (question 591).
- **The defaults (questions 241 and 243):** idle: user devices 30 days, service devices `off`; confirmation: user
  devices 180 days, service devices `off`. ADR-0002: the user devices get the
  secure default; with the start of §2 it has no conflict with the resilience. A server must not stop without a
  person, so the service devices have `off`; the review recommends a value for a profile without a person on the
  devices.

## 4. The check and the confirmation

- **At `Renew`**, on the node: when the effective limit is not `off` and the idle time is longer than the limit,
  the node refuses the renewal of the operational and the bootstrap certificate with a clear code and reason
  (`idle: the owner must log in on this device` or `idle: an admin must confirm this device`). The state of the
  device stays `active`; the lists show "idle". The certificates of the device expire as normal: an idle device
  loses its tunnels after at most L. After the gate of plan 68, a device whose confirmation is due loses them at the
  due time (the certificates end there, plan 68 §4.2).
- **A user device:** a login of its owner on this device confirms it (a default by the agent): the node that
  makes the session writes the confirmation of the device into the state (the same record as `confirm-idle`). The
  agent does not need the session (on Linux the agent is a system service without the session of the user); it
  tries the renewal again with its backoff and continues. A login of another user on the device does not confirm
  it.
  - Linux: `magrathea login` on the device (the CLI, the TUI or the web GUI); the status and `magrathea status`
    say "idle: log in".
  - Android: Connect shows "Log in to connect this device again" and the login; after the login, the connect
    continues. (Until then the app has its bootstrap certificate: it reaches only the server nodes.)
  - OIDC: the login with the IdP counts. The state `lapsed` (ADR-0053) stays separate and has priority.
- **A service device:** `magrathea admin device confirm-idle <device>` (role admin or approver; risk medium); the web
  GUI (Devices: "Confirm the idle device"), the TUI, the Android admin functions, and an MCP proposal. A
  confirmation starts the idle time and the confirmation time again (a default by the agent, simpler than "one
  renewal in 7 days": the device renews at once, then the idle time counts from that renewal). The agent tries
  again with its backoff and continues.
- **The work count** of the admins includes the idle service devices and the service devices with a confirmation
  due in 14 days. A service device becomes idle without a
  notice to the device; `magrathea_device_idle` in the metrics of the nodes gives the number for an alert.
- **The audit log** has each refused renewal (once for each idle period), each confirmation and each login that
  ends an idle period.

## 5. When a new join is still necessary

- An admin revoked or removed the device, or removed its user.
- The device lost its signing key: a new phone, a reset of the app or its data, a new installation of Linux without
  `/var/lib/magrathea`. A key in the Android Keystore can not be copied, so a backup does not restore it.
- The node endpoints: the device knows the underlay endpoints of the manifests that it saw. When all of them
  changed while it was offline (for example all server nodes moved to new addresses), it can not find the network
  and must join again. Endpoints with DNS names, or one old endpoint that stays during a move, prevent it.

The check of step 1 (2026-12-01; the owner left the decision to the agent): a device that was offline for the full
overlap of a CA rotation or of a change of the server nodes does not lose its trust. No fix is necessary:

- The CA: a renewal is a request that the device signing key signs, through the underlay API with the TLS pins of
  the nodes; it does not use the old certificate. Nebula checks only the expiry and the key of the host certificate
  at the start, not its CA; the next configuration (the long-poll) brings the new CA list.
- The TLS pins: new keys of the nodes (a key rotation, a restore) come with the manifest chain; when no pin matches,
  the agent asks the underlay endpoints for the chain without the pin and verifies it (ADR-0046, `rediscover`).
- The manifest chain: the nodes keep all manifests (`GetManifests` from the known version); the voters of each
  manifest, or the root, sign the next one, so a complete change of the voters verifies step by step.

## 6. The commands and the frontends

- `magrathea admin network idle [-user-devices <duration|off>] [-service-devices <duration|off>]
  [-confirm-user-devices <duration|off>] [-confirm-service-devices <duration|off>]` (no flag: show)
- `magrathea admin user idle <user> [-idle <duration|off|inherit>] [-confirm <duration|off|inherit>]`
- `magrathea admin profile put … -idle <duration|off|inherit> -confirm <duration|off|inherit>`
- `magrathea admin device idle <device> [-idle …] [-confirm …]` and `magrathea admin device confirm-idle <device>`
  (it confirms for both limits)
- `device show`, `device list` and the web GUI show the effective value, its layer, and the time until the device
  is idle (or "idle since"). The names of the commands are checked against the existing commands before the code.
- The web GUI, the TUI, the Android admin functions and MCP (a read field, the proposals) get the same functions.
- A feature gate (plan 23) and a state migration (the values of the layers, the confirmations).

## 7. Steps

1. The check of the CA rotation and of the change of the nodes (§5). Done (2026-12-01): no fix necessary; the
   limit of the endpoints is in §5 and in `doc/admin/devices.md`.
2. The state machine: the values of the layers, the checks of the minimum and the risk classes, the confirmation,
   the gate, the migration. The node: the check at `Renew`, the session of the owner, the metric, the audit log.
3. The agent: the status "idle" and "confirmation due", the warning; Android: the login at Connect.
4. The frontends: the CLI, the TUI, the web GUI, the Android admin functions, MCP.
5. The documentation (`doc/admin/devices.md`, `doc/admin/users.md`, `doc/user/`), the review hints.
6. The tests: unit tests of the state machine and the node (the layers, the minimum, the start at the gate, the
   session that started before the idle time is refused); a VM test with a short limit (a user device that waits for
   the login of its owner; a service device that waits for the confirmation; a device that continues after it; a
   device that renews all the time and reaches its confirmation limit); the emulator test (Connect of an idle device
   shows the login).

## 7a. Done (2026-12-02; defaults by the agent)

- Operations 74 `SetNetworkIdle`, 75 `SetIdleLimit` (-1 inherit, 0 off), 76 `ConfirmDevice`; command 49
  `ConfirmDeviceLogin` (a credential node; at most once an hour per device); state migration 54; the gate `op/74`
  sets `networks.idle_start_ms`. `statemodel.DeviceIdle` computes the effective limits and the times.
- The check is in the renew handler of the node, as the check of the state of the device: the entitlements of the
  voters (ADR-0052) do not depend on the time, so a compromised node can renew an idle device (it helps only an
  attacker who also has the signing key of the device; ADR-0059).
- The minimum is checked when the value is set (7 days) and applied when the limit is computed (two operational
  lifetimes, which depend on the profile).
- The commands: `admin device idle-defaults` (no `network` noun exists), `admin user|profile|device idle <name>
  [-idle …] [-confirm …]`, `admin device confirm-idle`. The web GUI: the page Advanced and the actions; the TUI:
  the key `c` and the badge; Android: the Admin tab and the Home card; MCP: `list_devices` and
  `propose_device_confirm`; the metric `magrathea_device_idle{kind}`.
- Tests: the unit tests of the state machine, the node, the agent, the CLI, the TUI and the web GUI; the VM test
  `auto-restricted` (the refusal itself only in the unit tests: a VM test can not wait the minimum of 7 days).

## 8. Related

- IDEA-0027 (the renewal on Android while the VPN is off, rejected): a renewal in the background would keep a lost
  phone that has a network from becoming idle. If the idea comes back, a renewal in the background must not count
  for the idle time (only a connect counts).
- ADR-0053 (the liveness of OIDC users) checks the user at the IdP; the idle limit checks the device.
