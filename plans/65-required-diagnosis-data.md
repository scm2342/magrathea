# 65 – Required diagnosis data: reports of the devices and required debug grants

Status: draft (2026-12-23), for release 0.53. Questions 547 to 557 (547 open; the others decided by the owner).
ADR-0096 (Proposed). This plan changes plan 47 §6.1 (the debug grant can be required) and adds to plan 11 §3 (the
debug mode) and plan 34 (the live paths). Related: IDEA-0058 (the promotion of its levels 1 to 3), IDEA-0059 (uses
the data).

## 1. Goal and scope

An admin needs data from the devices: the time of the first connect to a peer (IDEA-0058), the health of the agent,
and in a support case the logs and the state. Today the data of a user device is available only when the user turns
on a debug session, or accepts a debug grant voluntarily (ADR-0022, ADR-0077). This plan lets the admin **require**
the data as a condition of the network, and keeps it **transparent** for the user:

- a new grant `reporting`: the device sends defined data classes on a schedule (push; §3);
- the `debug-grant` of plan 47 §6.1 can be required, and its limits get two new settings (pull; §5);
- a missing acceptance starts the gate of plan 47 §4.4: the notice, the grace period, then the restriction (§6);
- the user sees what the device sends, who read it, and the settings of each document (§7).

| In this plan | Not in this plan |
|--------------|------------------|
| the measurement of new tunnels (§2) on all platforms of the agent and on Android | the changes of IDEA-0059 (faster connect) |
| the classes `health`, `services`, `peers-anonymous`, `peers` (§3) | a report of the traffic, of DNS names or of ports |
| aggregates over the network and the values of one device (§4) | an export of the reports to an outside system (later: OTLP, plan 12) |
| the required debug grant (§5) | a change of the debug scopes or of the queries of the debuggers |

## 2. The measurement (IDEA-0058, level 1)

For each new tunnel the agent (on Android the core) records:

- the time from the first packet to the peer until the tunnel carries traffic;
- the number of handshake tries;
- the path: direct or the relay (and which relay);
- whether the lighthouse gave an address that did not answer (an old address);
- the cause of the start: a packet of an application, a change of the underlay, a new handshake of Nebula.

The source is the handshake manager of Nebula (a log line or a counter; a patch of `third_party/` if Nebula has no
such data, ADR-0040) and the time of the first packet in the agent. The device keeps the values of the last 200
tunnels in memory and shows them in the view of the own device (CLI `magrathea status -tunnels`, the tray, the app, the
web GUI of the device). No data goes out of the device for level 1.

## 3. The grant `reporting` (push)

A new document type of plan 47: kind `grant`, type `reporting`, accepter the device, the text from Magrathea (the
limits) and an optional text of the admin before it. At most one document `reporting` for each scope of a document
(network, profile, group).

### 3.1 The classes

| Class | Content | The peers in it |
|-------|---------|-----------------|
| `health` | the versions, the number of tunnels, the error counters of the agent and of Nebula, a histogram of the times of §2, the state of the gate and of the certificate | none |
| `services` | the values of §2 for the tunnels to the server nodes, the gateways, the exit nodes and the services of the network (plan 61, plan 56) | the name of the service or the kind of the host |
| `peers-anonymous` | the values of §2 for the tunnels to user devices | only the kind `user device`, no name |
| `peers` | the values of §2 for each tunnel | the name of each peer (who talks to whom) |

No class has the traffic, the ports, the DNS names of the queries or the underlay addresses of other devices.

### 3.2 The attribution

Each class in the document has one of two levels (question 551):

- `anonymous`: the server nodes keep only aggregates over the network: no name of the device or of its user. An
  aggregate shows only when it has at least the **minimum group size** of devices (question 552).
- `identified`: the server nodes keep the values of each device, with the device and its user. Also a group of 1.

### 3.3 The settings of the document

| Setting | Default | Range |
|---------|---------|-------|
| the classes and the level of each class | none (the admin selects) | §3.1, §3.2 |
| the retention of each class | `health` 90 days, `services` 30, `peers-anonymous` 30, `peers` 7 | 1 day to the default (the default is the maximum) |
| the interval of the reports | 15 minutes | 5 minutes to 24 hours |
| the maximum size of a report | 64 KiB | 4 KiB to 256 KiB |
| the minimum group size (a setting of the network, in the text of each document) | 5 | 2 to 1000 |
| the queries of MCP sessions | no | yes or no |
| the end of the grant | none | a date, or none (permanent) |

- Each change of a setting makes a new version of the document (plan 47 §3.3): the user sees the new text, and must
  accept again when the document is required. This includes a smaller minimum group size (question 552).
- The risk classes (plan 47 §3.5): a document with `peers` or with the level `identified` is high, and only owners
  approve it; the other documents are medium. To make a document required is high (plan 47).

### 3.4 The device

- The agent keeps the signed grant (`agent.json`) and sends only the classes, the levels and the sizes of its own
  copy. A server node can not make it larger (ADR-0014, as plan 47 §6).
- The reports go through the long-poll connection of the agent (no new port). The device signs each report with its
  identity key.
- For the level `anonymous`, the device sends its values with the device identity (the server nodes must check the
  signature and drop duplicates). The server nodes add the values to the aggregate and do not store the device
  identity with them. This is a promise of the server nodes, not a property that the device can check: the text of
  the document says this.
- On Android: no report in the background when the battery saver is on; the next report then has the values since
  the last one, up to the maximum size.
- A device that sends no report for 3 intervals while it is connected gives an alert to the admins (question 555).
  No restriction: the data of a client is not trusted, and the device can be offline.

### 3.5 Service devices

On a service device (no user), an admin turns the reports on without a document, with a change set (risk medium), as
`debug service on` (S-37, question 557).

## 4. The readers

| Data | Readers |
|------|---------|
| aggregates of `health`, `services`, `peers-anonymous` | owners and admins; the role `viewer` when the network setting `reports.viewers` is on (default off) |
| aggregates of `peers` | owners and admins |
| `identified` values of `health` and `services` | owners, admins and the role `debugger` |
| `identified` values of `peers-anonymous` and `peers` | the role `debugger` |
| all data of the own devices | the user |

- Each read of `identified` values is an audit event that names the reader, the device and the classes.
- MCP sessions read only when the document permits MCP, and with the rules of the role of the user of the session.
- The reports are data of a client (ADR-0014): the frontends mark them as not verified, and no decision of the cluster
  uses them.

## 5. The required debug grant (pull)

The `debug-grant` of plan 47 §6.1 can be required (question 548). Its limits get two new settings (question 556):

| Setting | Today | New |
|---------|-------|-----|
| the user can end a session | always | a setting: yes (default) or no |
| the longest session | 2 hours, at most 24 hours | a period (default 2 hours), or no end |
| the end of the grant | at most 365 days | a date, or no end |
| the pause after the user ended a session | default 24 hours, at least 1 hour | applies only when the user can end a session |

- The agent enforces the limits of its own copy of the grant, as today.
- These stay, also without an end and without the end by the user: the notification on the device while a session
  runs (it can not be hidden), the list of the queries for the user, read-only, never keys, tokens, traffic or remote
  commands, the audit event of each query, only owners approve the document.
- The generated text tells the user each setting, for example: "An admin can open debug sessions on this device
  without an end. You can not end a session. A debugger can read: the state, the network, the logs."
- The time of a session and the end of the grant are two separate settings (question 556): for example sessions of
  at most 2 hours under a grant without an end, or sessions without an end under a grant until a date.
- This is acceptable only because it is transparent (question 556, the owner): the generated text, the notification
  during each session, and the list of the queries.

## 6. The gate

- A required `reporting` or `debug-grant` document uses the gate of plan 47 §4.4 without a change: the notice, the
  grace period of the document (default 7 days, 1 to 90 days), then the restriction (the device reaches only the
  server nodes, so that the user can accept). "Enforce now" stays.
- A requirement can be temporary (the admin sets an end of the requirement, or turns it off) or permanent.
- A document can be required only when the device feature that shows it is `enabled` (plan 47 §11): the new device
  feature `device/reporting`, and `device/debug-grant` with the new limits as `device/debug-grant-2`.

## 7. Transparency for the user

- **What the device sends.** The view of the own device shows each report that the device sent (the last 24 hours)
  and the values of §2.
- **Who read it** (question 550). Each user sees the read events of the `identified` data of the own devices (from
  the audit log) in the web GUI, the TUI, the app and the CLI (`magrathea reports reads`). A setting of the user adds
  a notification on the device for each read. The server nodes send it: the text tells that this is not a guarantee
  (ADR-0014). In a debug session, the device sees each query itself.
- **The settings.** The generated text of each document has all settings of §3.3 and §5, the readers of §4 and the
  minimum group size. A change makes a new version.
- **The privacy page** (`doc/privacy.md`) gets a section "The data that an admin can require".

## 8. Security

- The attackers of plan 39 that this plan changes: A5 (a malicious or curious admin or owner) gets more data, but
  only with the acceptance of the user, in the limits of the signed grant, and with the audit; A6 (a compromised
  server node) can read the stored reports (as the other state), and can lie about the reads (§7) and about the
  anonymity of `anonymous` data (§3.4); A3 (a modified client) can send false or no reports (§3.4: an alert, no
  decision); A4 (a user who does not accept) is restricted by the gate, as in plan 47.
- The reports are a new input of the server nodes: the size limit, the rate limit of the interval, the check of the
  signature and of the classes of the grant.
- A debug grant without an end and without the end by the user is a permanent view into the device. The text says
  this; only owners approve it; the notification stays on.
- The operators can have legal duties for this data (for example, the monitoring of employees): the admin guide says
  this, without legal advice.

## 9. Steps

| Step | Content |
|------|---------|
| a | the measurement of §2 on all platforms, level 1 (no grant needed); the view of the own device |
| b | the measurement in the debug scopes `network` (each peer) and `metrics` (the histogram), IDEA-0058 level 2 |
| c | the document type `reporting`, the classes, the levels, the settings, the generated text, the feature gate |
| d | the reports: the agent sends, the server nodes check, store, aggregate and delete after the retention |
| e | the readers, the frontends (web GUI, TUI, CLI, MCP, the app), the read events for the user |
| f | the required debug grant: the new limits, the text, the feature gate |
| g | the privacy page, the admin guide, the threat model (39), the slides |

## 10. Tests

- Go tests: the classes and levels of the grant; the agent sends only what its copy permits (a negative test with a
  larger grant in the state); the aggregate shows nothing below the minimum group size; the retention deletes; the
  readers of §4 through the API.
- VM tests: a network with a required `reporting` document: the gate restricts a device without the acceptance, the
  acceptance ends the restriction, the reports arrive, a read gives the read event of the user; a required debug grant
  without the end by the user: the agent refuses `debug off` of the user, and the notification shows.
- The measurement: a VM test with a NAT and a relay (the topology of ADR-0060) checks the path and the time of §2.
