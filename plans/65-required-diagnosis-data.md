# 65 – Required diagnosis data: reports of the devices and required debug grants

Status: draft (2026-12-23), for release 0.53. Questions 547 to 559 decided by the owner. The security review of the
design (R-01 to R-18, §11) is in the text. ADR-0096 (Proposed). This plan changes plan 47 §6.1 (the debug grant can
be required) and adds to plan 11 §3 (the debug mode) and plan 34 (the live paths). Related: IDEA-0058 (the promotion
of its levels 1 to 3), IDEA-0059 (uses the data).

## 1. Goal and scope

An admin needs data from the devices: the time of the first connect to a peer (IDEA-0058), the health of the agent,
and in a support case the logs and the state. Today the data of a user device is available only when the user turns
on a debug session, or accepts a debug grant voluntarily (ADR-0022, ADR-0077). This plan lets the admin **require**
the data as a condition of the network, and keeps it **transparent** for the user:

- a new grant `reporting`: the device sends defined data classes on a schedule (push; §3);
- the `debug-grant` of plan 47 §6.1 can be required, and its limits get new settings (pull; §5);
- a missing acceptance starts the gate of plan 47 §4.4, with the changes of §6;
- the user sees what the device sends, who read it, and the settings of each document (§7).

The consent is a condition of the network, not a free choice: the generated text and `doc/privacy.md` say this.

| In this plan | Not in this plan |
|--------------|------------------|
| the measurement of new tunnels (§2) on all platforms of the agent and on Android | the changes of IDEA-0059 (faster connect) |
| the classes `health`, `services`, `peers-anonymous`, `peers` (§3) | a report of the traffic, of DNS names or of ports |
| aggregates over a fixed population and the values of one device (§4) | an export of the reports to an outside system (later: OTLP, plan 12) |
| the required debug grant (§5) | a change of the debug scopes or of the queries of the debuggers |
| | an aggregation that does not need the promise of the server nodes (cryptographic; an idea for later) |

## 2. The measurement (IDEA-0058, level 1)

For each new tunnel the agent (on Android the core) records:

- the time from the first packet to the peer until the tunnel carries traffic;
- the number of handshake tries;
- the path: direct or the relay (and which relay);
- whether the lighthouse gave an address that did not answer (an old address);
- the cause of the start: a packet of an application, a change of the underlay, a new handshake of Nebula.

The source is the handshake manager of Nebula (a log line or a counter; a patch of `third_party/` if Nebula has no
such data, ADR-0040) and the time of the first packet in the agent.

- The device keeps the values of the last 200 tunnels **in memory only**: a restart and "Forget network" delete them
  (R-16).
- The view of the own device shows them: `magrathea status -tunnels`, the tray, the app, the web GUI of the device.
  On the agent socket only the user of the session reads them, not each member of the socket group (A7a, R-15).
- No data goes out of the device for level 1.
- In a debug answer (step b) the history is only under a debug grant of a new generator version, or in a session
  that the user turned on with the new question (the rule of S-467, R-16). An older grant does not name it.

## 3. The grant `reporting` (push)

A new document type of plan 47: kind `grant`, type `reporting`, accepter the device, the text from Magrathea (the
limits) and an optional text of the admin before it. At most one document `reporting` for each scope of a document
(network, profile, group).

### 3.1 The classes

Each class has a fixed list of fields in the binary; the generated text prints the list (R-17). A report has no free
text: only numbers, enumerations and IDs (R-13). The device names a peer or a service by its overlay address or ID;
the server nodes make the name from the state, and drop an ID that the policy does not give to this device.

| Class | Fields | The peers in it |
|-------|--------|-----------------|
| `health` | the version and the platform, the number of tunnels, the error counters of the agent and of Nebula (no label of a peer or of an address), a histogram of the times of §2 over at least 1 hour, the state of the gate and of the certificate (enumerations) | none |
| `services` | the values of §2 for the tunnels to the server nodes, the gateways, the exit nodes and the services of the network (plan 61, plan 56) | the ID of the service or the kind of the host |
| `peers-anonymous` | the values of §2 for the tunnels to user devices | only the kind `user device`, no ID |
| `peers` | the values of §2 for each tunnel | the ID of each peer (who talks to whom) |

No class has the traffic, the ports, the DNS names of the queries or the underlay addresses of other devices.

**`peers` and the other side** (R-09, question 558). The class `peers` gives only the times of §2 to the data of the
live path report of ADR-0056 (who talks to whom, direct or the relay). It has the readers of ADR-0056 (§4). Each user
of a network with a `peers` document sees a notice: "The devices of this network can report their tunnels to your
device, with the name of your device." The generated text of the document and of the notice names the state of the
path reports of ADR-0056 and their readers.

### 3.2 The attribution

Each class in the document has one of two levels (question 551). `peers` has only the level `identified` (R-09).

- `identified`: the server nodes keep the values of each device, with the device and its user. Also a group of 1.
- `anonymous`: the server nodes keep only aggregates, without a name of a device or of a user. The rules (R-02,
  R-14, question 558):
  - The **minimum group size** counts different users, not devices.
  - The rule applies to each published cell (each class, each time window, each service, each relay, each histogram
    of a version or of a platform), not to the aggregate as a whole. A cell below the size is not shown, and it is not
    part of a larger sum that can be compared with it (no complement). A service, a host or a relay with fewer users
    than the size goes into the cell "other".
  - An aggregate is only for the scope of the document: one fixed population. No filter by profile, group, state or
    device.
  - The time windows are fixed by the binary: 1 hour and 1 day. A window is published only after it is closed, and
    only once. A change of the population of a document (the target, the members of a group) starts new windows.
  - The counts in a cell are rounded to the next multiple of 5 (a technical default of the agent).
  - The generated text says: "Anonymous data is a statistical protection, not a guarantee: a person with other
    knowledge can sometimes relate a value to a device."

### 3.3 The settings of the document

| Setting | Default | Range |
|---------|---------|-------|
| the classes and the level of each class | none (the admin selects) | §3.1, §3.2 |
| the retention of each class | `health` 90 days, `services` 30, `peers-anonymous` 30, `peers` 7 | 1 day to the default (the default is the maximum) |
| the interval of the reports | 15 minutes | 5 minutes to 24 hours |
| the maximum size of a report | 16 KiB | 4 KiB to 64 KiB (R-10) |
| the minimum group size | 5 | 2 to 1000 |
| the readers of the aggregates: also `viewer` | no | yes or no |
| the queries of MCP sessions | no | yes or no |
| the end of the grant | none | a date, or none (permanent) |

- **All settings are in the version** (R-03, question 552). They are fields of the hashed limits of the version (a new
  message `ReportingGrant`), and the generated text is the text of these fields. The agent checks the text against the
  fields (as `CheckGrantText`), and takes each value only from the hashed fields, never from another field of the
  answer of a node. The target of the document is in the generated text: a change of the target makes a new version.
- The minimum group size and "also `viewer`" are settings of the document, not of the network: each document has its
  own value in its text.
- **What does not make a new version** (so that the promise is exact): the persons who have the roles `debugger`,
  `admin` and `viewer` (the text names the roles; the view of the own device shows the persons of today), the grace
  period, `required`, the retention of the audit log.
- **The version of the data** (R-04). The server nodes keep with each value, and with each contribution to an
  aggregate, the version under which the device sent it. The retention, the readers, the group size and the MCP flag of
  this version apply. An aggregate that mixes versions uses the strictest value of each setting. A new version never
  makes stored data more visible or longer-lived.
- **The risk classes** (plan 47 §3.5): each operation of a `reporting` document is high, and only owners approve it
  (as the debug grant). A new version with a weaker setting (a smaller group size, more readers, MCP yes, a longer
  retention, `anonymous` to `identified`, a new class) is critical.

### 3.4 The device

- The agent keeps the signed grant (`agent.json`) and sends only the classes, the levels and the sizes of its own
  copy. A server node can not make it larger (ADR-0014, as plan 47 §6).
- The reports go through the long-poll connection of the agent (no new port). The device signs each report with its
  identity key, with a new sign purpose `report` (ADR-0027). The signed fields: the network ID, the device ID, the
  hash of the grant version, a sequence number, the classes. The server sets the time window, not the device (R-10).
- The device sends the `anonymous` classes and the `identified` classes in separate messages (R-11).
- On Android: no report in the background when the battery saver is on; the next report then has the values since
  the last one, up to the maximum size.
- A device that sends no report for 3 intervals while it is connected gives an alert to the admins (question 555).
  No restriction: the data of a client is not trusted, and the device can be offline. The alert has fixed words and
  the device ID only (ADR-0068); the generated text says that a missing report gives an alert.

### 3.5 Service devices

On a service device (no user) the change set of an admin requests the reports, and the agent sends them only with a
local consent: `magrathea reports service on [-class …]` as root, as `debug service on` (S-37, R-08, question 557).
On a service device the classes are `health` and `services`. The classes `peers-anonymous` and `peers` count or name
user devices: their change is high, and only owners approve it. The privacy page names this.

### 3.6 The storage (R-10, R-11; technical defaults of the agent)

- The reports are **not** in the Raft log, the snapshots or the backups.
- The node that has the long-poll of the device checks the report: the signature, the sequence number, the hash of
  the version that **the state** has as accepted for this device, the classes and levels of this version, the size.
  It drops the report of a device that is restricted, suspended or removed. A token bucket for each device limits the
  rate (one report for each interval of the version, plus a small burst).
- `identified` values go into a local store of this node, with a budget for each device (bytes each day) and for the
  network, and an alert when it is full (then the oldest values go; the work of the cluster never stops). A read asks
  the nodes, as the telemetry (plan 12).
- `anonymous` values go into the aggregate of the open window in memory. Only the closed window is stored and
  replicated, without devices (a few rows for each class and window). The record against duplicates has the device and
  the window, no value, and lives for 2 windows.
- No log line, trace or metric of a node has a value of a report together with a device.
- The deletion after the retention is a step of each node with the time of the voters (as the prune of the audit log).

## 4. The readers

| Data | Readers |
|------|---------|
| aggregates of `health`, `services`, `peers-anonymous` | owners and admins; the role `viewer` when the version permits it (§3.3) |
| `identified` values of `health` and `services` | owners, admins and the role `debugger` |
| `identified` values of `peers-anonymous` | the role `debugger` |
| `identified` values of `peers` | the readers of the live paths of ADR-0056 (question 558) |
| all data of the own devices | the user |

- The role `monitor` reads no reports and no aggregates (R-15). No metric has a label of a device or of a user from a
  report.
- **The audit** (R-12). A read of `identified` values is one audit event for each request, with the reader, the origin
  (a frontend or MCP), the classes, the time range and the devices (a list of up to 50, else the filter and the
  count). The server answers only after the event is committed: without quorum there is no read. A read of an
  aggregate is an audit event for each reader, class and day (the first read). A rate limit for each reader.
- **MCP** (R-13). MCP reads an aggregate only when each version in it permits MCP, and `identified` values only when
  the version that the device accepted permits it. The tools mark the data as not verified. The generated text says:
  "A reader can also read the data through an AI tool (an MCP session); the data then goes to the provider of the
  tool."
- The reports are data of a client (ADR-0014): the frontends mark them as not verified, and no decision of the cluster
  uses them.

### 4.1 The end of the data (R-15)

- The server nodes delete the `identified` values of a device at: the removal of the device or of its user, the
  withdrawal of the grant, "Forget network", the retirement of the document, a new version without the class at
  `identified`, the end of the grant. The contributions to closed aggregate windows stay.
- A node that was offline, or a node after a restore, runs the deletion step before it answers a read.
- No export of the reports for admins. `magrathea reports export` gives a user the data of the own devices.

## 5. The required debug grant (pull)

The `debug-grant` of plan 47 §6.1 can be required (question 548). Its limits get new settings (question 556):

| Setting | Today | New |
|---------|-------|-----|
| the user can end a session | always | a setting: yes (default) or no |
| the longest session | 2 hours, at most 24 hours | a period (default 2 hours), or no end |
| the end of the grant | at most 365 days | a date, or no end |
| the pause after the user ended a session | default 24 hours, at least 1 hour | applies only when the user can end a session |

- The time of a session and the end of the grant are two separate settings (question 556): for example sessions of
  at most 2 hours under a grant without an end, or sessions without an end under a grant until a date.
- All settings are fields of the hashed limits (`DebugGrant` gets the end by the user, "no end" as a new field, and
  the end of the grant). The agent takes the end of the grant only from the hashed fields, not from the node (R-03;
  today S-191 takes it from the node). An agent without the new device feature refuses the version (an unknown
  generator fails `CheckGrantText`; a test keeps this).
- **A session that one node can not make** (R-01, question 558). Under a required grant, or a grant with a session
  without an end or without the end by the user, the agent answers a session only when the session record is signed by
  the voters (as an entitlement, ADR-0052). One compromised node (A6) can then not open such a session. The start of
  such a session is critical. The rule of S-192 stays for the other grants.
- **The end by the user is a compliance setting, not a security control** (R-06, ADR-0014), as `locked` in plan 47
  §6.3. The agent of the user enforces it. The user can always withdraw the grant (an admin can not remove this
  right): the agent ends the session and refuses the queries at once, locally. Under a requirement, the withdrawal
  restricts the device at once, without a grace period (question 558). A restricted or disconnected device answers no
  query; a missing answer is not a control.
- **The indicator** (R-05). The facts for each platform are in the generated text:
  - Android: the notification of the VPN service (the foreground service) shows "Debug session of an admin" while a
    session runs; the channel `debug` gives a notification at the start.
  - The desktops: the tray icon has a fixed state; `magrathea status`, the TUI and the web GUI show a banner; the
    tray gives a notification at the start.
  - A session longer than 24 hours gives a new notification each day.
  - A device without the tray, or with the notifications off, shows the session only in `magrathea status` and the
    frontends.
- **The limits of a permanent session** (question 559): a grant with a session without an end, or without the end by
  the user,
  - applies only on devices with a permanent indicator (the new device feature `device/debug-indicator`: Android with
    the indicator in the VPN notification, the desktops with the tray or the banner of the frontends); the agent of
    another device refuses the version;
  - is critical to publish, and each user of the target gets a notice at once, not only at the acceptance;
  - has at most the scopes `state`, `network` and `metrics` in a session without an end: the scope `logs` only in
    sessions with an end (logs over months can show where a private device is).
- These stay: the list of the queries for the user, read-only, never keys, tokens, traffic or remote commands, the
  audit event of each query, only owners approve the document.
- The generated text tells the user each setting, for example: "An admin can open debug sessions on this device
  without an end. You can end a session only when you withdraw this grant; then this device loses the access to the
  network at once. A debugger can read: the state, the network."

## 6. The gate

The gate of plan 47 §4.4 (the notice, the grace period of the document, default 7 days, 1 to 90 days, then the
restriction) applies to a required `reporting` or `debug-grant` document, with these changes (R-07):

1. Today the state machine refuses `required` for a debug grant and for a grant of no device feature
   (`internal/fsm/consent.go`, `internal/fsm/grant.go`). The new feature gates of the state machine
   `check/grant-required` and `check/reporting` permit it.
2. The gate is for each device: a user with a phone that accepted and a laptop that did not: only the laptop is
   restricted.
3. A requirement that an admin turns on never restricts a device before the grace period of the document, counted
   from the time of the requirement (S-218). Only "enforce now" does it: critical, only owners, the review lists the
   devices.
4. The withdrawal (§5) restricts at once. The end of a grant with a date: the devices get a notice 14 days before the
   end, and the requirement ends with the grant unless a new version is published.
5. A new version of a required grant: the agent drops its copy at once, so the reports and the sessions stop until
   the user accepts again (fail closed). The review of the change shows the number of devices that must accept again.
6. The guided onboarding (plan 40) shows a required grant at the join; the polkit action `grant` (the own password) is
   needed also when the grant is required.
7. A requirement can be temporary (the admin sets an end of the requirement, or turns it off) or permanent.
8. A document can be required only when the device feature that shows it is `enabled` (plan 47 §11): the new device
   features `device/reporting` and `device/debug-grant-2`.

## 7. Transparency for the user

- **What the device sends.** The view of the own device shows each report that the device sent (the last 24 hours,
  in memory) and the values of §2.
- **Who read it** (question 550, R-12). Each user sees the read events of the `identified` data of the own devices,
  with the login of the reader and the origin, in the web GUI, the TUI, the app and the CLI (`magrathea reports
  reads`), for the retention of the audit log; the text names this time. A setting of the user adds a notification on
  the device for each read. The server nodes send it: the text tells that this is not a guarantee (ADR-0014). In a
  debug session, the device sees each query itself.
- **The settings.** The generated text of each document has all settings of §3.3 and §5, the fields of each class, the
  readers of §4 and the minimum group size. A change makes a new version.
- **The persons.** The view of the own device shows who has the roles that can read the data now.
- **The privacy page** (`doc/privacy.md`) gets a section "The data that an admin can require". It stays true that the
  project gets no data: the reports go only to the server nodes of the network.

## 8. Security

- The attackers of plan 39 that this plan changes:
  - A5 (a malicious or curious admin or owner) gets more data, but only with the acceptance of the user, in the
    limits of the signed grant, and with the audit. The limits of §3.2 make the differencing of anonymous data
    harder; they are not a guarantee.
  - A6 (a compromised server node) can read the reports in its own store and the aggregates, and can lie about the
    reads (§7) and about the anonymity of `anonymous` data (§3.6). It can not open a session under a grant of §5 that
    needs the voters, and it can not change the end of a grant (§5).
  - A3 (a modified client) can send false or no reports (an alert, no decision), and is limited by the rate, the size
    and the fields without free text (§3.6, §3.1).
  - A4 (a user who does not accept or who withdraws) is restricted by the gate (§6).
- The conflict (ADR-0002): ease of use for the admin against the privacy of the user. ADR-0022 said "good diagnosis
  without a permanent remote access to clients"; question 556 permits a permanent view, because it is transparent.
- A debug grant without an end and without the end by the user is a permanent read-only view into the device. Only
  owners approve it; a session needs the voters, only devices with a permanent indicator, a notice at the
  publication, no `logs` without an end (§5, question 559).
- The operators can have legal duties for this data (for example, the monitoring of employees): the admin guide says
  this, without legal advice.

## 9. Steps

| Step | Content |
|------|---------|
| a | the measurement of §2 on all platforms, level 1 (no grant needed); the view of the own device |
| b | the measurement in the debug scopes `network` (each peer) and `metrics` (the histogram), IDEA-0058 level 2, with the new generator version of the debug grant |
| c | the document type `reporting`, the classes, the levels, the settings in the hash, the generated text, the feature gates |
| d | the reports: the agent sends, the server nodes check, store (§3.6), aggregate, and delete (§4.1) |
| e | the readers, the audit, the frontends (web GUI, TUI, CLI, MCP, the app), the read events for the user |
| f | the required debug grant: the new limits, the voter-signed session, the indicator, the text, the feature gates |
| g | the privacy page, the admin guide, the threat model (39), the slides |

## 10. Tests

- Go tests:
  - the classes and levels of the grant; the agent sends only what its copy permits (a negative test with a larger
    grant in the state);
  - each setting changes the hash; a node answer with another end of the grant than the hashed one is refused (R-03);
  - the aggregates: nothing below the minimum group size of users in each cell; two consecutive windows with one
    device missing give no difference of that device (R-02); a service of one user is in "other" (R-14); after a
    smaller group size, the old cells stay hidden (R-04);
  - the server: 100 reports in one interval store 1; a class outside the accepted version, another version hash or an
    old sequence number is refused (R-10); a fuzz target for the parser of a report;
  - after a report with an `anonymous` class, no table, no Raft entry and no log line has the device ID with a value
    (R-11);
  - the readers of §4 through the API; a read of `identified` values without quorum gives no data; the user sees the
    read event, another user does not; `monitor` gets `PermissionDenied` (R-12, R-15);
  - MCP: a document "MCP no" keeps the device out of an MCP answer (R-13);
  - the removal of a user deletes the values; the deletion after a restore (R-15);
  - a session of an admin under a grant of an older generator has no tunnel history (R-16);
  - a session under a grant without an end that only one node gives (no voter signatures) is refused (R-01);
  - the state machine: `SetDocumentRequired` on a grant published 30 days before gives the deadline now + grace;
    "enforce now" of a grant without an owner is refused (R-07).
- VM tests: a network with a required `reporting` document: the gate restricts a device without the acceptance, the
  acceptance ends the restriction, the reports arrive, a read gives the read event of the user; a required debug grant
  without the end by the user: the agent refuses `debug off`, the indicator shows also after 24 hours, and a withdrawal
  stops the answers at once and restricts the device (R-05, R-06).
- An Android instrumented test: the indicator stays with the channel `debug` off (R-05).
- The measurement: a VM test with a NAT and a relay (the topology of ADR-0060) checks the path and the time of §2.

## 11. The security review of the design (2026-12-23)

A reviewer (Fable) read the design against plans 47 and 39, ADR-0014, ADR-0022, ADR-0056, ADR-0077 and the code. The
agent checked the claims against the code (`internal/fsm/consent.go`, `internal/fsm/grant.go`,
`internal/agent/grant.go`, `internal/tray/model.go`, `MagratheaVpnService.kt`). The report is in
`.cache/security-round/design-65/` (not in git).

| ID | Severity | Topic | Where in this plan |
|----|----------|-------|--------------------|
| R-01 | high | one node opens permanent sessions | §5 (voter-signed session; question 558) |
| R-02 | high | differencing of anonymous aggregates | §3.2 (question 558) |
| R-03 | medium | settings outside the hash; the end of the grant from the node | §3.3, §5 |
| R-04 | medium | a new version and the stored data | §3.3 |
| R-05 | medium | "the notification can not be hidden" was wrong | §5 (question 559: a permanent indicator) |
| R-06 | medium | the end by the user is a client control; the withdrawal | §5 (question 558) |
| R-07 | medium | the gate needs changes for grants | §6 |
| R-08 | medium | reports of a service device | §3.5 |
| R-09 | medium | `peers` names peers without a consent | §3.1, §4 (question 558) |
| R-10 | medium | the storage and the limits of the reports | §3.4, §3.6 |
| R-11 | medium | the anonymity in the log, the snapshots and the backups | §3.6 |
| R-12 | medium | the audit of the reads | §4, §7 |
| R-13 | medium | MCP and free text | §3.1, §4 |
| R-14 | medium | a service of one user in an aggregate | §3.2 |
| R-15 | medium | the deletion, the export, `monitor`, the local data | §2, §4, §4.1 |
| R-16 | low | the tunnel history in the debug scopes | §2, step b |
| R-17 | low | the fields of `health` | §3.1 |
| R-18 | info | the conflict and the limits of a permanent session | §8, ADR-0096 (question 559) |
