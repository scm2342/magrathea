# 65 – Required diagnosis data: reports of the devices and required debug grants

Status: draft (2026-12-23), for release 0.53 (question 560: all steps). Questions 547 to 567 decided by the owner.
Two reviews of the design are in the text (§11: R-01 to R-18; S2-01 to S2-18 and A2-01 to A2-31). ADR-0096
(Accepted). This plan changes plan 47 (§4.5 the withdrawal, §6.1 the debug grant can be required) and adds to plan 11
§3 (the debug mode) and plan 34 (the live paths). Related: IDEA-0058 (the promotion of its levels 1 to 3), IDEA-0059
(uses the data), IDEA-0060 and IDEA-0061 (the parts for later).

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

Three tools answer three questions (A2-27): the aggregates tell **where** the first connect is slow (which service,
direct or relay, which version); the `identified` values tell **for whom**; a debug session tells **why** (the logs).

| In this plan | Not in this plan |
|--------------|------------------|
| the measurement of new tunnels (§2) on all platforms of the agent and on Android | the changes of IDEA-0059 (faster connect) |
| the classes `health`, `services`, `peer-kinds`, `peers` (§3) | a report of the traffic, of DNS names or of ports |
| aggregates over a fixed population and the values of one device (§4) | an export of the reports to an outside system (IDEA-0061) |
| the required debug grant (§5) | a change of the debug scopes or of the queries of the debuggers |
| | an aggregation that does not need the promise of the server nodes (IDEA-0060) |

## 2. The measurement (IDEA-0058, level 1)

For each new tunnel the agent (on Android the core) records:

- the time from the first packet to the peer until the tunnel carries traffic;
- the path: direct or the relay (and which relay), or a timeout;
- the number of handshake tries;
- whether the lighthouse gave an address that did not answer (an old address);
- the cause of the start: a packet of an application, a change of the underlay, a new handshake of Nebula.

The time, the path, the relay and the timeout come from the log lines that Nebula already writes (`durationNs` in
`handshake_manager.go`) through the log handler of `internal/nebularun` (A2-05). The tries, the old address and the
cause need a patch of `third_party/` (ADR-0040).

- The device keeps the values of the last 200 tunnels **in memory only**: a restart and "Forget network" delete them
  (R-16).
- The view of the own device shows them: `magrathea status -peers` gets the columns of §2 (no new flag; A2-28), the
  tray, the app, the web GUI of the device. On the agent socket only the user of the session reads them, not each
  member of the socket group (A7a, R-15).
- No data goes out of the device for level 1.
- In a debug answer (step b) the history is only under a debug grant of the new generator version, or in a session
  that the user turned on with the new question (the rule of S-467, R-16). Steps b and f use one new generator version
  of the debug grant (A2-12).

## 3. The grant `reporting` (push)

A new document type of plan 47: kind `grant`, type `reporting`, accepter the device, the text from Magrathea (the
limits) and an optional text of the admin before it. **One network has at most one `reporting` document** (as the
debug grant); its target selects the devices (A2-04, a technical default of the agent).

### 3.1 The classes

Each class has a fixed list of fields in the binary; the generated text prints the list (R-17). A report has no free
text: only numbers, enumerations and IDs (R-13). The device names a peer or a service by its overlay address or ID;
the server nodes make the name from the state, and drop an ID that the policy does not give to this device. A version
string must have the format of a version (S2-15). The names in an answer to MCP are cleaned (`internal/textsafe`).

| Class | Fields | The peers in it |
|-------|--------|-----------------|
| `health` | the version and the platform, the number of new tunnels, a histogram of the times of §2 over at least 1 hour, the state of the gate and of the certificate (enumerations); the error counters of the agent and of Nebula are not in release 0.53 (§3.6a) | none |
| `services` | the values of §2 for the tunnels to the server nodes, the gateways, the exit nodes and the services of the network (plan 61, plan 56) | the ID of the service or the kind of the host |
| `peer-kinds` | the values of §2 for the tunnels to user devices | only the kind `user device`, no ID |
| `peers` | the values of §2 for each tunnel | the ID of each peer (who talks to whom) |

- The class `peer-kinds` had the name `peers-anonymous` in question 549: the word "anonymous" is for the attribution
  only (A2-18).
- No class has the traffic, the ports, the DNS names of the queries or the underlay addresses of other devices.
- The classes `services` and `peers` show when the device used a service or a peer. The generated text says this
  (S2-15).
- The `node:` participants, the proxies of Kubernetes (plan 56), the WireGuard bridges (plan 58) and the unmanaged
  Nebula hosts (plan 25) are kinds of hosts in `services` (S2-09).

**`peers` and the path reports** (question 567). A document with `peers` can be published only while the path reports
of ADR-0056 are on. `peers` adds the times of §2 to the data of the path reports. It has the readers of ADR-0056 and
its maximum history (the retention of `peers` is at most the history of the path reports). When the path reports go
off, the document gets a narrower version without `peers` (§3.3). Each user of a network with a `peers` document sees
a notice: "The devices of this network can report their tunnels to your device, with the name of your device."

### 3.2 The attribution

Each class in the document has one of two levels (question 551). `peers` has only the level `identified` (R-09).

- `identified`: the server nodes keep the values of each device, with the device and its user. Also a group of 1.
- `anonymous`: the server nodes keep only aggregates, without a name of a device or of a user. The rules (R-02,
  R-14, question 558):
  - **A cell** is the histogram of one class, one window and one target (a service, a kind of host, a relay, a version
    or a platform), with fixed buckets of the time, split by direct and relay (A2-27). Minimum and maximum values are
    not shown (S2-04).
  - The **minimum group size** counts the different users that contributed to the cell, not the devices. A cell below
    the size is not shown, and it is not part of a larger sum that can be compared with it (no complement). A service,
    a host or a relay with fewer users than the size goes into the cell "other". The frontends show the number of the
    hidden cells (A2-19).
  - An aggregate is only for the population of the document: the devices that have an acceptance of the version at
    the end of the window. No filter by profile, group, state or device. A change of the memberships does not start
    new windows (A2-11, S2-05).
  - **One window size: 1 day** (UTC), fixed by the binary (A2-02). A window is published only after it is closed, and
    only once. Each version of the document has its own window of the day (A2-03; S-486: a new version does not close
    the window of the old one, which the devices that did not accept the new one still use).
  - The counts of a shown cell are not rounded (A2-27).
  - The generated text says: "Anonymous data is a statistical protection, not a guarantee: a person with other
    knowledge can sometimes relate a value to a device."
  - The remaining risk (S2-05): an admin who adds users that the admin controls to the population can make a cell of one
    real user visible. Plan 39 names it.

### 3.3 The settings of the document

All settings are configurable (questions 553, 554, 563).

| Setting | Default | Range |
|---------|---------|-------|
| the classes and the level of each class | none (the admin selects) | §3.1, §3.2 |
| the retention of each class | `health` 90 days, `services` 30, `peer-kinds` 30, `peers` 7 | 1 day to the default (the default is the maximum; `peers` also at most the history of ADR-0056) |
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
- **What does not make a new version** (so that the promise is exact): the persons who have the roles `debugger`,
  `admin` and `viewer` (the text names the roles; the view of the own device shows the persons of today), the grace
  period, `required`, the retention of the audit log, the state of the path reports.
- **The version of the data** (R-04). The server nodes keep with each `identified` value the version under which the
  device sent it, and apply the retention, the readers and the MCP flag of this version. An aggregate window has one
  version: each version has its own window (A2-03, S-486). A new version never makes stored data more visible or
  longer-lived.
- **A narrower version** (question 565). A version that is narrower in each setting (fewer classes, `identified` to
  `anonymous`, a shorter retention, a larger group size, fewer readers, MCP off, an earlier end) is accepted by the
  agent itself: it records the acceptance and shows the user a notice ("The admin reduced the data that this device
  reports."). A version that is wider in one setting needs the user.
- **The risk classes** (plan 47 §3.5): each operation of a `reporting` document is high, and only owners approve it
  (as the debug grant). A version that is wider in one setting is critical.
- **The generated text** (A2-23): a summary of at most 5 lines first ("This device sends each 15 minutes: …; admins
  can see …; kept for …; required: yes, from …"), then the sections with each field. The summary is part of the
  hashed text.

### 3.4 The device

- The agent keeps the hash and the limits of the accepted version (`agent.json`) and sends only the classes, the
  levels and the sizes of this copy. A server node can not make it larger (ADR-0014, as plan 47 §6).
- The reports go through the long-poll connection of the agent (no new port), only after the node said that it takes
  reports (the feature gate, A2-14). The request has the device authentication of today; no extra signature (S2-07).
  The fields: the hash of the version, a sequence number, the classes. The server sets the time window, not the
  device (R-10).
- The device sends the `anonymous` classes and the `identified` classes in separate messages (R-11).
- A new version from a node: the agent keeps the old copy until the user accepts the new one (or the agent accepts a
  narrower one, §3.3). The server refuses the reports of an old version that the state does not accept any more
  (S2-14).
- On Android: no report in the background when the battery saver is on; the next report then has the values since
  the last one, up to the maximum size.
- **Missing reports** (question 555, A2-20): no restriction. The device lists show "last report" for each device; the
  admins get one summary each day ("N devices sent no report for more than 3 intervals while connected"), with fixed
  words and the device IDs only (ADR-0068). One node can make this alert false (S2-17): it is a hint, not a proof.

### 3.5 Service devices

On a service device (no user) the change set of an admin requests the reports, and the agent sends them only with a
local consent: `magrathea reports service on [-class …]` as root, as `debug service on` (S-37, question 566). The
local consent has the classes and the retention; the agent keeps them as its copy. On a service device the classes
are `health` and `services` (risk medium) and `peer-kinds` (risk high, only owners). `peers` follows §3.1. The privacy
page names this.

### 3.5a The defaults of the implementation (step c)

- `sign.v1.ReportingGrant` has the classes (`ReportingClass`: the name, the level, the retention), the interval, the
  largest report, the minimum group size, `viewers`, `mcp`, the end of the grant and the target. The state machine
  normalizes it (the defaults of §3.3; the classes in the order `health`, `services`, `peer-kinds`, `peers`) and
  stores it in the column of the limits of the version. `PutDocument.reporting` (12), `DocumentVersion.reporting`
  (14, in the hash) and `Document.reporting` (22) carry it.
- The generator version 1 writes the text: a summary of 3 lines, then the fields of each class, the levels, the
  readers, MCP, the audit and the withdrawal. `required` and the grace period are not in the text (they are not in the
  version, §3.3); the frontends show them.
- The gate `check/reporting` permits the type and its acceptance (RECORD_GRANT); a required one needs
  `check/grant-required` too, and the device feature `device/reporting` enabled (held until the first reporting
  grant). Only owners publish it, require it or retire it; each operation is high, a wider version critical
  (`consent.ReportingNarrower`).
- Question 567: the class `peers` needs the path reports on, with a history of at least its retention. While the grant
  has `peers`, `SetPathReports` refuses off or a shorter history: the admin publishes a narrower version first (the
  state machine does not write a version itself).
- The list of the grants of a device (`ListGrants`) has the reporting grant only for an agent that reports
  `device/reporting` (an agent of an older release refuses a list with a type that it does not know).
- The agent keeps `ReportingCopy` in `agent.json`. A node list without the grant, or with the version of the copy not
  accepted, ends the copy; a narrower new version the agent accepts itself (`narrowed_ms` in the local list); a wider
  one keeps the old copy. `magrathea reports grant show|accept|withdraw` (and `magrathea consent … <doc>`) go through
  the agent socket, with the rights of the debug grant (S-193).

### 3.5b The defaults of the implementation (step d)

- The report: `sign.v1.DeviceReport` (the hash of the version, the sequence number, the level, the classes) in
  `WatchConfigRequest.reports`; the node sets `WatchConfigResponse.reports` when it takes reports (the gates
  `check/reporting` and `cmd/67/1`). A histogram has fixed buckets (100, 250, 500, 1000, 2500, 5000, 10000 ms and
  more), split by direct and relay, with the timeouts, the tries and the old addresses (package `internal/reports`).
- `health` has the version (only in the format of a version), the platform, the number of new tunnels, the access
  (`ok`, `restricted`) and the certificate (`valid`, `expiring` below 1 day, `expired`); the histogram only in the
  first report of each hour. The error counters of the agent and of Nebula are not in release 0.53 (the generated text
  does not name them).
- The kinds of the hosts (S2-09): the bundle has `report_hosts` (the server nodes, the service devices as gateway, exit
  node or service device, the service identities, the WireGuard bridges) while the network has a reporting grant, so
  that the configuration agreement of a second node covers it. A tunnel to another host is in `peer-kinds`. The
  unmanaged hosts are not in release 0.53 (they are in `peer-kinds`).
- The server node: one report of each level in half the interval; a newer sequence number (`local_report_seq`); the
  version that the state has as accepted (the old version applies until the device accepts a new one, §6 item 6); a
  budget of 4 MiB for each device in 24 hours and 512 MiB for each node (then the oldest tenth goes, with a warning).
  The identified values are in `local_reports`, one row for each class with the retention of its version (R-04).
- The anonymous reports go to the leader through the ALPN `magrathea-report/1`. The leader closes the open window at
  the end of the day (UTC), or when a report of another version arrives, and submits `REPORT_WINDOW`. The state machine
  checks the classes (only `anonymous`), the minimum group size of each cell and one window for each day and version,
  and deletes the windows after the retention of their class, counted with the day of the new window.
- Each node runs the deletion of §4.1 every 10 minutes and before it answers after a start. A restricted or suspended
  device keeps its values; a removed device or user, a withdrawal, the retirement and the end of the grant delete them.
- Not in step d: the battery saver of Android (§3.4), the summary of the missing reports and "last report" (step e),
  the local consent of a service device (`magrathea reports service on`, step e). The battery saver: the app gives
  the mode of the phone to the core (`Core.SetPowerSave`, the broadcast `ACTION_POWER_SAVE_MODE_CHANGED`); the agent
  sends no report while it is on, also in the foreground (simpler, and the user sees no difference).

### 3.6 The storage (R-10, R-11, A2-01, S2-04, S2-06, S2-10)

- **`identified` values** are **not** in the Raft log, the snapshots or the backups. The node that has the long-poll of
  the device checks the report (the sequence number, the hash of the version that **the state** has as accepted for
  this device, the classes and levels of this version, the size) and stores the values in its local database
  (`local.db`, which is not in the backups). A token bucket for each device limits the rate. A budget for each device
  (bytes each day) and for the network, with an alert when it is full (then the oldest values go; the work of the
  cluster never stops). A report of a device that is restricted, suspended or removed is dropped.
- **`anonymous` values**: the receiving node sends them at once to the leader by a direct call between the nodes
  (outside the Raft log; the new RPC `ForwardReport`). The leader keeps the open window in memory, with the set of the
  users of each cell, and counts each user once. At the end of the window, the leader submits only the cells that it
  can show, without devices and users, as a node command: these rows are in the state and in the backups (S2-10). A
  change of the leader or a restart loses the open window: it is not published, and the frontends say "no data for
  this day" (accepted, A2-01).
- **Reads** (A2-06). A read of `identified` values first commits one audit event, which gives a read ticket. The
  frontend asks each node with the ticket, as the telemetry (plan 12); a node answers only to a ticket that is in the
  state, and only for the devices and the classes of the ticket. One fan-out helper in `internal/admin`. An answer
  without all nodes is marked "incomplete".
- No log line, trace or metric of a node has a value of a report together with a device.
- **The deletion** after the retention is a step of each node with the time of the voters (as the prune of the audit
  log); the closed windows are deleted by a node command of the leader. A node runs the deletion step before it
  answers after a restart or a restore. The removal of a node deletes its local reports (the step of the removal).
- The remaining risk (S2-06): a compromised node (A6) can keep the values of its store after the retention or a
  withdrawal, and can read its own store without the audit. Plan 39 names it.

## 4. The readers

| Data | Readers |
|------|---------|
| aggregates of `health`, `services`, `peer-kinds` | owners and admins; the role `viewer` when the version permits it (§3.3) |
| `identified` values of `health` and `services` | owners, admins and the role `debugger` |
| `identified` values of `peer-kinds` | the role `debugger` |
| `identified` values of `peers` | the readers of the path reports of ADR-0056 (question 567) |
| all data of the own devices | the user |

- The role `monitor` reads no reports and no aggregates (R-15). No metric has a label of a device or of a user from a
  report.
- **The audit** (R-12). A read of `identified` values is one audit event for each request (§3.6), with the reader, the
  origin (a frontend or MCP), the classes, the time range and the devices (a list of up to 50, else the filter and the
  count). Without quorum there is no read. A read of an aggregate is an audit event for each reader, class and day
  (the first read). A rate limit for each reader.
- **MCP** (R-13). MCP reads an aggregate only when its version permits MCP, and `identified` values only when the
  version that the device accepted permits it. The tools mark the data as not verified. The generated text says: "A
  reader can also read the data through an AI tool (an MCP session); the data then goes to the provider of the tool."
- The reports are data of a client (ADR-0014): the frontends mark them as not verified, and no decision of the cluster
  uses them.
- The commands (plan 55, each function in each frontend): `magrathea admin reports show` (the aggregates),
  `magrathea admin reports device <device>` (the `identified` values), the web GUI page "Reports", the TUI view, the MCP
  tools `reports_aggregates` and `reports_device` (A2-14, S2-13).

### 4.0 The defaults of the implementation (step e)

- The node command `REPORT_READ` (68, the gate `cmd/68/1`) is the read ticket: the ID, the signed session of the
  reader, the devices (at most 50 names, sorted) or all, the classes that the roles permit, the time range, the origin.
  The state keeps it in `report_reads` and `report_read_devices` for the retention of the audit log. The client asks
  each active server node with the ticket (`GetDeviceReports`); a ticket is valid for 5 minutes and only for its
  creator. MCP gets only the values of a version that permits MCP.
- A user sees the reads that name an own device, and the reads of all devices made while the device existed
  (`ListOwnReports`). The rate limit of the reads: the bucket of the tokens (50, then one each 10 seconds).
- The frontends: `magrathea admin reports show|device`, `magrathea reports sent|reads|export`, the web GUI page
  "Reports" (also in the app), the command palette of the TUI, the MCP tools `reports_aggregates`, `reports_device`
  and `list_own_report_reads`. The agent keeps the sent reports of 24 hours in memory (`ListSentReports` of the agent
  socket).
- Service devices (question 566): the operation `SetServiceReporting` (117; high, only owners; off low) records the
  request in `devices.service_reporting_ms`, only while a reporting grant applies to the device. The list of the grants
  of the device has the grant with the time of the request as `accepted_ms`. The local consent of root (`magrathea
  reports service on [-class …]`, the classes in `SetGrantRequest.classes`) stays in the copy of the agent; the state
  has no acceptance (`consent_records` needs a user). The node takes the reports of the current version; a narrower
  version the agent takes itself, a wider one stops the reports until root consents again. A service device counts as
  one member of a group. The retention of the local consent is the retention of the version. MCP has only the end of a
  request (`propose_reports_service_off`), as for a debug session.
- "Last report" (A2-20): each node sends the time of the last report that it took from a device with the presence of
  the device (`Presence.report_ms`, only with the gate `cmd/68/1`, so that all nodes store it); the state keeps the
  newest one for each node. It needs the view of the connected devices. The leader checks every 10 minutes: a device
  with an accepted version that is connected without a break for more than 3 intervals and has no report in 3
  intervals is missing; after the end of the UTC day, one audit event `reports.missing` (the count, at most 100 IDs)
  and the alert `alert.reports_missing` for each of these devices (the webhook sends one post with the count).

- The persons (§7): `ListOwnReportsResponse.readers` has each active user whose roles read identified values now, with
  the classes of §4. The notification of the device: the list of the grants (`ListGrants`) has the reads of the last 24
  hours that name the device, one for each reader (the newest, with all classes of the reader), without the name. The
  agent keeps the last list and shows it in its status (`report_reads`); the agent reads the list with the sync of the
  reports (each hour) and at the start of a session of an admin. The tray (the event `reports`) and the app (an own
  channel) give a notification when a new reader comes.

### 4.1 The end of the data (R-15)

- The server nodes delete the `identified` values of a device at: the removal of the device or of its user, the
  withdrawal of the grant, "Forget network", the retirement of the document, a new version without the class at
  `identified`, the end of the grant. The closed aggregate windows stay.
- No export of the reports for admins. `magrathea reports export` gives a user the data of the own devices.

## 5. The required debug grant (pull)

The `debug-grant` of plan 47 §6.1 can be required (question 548). Its limits get new settings (question 556):

| Setting | Today | New |
|---------|-------|-----|
| the user can end a session | always | a setting: yes (default) or no |
| the longest session | 2 hours, at most 24 hours | a period (default 2 hours), or no end |
| the end of the grant | at most 365 days | a date, or no end |
| the pause after the user ended a session | default 24 hours, at least 1 hour | applies only when the user can end a session |

- The time of a session and the end of the grant are two separate settings (question 556).
- The defaults of the implementation (step f): `DebugGrant` gets `no_user_end`, `no_session_end` and `end_ms` (0: no
  end). Without the end of a session, `max_session_ms` is 0; without the end by the user, `pause_ms` is 0. A session
  without an end has `until_ms` = the largest int64. From the version 3, a validity (`-valid`, the frontends, the next
  version of an older grant) becomes `end_ms` = the publication plus the validity, and the document stores no
  validity of the acceptance; an acceptance then has no end of its own.
- All settings are fields of the hashed limits (`DebugGrant` gets the end by the user, "no end" as a new field, and
  the end of the grant). The agent takes the end of the grant only from the hashed fields, not from the node (R-03;
  today S-191 takes it from the node). A new generator version; an agent without it refuses the version (an unknown
  generator fails `CheckGrantText`; a test keeps this). The new device feature `device/debug-grant` permits
  `required` for the debug grant.
- **A session that one node can not make** (question 561). Each session of an admin under the new generator version
  needs a **statement of the voters** with its own purpose `admin-session` (not the purpose `entitlement`; ADR-0052
  and the freshness statements of ADR-0043 have the mechanism; the agent checks voter statements already, for example
  in `internal/agent/credkey.go`). The statement has the device, the session ID, the start, the end (or none), the
  scopes, the MCP flag and the hash of the grant version. The voters sign it again with each freshness statement; the
  agent answers only while it has a statement of at most 3 hours, with a start that is not older than the start of
  the last session (no replay). The end of a session is a new statement; without a renewal the session stops after
  3 hours. A grant with a session without an end or without the end by the user is critical to publish; each
  session keeps the risk class of today (medium; SR-2026-12-23, A-11). The rule of S-192 stays for the grants of the older generator.
- The implementation of the statement (step f): the package `internal/adminsess` (the form of ADR-0078), the purpose
  `admin-session`, the ALPN `magrathea-adminsess/1` between the nodes, and the field `debug_admin_statement` of the
  long-poll. The end of a session needs no statement of its own: an honest node shows no session after the end (the
  agent ends it at once), and a node that is not honest would not give an end statement; the bound is the 3 hours
  without a renewal. When the long-poll has a session without a statement (the first query follows the start at
  once), the node makes it at once (`Keeper.Ensure`).
- **The remaining risk** (question 561, S2-01): the queries in an open session have no proof. The node that has the
  long-poll can send its own queries in the scopes of the session, without an audit event. Plan 39 names it.
- **The end by the user is a compliance setting, not a security control** (R-06, ADR-0014), as `locked` in plan 47
  §6.3. The agent of the user enforces it. The user can always withdraw the grant (an admin can not remove this
  right): the agent ends the session and refuses the queries at once, locally, and the device is restricted at once
  (question 564). A restricted or disconnected device answers no query; a missing answer is not a control. When the
  user accepts the grant again, a new session needs a new start by an admin (A2-25).
- **The indicator** (question 562, best effort). The facts for each platform are in the generated text:
  - Android: the notification of the VPN service shows "Debug session of an admin" while a session runs, and the
    channel `debug` gives a notification at the start. The user can turn notifications off.
  - The desktops: the tray icon has a fixed state and gives a notification at the start; `magrathea status`, the TUI
    and the web GUI show a banner.
  - A session longer than 24 hours gives a new notification each day.
  - The text: "A notification can be turned off on the device. `magrathea status` and the app always show the
    session."
- **The limits of a permanent session** (question 559 (b), (c)): a grant with a session without an end, or without
  the end by the user,
  - is critical to publish, and each user of the target gets a notice at once, not only at the acceptance;
  - has at most the scopes `state`, `network` and `metrics` in a session without an end: the scope `logs` only in
    sessions with an end (logs over months can show where a private device is).
- These stay: the list of the queries for the user, read-only, never keys, tokens, traffic or remote commands, the
  audit event of each query, only owners approve the document.
- The generated text tells the user each setting, for example: "An admin can open debug sessions on this device
  without an end. You can end a session only when you withdraw this grant; then this device loses the access to the
  network at once. A debugger can read: the state, the network."
- The support cost (S2-18): a session of an admin needs quorum (the voters sign); without quorum no new session starts,
  and an open session stops after 3 hours.

## 6. The gate

The gate of plan 47 §4.4 (the notice, the grace period of the document, default 7 days, 1 to 90 days, then the
restriction) applies to a required `reporting` or `debug-grant` document, with these changes (R-07):

1. Today the state machine refuses `required` and "enforce now" for a debug grant and for a grant of no device
   feature (`grantOperation` in `internal/fsm/consent.go`, `internal/fsm/grant.go`; S2-13). The new feature gates of
   the state machine `check/grant-required` and `check/reporting` permit them.
2. The gate is for each device: a user with a phone that accepted and a laptop that did not: only the laptop is
   restricted.
3. A requirement that an admin turns on never restricts a device before the grace period of the document, counted
   from the time of the requirement (S-218). Only "enforce now" does it: critical, only owners, the review lists the
   devices.
4. **The withdrawal of each required document restricts at once** (question 564): one rule for the acknowledgements
   and the grants. This changes plan 47 §4.5 and the code of today ("at the next step",
   `internal/fsm/consent.go`).
5. The end of a grant with a date: the devices get a notice 14 days before the end, and the requirement ends with the
   grant unless a new version is published.
6. A new version of a required grant that is wider: the review of the change shows the number of devices that must
   accept again; until then the old version applies (§3.4).
7. The guided onboarding (plan 40) shows a required grant at the join; the polkit action `grant` (the own password) is
   needed also when the grant is required.
8. A requirement can be temporary (the admin sets an end of the requirement, or turns it off) or permanent.
9. A document can be required only when the device feature that shows it is `enabled` (plan 47 §11): the new device
   features `device/reporting` and `device/debug-grant`.

The defaults of the implementation (step f):

- `check/grant-required` permits the required debug grant and the withdrawal rule of item 4 (one rule for all
  required documents: the acknowledgements, the locked settings and the debug grant). Only owners require the debug
  grant or enforce it (critical), and only a version of the generator 3.
- `device/debug-grant` stays held until the network has a debug grant of the generator version 3 (as question 384).
- The waiting debug grant is for each device: its grace period counts from the latest of the requirement, the
  publication of the version and the device. A grant of the version 3 without the end of a session or without the end
  by the user waits also when it is not required (the notice of question 559 (b)): the frontends show it in the
  documents of the device.
- The server nodes take the end of the grant from the hashed limits too: after it, the device has no grant (no session
  of an admin, no acceptance), and the requirement ends.
- `magrathea consent show|accept|withdraw <debug grant>` is `magrathea debug grant …` (the device accepts it).

The feature gates (A2-14, S2-13): the state machine `check/grant-required`, `check/reporting`,
`check/admin-session`, and the new operations and node commands with their `op/<n>` and `cmd/<n>/1` gates (plan 23);
the devices `device/reporting` and `device/debug-grant`.

## 7. Transparency for the user

- **What the device sends.** The view of the own device shows each report that the device sent (the last 24 hours,
  in memory) and the values of §2.
- **Who read it** (question 550, R-12, A2-24). Each user sees the read events of the `identified` data of the own
  devices, with the login of the reader and the origin, in the web GUI, the TUI, the app and the CLI (`magrathea
  reports reads`), for the retention of the audit log; the text names this time. A setting of the user adds a
  notification on the device: one for each reader and day, not for each request. The server nodes send it: the text
  tells that this is not a guarantee (ADR-0014). In a debug session, the device sees each query itself.
- **The settings.** The generated text of each document has the summary, all settings of §3.3 and §5, the fields of
  each class, the readers of §4 and the minimum group size. A change makes a new version.
- **The persons.** The view of the own device shows who has the roles that can read the data now.
- **The privacy page** (`doc/privacy.md`) gets a section "The data that an admin can require", and its section on
  other services names the provider of an AI tool (MCP). It stays true that the project gets no data: the reports go
  only to the server nodes of the network.

## 8. Security

- The attackers of plan 39 that this plan changes:
  - A5 (a malicious or curious admin or owner) gets more data, but only with the acceptance of the user, in the
    limits of the version, and with the audit. The limits of §3.2 make the differencing of anonymous data harder; they
    are not a guarantee (an admin can add users that the admin controls to the population).
  - A6 (a compromised server node) can read the reports in its own store without the audit and keep them, can query
    in the scopes of an open debug session without an audit event, and can lie about the reads (§7), about the
    anonymity of `anonymous` data and about the alert of missing reports. It can not open a session (the voters sign
    it) and can not change the end of a grant (§5).
  - A3 (a modified client) can send false or no reports (a hint, no decision), and is limited by the rate, the size
    and the fields without free text (§3.6, §3.1).
  - A4 (a user who does not accept or who withdraws) is restricted by the gate (§6).
- The conflict (ADR-0002): ease of use for the admin against the privacy of the user. ADR-0022 said "good diagnosis
  without a permanent remote access to clients"; question 556 permits a permanent view, because it is transparent.
- A debug grant without an end and without the end by the user is a permanent read-only view into the device. Only
  owners approve it; each session needs the voters; a notice at the publication; no `logs` without an end (§5).
- The operators can have legal duties for this data (for example, the monitoring of employees): the admin guide says
  this, without legal advice.

## 9. Steps (all in release 0.53, question 560)

| Step | Content | Effort (A2-12) |
|------|---------|----------------|
| a | the measurement of §2 on all platforms (the log lines of Nebula, then the patch for the tries, the old address and the cause); `status -peers` and the views of the own device | medium |
| b | the measurement in the debug scopes `network` (each peer) and `metrics` (the histogram), with the new generator version of the debug grant (shared with step f) | small |
| f | the required debug grant: the new limits, the voter statement `admin-session`, the indicator, the text, the gate changes of §6, the feature gates | large |
| c | the document type `reporting`, the classes, the levels, the settings in the hash, the generated text with the summary, the narrower version, the feature gates | medium |
| d | the reports: the agent sends; the node checks and stores `identified` values (§3.6); `ForwardReport` and the aggregation on the leader; the deletion | large |
| e | the readers, the read tickets and the audit, the frontends (web GUI, TUI, CLI, MCP, the app), the read events for the user | medium |
| g | the documents of §12, the privacy page, the admin guide, the threat model (39), the slides | medium |

The order is a, b, f, c, d, e, g: each step can be tested alone, and b and f share the new generator version.

## 10. Tests

- Go tests:
  - the classes and levels of the grant; the agent sends only what its copy permits (a negative test with a larger
    grant in the state); a narrower version is accepted by the agent, a wider one is not;
  - each setting changes the hash; a node answer with another end of the grant than the hashed one is refused (R-03);
  - the aggregates: nothing below the minimum group size of users in each cell; one user with two devices on two
    nodes counts once (A2-01); a service of one user is in "other" (R-14); a new version closes the window;
  - the server: 100 reports in one interval store 1; a class outside the accepted version, another version hash or an
    old sequence number is refused (R-10); a fuzz target for the parser of a report;
  - after a report with an `anonymous` class, no table, no Raft entry and no log line has the device ID with a value
    (R-11);
  - the readers of §4 through the API; a read of `identified` values without quorum gives no data; a node refuses a
    read without a committed ticket; the user sees the read event, another user does not; `monitor` gets
    `PermissionDenied` (R-12, R-15, A2-06);
  - MCP: a version "MCP no" keeps the device out of an MCP answer (R-13);
  - the removal of a user deletes the values; the deletion after a restore; the removal of a node deletes its store
    (R-15, S2-06);
  - a session of an admin under a grant of an older generator has no tunnel history (R-16);
  - a session of an admin without a voter statement, with a statement older than 3 hours, or with a replayed start is
    refused (question 561);
  - the state machine: `SetDocumentRequired` on a grant published 30 days before gives the deadline now + grace;
    "enforce now" of a grant without an owner is refused; a withdrawal of a required acknowledgement restricts at once
    (R-07, question 564).
- VM tests: a network with a required `reporting` document: the gate restricts a device without the acceptance, the
  acceptance ends the restriction, the reports arrive, a read gives the read event of the user; the aggregate of a day
  over three server nodes; a required debug grant without the end by the user: the agent refuses `debug off`, the
  banner shows, a session stops when the voters do not renew the statement, and a withdrawal stops the answers at once
  and restricts the device.
- The measurement: a VM test with a NAT and a relay (the topology of ADR-0060) checks the path and the time of §2.
- The upgrade test from v0.52.x: old agents keep working; a required `reporting` document waits for `device/reporting`.

## 11. The reviews of the design (2026-12-23)

Three reviewers (Fable) read the design against the plans, the ADRs and the code; the agent checked their claims
against the code. The reports are in `.cache/security-round/design-65/` (not in git).

**First review (security).**

| ID | Severity | Topic | Where in this plan |
|----|----------|-------|--------------------|
| R-01 | high | one node opens permanent sessions | §5 (question 561) |
| R-02 | high | differencing of anonymous aggregates | §3.2 (question 558) |
| R-03 | medium | settings outside the hash; the end of the grant from the node | §3.3, §5 |
| R-04 | medium | a new version and the stored data | §3.3 |
| R-05 | medium | "the notification can not be hidden" was wrong | §5 (question 562) |
| R-06 | medium | the end by the user is a client control; the withdrawal | §5 (questions 558, 564) |
| R-07 | medium | the gate needs changes for grants | §6 |
| R-08 | medium | reports of a service device | §3.5 (question 566) |
| R-09 | medium | `peers` names peers without a consent | §3.1, §4 (question 567) |
| R-10 | medium | the storage and the limits of the reports | §3.4, §3.6 |
| R-11 | medium | the anonymity in the log, the snapshots and the backups | §3.6 |
| R-12 | medium | the audit of the reads | §4, §7 |
| R-13 | medium | MCP and free text | §3.1, §4 |
| R-14 | medium | a service of one user in an aggregate | §3.2 |
| R-15 | medium | the deletion, the export, `monitor`, the local data | §2, §4, §4.1 |
| R-16 | low | the tunnel history in the debug scopes | §2, step b |
| R-17 | low | the fields of `health` | §3.1 |
| R-18 | info | the conflict and the limits of a permanent session | §8, ADR-0096 (question 559) |

**Second review, security and consistency (S2) and architecture and usability (A2).** The main points and where they
are; the other findings are corrections of the text in the same sections.

| ID | Severity | Topic | Where in this plan |
|----|----------|-------|--------------------|
| S2-01, A2-08, S2-02 | high, high, medium | the voter proof only under "required"; queries without a proof | §5 (question 561) |
| A2-01, S2-04 | high, medium | the anonymous aggregate over more than one node | §3.6 |
| A2-04 | high | more than one `reporting` document for a device | §3 (one for each network) |
| A2-23 | high | the length of the generated text | §3.3 (the summary) |
| A2-27 | high | the aggregates must answer "why is the first connect slow" | §1, §3.2 (the cell) |
| S2-03 | medium | no platform has a permanent indicator | §5 (question 562) |
| S2-05, A2-11 | medium | the admin controls the population; windows and memberships | §3.2 |
| S2-06, A2-06 | medium | the reads of the local stores | §3.6 |
| S2-08 | medium | `peers` and the path reports that are off | §3.1 (question 567) |
| S2-09 | medium | service devices | §3.5 (question 566) |
| S2-10 | medium | the backups and the closed windows | §3.6 |
| A2-02, A2-03 | medium | one window size; a new version closes the window | §3.2, §3.3 |
| A2-09 | medium | two rules for a withdrawal | §6 (question 564) |
| A2-10 | medium | a narrower version needs all users again | §3.3 (question 565) |
| A2-12 | medium | the order of the steps; one generator version | §9 |
| A2-13, A2-17 | medium | the number of the settings | §3.3 (question 563: all stay) |
| A2-18 | medium | "identified values of peers-anonymous" | §3.1 (`peer-kinds`) |
| A2-19 | medium | an empty view in a small network | §3.2 (the number of hidden cells) |
| A2-20, S2-17 | medium, info | the alert of missing reports | §3.4 |
| A2-24 | medium | the read events are too many | §7 |
| A2-25 | medium | a session after a new acceptance | §5 |
| A2-05, A2-28 | low | the log lines of Nebula; `status -peers` | §2 |
| S2-07 | low | no extra signature of a report | §3.4 |
| S2-11, S2-12, S2-13, S2-16 | low | the decisions, the other documents, the names, the ADR | plan 06, §6, §12, ADR-0096 |
| S2-14 | low | a new version from one node stops the reports | §3.4 |
| S2-15 | low | the version string, the names for MCP, the times of use | §3.1 |
| S2-18 | info | the support cost of the voter statement | §5 |

## 12. The other documents (S2-12)

Step g updates them; the implementation of each step updates the documents of its behavior:

- plan 47: §3.1 (the type `reporting`), §3.5 (the risk classes), §4.5 (the withdrawal at once), §6.1 (the new limits
  of the debug grant), §11 (the feature gates);
- plan 11 §3 (the debug mode: the voter statement, the scopes of a permanent session), plan 12 (the role `monitor`
  reads no reports), plan 16 (the frontends), plan 23 (the feature gates), plan 34 (the live paths and `peers`), plan 39
  (the rows of §8 and the remaining risks), plan 44 (the backups have the closed windows, not the reports);
- `doc/privacy.md`, `doc/user/security.md`, the admin guide (`doc/admin/`), the user guide (`doc/user/`);
- ADR-0077 and ADR-0022: the note "superseded in part by ADR-0096" when ADR-0096 is Accepted.
