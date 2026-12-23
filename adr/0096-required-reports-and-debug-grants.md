# ADR-0096: Required reports of the devices and required debug grants

- Status: Accepted (2026-12-23, the owner; questions 547 to 567)
- Date: 2026-12-23

## Context

An admin needs data from the devices to operate the network: the time of the first connect to a peer (IDEA-0058),
the health of the agent, and in a support case the logs and the state. ADR-0022 permits live data of a user device
only in a debug session that the user turns on. ADR-0077 adds the debug grant: the user can permit sessions of an
admin in limits, but a missing debug grant never starts the gate. ADR-0056 permits a network report of the paths,
off by default, with a fixed list of data. Thus an admin can not make diagnosis data a condition of the network.

The owner decided on 2026-12-23 (questions 547 to 567) that an admin must be able to require this data, with a
grace period and then the exclusion from the network, and that the data and its use must be transparent for the
user. Two reviews of the design (plan 65 §11) changed the details.

## Decision

- **Two grants that an admin can require** (plan 65): the new grant `reporting` (the device sends the data classes
  of the document on a schedule; at most one document in a network) and the `debug-grant` of ADR-0077 (debug sessions
  of an admin). A missing acceptance of a required grant starts the gate of ADR-0077 (the notice, the grace period,
  the restriction), for each device. A requirement can be temporary or permanent. The withdrawal of each required
  document restricts the device at once.
- **Data classes and attribution.** The classes `health`, `services`, `peer-kinds` and `peers`, each with the level
  `anonymous` (only aggregates) or `identified` (the values of one device and its user); `peers` only `identified`, and
  only while the path reports of ADR-0056 are on, with their readers and their maximum history. No class has traffic,
  ports, DNS names of queries, the underlay addresses of other devices, or free text.
- **Anonymous means aggregates with limits.** A cell is the histogram of one class, one day and one target; the
  minimum group size counts the users of each cell; a fixed population (the devices with an acceptance), no filters,
  no complement. The leader of the cluster aggregates the open day in memory and stores only the cells that it can
  show. The text says that this is a statistical protection, not a guarantee.
- **The settings are in the version.** The classes, the levels, the retention, the interval, the size, the minimum
  group size, the readers, the MCP flag, the target and the limits of a debug grant are fields of the hashed version
  and of its generated text (with a short summary first). Each wider change makes a new version that the user accepts
  again (critical); the agent accepts a narrower version itself and shows a notice. The settings of the version under
  which a device sent a value apply to that value: a new version never makes stored data more visible.
- **The readers** depend on the class and the level: aggregates for owners and admins (viewers only when the version
  permits it); `identified` data for the role `debugger` (admins also for `health` and `services`); `peers` for the
  readers of the path reports; the user always sees all data of the own devices. Each read is in the audit log; a read
  of `identified` values needs a committed audit event first; the role `monitor` reads no reports.
- **The debug grant gets new limits** (supersedes ADR-0077 for these points): the admin sets whether the user can end
  a session, the time of a session (a period or no end) and the end of the grant (a date or no end). Each session of
  an admin under the new grant version needs a statement of the voters (purpose `admin-session`, renewed with each
  freshness statement, at most 3 hours old), so that one node can not open a session. A session without an end has no
  scope `logs`; the publication of such a grant is critical and notifies the users at once. The end by the user is a
  compliance setting (ADR-0014): the user can always withdraw the grant. The indicator on the device is best effort,
  and the text says that a notification can be turned off. The list of the queries, read-only, the audit of each query,
  and the approval only by owners stay.
- **Transparency.** The device shows what it sent. Each user sees the reads of the `identified` data of the own
  devices; a setting of the user adds a notification on the device (one for each reader and day). The server nodes
  send these notifications, so they are not a guarantee (ADR-0014).
- **Trust.** The reports are data of a client: no decision of the cluster uses them. Missing reports give a daily
  summary to the admins, not a restriction.
- **Service devices** get reports by a change set of an admin and a local consent of the admin of the host (as S-37),
  without a document.
- **The storage.** The `identified` values are in the local database of the node that received them, not in the Raft
  log, the snapshots or the backups; a read asks the nodes with a read ticket. Only the closed anonymous cells are in
  the replicated state and in the backups.

## Consequences

- An admin can get the data that the operation needs, and the user knows before the acceptance what an admin can see.
- A user who does not accept, or who withdraws, loses the network: the consent is a condition of the network, not a
  free choice. The generated text and the privacy page say this.
- A debug grant without an end and without the end by the user is a permanent view into the device (read-only). Only
  owners approve it, and the voters sign each session. This is a conflict of ease of use for the admin against the
  privacy of the user (ADR-0002): ADR-0022 said "good diagnosis without a permanent remote access to clients". The
  owner accepted it because it is transparent (question 556), with limits (questions 559, 561, 562).
- A session of an admin needs quorum. Without quorum no session starts, and an open session stops after 3 hours.
- The attackers of plan 39: A5 gets more data, in the limits of the version and with the audit, and can weaken the
  anonymity with users that the admin controls; A6 can read and keep the reports of its own store without the audit,
  can query in the scopes of an open session without an audit event, and can lie about the reads, about the anonymity
  and about missing reports, but can not open a session or change the end of a grant; A3 can send false or no reports;
  A4 is restricted by the gate. Plan 39 gets rows for these remaining risks.
- New input of the server nodes and a new call between the nodes (`ForwardReport`): limits of size and rate, the
  check against the accepted version. A change of the leader loses the open day of the aggregates.
- The operators can have legal duties for this data (for example, the monitoring of employees). The admin guide says
  this, without legal advice.
- ADR-0077: superseded by this ADR for the effect of a missing debug grant (the gate when required), for the limits of
  a session (the end by the user, the time, the voter statement) and for the withdrawal (at once). ADR-0022: the other
  points stay. ADR-0056: not changed; `peers` needs its path reports.

## Related ideas

- IDEA-0058 (the time of the first connect): promoted to plan 65; this ADR gives its levels 2 and 3 a consent.
- IDEA-0059 (a faster first connect): easier; the reports give the data to select its items.
- IDEA-0038 (consent documents): promoted to plan 47; this ADR adds a grant type.
- IDEA-0060 (an aggregation without the promise of the server nodes): would make the level `anonymous` a property, not
  a promise.
- IDEA-0061 (an export of the reports to an outside system): more difficult; an export must keep the readers and the
  retention of each version.
