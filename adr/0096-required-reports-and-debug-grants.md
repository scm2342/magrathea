# ADR-0096: Required reports of the devices and required debug grants

- Status: Proposed
- Date: 2026-12-23

## Context

An admin needs data from the devices to operate the network: the time of the first connect to a peer (IDEA-0058),
the health of the agent, and in a support case the logs and the state. ADR-0022 permits live data of a user device
only in a debug session that the user turns on. ADR-0077 adds the debug grant: the user can permit sessions of an
admin in limits, but a missing debug grant never starts the gate. ADR-0056 permits a network report of the paths,
off by default, with a fixed list of data. Thus an admin can not make diagnosis data a condition of the network.

The owner decided on 2026-12-23 (questions 548 to 557) that an admin must be able to require this data, with a
grace period and then the exclusion from the network, and that the data and its use must be transparent for the
user.

## Decision

- **Two grants that an admin can require** (plan 65): the new grant `reporting` (the device sends the data classes
  of the document on a schedule) and the `debug-grant` of ADR-0077 (debug sessions of an admin). A missing acceptance
  of a required grant starts the gate of ADR-0077 (the notice, the grace period, the restriction). A requirement can
  be temporary or permanent.
- **Data classes and attribution.** The classes `health`, `services`, `peers-anonymous` and `peers`, each with the
  level `anonymous` (only aggregates of at least the minimum group size) or `identified` (the values of one device
  and its user). The document names each class and level; the admin selects them. No class has traffic, ports, DNS
  names of queries or the underlay addresses of other devices.
- **The settings are in the version.** The retention, the interval, the size, the minimum group size, the readers,
  the MCP flag, the target and the limits of a debug grant are fields of the hashed version and of its generated
  text. Each change makes a new version, which the user sees and, when the document is required, accepts again. This
  includes a smaller minimum group size. The server nodes apply to stored data the settings of the version under which
  the device sent it: a new version never makes stored data more visible.
- **Anonymous means aggregates with limits.** The minimum group size counts users and applies to each cell, over a
  fixed population and fixed windows, without filters. The text says that this is a statistical protection, not a
  guarantee.
- **The readers** depend on the class and the level: aggregates for owners and admins (viewers only when the version
  permits it); `identified` data for the role `debugger` (admins also for `health` and `services`); `peers` (only
  `identified`) for the readers of the live paths of ADR-0056, with a notice to each user of the network; the user
  always sees all data of the own devices. Each read is in the audit log; the role `monitor` reads no reports.
- **The debug grant gets new limits** (supersedes ADR-0077 for these points): the admin sets whether the user can end
  a session, the time of a session (a period or no end) and the end of the grant (a date or no end). A session under
  such a grant needs a session record signed by the voters, so that one node can not open it. The end by the user is
  a compliance setting (ADR-0014): the user can always withdraw the grant, and under a requirement the withdrawal
  restricts the device at once. The indicator on the device, the list of the queries, read-only, the audit of each
  query, and the approval only by owners stay.
- **Transparency.** The device shows what it sent. Each user sees the reads of the `identified` data of the own
  devices; a setting of the user adds a notification on the device. The server nodes send these notifications, so
  they are not a guarantee (ADR-0014).
- **Trust.** The reports are data of a client: no decision of the cluster uses them. A device that sends no reports
  gives an alert, not a restriction.
- **Service devices** get reports by a change set of an admin and a local consent of the admin of the host (as S-37),
  without a document.
- **The storage.** The reports are not in the Raft log, the snapshots or the backups; the node that receives a report
  keeps the `identified` values in a local store with a budget, and only closed anonymous windows are replicated.

## Consequences

- An admin can get the data that the operation needs, and the user knows before the acceptance what an admin can see.
- A user who does not accept loses the network after the grace period: the consent is a condition of the network,
  not a free choice. The generated text and the privacy page say this.
- A debug grant without an end and without the end by the user is a permanent view into the device (read-only). Only
  owners approve it, and the voters sign each session. This is a conflict of ease of use for the admin against the
  privacy of the user (ADR-0002): ADR-0022 said "good diagnosis without a permanent remote access to clients". The
  owner accepted it because it is transparent (question 556), with limits (question 559): only on devices with a
  permanent indicator, a notice to each user at the publication, and no scope `logs` in a session without an end.
- The attackers of plan 39: A5 gets more data, in the limits of the signed grant and with the audit; A6 can read the
  reports of its own store, and can lie about the reads and about the anonymity of `anonymous` data, but can not open
  a session that needs the voters; A3 can send false or no reports; A4 is restricted by the gate. Plan 39 gets a row
  for the reports. The security review of the design (plan 65 §11, R-01 to R-18) is in plan 65.
- New input of the server nodes: the reports need limits of size and rate, and a check of the signature and of the
  classes of the grant.
- The operators can have legal duties for this data (for example, the monitoring of employees). The admin guide says
  this, without legal advice.
- ADR-0077: superseded by this ADR for the effect of a missing debug grant (the gate when required) and for the
  limits of a session (the end by the user and the time). ADR-0022: the other points stay. ADR-0056: the live paths
  stay; the class `peers` of a `reporting` document can later replace the path report.

## Related ideas

- IDEA-0058 (the time of the first connect): promoted to plan 65; this ADR gives its levels 2 and 3 a consent.
- IDEA-0059 (a faster first connect): easier; the reports give the data to select its items.
- IDEA-0038 (consent documents): promoted to plan 47; this ADR adds a grant type.
