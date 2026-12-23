# ADR-0056: The live paths between the devices: reports off by default

- Status: Accepted
- Date: 2026-12-01

## Context

The topology view (plan 34) shows how the hosts reach each other: directly, or through a relay. The server nodes know
the pairs that they relay and the underlay addresses that the lighthouses see. The direct paths between two devices
are only in the hostmaps of the devices. A report of these hostmaps tells the cluster who talks to whom: data about
the users that the cluster does not keep today. ADR-0022 permits live data of a user device only in a debug session;
presence (plan 33, question 206) keeps only the newest time of each device. ADR-0014: the data of a client is not
trusted.

## Decision

- **A network setting, off by default** (question 222): an owner or an admin turns the reports of the devices on
  (risk high, an audit event). Off: the devices send nothing, and the state deletes the reports. The relay data of
  the server nodes shows always (the nodes have it today).
- **What a device reports**: for each tunnel, the peer (the overlay address), the path (direct, or the relay), and
  the time. No traffic counters, no ports, no underlay addresses of other devices.
- **Visibility** (question 223): as presence: the roles `owner`, `admin` and `viewer` see all paths; each user sees
  the paths of the own devices.
- **History** (question 224): configurable. The default keeps only the current state (a path without a report for
  10 minutes is stale, then gone). An owner or an admin can set a history of up to 7 days (risk high).
- **Trust**: the view and the MCP answers mark the reports of the devices as not verified; no decision of the
  cluster (access, certificates, the policy) uses them.

## Consequences

- An admin who turns the reports on gets the live picture of "direct or through a relay" for all hosts; without them,
  the view shows the relayed pairs of the server nodes and the intended topology.
- The state gets one more kind of data about the users, with a clear switch, a limit of the history and an audit
  event.
- A device can report false paths: they only change a picture, never the access.

## Related ideas

- IDEA-0008 (the network topology view): promoted to plan 34; the editor in the graph stays the idea.
- IDEA-0017 (a desktop app with a tray icon): its first content is the view of the own device (plan 34, level 1).
- IDEA-0058 (the time of the first connect): the report with the time of the handshake changes the list of reported
  data of this ADR; that needs a new ADR.
- IDEA-0059 (a faster first connect): uses the data of IDEA-0058.
