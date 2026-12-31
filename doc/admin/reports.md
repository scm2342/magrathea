# Reports of the devices

The reporting grant is a document of the kind grant. It names the data that the devices of the users send to the
server nodes of your network on a schedule: the health of the device, and the times until new tunnels carried
traffic. A device sends data only when it accepted the grant. Your network can require the grant: then a device that
does not accept it is restricted after the grace period, as with each required document
([Documents](consent.md#the-gate)).

The consent is a condition of your network, not a free choice of the user. The text of the grant says this, and it
names each field, each reader and each setting. Your organization can have legal duties for this data (for example,
the monitoring of employees). This guide gives no legal advice.

## The classes

| Class | The data | The longest retention |
|-------|----------|-----------------------|
| `health` | the version and the platform of Magrathea, the number of new tunnels, once each hour a histogram of the times until the new tunnels of the hour carried traffic, the state of the access (`ok`, `restricted`) and of the certificate (`valid`, `expiring`, `expired`) | 90 days |
| `services` | for each new tunnel to a host that is not a device of a user (a server node, a gateway, an exit node, a service device, a service, a WireGuard bridge): the kind and the ID of the host, the time until the tunnel carried traffic, the path (direct, a relay, no answer), the handshake tries | 30 days |
| `peer-kinds` | the same for the tunnels to the devices of users, with only the kind "user device" (not the device) | 30 days |
| `peers` | the same for each tunnel, with the peer device: which devices a device talks to, and when | 7 days |

No class has the content of the traffic, the ports, the DNS names of the queries or the addresses in the internet of
other devices. The classes `services` and `peers` show when a device used a service or a peer.

Each class has a level:

- `identified`: the server nodes keep the values of each device, with the device and its user.
- `anonymous`: the server nodes keep only statistics of each day, without the device and the user. A statistic is
  shown only when at least the minimum group size of users contributed to it. Anonymous data is a statistical
  protection, not a guarantee: a person with other knowledge can sometimes relate a value to a device. An admin who
  adds users that the admin controls can make the value of one real user visible.

The class `peers` has only the level `identified`, and needs the path reports of the devices
([The live paths](policy.md#the-live-paths)) on, with a history of at least its retention
(`magrathea admin paths reports -history 168h on`). While the grant has `peers`, the path reports can not go off and
their history can not be shorter than the retention of `peers`: publish a version without `peers` first.

## Publish the grant

A network has at most one reporting grant. Only owners approve it (high; a version that is wider in one setting is
critical). It needs release 0.53 on all server nodes.

```sh
magrathea admin document put -type reporting -title "Diagnosis data" \
  -class health,services:anonymous,peer-kinds:anonymous:14d [-report-interval 15m] [-report-size 16] \
  [-min-group 5] [-viewers] [-mcp] [-end 365d] [-text-file intro.txt] [-target group:staff]
magrathea admin feature enable device/reporting      # before -required: older agents can not accept it
magrathea admin document require -grace 7d <doc> on   # high, only owners
```

| Setting | Flag | Default | Range |
|---------|------|---------|-------|
| The classes, with their level and retention | `-class name[:identified\|anonymous][:retention],…` | the level `identified`, the longest retention | the table above; a retention of at least 1 day |
| The interval of the reports | `-report-interval` | 15 minutes | 5 minutes to 24 hours |
| The largest report | `-report-size` | 16 KiB | 4 to 64 KiB |
| The minimum group size of the statistics (users) | `-min-group` | 5 | 2 to 1000 |
| The role `viewer` reads the statistics too | `-viewers` | no | |
| The queries of MCP sessions (an AI tool) | `-mcp` | no | |
| The end of the grant | `-end` (a time from now, a date, or RFC 3339) | no end | |

- All settings and the target are in the text and in the hash of the version: a change makes a new version. The
  persons with the roles, the grace period and the requirement are not in the version.
- Magrathea writes the text of the settings, with a summary first. Your text (`-text-file`, optional) comes before it.
- The next version keeps the settings that you do not give (`-id <doc>`).
- In the web GUI, the page "Documents" has the same settings in the form "Publish a document" (the type "reporting
  grant"). The MCP tool `propose_document_put` has them too, but not `-mcp`: an MCP session can not give MCP sessions
  access to the reports, and its next version turns this setting off.
- A version that is narrower in each setting (fewer classes, `identified` to `anonymous`, a shorter retention, a
  longer interval, a smaller report, a larger group size, fewer readers, MCP off, an earlier end) the agent of a device
  accepts itself, and it tells the user. A version that is wider in one setting waits for the user; until then the
  device keeps the old version.
- The device feature `device/reporting` stays in its phase until the first reporting grant exists.
- To stop all reports, retire the grant: `magrathea admin document retire <doc>`. The server nodes then delete the
  identified values ([The reports](#the-reports)). The closed statistics stay until the end of their retention.

## The device

The user accepts the grant on the device: `magrathea reports grant accept` (or `magrathea consent accept <doc>`), the
page "Grants of this device" of the web GUI, or the command palette of the TUI (refer to
[Documents](../user/documents.md#the-reporting-grant)). The agent keeps a copy of the accepted version: a server node
can not make it larger. A withdrawal of a required grant restricts the device at once.

Server nodes and unmanaged devices do not get the grant. A service device (a device of a profile, without a user)
sends reports only when an owner requests them and the admin of the host consents:

```sh
magrathea admin report service kiosk-1 on       # high, only owners; off: low
sudo magrathea reports service on [-class health,services]   # on the host: the text, then the question
sudo magrathea reports service off               # on the host: the device sends no report
```

- The request needs a reporting grant whose target applies to the device. The device sends the current version, with
  only the classes of the local consent (default: all classes of the version). The local consent stays on the host;
  the state has only the request.
- A narrower version the agent takes itself (with the classes of the consent that stay). A wider version stops the
  reports until root runs `magrathea reports service on` again.
- The end of the request (`... off`, or the MCP tool `propose_reports_service_off`) stops the reports, and the server
  nodes delete the identified values of the device. In the statistics, a service device counts as one member of a
  group.
- `magrathea reports service on|off` works only on a service device. On a device of a user, `off` is refused: there,
  `magrathea reports grant withdraw` withdraws the grant, with a question.
- The minimal build `magrathea-agent` (Alpine) has no `magrathea reports`. A service device with this build gives no
  local consent and sends no reports; install the full build `magrathea` on its host for the reports.
- The web GUI has the form "The reports of a service device" on the page "Reports" (only owners).

## The reports

The agent of a device sends the reports with its long-poll to the server node that it uses, only when the node takes
reports (all server nodes have the release with the reporting grant) and only for the version of its own copy. It
sends the classes at the level `identified` and the classes at the level `anonymous` in two separate reports, each at
most the largest report of the version. The histogram of `health` is in the first report of each hour. The new tunnels
of the device come from the log of Nebula (refer to `magrathea status -peers`); the device keeps the last 200, and a
restart deletes them. The Android app sends no report while the battery saver of the phone is on; the next report
has the values since the last one, up to the largest report.

The server node checks each report against the version that the state has as accepted for the device: the hash of
the version, the classes and their levels, the size and the format of each field, a newer sequence number, and at
most one report of each level in half the interval. A report of a device that is restricted, suspended or removed,
and a report of another version, is dropped. The metric `magrathea_device_reports_total` counts the reports by the
result (`taken`, `refused`, `store-full`); it has no label of a device or a user.

- **Identified values** stay in the local database of the server node that took them (`local.db`): not in the state, the
  Raft log, the snapshots or the backups. A device can store at most 4 MiB in 24 hours; a node at most 512 MiB. When a
  node is full, it deletes the oldest values and writes a warning in its log. The node names each peer of `peers` with
  the ID of the device or of the server node, and drops an address that it does not know and a peer that the policy does
  not give to the device. The node drops each host of `services` that the state does not have (also before it sends
  anonymous values to the leader).
- **Anonymous values** go from the server node to the leader at once. The leader keeps an open window of the day (UTC)
  in memory for each version of the grant that the devices report under: for each class and each target (a version, a
  platform, a state, a host of `services`, the kind "user device") the set of the users, and a histogram (in `health`
  only for the version: the cells of the platform and of the states have only the count, so that two cells of the same
  users do not give the values of a hidden cell). At the end of the day, the leader closes the windows. Only a cell with
  at least the minimum group size of users is shown. The cells with fewer users go together into the cell `other`, which
  is shown only with the minimum group size too; else they count as hidden cells. The closed window, without devices and
  users, goes into the state (and into the backups). A new leader or a restart loses the open window: that day has no
  statistics.

The server nodes delete:

- each identified value after the retention of its class in the version under which the device sent it;
- all identified values of a device when the device or its user is removed, the device has no accepted version (a
  withdrawal, "Forget network", the retirement of the grant, the end of the grant);
- the identified values of a class that the current version does not have at the level `identified`;
- all identified values of a server node when it sees its own removal from the network;
- a closed window after the retention of its class, counted from the end of its day. The state deletes it at the
  hourly step of the leader (also after the end of the grant), and a read does not show it after its retention.

Each server node runs the deletion of the identified values every 10 minutes, and once at its start before it answers. A
compromised server node can keep the values of its store and read them without an audit event.

## Read the reports

| Data | Readers |
|------|---------|
| the statistics (the classes at the level `anonymous`) | owners and admins; the role `viewer` when the version permits it (`-viewers`) |
| the identified values of `health` and `services` | owners, admins and the role `debugger` |
| the identified values of `peer-kinds` | the role `debugger` |
| the identified values of `peers` | owners, admins and the role `viewer` (the readers of the live paths) |
| all data of the own devices | the user |

The role `monitor` reads no reports. An MCP session (an AI tool, `magrathea mcp`) reads only when the version of the
grant permits MCP (`-mcp`). This controls only the MCP server of Magrathea: a reader can copy the data into other
programs, also into an AI tool that runs the CLI. The text of the grant says this. An MCP session reads the statistics
of a day only when the version of that day permits MCP (a later version without `-mcp` does not hide the days of an
earlier version with `-mcp`), and the identified values of a device only with the version under which the device sent
them. When no version permits MCP, the server nodes refuse a read of an MCP session at once: no read is recorded, and
the devices give no notification.

```sh
magrathea admin report show [-days 7]                               # the statistics of each UTC day
magrathea admin report device [-class health,services] [-since 24h] laptop phone
magrathea admin report device -all -class peers                    # each device (at most 5000 values of each node)
```

- A read of identified values first makes a read ticket in the state: one audit event (`reports.read`) with you, the
  origin (a frontend or the name of the AI tool), the classes, the time range and the devices (at most 50 names, else
  "all devices"). Without quorum, there is no read. Then the client asks each server node for its values with the
  ticket: a ticket is valid for 5 minutes and only for its creator. When a node does not answer, the answer says
  "incomplete" and names the node. A node gives at most its newest 5000 values in one answer; when it has more, the
  answer also says "incomplete" and names the node: read fewer devices or classes, or a shorter time.
- The users of the devices see each read with your login (`magrathea reports reads`, the page "Reports"). A read of all
  devices names each device that existed at the time of the read. The device gives a notification without your login
  (one for each reader in 24 hours). The users also see the logins of all persons whose roles can read identified
  values now, with the classes.
- The first read of the statistics of each reader on a day is an audit event (`reports.statistics`), and the first
  read through MCP on that day is one more. The reads of the statistics have a rate limit for each reader.
- The reads of identified values of one reader have a rate limit (50 at once, then one each 10 seconds).
- The web GUI has the page "Reports"; the TUI has `admin report show` and `admin report device` in the command
  palette; MCP has the tools `reports_aggregates` and `reports_device`. The values come from the devices: each frontend
  marks them as not verified.
- No export for admins. A user exports the data of the own devices (`magrathea reports export`).

## Missing reports

A device that does not send reports is not restricted: the reports are a hint, not a proof. With the view of the
connected devices on (`magrathea admin device presence on`), the device lists show the last report of each device
("online via n1, last report 5m ago"). The server nodes send this time with the presence of the devices.

The leader checks the connected devices every 10 minutes. This check also needs the view of the connected devices:
without it, no device is missing, and there is no audit event and no webhook event. A device that accepted the grant,
was connected without a break for more than 3 intervals of its version, and sent no report in 3 intervals, is missing.
After the end of each UTC day, the leader writes one audit event `reports.missing` with the count and the IDs of the
missing devices of the day (at most 100), and the webhook event `alert.reports_missing` for each of these devices: the
webhook sends them in one post with the count ([Webhooks](webhooks.md)). A new leader starts the check again. One
compromised server node can make the alert false.
