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

The class `peers`:

- It has only the level `identified`.
- It needs the path reports of the devices on, with a history at least as long as its retention
  (`magrathea admin paths reports -history 168h on`;
  [The reports of the devices](topology.md#the-reports-of-the-devices)).
- While the grant has `peers`, you can not turn the path reports off or make their history shorter than the retention
  of `peers`. To do this, first publish a version without `peers`.

## Publish the grant

A network has at most one reporting grant. Only owners approve it. The risk class is high. A version that is wider
than the current version in one setting is critical.

1. Publish the grant with its classes. The command prints the ID of the document (`document doc_…`):

   ```sh
   magrathea admin document put -type reporting -title "Diagnosis data" \
     -class health,services:anonymous,peer-kinds:anonymous:14d
   ```

2. Turn on the device feature, because older agents can not accept the grant:

   ```sh
   magrathea admin feature enable device/reporting
   ```

3. Optional: require the grant (high, only owners). Use the ID of step 1:

   ```sh
   magrathea admin document require -grace 7d <doc> on
   ```

The other settings are in the table below. `-text-file intro.txt` adds your text, and `-target group:staff` limits
the grant to a group.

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
- The agent of a device accepts a version that is narrower in each setting itself, and it tells the user. Narrower
  is: fewer classes, `identified` to `anonymous`, a shorter retention, a longer interval, a smaller report, a larger
  group size, fewer readers, MCP off, an earlier end. A version that is wider in one setting waits for the user;
  until then the device keeps the old version.
- The device feature `device/reporting` stays in its phase until the first reporting grant exists.
- To stop all reports, retire the grant: `magrathea admin document retire <doc>`. The server nodes then delete the
  identified values ([The reports](#the-reports)). The statistics of the past days stay until the end of their
  retention.

## The device

The user accepts the grant on the device: `magrathea reports grant accept` (or `magrathea consent accept <doc>`), the
page "Grants of this device" of the web GUI, or the command palette of the TUI (refer to
[Documents](../user/documents.md#the-reporting-grant)). The agent keeps a copy of the accepted version: a server node
can not make it larger. A withdrawal of a required grant restricts the device at once.

Server nodes and unmanaged devices do not get the grant.

### The reports of a service device

A service device (a device of a profile, without a user) sends reports only when an owner requests them and the
admin of the host consents. The request needs a reporting grant whose target applies to the device.

1. An owner requests the reports (high, only owners):

   ```sh
   magrathea admin report service kiosk-1 on
   ```

2. Root on the host reads the text and consents. `-class` limits the classes; the default is all classes of the
   version:

   ```sh
   sudo magrathea reports service on
   ```

The web GUI has the form "The reports of a service device" on the page "Reports" (only owners). When the device
sends reports, the page "Reports" shows its values.

To stop the reports:

- On the host: `sudo magrathea reports service off`. The device sends no report.
- The owner: `magrathea admin report service kiosk-1 off` (low), or the MCP tool `propose_reports_service_off`. The
  server nodes delete the identified values of the device.

Rules:

- The device sends the current version, with only the classes of the local consent. The local consent stays on the
  host; the state has only the request.
- A narrower version the agent takes itself, with the classes of the consent that stay. A wider version stops the
  reports until root runs `magrathea reports service on` again.
- In the statistics, a service device counts as one member of a group.
- `magrathea reports service on|off` works only on a service device. On a device of a user, `off` is refused: there,
  `magrathea reports grant withdraw` withdraws the grant, with a question.
- The minimal build `magrathea-agent` (Alpine) has no `magrathea reports`. A service device with this build gives no
  local consent and sends no reports. For the reports, install the full build `magrathea` on its host.

## The reports

**Where the data stays:**

- **Identified values stay only on the server node that took them**, in its local database. They are not in the
  state, the Raft log, the snapshots or the backups.
- **Anonymous values** become statistics of each day (UTC). The statistics, without devices and users, go into the
  state and into the backups.
- A new leader or a restart of the leader loses the statistics of the current day.
- **A compromised server node can keep the values of its store and read them without an audit event.**

The server nodes delete:

- each identified value after the retention of its class in the version under which the device sent it;
- all identified values of a device when the device or its user is removed, or when the device has no accepted
  version (a withdrawal, "Forget network", the retirement of the grant, the end of the grant);
- the identified values of a class that the current version does not have at the level `identified`;
- all identified values of a server node when it sees its own removal from the network;
- the statistics of a day after the retention of its class, counted from the end of the day. This also applies after
  the end of the grant, and a read does not show them after their retention.

Each server node runs the deletion of the identified values every 10 minutes, and once at its start before it answers.
The leader deletes old statistics each hour.

### How a device sends reports

- The agent sends the reports with its long-poll to the server node that it uses. It sends only for the version of its
  own copy of the grant.
- The classes at the level `identified` and the classes at the level `anonymous` go in two separate reports. Each is
  at most the largest report of the version.
- The histogram of `health` is in the first report of each hour.
- The new tunnels of the device come from the log of Nebula (refer to `magrathea status -peers`). The device keeps the
  last 200, and a restart deletes them.
- The Android app sends no report while the battery saver of the phone is on. The next report has the values since the
  last one, up to the largest report.

### How the server nodes check and keep the reports

The server node checks each report against the version that the state has as accepted for the device: the hash of the
version, the classes and their levels, the size and the format of each field, and a newer sequence number. It takes
at most one report of each level in half the interval. It drops a report of a device that is restricted, suspended or
removed, and a report of another version. The metric `magrathea_device_reports_total` counts the reports by the result
(`taken`, `refused`, `store-full`). It has no label of a device or a user.

Identified values:

- A device can store at most 4 MiB in 24 hours, and a server node at most 512 MiB. When a node is full, it deletes the
  oldest values and writes a warning in its log.
- The node names each peer of `peers` with the ID of the device or of the server node. It drops an address that it
  does not know, and a peer that the policy does not give to the device.
- The node drops each host of `services` that the state does not have. It does this also before it sends anonymous
  values to the leader.

Anonymous values:

- They go from the server node to the leader at once. The leader keeps the statistics of the current day in memory,
  for each version of the grant that the devices report under.
- For each class and each target (a version, a platform, a state, a host of `services`, the kind "user device"), the
  leader keeps the set of the users and a histogram.
- In `health`, only the version has a histogram. The platform and the states have only the count, so that two values
  of the same users do not give a hidden value.
- Only a value with at least the minimum group size of users is shown. The values with fewer users go together into
  the value `other`. `other` is also shown only with the minimum group size; else its values stay hidden.
- At the end of the day, the leader closes the statistics of the day and writes them into the state.

## Read the reports

| Data | Readers |
|------|---------|
| the statistics (the classes at the level `anonymous`) | owners and admins; the role `viewer` when the version permits it (`-viewers`) |
| the identified values of `health` and `services` | owners, admins and the role `debugger` |
| the identified values of `peer-kinds` | the role `debugger` |
| the identified values of `peers` | owners, admins and the role `viewer` (the readers of the live paths) |
| all data of the own devices | the user |

The role `monitor` reads no reports.

An MCP session (an AI tool, `magrathea mcp`):

- It reads only when the version of the grant permits MCP (`-mcp`).
- It reads the statistics of a day only when the version of that day permits MCP. A later version without `-mcp` does
  not hide the days of an earlier version with `-mcp`.
- It reads the identified values of a device only when the version under which the device sent them permits MCP.
- When no version permits MCP, the server nodes refuse a read of an MCP session at once. No read is recorded, and the
  devices give no notification.

**`-mcp` controls only the MCP server of Magrathea. A reader can copy the data into other programs, also into an AI
tool that runs the CLI.** The text of the grant says this.

```sh
magrathea admin report show -days 7                                 # the statistics of each UTC day
magrathea admin report device -class health,services -since 24h laptop phone   # the identified values of two devices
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

## Networks with older server nodes

- The reporting grant needs release 0.53 on all server nodes. A device sends reports only when all server nodes have
  this release.
