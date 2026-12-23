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
| `health` | the version and the platform of Magrathea, the number of tunnels, the error counters of the agent and of Nebula (without a device or an address), a histogram of the times until new tunnels carried traffic, the state of the access and of the certificate | 90 days |
| `services` | for each new tunnel to a server node, a gateway, an exit node or a service of the network: the service or the kind of the host, the time until the tunnel carried traffic, the path (direct, a relay, no answer), the handshake tries | 30 days |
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
(`magrathea admin paths reports -history 168h on`). While the grant has `peers`, the path reports can not go off and their history can
not be shorter than the retention of `peers`: publish a version without `peers` first.

## Publish the grant

A network has at most one reporting grant. Only owners approve it (high; a version that is wider in one setting is
critical). It needs release 0.53 on all server nodes.

```sh
magrathea admin document put -type reporting -title "Diagnosis data" \
  -class health,services:anonymous,peer-kinds:anonymous:14d [-report-interval 15m] [-report-size 16] \
  [-min-group 5] [-viewers] [-mcp] [-end 365d] [-text-file intro.txt] [-target group:staff]
magrathea admin features enable device/reporting      # before -required: the agents of an earlier release can not accept it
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

## The device

The user accepts the grant on the device: `magrathea reports grant accept` (or `magrathea consent accept <doc>`), the
page "Grants of this device" of the web GUI, or the command palette of the TUI (refer to
[Documents](../user/documents.md#the-reporting-grant)). The agent keeps a copy of the accepted version: a server node
can not make it larger. A withdrawal of a required grant restricts the device at once.

Service devices, server nodes and unmanaged devices do not get the grant.
