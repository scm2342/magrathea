# The debug mode

With the debug mode, a user with the role `debugger` can read diagnostic data of one device: its state, its network,
its logs and its metrics. The user of the device turns it on, for a limited time and for some scopes. With the debug
grant, an admin can turn it on in the limits that the user accepted. For much more data that stays on the device, the
user can start a [local diagnostic capture](capture.md).

- **The data never contains keys, tokens or the content of the traffic.**
- **A debugger can not send commands to the device.**
- **The data tells where the device is:** the local networks and the DNS servers of the local network, and the
  addresses in the internet of the peers. At the log level `debug` (the client setting `log.level`), the lines of
  Nebula also have the addresses and the ports of dropped packets.

The diagram shows a session and one query, and the place of each check:

```mermaid
sequenceDiagram
    participant U as User of the device
    participant A as Agent
    participant N as Server nodes
    participant D as Debugger
    U->>A: magrathea debug on (time, scopes)
    A->>N: The session, signed with the device key
    Note over N: Check the signature, record the session
    D->>N: A query for one scope
    Note over N: Check: the role debugger, an open session,<br/>the scope, the consent for MCP
    N-->>A: The query, in the long-poll
    Note over A: Check: a session of its user or the debug grant,<br/>the scope, the consent for MCP
    A->>N: The answer, signed with the device key
    D->>N: Read the answer (data of the device: not trusted)
```

- The device side is in the CLI, the TUI ("This device", key `D`), the web GUI ("This device") and the Android app
  (the tab "Settings", "Debug mode"; refer to [Android](../user/android.md)).
- The debugger side is in the CLI, the web GUI (the page "Debug") and MCP.

## On the device: the user turns it on

The user of the device turns on a session for a time and for some scopes:

```sh
magrathea debug on                                  # 4 hours, all scopes
magrathea debug on -for 30m -scope state,logs        # at most 7 days
magrathea debug on -mcp                             # the queries of an AI tool (MCP) of the debugger too
magrathea debug status                              # the session and the queries of the debuggers
magrathea debug off                                 # also ends a session of an admin (the debug grant)
magrathea debug mcp-always on|off                   # the permanent consent for MCP on this device
magrathea debug service on|off                      # a service device: the sessions of an admin
```

- A change needs the same rights as a change of the settings: root (`sudo`), the group `magrathea-settings`, or the
  user of `magrathea up` (refer to [Daily use](../user/daily-use.md#settings)).
- `debug off` needs only the right to use the agent, because the end is the safe direction.
- `debug status` shows each query: the time, the scope, the debugger and the result.
- The agent signs the session with the key of the device. The server nodes record it; the debuggers see it.

**The agent also checks each query itself.** It answers only in a session that its user turned on, or in the limits
of the debug grant that the device accepted. It answers only for the scopes of that session. It answers the query of
an MCP session only with the consent for MCP. Thus a server node that is not honest does not get the data without
the consent on the device.

`magrathea debug` is a command of the full build; the minimal build `magrathea-agent` does not have it. On a service
device with the minimal build, the agent still answers the queries of a session that you turned on before. To turn
a session on or off, install the full build for that time ([Installation](../installation.md)).

## The scopes

| Scope | Data |
|-------|------|
| `state` | The versions, the platform, the configuration version and hash, the effective settings, the certificates (metadata), the DNS, the exit node, and the routes that overlap a local network, with that local network (`route_overlaps`). |
| `network` | The Nebula tunnels with their underlay addresses, the DNS status, the exit node, the host configuration (`host`, below), and the new tunnels of this device (`connects`, below). |
| `logs` | The newest lines of the agent (the last 2000 lines in memory), then the newest lines of Nebula with the names and the underlay addresses of the peers (below); at most 256 KiB; `-level` selects the lowest level. |
| `metrics` | The Prometheus text of the agent, with the histogram `magrathea_connect_seconds` (the times until the new tunnels carried traffic, by `path`: `direct`, `relay`, `timeout`; without the peers). On Android, the metrics of the agent of the app. |

**The data comes from the device: it is not trusted.** Use it for diagnosis only. On a terminal, the CLI and the TUI
show each control character of the data as an escape (for example `\x1b`), so that a device can not control the
terminal. To get the data unchanged, write it to a file or a pipe:

```sh
magrathea admin debug logs laptop > laptop.log
```

### The new tunnels (`connects`)

The list `connects` of the scope `network` has at most 200 entries, the newest first. Each entry has the peer, the
time, the time until the tunnel carried traffic, the path, the handshake tries, an old address of the peer and the
cause. Refer to [Daily use](../user/daily-use.md#the-status-of-your-device).

### The host configuration (`host`)

The object `host` of the scope `network` is the configuration that Magrathea intended. It is not a read of the routing
table of the system.

- `magrathea`: the Nebula interface, the overlay addresses, the routes of Magrathea (`overlay`, `unsafe`, `exit`; with
  `installed` and `forced`), the excluded networks of the full tunnel, the exit node, and the DNS that Magrathea set
  (the mode, the zone, the DNS servers of the zone, the DNS servers of the mode full, the search domains). On
  Android, these are the settings of the VPN of the app.
- `underlay`: the connected networks of the interfaces (without the Nebula interface), and the DNS servers of the
  local network. Each DNS server has `tunnel` (true: the routes of Magrathea send the queries to that server through
  Nebula).
- `overlaps`: each route of Magrathea that overlaps a connected network (refer to
  [Routing](routing.md#a-route-that-overlaps-a-local-network)).
- `resolver` (Android): the counters of the queries and the failures of each path of the DNS of the app.

The source of the DNS servers of the local network:

| Platform | Source |
|----------|--------|
| Linux | `/run/systemd/resolve/resolv.conf`, else `/etc/resolv.conf` |
| OpenBSD, FreeBSD, macOS | `/etc/resolv.conf` |
| Windows | the network adapters |
| Android | the app |

### The lines of Nebula in the scope `logs`

On Linux, the BSDs, macOS and Windows:

- `magrathea nebula` keeps its newest 1000 lines (each at most 2048 bytes). Each 5 seconds after a change, it writes
  them into the file `nebula-log.txt` of its runtime folder (for example `/run/magrathea`, mode 0640, the group of
  the agent).
- The agent adds them after its own lines, after the line `# The log of magrathea nebula (written at …)`.
- When both parts are there, each part has at most half of the 256 KiB.
- The level filter uses the field `level` of each line (the text and the JSON format of Nebula).

On Android, the lines of the core of the app and of Nebula (the level info and higher) go into the same ring as the
lines of the agent. The app can also export them as a file ("Share the logs", refer to [Android](../user/android.md)).

### The DNS of the Android app

On Android, the core of the app answers the DNS queries of the phone (refer to [Android](../user/android.md)). It
counts the queries of each path:

- `zone`: the names of the network.
- `underlay`: the DNS servers of the local network of the phone.
- `tunnel`: a DNS server in a route of the VPN, through Nebula.

It writes each failure of a forward into its log: the path, the server and the error (`SERVFAIL`, `REFUSED`, no
answer). The same failure again within one minute is only counted; the next line gives the number of the repeats
(`repeated`). **The log never has the name of a query.**

## The debugger

Only an owner gives the role `debugger`; `owner` and `admin` do not include it.

```sh
magrathea admin user roles carol viewer debugger    # critical
magrathea admin debug list                          # the devices with an open debug session
magrathea admin debug state laptop                  # the CLI waits up to 60 s for the answer (-wait)
magrathea admin debug logs -level debug laptop
```

- The web GUI has the queries on the page Debug. The field "Wait" is the time to wait for the answer (default 60s, at
  most 2m). The GUI does one call at a time.
- The server nodes refuse a query without the role, without an open session of the device, or for a scope that the
  session does not give. A query of an MCP session needs the consent of the user (`-mcp`).
- The queries and the answers go through the replicated state, so the debugger and the device can use different
  server nodes. The device gets the query in its long-poll and answers in some seconds when it is online. Queries and
  answers are deleted after one hour.
- An AI tool queries through `magrathea mcp` with the debug tools (refer to [AI tools (MCP)](mcp.md)).
- The audit log has each query (`debug.query`; also a refused query) and each change of a session
  (`device.debug_session`).

## Service devices and the switch of the network

A device of a profile has no user who can turn on the debug mode. When the profile permits it, an admin can turn on
its session:

```sh
magrathea admin profile put -name kiosk -groups kiosks -debug-permitted
magrathea admin debug session -for 2h -scope state,logs kiosk-1 on    # medium
magrathea admin debug session kiosk-1 off
```

The agent of the service device answers only after the local admin of the device gives the consent one time:

```sh
sudo magrathea debug service on                          # the scope state, no end
sudo magrathea debug service on -scope state,logs -for 2h # these scopes, for 2 hours
sudo magrathea debug service on -scope all               # all scopes
sudo magrathea debug service off                         # the device answers no query of an admin session
```

- The device answers a query of an admin session only for the scopes of this consent and before its end. Without
  `-scope`, only the scope `state`; without `-for`, the consent has no end.
- **The device has no proof of the session of the admin:** only the state machine checks its scope and its time.
  Thus this local consent is the limit against a server node that is not honest. Give the smallest scopes and an
  end, or turn it off after the case.
- The queries of an MCP session also need `magrathea debug mcp-always on`.
- The agent refuses `service on` on a device of a user (its user turns on a session).
- The web GUI of the device has the same consent on the page "This device" ("A service device: the sessions of an
  admin").

On a device of a user, only the user turns on its session, unless the device accepted the [debug
grant](#the-debug-grant). This also applies when the device has a profile (an OIDC device gets the profile of the
identity rules). An admin can end the session of each device (`magrathea admin debug session <device> off`).

The network permits debug sessions by default. `magrathea admin debug allowed off` forbids them and ends all
sessions (`on` again: high).

## The debug grant

With the debug grant, a support team can open debug sessions on the devices of users without a confirmation for each
session, in limits that each user accepted on the device. It is not a blank consent: the agent of the device enforces
the limits with its own copy of the grant. The user can end each session and withdraw the grant at all times.
Without the grant, only the user turns on a session.

The steps:

1. An owner publishes the grant ([Publish the grant](#publish-the-grant)).
2. Optional: an owner requires it ([Require the grant](#require-the-grant)).
3. Each user accepts it on the device ([Documents](../user/documents.md#the-debug-grant)).
4. An owner or an admin starts a session ([Start a session under the grant](#start-a-session-under-the-grant)).

### Publish the grant

An owner publishes the grant (high; only owners approve it: with two or more owners, the second approval must come
from another owner). The network has at most one debug grant.

```sh
magrathea admin document put -type debug-grant -title "Debug sessions of the help desk" \
  -max-session 2h -scope state,network -pause 24h -end 90d [-mcp] [-text-file intro.txt] [-target group:staff]
magrathea admin document put -type debug-grant -title "Monitoring of the kiosk devices" \
  -no-session-end -no-user-end -scope state,network,metrics -end 2027-12-31
magrathea admin consent list                       # the grant: the number of devices that accepted it
magrathea admin document retire <doc>              # only owners; ends the sessions of the admins at once
```

In the web GUI: the page "Documents", "Publish a document" with the type "debug grant of a device" and its limits.

| Limit | Flag | Default | Range |
|-------|------|---------|-------|
| The longest session of an admin | `-max-session` | 2 hours | 1 minute to 24 hours |
| A session of an admin without an end | `-no-session-end` | no | until the end of the grant; not the scope `logs` |
| The scopes | `-scope` | `state,network` | a subset of `state`, `network`, `logs`, `metrics` |
| The queries of MCP sessions | `-mcp` | no | |
| The user can end a session of an admin | `-no-user-end` turns it off | yes | without it, only the withdrawal of the grant ends a session |
| The pause after the user ended a session of an admin | `-pause` | 24 hours | 1 hour to 30 days; not with `-no-user-end` |
| The end of the grant | `-end` (a date, or a time from now) or `-valid` (a time from the publication) | no end | |

- Magrathea writes the text of the limits. The text file of the admin is optional and comes before it. The text names
  the data of each scope, as the [table of the scopes](#the-scopes), and each limit: the session without an end, the
  end by the user, the pause and the end of the grant (a time in UTC).
- **A grant with `-no-session-end` or `-no-user-end` is critical.** Use them only for devices that need a permanent
  diagnosis, for example kiosk devices.
- The end of the grant is in the limits that the device accepted: the agent ends the sessions of the admins at that
  time. `-valid` is the time from the publication to the end; a next version with a new `-valid` gets a new end.
- Each change of the title, the text or the limits makes a new version: each device must accept it again.
- An agent of an older release refuses a grant with a newer text, because it can not check the text. Update the
  agents before you publish a new version.

### Require the grant

An owner can require the grant (critical; only owners approve it). Each device of a user in the target must then
accept it before the end of the grace period. Else the device is restricted: it reaches only the server nodes.

```sh
magrathea admin feature enable device/debug-grant   # first: all agents show a required grant
magrathea admin document require -grace 14d <doc> on  # the grace period counts from now
magrathea admin document enforce <doc>                # critical: the devices that wait are restricted at once
```

- You can require the grant only with the current text of the limits (publish a new version first).
- You can require the grant only when the device feature `device/debug-grant` is enabled. The device feature waits
  until the network has a grant with the current text.
- The gate is for each device. Example: a user has a phone that accepted and a laptop that did not. Only the laptop is
  restricted.
- When the user withdraws a required grant on a device, the device is restricted at once.
- The requirement ends with the end of the grant. Publish a new version with a later end to keep it.
- A grant with `-no-session-end` or `-no-user-end` waits on each device also when it is not required: the user sees
  it in the documents at once.
- The user accepts a required grant as each debug grant: `magrathea debug grant accept`, or `magrathea consent accept
  <doc>`.

### Accept and withdraw on the device

The user accepts the grant on the device (refer to [Documents](../user/documents.md#the-debug-grant)).

- On Linux, the acceptance and the withdrawal need the polkit action `org.magrathea.agent.grant` (the own password of
  the user; refer to [Devices](devices.md)). The end of a session needs only `org.magrathea.agent.use`.
- On Android, they need the lock of the phone.

### Start a session under the grant

After the device accepted the grant, an owner or an admin starts a session (medium):

```sh
magrathea admin debug session -for 1h -scope state laptop on
magrathea admin debug session -no-end -scope state,network kiosk on   # a grant with -no-session-end
magrathea admin debug session laptop off
```

The server nodes refuse the session in these cases:

- The device did not accept the current version.
- The session is longer than the limit.
- The session has a scope or MCP that the grant does not give.
- The pause runs.
- The user has an own open session.

The review of the change set names the grant.

The device shows the session:

- `magrathea status` (`Debug:`), the tray (a notification without the name of the admin, and "End the debug session
  now"), the web GUI, the TUI and the Android app. `magrathea debug status` names the admin.
- A session longer than one day gives a new notification each day (the tray and the Android app). A user can turn the
  notifications off; `magrathea status` and the app always show the session.
- 14 days before the end of the grant, the device shows its end.

### End a session under the grant

- `magrathea debug off` on the device ends the session at once on the device, then in the state, and starts the
  pause.
- The withdrawal of the grant ends the session at once. A new version needs a new acceptance.
- Under a grant with `-no-user-end`, `magrathea debug off` and the other frontends do not end the session of the
  admin. They say that only the withdrawal of the grant ends it. `magrathea debug off` ends only the own session of
  the user.
- While such a session is open, `magrathea debug on` is refused too, because an own session of the user would replace
  the session of the admin.
- A grant with `-no-user-end` has no pause: the pause of an earlier grant does not apply to it.

### What the device enforces

- **The agent answers only in the limits of its own copy of the grant**, also when the state has a larger session.
  The time counts from the first time that the agent sees the session.
- **The voters sign each session of an admin.** The agent answers only with a statement of more than half of the
  voters about the session (its start, its end, its scopes, MCP and the version of the grant), at most 3 hours old.
  The voters sign it again each hour while the session is open.
- Thus one server node can not open a session. A session stops about 3 hours after its end in the state (at most 3
  hours and 10 minutes: a voter signs the next hour up to 10 minutes early).
- Without a quorum of the voters, no session of an admin starts.
- **The queries in an open session have no such proof.** The server node of the long-poll of the device can send its
  own queries in the scopes of the session, without an audit event. Give the smallest scopes and the shortest session
  that your support needs.
- A session that the user turns on gives all data of its scopes.

**A grant that a device accepted with an older text of the limits has less protection.** The device has no proof
that an admin started the session: one server node that is not honest can open a session in the limits of the grant,
without a change set. After a session of an admin, the agent answers a new one only after the longest session plus
the pause (from the first time that it saw the last one). The agent also leaves out the data that the older text does
not name (refer to [Networks with older server nodes](#networks-with-older-server-nodes)). To fix both, publish a new
version of the grant (for example with the same limits): it has the current text, and each device must accept it
again.

## The local diagnostic capture

The local diagnostic capture is a function of the user of the device. An admin can not start it, also not with the
debug grant, and its file never goes to the server nodes. An admin can forbid new captures with the client setting
`debug.capture` ([Client settings](client-settings.md)). Refer to [The local diagnostic capture](capture.md).

## Networks with older server nodes

Refer to the feature gate in [Server nodes](server-nodes.md).

- The debug mode needs release 0.17 or later on all server nodes.
- The debug grant needs release 0.40 or later on all server nodes. The device needs an agent of release 0.40 or later
  to accept it.
- `-no-session-end`, `-no-user-end` and `-end` need release 0.53 or later on all server nodes. Before, `-valid` is the
  end of each acceptance (at most 365 days after it).
- The current text of the limits needs release 0.53 or later on all server nodes.
- A grant text of server nodes of release 0.52: in a session of an admin, the agent leaves out `connects` of the scope
  `network` and the histogram `magrathea_connect_seconds` of the scope `metrics`.
- A grant text of server nodes of release 0.51 or older: the agent also leaves out the object `host` of the scope
  `network`, the local network of each entry of `route_overlaps` of the scope `state`, and the lines of Nebula of the
  scope `logs`.
- A service consent from a release older than 0.31 stays as it was: all scopes, no end. `magrathea debug status`
  shows it with the hint to set it again with `-scope` and `-for`.
