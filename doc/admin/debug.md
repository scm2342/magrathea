# The debug mode

The device side is in the CLI, the TUI ("This device", key `D`) and the web GUI ("This device"); the debugger side is in
the CLI, the web GUI (the page "Debug") and MCP. The Android app has the device side too (the tab "Settings",
"Debug mode"; refer to [Android](../user/android.md)).

With the debug mode, a user with the role `debugger` can read diagnostic data of one device: its state, its
network, its logs and its metrics. The user of the device turns it on, for a limited time and for some scopes; with
the debug grant, an admin can turn it on in the limits that the user accepted. The
data never contains keys, tokens or traffic, and a debugger cannot send commands to the device.

## On the device: the user turns it on

```sh
magrathea debug on                                  # 4 hours, all scopes
magrathea debug on -for 30m -scope state,logs        # at most 7 days
magrathea debug on -mcp                             # the queries of an AI tool (MCP) of the debugger too
magrathea debug status                              # the session and the queries of the debuggers
magrathea debug off                                 # also ends a session of an admin (the debug grant)
magrathea debug mcp-always on|off                   # the permanent consent for MCP on this device
magrathea debug service on|off                      # a service device: the sessions of an admin
```

`magrathea debug` is a command of the full build: the minimal build `magrathea-agent` does not have it.
On a service device with the minimal build, the agent still answers the queries of a session that you turned on
before; to turn a session on or off, install the full build for that time ([Installation](../installation.md)).

- The agent signs the session with the key of the device. The server nodes record it; the debuggers see it.
- A change needs the same rights as a change of the settings: root (`sudo`), the group `magrathea-settings`, or the
  user of `magrathea up` (refer to [Daily use](../user/daily-use.md#settings)). `debug off` needs only the right to
  use the agent (the end is the safe direction).
- `debug status` shows each query: the time, the scope, the debugger and the result.
- The agent also checks each query itself: it answers only in a session that its user turned on (or in the limits of
  the debug grant that the device accepted, below), only for the scopes of that session, and the query of an MCP
  session only with the consent for MCP. Thus a server node that is not honest does not get the data without the
  consent on the device.

## The scopes

| Scope | Data |
|-------|------|
| `state` | The versions, the platform, the configuration version and hash, the effective settings, the certificates (metadata), the DNS and the exit node. |
| `network` | The Nebula tunnels with their underlay addresses, the DNS status, the exit node. |
| `logs` | The newest lines of the agent (the last 2000 lines in memory, at most 256 KiB); `-level` selects the lowest level. |
| `metrics` | The Prometheus text of the agent. |

The data comes from the device: it is not trusted. Use it for diagnosis only. On a terminal, the CLI and the TUI
show each control character of the data as an escape (for example `\x1b`), so that a device can not control the
terminal. Write the data to a file or a pipe to get it unchanged (`magrathea admin debug logs laptop > laptop.log`).

## The debugger

Only an owner gives the role `debugger`; `owner` and `admin` do not include it.

```sh
magrathea admin user roles carol viewer debugger    # critical
magrathea admin debug list                          # the devices with an open debug session
magrathea admin debug state laptop                  # the CLI waits up to 60 s for the answer (-wait)
magrathea admin debug logs -level debug laptop
```

- The web GUI has the queries on the page Debug: the field "Wait" is the time to wait for the answer (default 60s,
  at most 2m; the GUI does one call at a time).
- The server nodes refuse a query without the role, without an open session of the device, or for a scope that
  the session does not give. A query of an MCP session needs the consent of the user (`-mcp`).
- The queries and the answers go through the replicated state: the debugger and the device can use different
  server nodes. The device gets the query in its long-poll and answers in some seconds when it is online. Queries
  and answers are deleted after one hour.
- An AI tool queries through `magrathea mcp` with the debug tools (refer to [AI tools (MCP)](mcp.md)); the
  server nodes refuse them without the consent of the user for MCP.
- Each query is in the audit log (`debug.query`; a refused query too), and each change of a session
  (`device.debug_session`).

## Service devices and the switch of the network

A device of a profile has no user who can turn on the debug mode. When the profile permits it, an admin can turn on
its session:

```sh
magrathea admin profile put -name kiosk -groups kiosks -debug-permitted
magrathea admin debug session -for 2h -scope state,logs kiosk-1 on    # medium
magrathea admin debug session kiosk-1 off
```

The agent of the service device answers only when the local admin of the device gives the consent one time:

```sh
sudo magrathea debug service on                          # the scope state, no end
sudo magrathea debug service on -scope state,logs -for 2h # these scopes, for 2 hours
sudo magrathea debug service on -scope all               # all scopes
sudo magrathea debug service off                         # the device answers no query of an admin session
```

The device answers a query of an admin session only for the scopes of this consent and before its end: without `-scope`,
only the scope `state`; without `-for`, the consent has no end. The device has no proof of the session of the admin
(only the state machine checks its scope and its time), so this local consent is the limit against a server node that is
not honest. Give the smallest scopes and an end, or turn it off after the case. The queries of an MCP session also need
`magrathea debug mcp-always on`. The agent refuses `service on` on a device of a user (its user turns on a session).
The web GUI of the device has the same consent on the page "This device" ("A service device: the sessions of an
admin").

A consent from a release older than 0.31 stays as it was: all scopes, no end. `magrathea debug status` shows it with the
hint to set it again with `-scope` and `-for`.

A device of a user: only the user turns on its session, also when the device has a profile too (an OIDC device gets
the profile of the identity rules), unless the device accepted the debug grant (below). An admin can end the session of
each device (`magrathea admin debug session <device> off`). The network permits debug sessions by default;
`magrathea admin debug allowed off` forbids them and ends all sessions (`on` again: high).

## The debug grant

With the debug grant, a support team can open debug sessions on the devices of users without a confirmation for each
session, in limits that each user accepted on the device. It is not a blank consent: the agent of the device enforces
the limits with its own copy of the grant, and the user can end each session and withdraw the grant at each time.

An owner publishes the grant (high; only owners approve it: with two or more owners, the second approval must come from
another owner). The network has at most one debug grant.

```sh
magrathea admin document put -type debug-grant -title "Debug sessions of the help desk" \
  -max-session 2h -scope state,network -pause 24h -valid 90d [-mcp] [-text-file intro.txt] [-target group:staff]
magrathea admin consent list                       # the grant: the number of devices that accepted it
magrathea admin document retire <doc>              # only owners; ends the sessions of the admins at once
```

In the web GUI: the page "Documents", "Publish a document" with the type "debug grant of a device" and its limits.

| Limit | Flag | Default | Range |
|-------|------|---------|-------|
| The longest session of an admin | `-max-session` | 2 hours | 1 minute to 24 hours |
| The scopes | `-scope` | `state,network` | a subset of `state`, `network`, `logs`, `metrics` |
| The queries of MCP sessions | `-mcp` | no | |
| The pause after the user ended a session of an admin | `-pause` | 24 hours | 1 hour to 30 days |
| The end of an acceptance | `-valid` | no end | at most 365 days |

Magrathea writes the text of the limits; the text file of the admin is optional and comes before it. Each change of
the title, the text or the limits makes a new version: each device must accept it again. The grant is never required,
and `document require` and `document enforce` refuse it: without the grant, only the user turns on a session.

The user accepts the grant on the device (refer to [Documents](../user/documents.md#the-debug-grant)). Then an owner or
an admin starts a session (medium):

```sh
magrathea admin debug session -for 1h -scope state laptop on
magrathea admin debug session laptop off
```

- The server nodes refuse the session when the device did not accept the current version, when it is longer than the
  limit, when it has a scope or MCP that the grant does not give, during the pause, or when the user has an own open
  session. The review of the change set names the grant.
- The device shows the session: `magrathea status` (`Debug:`), the tray (a notification without the name of the
  admin, and "End the debug session now"), the web GUI and the Android app. `magrathea debug status` names the admin.
- The agent answers only in the limits of its own copy of the grant, also when the state has a larger session: the time
  counts from the first time that the agent sees the session. After a session of an admin, the agent answers a new
  one only after the longest session plus the pause (from the first time that it saw the last one).
- The device has no proof that an admin started the session: one server node that is not honest can open a session in
  the limits of the grant, without a change set. Give the smallest scopes and the shortest session that your support
  needs. The device shows each session, and the user can end it.
- `magrathea debug off` on the device ends the session at once on the device, then in the state, and starts the pause.
- The withdrawal of the grant ends the session at once; a new version needs a new acceptance.

On Linux, the acceptance and the withdrawal need the polkit action `org.magrathea.agent.grant` (the own password of the
user; refer to [Devices](devices.md)); the end of a session needs only `org.magrathea.agent.use`. On Android, the
lock of the phone.

All server nodes must have release 0.40 or later for the debug grant (the feature gate); the device needs an agent of
release 0.40 or later to accept it.

All server nodes must have release 0.17 or later for the debug mode (the feature gate, refer to
[Server nodes](server-nodes.md)).
