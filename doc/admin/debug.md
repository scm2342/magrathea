# The debug mode

The design is in [plan 29](../../plans/29-frontends-on-more-devices.md) (release 0.17: the debug mode). The
device side is in the CLI, the TUI ("This device", key `D`) and the web GUI ("This device"); the debugger side is in
the CLI, the web GUI (the page "Debug") and MCP. The Android app has the device side too (the tab "Settings",
"Debug mode"; refer to [Android](../user/android.md)).

With the debug mode, a user with the role `debugger` can read diagnostic data of one device: its state, its
network, its logs and its metrics. The user of the device turns it on, for a limited time and for some scopes. The
data never contains keys, tokens or traffic, and a debugger cannot send commands to the device.

## On the device: the user turns it on

```sh
magrathea debug on                                  # 4 hours, all scopes
magrathea debug on -for 30m -scope state,logs        # at most 7 days
magrathea debug on -mcp                             # the queries of an AI tool (MCP) of the debugger too
magrathea debug status                              # the session and the queries of the debuggers
magrathea debug off
magrathea debug mcp-always on|off                   # the permanent consent for MCP on this device
magrathea debug service on|off                      # a service device: the sessions of an admin (release 0.23.1)
```

`magrathea debug` is a command of the full build: the minimal build `magrathea-agent` (release 0.33) does not have it.
On a service device with the minimal build, the agent still answers the queries of a session that you turned on
before; to turn a session on or off, install the full build for that time ([Installation](../installation.md)).

- The agent signs the session with the key of the device. The server nodes record it; the debuggers see it.
- A change needs the same rights as a change of the settings: root (`sudo`), the group `magrathea-settings`, or the
  user of `magrathea up` (refer to [Daily use](../user/daily-use.md#settings)).
- `debug status` shows each query: the time, the scope, the debugger and the result.
- The agent also checks each query itself (release 0.23.1): it answers only in a session that its user turned on,
  only for the scopes of that session, and the query of an MCP session only with the consent for MCP. Thus a server
  node that is not honest does not get the data without the consent on the device.

## The scopes

| Scope | Data |
|-------|------|
| `state` | The versions, the platform, the configuration version and hash, the effective settings, the certificates (metadata), the DNS and the exit node. |
| `network` | The Nebula tunnels with their underlay addresses, the DNS status, the exit node. |
| `logs` | The newest lines of the agent (the last 2000 lines in memory, at most 256 KiB); `-level` selects the lowest level. |
| `metrics` | The Prometheus text of the agent. |

The data comes from the device: it is not trusted (ADR-0014). Use it for diagnosis only.

## The debugger

Only an owner gives the role `debugger`; `owner` and `admin` do not include it.

```sh
magrathea admin user roles carol viewer debugger    # critical
magrathea admin debug list                          # the devices with an open debug session
magrathea admin debug state laptop                  # the CLI waits up to 60 s for the answer (-wait)
magrathea admin debug logs -level debug laptop
```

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

The agent of the service device answers only when the local admin of the device gives the consent one time
(release 0.23.1; before, the session of the admin was sufficient):

```sh
sudo magrathea debug service on                          # the scope state, no end
sudo magrathea debug service on -scope state,logs -for 2h # these scopes, for 2 hours
sudo magrathea debug service on -scope all               # all scopes
sudo magrathea debug service off                         # the device answers no query of an admin session
```

The device answers a query of an admin session only for the scopes of this consent and before its end (release
0.31, S-37 of plan 30): without `-scope`, only the scope `state`; without `-for`, the consent has no end. The device
has no proof of the session of the admin (only the state machine checks its scope and its time), so this local consent
is the limit against a server node that is not honest. Give the smallest scopes and an end, or turn it off after the
case. The queries of an MCP session also need `magrathea debug mcp-always on`. The agent refuses `service on` on a
device of a user (its user turns on a session).

A consent of a release before 0.31 stays as it was: all scopes, no end. `magrathea debug status` shows it with the hint
to set it again with `-scope` and `-for`.

A device of a user: only the user turns on its session, also when the device has a profile too (an OIDC device gets
the profile of the identity rules; release 0.23.1 corrects this check). The network permits debug sessions by default;
`magrathea admin debug allowed off` forbids them and ends all sessions (`on` again: high).

All server nodes must have release 0.17 for the debug mode (the feature gate, refer to
[Server nodes](server-nodes.md)).
