# Policy

Magrathea denies all traffic that the policy does not allow. The policy is one text file for the network; the server
nodes compile the Nebula firewall of each host from it. This page describes the language: the rules, the selectors
and the ports. The [network document](config.md) can contain the policy. When a file manages the type `policy`, a
change with `magrathea admin policy set` waits, and only break-glass applies it.

## Write and set the policy

Each rule is one line: `allow from <selectors> to <selectors> <ports>`. There is no `deny`. Separate selectors with
commas. `#` starts a comment.

```
# home.mgpolicy
allow from user:alice to any icmp, tcp/22
allow from group:web to group:db tcp/5432
allow from device:laptop to device:nas tcp/8080
```

```sh
magrathea admin policy set home.mgpolicy
magrathea admin policy show
```

`policy set` first shows the [review](changes.md#the-review): the risk class, the reachability change (for example
`user:alice gets icmp on 1 host`) and the hosts that get a new configuration or certificate. In a terminal, it asks
for a confirmation (`-yes`: no question). Then it makes a signed change set, and the server node compiles a Nebula
firewall for each device. The agents apply it in some seconds. The TUI and the GUI edit the policy in an editor and
show the same review.

## Selectors

| Selector | As source (`from`) | As destination (`to`) |
|----------|--------------------|------------------------|
| `group:g` | devices and server nodes whose certificate has group `g` | devices and server nodes with group `g` |
| `user:u` | all devices of user `u` | all devices of user `u` |
| `device:d` | the device `d` | the device `d` |
| `device:<svc>.<ns>.<cluster>` | | the device of a published [Kubernetes Service](kubernetes.md) (only a destination) |
| `device:<service>.<host>` | | a [service of a device](services.md) (only a destination) |
| `group:mg:new-device` | the [restricted devices](devices.md#restricted-devices) | the restricted devices |
| `node:n` | the server node `n` | the server node `n` |
| `any` | each device with an operational certificate, but not the device of a Kubernetes Service and not a WireGuard peer | each device, also the device of a Kubernetes Service; not a WireGuard peer |
| `route:r` | | the networks of the route `r` (refer to [Routing](routing.md)) |
| `exit:e` | | the internet through the exit node `e` (refer to [Routing](routing.md)) |
| `wireguard:b` | the WireGuard peers of the bridge `b` | the WireGuard peers of the bridge `b` (refer to [WireGuard bridges](wireguard.md)) |

- Ports: `tcp/22`, `tcp/22,443`, `tcp/8000-8100`, `udp/53`, `icmp`, `any`. Separate items with commas
  (`tcp/5432, udp/53, icmp`).
- A device of a user has the groups of its profile, its own groups and the groups of its owner.
- A reference to a group, a user or a device that does not exist is an error, so typing errors show. A rule for a
  group without members is valid.
- A quarantined or pending device matches no rule: it can reach only the API of the server nodes.
- No rule admits the device of a Kubernetes Service as a source, so it can reach only the API of the server nodes.
- The name `any` is reserved: no group or user can have it.

## Server nodes in the policy

A server node is not a device. To allow a service on a server node (for example on the lighthouse), use
`node:<name>` (`allow from user:alice to node:n1 tcp/443`), or give the node a group
(`magrathea admin node groups n1 services`). Each grant on a server node has the risk class high, because the node
has a CA key. With `magrathea admin node strict-outbound n1 on`, the node opens connections only to the hosts that
accept it. The API of the other nodes always stays reachable.

## Staged rollout

A change of the configuration of more than 20 hosts goes first to some canaries: 5 % of the hosts, service devices
first. The other hosts get it when the canaries are healthy (at least 2 minutes, at most 10).

- When a canary goes back to its last configuration, the rollout stops. `magrathea admin rollout status` shows it.
  `magrathea admin rollout continue` sends the change to all hosts; or roll the change back.
- A revocation is never held.
- To skip the canaries: `magrathea admin policy set -now home.mgpolicy` (the web GUI: Policy, "Edit", "Without the
  canary phase").

## Rollback of a broken configuration

When a new configuration breaks the connection of a device to the server nodes, the agent goes back to the last good
configuration (a dead-man check) and reports it. The policy stays. Correct it with a new `policy set`, or roll the
revision back (refer to [Changes and audit](changes.md)).

## The topology and the path between two hosts

The intended topology shows the server nodes (voters, the leader, the relays), the groups with their hosts, the
gateways with the networks of their routes, and the exit nodes. The roles `owner`, `admin`, `approver` and `viewer`
can read it.

```sh
magrathea admin topology                       # the server nodes, the groups with their hosts, gateways, exit nodes,
                                               # services, the instances of each workload class
magrathea admin path laptop nas tcp/5432       # permitted or not, with the lines of the policy (default: icmp)
```

- The web GUI has the page "Topology": a drawing of the topology (an SVG of the server; no script library) with the
  server nodes and their roles (voter or non-voter, leader, relay) and the hosts of each group below it, and the form
  "The path between two hosts". A line from a gateway or an exit node is dashed; a line from a lower row goes around
  the boxes of the groups. MCP has the tools `get_topology`, and
  `explain_reachability` for the path.
- The path of the policy says whether a packet is permitted, not how it travels. The live path of a tunnel (direct,
  or through a relay) is on the device: `magrathea status -peers` and "This device" (refer to
  [Daily use](../user/daily-use.md#the-status-of-your-device)).

### The live paths

```sh
magrathea admin paths                                   # each pair: direct or via a relay, the source, the age
magrathea admin paths -host laptop                      # only the paths of laptop (at one end, or as the relay)
magrathea admin paths -group servers                    # only the paths of the hosts of the group servers
magrathea admin paths -dot | dot -Tsvg > paths.svg      # the graph for Graphviz
magrathea admin paths reports on                        # the devices report their paths too (high)
magrathea admin paths reports -history 24h on           # keep the paths for 24 hours (at most 168h; high)
magrathea admin paths reports off                       # off deletes the reports of the devices
```

- Each minute, the server nodes report the paths of their own tunnels and the pairs that a relay carries. This is
  always on: the nodes have these data.
- The reports of the devices are off by default, because they say who talks to whom. When they are on, each agent
  sends the paths of its tunnels with its long-poll: the peer and the relays, but no underlay addresses and no
  traffic counters.
- The switch is in the configuration of each device (the configuration agreement of a second node covers it), so
  one server node can not turn the reports on alone.
- The data of a device is not verified, and a compromised server node can report false paths (for example a pair
  that it says it relays). The paths only change a picture: no decision of the cluster uses them.
- Without a history, the state keeps only the current path of each pair. A path without a report for 10 minutes is
  stale, then gone.
- The roles `owner`, `admin`, `approver` and `viewer` see all paths. Each user sees the paths of the own devices.
- The data is at most about one minute old: the server nodes read their tunnels each minute.

The web GUI shows the live paths and the setting on the page "Topology", with an update each minute. It draws the
paths as a graph: the server nodes in the center, the hosts on a ring (by group, then by name).

- A solid line is a direct path.
- A dashed curve is a path through a relay. It bends toward its relay, and the relay shows the number of the pairs
  that it relays.
- A grey line is stale. A thin line is only the report of a device.
- Each pair is one line. When a server node and a device report a pair, the line shows the report of the node.
  Exception: Nebula keeps the relay entry of a pair after the two hosts made a direct tunnel. When a device of the
  pair reported a direct tunnel at that time, the list and the graph do not show this relay entry of the server node.
- A click on a host shows only its paths. The form above the drawing also has the filters by host and by group.
- Above 60 hosts, the page asks for a filter. The list of the paths is below the drawing.

`admin paths -dot` writes the same graph for Graphviz (no limit of hosts; a cluster for each group). The TUI shows
the live paths as a table (the view "Paths"). MCP has the tool `get_paths` (the same data, as JSON).

A relayed pair of two hosts in one underlay network is marked "should be direct". One underlay network is the same
public address, or both private in one /24 or /64 (the relay knows the addresses). The mark is a red curve in the
graph, red in `-dot`, and a text in the list, in `admin paths`, in the TUI and in MCP (`should_be_direct`). Check the
firewalls of the hosts and the client setting `punchy` (refer to
[Server nodes](server-nodes.md#direct-paths-first)).

Tested: the unit tests and the VM test `relay` (`admin topology`, `admin path`, `status -peers`, the paths of the
relay, the reports of the devices, `admin paths -dot` and `-host`).
