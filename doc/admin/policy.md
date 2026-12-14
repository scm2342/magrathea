# Policy

Magrathea denies all traffic that the policy does not allow. The policy is one text file for the network; the
server nodes compile the Nebula firewall of each host from it. This page describes the language: the rules, the
selectors and the ports. The policy can also be part of the network document in git (refer to
[The network configuration as a document](config.md)); when the type `policy` is managed by a file, a change with
`magrathea admin policy set` waits, and only break-glass applies it.

## Write and set the policy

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

`policy set` first shows a **review**: the risk class (low, medium, high, critical), the reachability change (for
example, `user:alice gets icmp on 1 host`) and the hosts that get a new configuration or certificate. In a terminal,
it asks for a confirmation (`-yes`: no question). Then it makes a signed change set, and the server node compiles a
Nebula firewall for each device. The agents apply it in some seconds. The TUI and the GUI edit the policy in an
editor and show the same review.

## Selectors

| Selector | As source (`from`) | As destination (`to`) |
|----------|--------------------|------------------------|
| `group:g` | devices and server nodes whose certificate has group `g` | devices and server nodes with group `g` |
| `user:u` | all devices of user `u` | all devices of user `u` |
| `device:d` | the device `d` | the device `d` |
| `device:<svc>.<ns>.<cluster>` | | the device of a published Kubernetes Service (only a destination) |
| `node:n` | the server node `n` | the server node `n` |
| `any` | each device with an operational certificate, but not the device of a Kubernetes Service | each device, also the device of a Kubernetes Service |
| `route:r` | | the networks of the route `r` (refer to [Routing](routing.md)) |
| `exit:e` | | the internet through the exit node `e` (refer to [Routing](routing.md)) |

- Ports: `tcp/22`, `tcp/22,443`, `tcp/8000-8100`, `udp/53`, `icmp`, `any`; several items with commas
  (`tcp/5432, udp/53, icmp`).
- A device of a user has the groups of its profile, its own groups and the groups of its owner.
- A reference to a group, a user or a device that does not exist is an error (this finds typing errors). A rule
  for a group without members is valid.
- A quarantined or pending device matches no rule: it can reach only the API of the server nodes.
- The device of a Kubernetes Service is only a destination: no rule admits it as a source, so it can reach only the
  API of the server nodes.
- The name `any` is reserved: no group or user can have it.

## Server nodes in the policy

A server node is not a device. To allow a service on a server node (for example on the lighthouse), use
`node:<name>`: `allow from user:alice to node:n1 tcp/443`, or give the node a group:
`magrathea admin node groups n1 services`. Each grant on a server node has the risk class high: the node has a CA
key. With `magrathea admin node strict-outbound n1 on`, the node opens connections only to the hosts that accept
it; the API of the other nodes always stays reachable.

## Staged rollout

A change of the configuration of more than 20 hosts goes first to some canaries (5 % of the hosts, service devices
first). The other hosts get it when the canaries are healthy (at least 2 minutes, at most 10). When a canary goes
back to its last configuration, the rollout stops: `magrathea admin rollout status` shows it, and `magrathea admin
rollout continue` sends it to all hosts (or roll the change back). A revocation is never held. To skip the
canaries: `magrathea admin policy set -now home.mgpolicy` (the web GUI: Policy, "Edit", "Without the canary phase").

## Rollback of a broken configuration

When a new configuration breaks the connection of a device to the server nodes, the agent goes back to the last
good configuration (a dead-man check) and reports it. The policy stays; correct it with a new `policy set`, or
roll the revision back (refer to [Changes and audit](changes.md)).

## The topology and the path between two hosts

The intended topology shows the server nodes (voters, the leader, the relays), the groups with their hosts, the
gateways with the networks of their routes, and the exit nodes. The roles `owner`, `admin`, `approver` and
`viewer` can read it.

```sh
magrathea admin topology                       # the server nodes, the groups with their hosts, gateways, exit nodes
magrathea admin path laptop nas tcp/5432       # permitted or not, with the lines of the policy (default: icmp)
```

- The web GUI has the page "Topology": a drawing of the topology (the server makes it as SVG; no script library) with
  the hosts of each group below it, and the form "The path between two hosts". MCP has the tool `get_topology`, and
  `explain_reachability` for the path.
- The path of the policy says whether a packet is permitted, not how it travels. The live path of a tunnel (direct, or
  through a relay) is on the device: `magrathea status -peers` and "This device" (refer to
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

- The server nodes report the paths of their own tunnels and the pairs that a relay carries, each minute (always:
  the nodes have these data). The reports of the devices are off by default: they say who talks to whom.
  When they are on, each agent sends the paths of its tunnels with its long-poll (the peer and the relays; no
  underlay addresses, no traffic counters). The data of a device is not verified: no decision of the cluster uses it.
  The switch is in the configuration of each device (the configuration agreement of a second node covers it), so
  that one server node can not turn the reports on alone.
- A compromised server node can report false paths (for example a pair that it says it relays). The paths only change
  a picture; no decision uses them.
- Without a history, the state keeps only the current path of each pair; a path without a report for 10 minutes is
  stale, then gone. The roles `owner`, `admin`, `approver` and `viewer` see all paths; each user sees the paths of
  the own devices.
- The web GUI shows the live paths on the page "Topology" (updated each 5 seconds) with the setting. It draws them as
  a graph: the server nodes in the center, the hosts on a ring (by group, then by name). A
  solid line is a direct path, a dashed curve is a path through a relay (it bends toward its
  relay, and the relay shows the number of the pairs that it relays), a grey line is stale, and a thin line is only
  the report of a device. Each pair is one line; when a server node and a device report a pair, the line shows the
  report of the node. A click on a host shows only its paths; the filters by host and by group are also in the form
  above the drawing. Above 60 hosts, the page asks for a filter; the list of the paths is below the drawing.
- `admin paths -dot` writes the same graph for Graphviz (no limit of hosts; a cluster for each group). The TUI shows
  the live paths as a table (the view "Paths"). MCP has the tool `get_paths` (the same data, as JSON).
- A relayed pair of two hosts in one underlay network (the same public address, or both private
  in one /24 or /64; the relay knows the addresses) is marked "should be direct": a red curve in the
  graph, red in `-dot`, the text in the list and in `admin paths`, the TUI and MCP (`should_be_direct`). Check the
  firewalls of the hosts and the client setting `punchy` (refer to
  [Server nodes](server-nodes.md#direct-paths-first)).
- The data is about one minute old at most: the server nodes read their tunnels each minute. The update of the page
  each 5 seconds shows new data when it comes.
- Tested: the unit tests and the VM test `relay` (`admin topology`, `admin path`, `status -peers`, the paths of the
  relay, the reports of the devices, `admin paths -dot` and `-host`).
