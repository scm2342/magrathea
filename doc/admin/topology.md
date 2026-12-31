# Topology and live paths

The topology shows how the network is built: the server nodes, the groups with their hosts, the gateways and the exit
nodes. The live paths show how the tunnels travel now: direct, or through a relay. To check whether the policy permits
a packet, use [Check a path](policy.md#check-a-path).

## The topology and the path between two hosts

The intended topology shows the server nodes (voters, the leader, the relays), the groups with their hosts, the
gateways with the networks of their routes, and the exit nodes. The roles `owner`, `admin`, `approver` and `viewer`
can read it.

```sh
magrathea admin topology                       # the server nodes, the groups with their hosts, gateways, exit nodes,
                                               # services, the instances of each workload class
magrathea admin path laptop nas tcp/5432       # permitted or not, with the lines of the policy (default: icmp)
```

- The web GUI has the page "Topology": a drawing of the server nodes with their roles (voter or non-voter, leader,
  relay) and the hosts of each group below it, and the form "The path between two hosts". A line from a gateway or
  an exit node is dashed.
- MCP has the tools `get_topology`, and `explain_reachability` for the path.
- The path of the policy says whether a packet is permitted, not how it travels. The live path of a tunnel of a
  device is also on the device: `magrathea status -peers` and "This device" (refer to
  [Daily use](../user/daily-use.md#the-status-of-your-device)).

## The live paths

The live paths show each pair of hosts with a tunnel: direct or through a relay, the source of the data and its age.

```sh
magrathea admin paths                                   # each pair: direct or via a relay, the source, the age
magrathea admin paths -host laptop                      # only the paths of laptop (at one end, or as the relay)
magrathea admin paths -group servers                    # only the paths of the hosts of the group servers
magrathea admin paths -dot | dot -Tsvg > paths.svg      # the graph for Graphviz
```

- Each minute, the server nodes report the paths of their own tunnels and the pairs that a relay carries. This is
  always on: the nodes have these data. The data is at most about one minute old.
- **The roles `owner`, `admin`, `approver` and `viewer` see all paths. Each user sees the paths of the own devices.**
- Without a history, the state keeps only the current path of each pair. A path without a report for 10 minutes is
  stale, then gone.
- **The data of a device is not verified, and a compromised server node can report false paths** (for example a pair
  that it says it relays). The paths only change a picture: no decision of the cluster uses them.

### The reports of the devices

The devices can also report their paths. This is off by default, because the reports say who talks to whom.

```sh
magrathea admin paths reports on                        # the devices report their paths too (high)
magrathea admin paths reports -history 24h on           # keep the paths for 24 hours (at most 168h; high)
magrathea admin paths reports off                       # off deletes the reports of the devices
```

- When the reports are on, each agent sends the paths of its tunnels with its long-poll: the peer and the relays,
  but no underlay addresses and no traffic counters.
- The switch is in the configuration of each device, and the configuration agreement of a second node covers it. Thus
  one server node can not turn the reports on alone.
- The class `peers` of the [reporting grant](reports.md#the-classes) needs these reports with a history.

### The graph

The web GUI shows the live paths and the setting on the page "Topology", with an update each minute. The server
nodes are in the center, and the hosts are on a ring (by group, then by name).

- A solid line is a direct path.
- A dashed curve is a path through a relay. The relay shows the number of the pairs that it relays.
- A grey line is stale. A thin line is only the report of a device.
- A red curve is a path that "should be direct" (below).
- Each pair is one line. When a server node and a device report a pair, the line shows the report of the node.
- A click on a host shows only its paths. The form above the drawing also has the filters by host and by group.
- Above 60 hosts, the page asks for a filter. The list of the paths is below the drawing.

`admin paths -dot` writes the same graph for Graphviz (no limit of hosts; a cluster for each group). The TUI shows
the live paths as a table (the view "Paths"). MCP has the tool `get_paths` (the same data, as JSON).

### A path that should be direct

A relayed pair of two hosts in one underlay network is marked "should be direct". One underlay network is the same
public address, or both private in one /24 or /64 (the relay knows the addresses). The mark is red in the graph and
in `-dot`, and a text in the list, in `admin paths`, in the TUI and in MCP (`should_be_direct`).

To correct it, check the firewalls of the hosts and the client setting `punchy` (refer to
[Server nodes](server-nodes.md#direct-paths-first)).

### A relay entry that does not show

Nebula keeps the relay entry of a pair after the two hosts made a direct tunnel. When a device of the pair reported a
direct tunnel at that time, the list and the graph do not show this relay entry of the server node.

Tested: the unit tests and the VM test `relay` (`admin topology`, `admin path`, `status -peers`, the paths of the
relay, the reports of the devices, `admin paths -dot` and `-host`).
