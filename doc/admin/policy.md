# Policy

Magrathea denies all traffic that the policy does not allow. The policy is one text file for the network; the server
nodes compile the Nebula firewall of each host from it. This page describes the language: the rules, the selectors
and the ports.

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

The [network document](config.md) can contain the policy. When a file manages the type `policy`, a change with
`magrathea admin policy set` waits, and only break-glass applies it.

## Check a path

To see whether the policy permits a packet between two hosts, and which lines of the policy permit it:

```sh
magrathea admin path laptop nas tcp/5432       # permitted or not, with the lines of the policy (default: icmp)
```

The web GUI has the form "The path between two hosts" on the page "Topology". MCP has the tool
`explain_reachability`. The path of the policy says whether a packet is permitted, not how it travels. The topology
and the live paths of the tunnels are on the page [Topology and live paths](topology.md).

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
| `any` | each device with an operational certificate, but not the device of a Kubernetes Service and not a WireGuard peer | each device, also the device of a Kubernetes Service; not a [service of a device](services.md) and not a WireGuard peer |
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

Tested: the unit tests and the VM test `relay` (`admin path`).
