# From a plain Nebula network to Magrathea

This page is for a network that you made by hand with Nebula (`nebula-cert`, a `config.yml` on each host, for
example with NixOS) and that you want to operate with Magrathea. The parts that no test covers are marked "not
tested".

## Plan the change

Magrathea makes its own CA and its own certificates: the hosts join again and get new certificates. Select one of
two ways:

- **A new address range, in parallel** (recommended): make the Magrathea network with a different range (for example
  `-cidr4 10.88.0.0/16` when the old one is `10.87.0.0/16`) and a different port. Each host runs both networks for
  some time. Move the services one after the other, and stop the old network last. Two Nebula processes on one host
  need different interface names and ports (Magrathea uses `mg0` and its own port).
- **The same addresses, host by host**: make the Magrathea network with the old range, and give each host its old
  address (`token create -ip4`, [Devices](devices.md#join-tokens)). On each host, stop the old Nebula before the host
  joins. The services keep their addresses, but the old and the new network are not connected: move the hosts of a
  service together. Not tested as a whole.

For the same addresses:

- An address among the highest of the range can be in the IP pool lease of a server node. Such an address waits
  some seconds until that node releases it ([Devices](devices.md#join-tokens)).
- Keep the old `config.yml` and certificate until the host works in Magrathea. To go back, run
  `magrathea disconnect`, then start the old Nebula.

For each host, write down: its overlay address, its groups (`nebula-cert print`), its firewall rules, its unsafe
routes, whether it is a lighthouse, a relay, a gateway or an exit node, and whether it listens on a fixed port behind
a port forward.

## The server nodes

Your lighthouses become server nodes: the lighthouses, the CA and the API of the network. Start with one
([Server nodes](server-nodes.md)) and add more later. Give a server node the public name or address of the old
lighthouse (`-endpoint`). To change it later, use `magrathea admin node endpoints`
([New endpoints of a node](server-nodes.md#new-endpoints-of-a-node)).

Relays: in a plain network, each host with `relay.am_relay` forwards for others. In Magrathea, only the server nodes
that you select are relays: `magrathea admin node relay n1 on` ([Relays](server-nodes.md#relays)). Devices behind a
strict NAT (a phone behind a carrier NAT) need a relay.

## The hosts

For each host, make a join token and join the host:

```sh
magrathea admin token create -profile servers -out db.mgjoin            # a server of a profile
magrathea admin token create -profile servers -ip4 10.87.0.30 -out db.mgjoin   # with its old address
magrathea admin token create -user alice -out laptop.mgjoin             # a device of a user
```

- On NixOS, the join can be in the configuration: `services.magrathea.agent.joinFile` (for example a sops secret),
  `joinName` and `networkFingerprint` ([Installation](../installation.md#the-nixos-module)). On other
  distributions: `sudo magrathea install -join-file db.mgjoin -fingerprint <hex>`.
- A host behind a port forward of its router (it had `listen.port` and maybe `lighthouse.advertise_addrs`): use the
  client settings `listen.port` and `listen.advertise` ([Client settings](client-settings.md)).
- A host that you install again later keeps its name, groups and address: `magrathea admin token create -replace
  <host>` ([Devices](devices.md#join-tokens)).
- A device that can not run the agent (for example Mobile Nebula): an unmanaged device
  ([Unmanaged devices](unmanaged-clients.md)).

Check each host before you move its services:

- On the host, `magrathea status` shows the overlay address in the line `Operational:` and
  `In use:      the operational certificate`.
- `magrathea admin device list` shows the host as `active`.

A service that binds to the overlay address of the host can not bind it when it starts first. Start it after
`magrathea-nebula.service` (this unit tells systemd that it is ready after the interface is up), or set
`net.ipv4.ip_nonlocal_bind = 1` (and `net.ipv6.ip_nonlocal_bind = 1`).

## The firewall becomes the policy

In a plain network, each host has its own `firewall.inbound` and `firewall.outbound`. Magrathea has one policy for
the network and compiles the firewall of each host from it ([Policy](policy.md)). Translate each inbound rule into a
policy line:

| Nebula inbound rule on host `db` | Policy line |
|----------------------------------|-------------|
| `port: 5432, proto: tcp, groups: [web]` | `allow from group:web to device:db tcp/5432` |
| `port: 22, proto: tcp, host: laptop` | `allow from device:laptop to device:db tcp/22` |
| `port: any, proto: icmp, host: any` | `allow from any to device:db icmp` |

- The groups of the hosts: make them (`magrathea admin group create web`) and give them to the devices or the
  profiles. The groups of a user go to all devices of the user.
- Outbound rules: by default, a host can open connections to each host, and the inbound rules of the destination
  decide. A rule that only restricts the outbound traffic of a host has no policy line. The profile flag
  `-strict-outbound` ([Devices](devices.md#profiles)) and `magrathea admin node strict-outbound` limit the outbound
  rules to the hosts that accept them.
- `local_cidr` and `cidr` rules for routed networks: refer to the next section.
- Check the result before you move a service: `magrathea admin policy set` shows the reachability change. An AI tool
  can ask `explain_reachability` ([AI tools](mcp.md)).

## Routes, exit nodes and DNS

- `tun.unsafe_routes` to a site network through a host: a route with that host as the gateway
  ([Routing](routing.md#subnet-gateways)): `magrathea admin route put -name office -cidr 192.168.2.0/24 -gateway gw1`
  and a policy line `allow from group:office-users to route:office tcp/443`. A laptop that is sometimes in that
  network keeps its local route.
- A full tunnel (`0.0.0.0/0` through a host): an exit node ([Routing](routing.md#exit-nodes)): `magrathea admin exit
  put`, `magrathea admin exit offer` and a policy line `allow from group:remote to exit:home any`. One host can be a
  gateway and an exit node at the same time (VM test `gateway-exit`). With an exit node in use and the setting
  `dns.servers`, the devices send all names to these servers.
- The lighthouse DNS (`lighthouse.serve_dns`): the overlay DNS of Magrathea has a name for each host in the zone of
  the network ([Overlay DNS](dns.md)). Add your own names with `magrathea admin dns record add`.

## Monitoring

To scrape a host over the overlay (for example with Prometheus on a server of the network), allow the port in the
policy (`allow from device:prometheus to group:servers tcp/9100`), and scrape the overlay address or the name in the
zone. This works for your own exporters (for example node_exporter on 9100). The metrics of the agent and the server
node listen only on `127.0.0.1` by default. For the metrics of all server nodes, use `magrathea monitor serve`
([Monitoring](monitoring.md#the-telemetry-of-all-server-nodes)).

## Remove the old network

When all services use the new network, stop the old Nebula on each host (`systemctl stop nebula`, or remove the NixOS
option). Delete its `config.yml`, its certificates and its key. Keep the old CA key offline until you are sure, then
destroy it. The old CA has no part in Magrathea. Not tested.
