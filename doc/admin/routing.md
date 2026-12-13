# Routing: subnet gateways and exit nodes

Both functions need the programs `nft` (nftables) and `ip` (iproute2) on the hosts (the NixOS module adds them).
The routes and the exit nodes can also be part of the network document in git, as the types `routes` and `exits`
(refer to [The network configuration as a document](config.md)). A device of a user as a gateway or an exit node
needs its carrier grant when the network requires it (a new network does): the user accepts it on the device (refer
to [The grants of a device](consent.md#the-grants-of-a-device)). Service devices and server nodes need none.

## Subnet gateways

A **route** makes a site network (for example the office LAN) reachable through one or more **gateways** (devices
with an agent in the overlay and in the site network). The VM test `routing` covers it on NixOS; other
distributions are not tested.

```sh
magrathea admin route put -name office -cidr 192.168.2.0/24 -gateway gw1,gw2:3   # high: step-up, four-eyes
echo 'allow from group:developers to route:office tcp/443' >> net.mgpolicy
magrathea admin policy set net.mgpolicy
magrathea admin route list
magrathea admin route remove office
```

- The networks of the route go into the certificate of each gateway. The agent of a gateway renews its certificate when
  its routes change (at most once a minute: a second change in the same minute waits). Until then, flows that Nebula
  gives to a new gateway fail. After the renewal, the gateway closes its tunnels to the devices once: a device keeps the
  certificate of a tunnel, and only a new tunnel has the new networks. The same applies to an exit node, also on the
  same host as a gateway.
- A device that a policy rule with `route:<name>` lets use the route gets it in its Nebula configuration
  (`tun.unsafe_routes`), through all gateways (`:3` is the weight of the gateway: the part of the flows). The
  gateways enforce the rules (`local_cidr`). A rule to a route does not give access to the gateway itself.
- `magrathea nebula` on the gateway sets IP forwarding and an nftables table `magrathea`: NAT (masquerade) to the
  site network (without `-routed`), and a block of new connections from the site into the overlay. Replies always
  pass. When the routes are gone, it removes the table and turns forwarding off again, if it turned it on. A route
  with IPv6 networks turns on IPv6 forwarding: then Linux does not accept router advertisements on the interfaces
  of the gateway (set `accept_ra = 2` if necessary).
- A firewall of the host, Docker, libvirt or LXD on the same host: refer to [The firewall of a gateway or an exit
  node](#the-firewall-of-a-gateway-or-an-exit-node).
- `-site-connections` permits new connections from the site into the overlay. Then the hosts of the site act with
  the groups of the gateway: give a gateway a profile with few groups. On a device of a user, the user controls
  the block.
- `-routed`: no NAT; the site network needs a route to the overlay network through the gateways.
- A route whose network is also a local network of a device (for example a laptop at home with the route to the home
  network): the local network wins. The agent gives the routes in the kernel a high metric
  (30000), so that the route of the local link stays; without that link (the laptop is in another place), the
  route of the overlay applies. `magrathea status` shows it ("on the local network of eth0"). The client setting
  `routes.forced` (a list of route names, rule `advanced`) sends a route through the overlay also on that link:
  Nebula then replaces the route of the local network. A local network that is more specific than the route stays
  local in all cases. Tested on Linux (VM test `local-route`); the Android app does not have this yet.

## Exit nodes

An **exit node** sends the internet traffic of other devices (a full tunnel). The admin offers exit nodes to a
profile or a group; the user selects one. The VM test `routing` covers it on NixOS (Linux only).

```sh
magrathea admin exit put -name eu-1 -device exit1                              # high
magrathea admin exit offer -group remote -mode default-on -exits eu-1          # high
echo 'allow from group:remote to exit:eu-1 any' >> net.mgpolicy
magrathea admin policy set net.mgpolicy
magrathea admin exit list
```

On a device, the user selects the exit node (refer to [Daily use](../user/daily-use.md#exit-node)).

**macOS has no exit node and no kill switch.** A Mac uses no exit node, also in the mode `required`: its internet
traffic goes directly. `magrathea exit` and `magrathea status` on the Mac say it. The review of a change of
settings, exit offers or the policy names each Mac (the platform of its last report) that gets an exit mode. A Mac
can not be an exit node.

- Modes: `off`; `optional` (the user selects an exit node, default none); `default-on` (the first offered exit node,
  the user can turn it off); `required` (the user can not turn it off; a compliance setting, not a security
  control). Of the offers of the profile and the groups of a device, the highest `-priority` wins, then the
  profile, then the first group name (as the [client settings](client-settings.md)). `exit offer -clear` removes an
  offer.
- `exit:<name>` gives access to the public address ranges only, never to the private networks of the exit node
  (its LAN, link-local, the metadata service of a cloud). The exit node also blocks them. It also
  blocks each network of its routing table (also a global IPv6 LAN, and the network on its uplink: hosts on the
  same link as the exit node), and the services on its own addresses (not on its overlay address).
- On the device, `magrathea nebula` makes a route table (4647) with the default route through the Nebula interface
  and the rules of WireGuard: Nebula marks its own packets (`0x4d47`), so that they do not go into the tunnel. The
  local network does not go through the exit node, unless the offer has `-block-local-network`.
- The kill switch (`-kill-switch on`; default on for `required`): an nftables chain blocks all traffic outside the
  tunnel, except Nebula, DHCP and the local network. Without the kill switch, the traffic goes directly when the
  exit node is not reachable for 30 seconds, and through it again when it is reachable. On Linux, the DNS falls back
  at the same time: the names outside the zone go to the resolver of the local network (a network that blocks other
  resolvers, for example a captive portal, still answers), and `magrathea status` says it. With the kill switch, the
  traffic and the DNS stay on the exit node. The Android app has no such fall back.
  The kill switch stays when Nebula stops (a disconnect, a stop of the unit): the device fails closed until the next
  start of the computer. Nothing makes it at boot: after a restart of a disconnected device, and at each boot until
  Nebula runs, the traffic goes directly. "Forget network" removes it before Nebula stops (when Nebula does not run,
  the forget says that it stays); the removal of the packages and `magrathea uninstall` remove it too (`sudo
  magrathea gateway release`: the table, the rules of the full tunnel and the IP forwarding of Magrathea). Before
  you remove the NixOS module, run `sudo magrathea gateway release` after the stop of Nebula
  ([Remove Magrathea](../installation.md#remove-magrathea)).
- The DNS while an exit node is in use: with `dns.servers`, all names go to these servers
  (through the stub resolver of the agent, as the mode `full`), so that the resolver of the local network does
  not see them. The client setting `exit.dns` (`default`, `servers` or `keep`; rule `advanced`) changes it:
  `default` is `servers` when `dns.servers` has a server; `keep` leaves the DNS of the device. Without
  `dns.servers`, the other names go to the resolver of the local network, and `magrathea status` says so. A
  policy rule must let the devices reach the servers. Android uses the same configuration; the VM test `dns` tests
  the mode `full` itself, the change with the exit node has unit tests.
- Set `dns.servers` for each device that gets an exit offer, for example public resolvers for the group of the offer:
  `magrathea admin setting set -group home dns.servers 1.1.1.1,9.9.9.9` (risk high). With `exit:<name>`, they are public
  addresses, so the rule of the exit also lets the devices reach them. In the mode `split`, `dns.servers` has an effect
  only while an exit node is in use. Tested on an Android phone (2026-12-02): without `dns.servers`, the exit node
  operated (`http://1.1.1.1` answered), but the names did not resolve while the exit node was in use; with
  `dns.servers`, they did.

## The firewall of a gateway or an exit node

On Linux, `magrathea nebula` writes the nftables table `inet magrathea`. nftables runs the chains of all tables on
a hook, and a `drop` in one table wins over an `accept` in another table. Thus the firewall of the host can stop the
traffic of a gateway or an exit node, and the rules of Magrathea can stop traffic of the host.

**The mode** (the host admin selects it; the network can not change it): `magrathea nebula -firewall <mode>`, in
NixOS `services.magrathea.firewall.mode`. The same for `-forward-other` (below). On other hosts:

- The packages and `magrathea install` (systemd): `sudo systemctl edit magrathea-nebula`; in the section
  `[Service]` an empty `ExecStart=`, then the line `ExecStart=` of `systemctl cat magrathea-nebula` with
  `-firewall <mode>` at the end. Not tested.
- Alpine (OpenRC, `magrathea service`): `MAGRATHEA_SERVICE_ARGS="-firewall <mode>"` in `/etc/conf.d/magrathea`,
  then `rc-service magrathea restart`. Not tested.

| Mode | Magrathea writes | You set |
|------|------------------|---------|
| `managed` (default) | the table with all rules, the NAT, the IP forwarding | nothing |
| `protect` | the table without the NAT: the site block, the limit of the input from the overlay, the kill switch | the NAT and the IP forwarding, and the accept of the forwarded traffic in your firewall |
| `off` | nothing | all: also the site block, the limit of the input and the kill switch |

- `off` removes protections: without your rules, the hosts of the site can open connections into the overlay with
  the groups of the gateway, and the overlay can reach the other addresses of the host. Use it only when your own
  ruleset has the same rules. The frontends show `off` on the device as a warning.
- The mode applies to each host, also to a device that only uses an exit node: with `off`, Magrathea does not
  enforce the kill switch of the exit offer (the chain `output`). `magrathea status`, `magrathea exit`, the TUI and
  the local web GUI then say "kill switch not enforced by Magrathea"; your rules must drop the traffic outside the
  tunnel.
- When the mode changes to `protect` or `off`, Magrathea turns the IP forwarding off again if it turned it on. Then
  you turn it on.
- The policy of the network does not change: the Nebula firewall of the gateway still enforces it.
- `magrathea gateway rules` writes the rules of Magrathea for the current routes of this host (`-mode protect`:
  without the NAT), for your own ruleset. The script replaces the table `inet magrathea_host` (`nft -f`). Do not
  put your rules into the table `inet magrathea`: `magrathea nebula` owns it in each mode, and the mode `off`
  removes it.
- [Local hooks](hooks.md) can load your rules at the events of the agent; the event `routes-changed` has the
  interface, the overlay networks and the routes with NAT or routed.

**The forwarding of the other interfaces.** When `magrathea nebula` turns the IP forwarding on (it was off), the
forwarding is only for the traffic of the overlay: the table drops the other forwarded traffic of that IP version, so
that the host does not route between its other interfaces. When the forwarding was on before, the table does not
change the other traffic. On a host with Docker, libvirt or LXD that start after Magrathea, start `magrathea nebula`
with `-forward-other` (NixOS: `services.magrathea.firewall.forwardOther = true;`), else their containers have no
network. The counter of the rule with the comment `other forwarding` shows the dropped packets (`nft list table inet
magrathea`). `magrathea nebula` keeps the IP versions whose forwarding it turned on in the table and in the file
`forwarding-markers` of its runtime directory (`/run/magrathea`; the unit keeps the directory when it stops, and a
reboot removes it). Thus, after a flush of the ruleset while `magrathea nebula` does not run, it sets the drop again
and later turns the forwarding off again.

**The diagnosis.** Each 10 seconds, `magrathea nebula` reads the ruleset of the host (`nft -j list ruleset`). The
device reports warnings, and the device lists of the CLI, the TUI, the web GUI, MCP and the Android app show them
("firewall: …"):

- another firewall of the host can drop the forwarded traffic: a base chain of another table on the hook `forward`
  with the policy `drop`, or with a rule that drops all. Rules in chains that a base chain jumps to are not
  examined.
- forwarded traffic of other interfaces was dropped (in the last 10 minutes; refer to `-forward-other` above).
- the IP forwarding is off (the modes `protect` and `off`, when the routes or the exit node need it).

The warnings do not contain names of tables, chains or rules, or addresses: the ruleset of a host can be sensitive.
On the host, `sudo magrathea gateway check` shows the mode, the warnings and the names of the chains (a status older
than 2 minutes: "no current status", because `magrathea nebula` does not run), and the log
of `magrathea nebula` names them too (`journalctl -u magrathea-nebula`). The device reports the warnings itself:
they are information, not a control.

## A server node as a gateway or an exit node

A server node, for example a lighthouse with a public address, can be a gateway and an exit node when the gate of
the network is on. The server node has a CA key, and it then forwards the traffic of other hosts.

```sh
magrathea admin node routing on                                         # critical: step-up, four-eyes
magrathea admin route put -name office -cidr 192.168.2.0/24 -gateway n1   # critical with a server node
magrathea admin exit put -name eu-1 -device n1                            # critical on a server node
magrathea admin node routing off       # the routes and exit nodes stay, but the nodes stop the routing
```

- `-gateway` and `-device` take the name of a device or of a server node. The lists show "server node".
- The node renews its certificate for the networks at once, and its `magrathea nebula` sets forwarding and the
  table `magrathea`, as on a device. The VM test `node-routing` covers it.
- The firewall mode and `-forward-other` apply also to the `magrathea nebula` of a server node. A server node does not
  report the warnings of the diagnosis to the frontends: read its log (`journalctl -u magrathea-server-nebula`).
