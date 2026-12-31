# Routing: subnet gateways and exit nodes

A subnet gateway makes a site network (for example the office LAN) reachable from the overlay. An exit node sends the
internet traffic of other devices (a full tunnel).

Before you start:

- The gateways and the exit nodes need `nft` (nftables) and `ip` (iproute2). The NixOS module adds them.
- A device of a user as a gateway or an exit node needs the [carrier grant](device-grants.md#the-carrier-grant)
  when the network requires it (a new network does). Service devices and server nodes need none.
- The [network document](config.md) can contain the routes and the exit nodes (the types `routes` and `exits`).

## Subnet gateways

A **route** makes a site network (for example the office LAN) reachable through **gateways**: devices with an agent
in the overlay and in the site network. Tested on NixOS (VM test `routing`), not on other distributions. The diagram
shows the path of a packet to the site and the place of each check:

```mermaid
flowchart LR
    D["Device<br/>the route in tun.unsafe_routes"]
    subgraph G["Gateway"]
        N["Nebula<br/>check: the certificate of the device<br/>check: a policy rule to route:office (local_cidr)"]
        F["nftables table magrathea<br/>IP forwarding (not in the mode protect)<br/>NAT (not with -routed or the mode protect)"]
    end
    S["Site network<br/>192.168.2.0/24"]
    D ==>|"Nebula tunnel (encrypted)"| N
    N -->|"decrypted"| F
    F --> S
    S -.-x|"a new connection into the overlay:<br/>blocked (not with -site-connections)"| F
```

To add a route:

1. Make the route with its gateways (high: step-up, four-eyes). `:3` is the weight of the gateway (its part of the
   flows):

   ```sh
   magrathea admin route put -name office -cidr 192.168.2.0/24 -gateway gw1,gw2:3
   ```

2. Add a policy rule to the route:

   ```sh
   echo 'allow from group:developers to route:office tcp/443' >> net.mgpolicy
   ```

3. Set the policy:

   ```sh
   magrathea admin policy set net.mgpolicy
   ```

To check the result, run `magrathea admin route list`: it shows the route and its gateways. On a device of the group,
`magrathea status` shows the route in the line `Routes:`.

To remove the route: `magrathea admin route remove office`.

How a route works:

- The networks of the route go into the certificate of each gateway. The agent renews it when the routes change,
  at most once a minute (a second change in that minute waits). Until then, flows to a new gateway fail.
- After the renewal, the gateway closes its tunnels once: only a new tunnel has the new networks. The same applies to
  an exit node, also on the host of a gateway.
- A policy rule with `route:<name>` puts the route into the Nebula configuration of the device
  (`tun.unsafe_routes`), through all gateways.
- The gateways enforce the rules (`local_cidr`). A rule to a route gives no access to the gateway itself.
- On the gateway, `magrathea nebula` sets the IP forwarding and the nftables table `magrathea`: the NAT (masquerade)
  to the site, and a block of new connections from the site into the overlay. Replies always pass. Without routes,
  it removes the table and turns the forwarding off if it turned it on.
- IPv6 networks turn on IPv6 forwarding. Then Linux ignores router advertisements on the gateway; set `accept_ra = 2`
  if necessary.
- A firewall of the host, Docker, libvirt or LXD: refer to
  [The firewall of a gateway or an exit node](#the-firewall-of-a-gateway-or-an-exit-node).

Options of `route put`:

- `-site-connections` permits new connections from the site into the overlay. The site hosts then have the groups of
  the gateway: give the gateway a profile with few groups. On a device of a user, the user controls the block.
- `-routed`: no NAT. The site network needs a route to the overlay through the gateways.

### A route and the local network of the device

When the route is also a local network of the device (a laptop at home with the route to the home network), the
local network wins. Away from that link, the overlay route applies. `magrathea status` shows "on the local network
of eth0".

- The agent sets metric 30000 on the routes in the kernel; the route of the local link stays.
- The client setting `routes.forced` (route names, rule `advanced`) sends a route through the overlay also on that
  link; Nebula replaces the local route. A local network that is more specific than the route always stays local.
  Tested on Linux (VM test `local-route`).
- **The local network (DHCP, router advertisements) selects these local networks. Thus the operator of a Wi-Fi can
  take a part of a route out of the tunnel**: it gives the phone a network inside the route and answers as a host of
  the site. For a route that must stay in the tunnel at each place, put it into `routes.forced`.
- On the platforms other than Android, a more specific local network wins also over a forced route (the rule of the
  kernel).

On Android:

- Without an exit node, a local network of the phone that is more specific than the route stays on the local network
  (for example the Wi-Fi `192.168.1.0/24` and the route `192.168.0.0/16`). The DNS server and the other hosts of that
  Wi-Fi stay reachable.
- A local network that is equal to the route or larger goes through the overlay. The overlay networks always go
  through the overlay.
- With an exit node, the client setting `exit.local_network` decides.
- No part of a route in `routes.forced` stays on the local network, also when a local network is more specific.
- Tested with unit tests of the Android core, not on a phone.

### A route that overlaps a local network

The agent compares the routes of Magrathea (the overlay networks and the routes of the device, not the default route
of an exit node) with the connected networks of the interfaces of the device. For each overlap, the device shows a
warning with the path of the addresses of the smaller of the two:

| Path | Meaning |
|------|---------|
| `underlay` | A part stays on the local network: the local network is more specific (on Linux and Windows also an equal network, unless `routes.forced` has the route). |
| `tunnel` | A part of the local network goes into the tunnel: the route is more specific (on Android also an equal or larger local network, and each local network inside a route of `routes.forced`). |
| `unclear` | The route and the local network are equal, and the system decides (the BSDs, macOS, and an overlay network). |

- On the device: `magrathea status` (`Warning:`), the TUI and the web GUI ("This device") and the Android app (the
  tab Home) show the route and the local network.
- The device reports the route and the path in its posture, without the local network (an address of the place of
  the device). `magrathea admin device list`, the TUI (the details, "Routes"), the web GUI (the page "Devices"), MCP
  (`route_overlaps`) and the Android app (the tab Admin) show it. The device reports it itself: information only.
- The debug scope `network` has each overlap with the local network (refer to [The debug mode](debug.md)).
- At such a place, a host of the other network with the same address is not reachable. An admin can give the route a
  smaller network, or the user can turn the route off on the device (the client setting `routes.unused`, refer to
  [Client settings](client-settings.md)).

## Exit nodes

An **exit node** sends the internet traffic of other devices (a full tunnel). The admin offers exit nodes to a
profile or a group; the user selects one. Tested on NixOS (VM test `routing`; Linux only). The diagram shows the path
of a packet to the internet and the place of each check:

```mermaid
flowchart LR
    D["Device<br/>the default route through Nebula<br/>the kill switch (optional)"]
    subgraph E["Exit node"]
        N["Nebula<br/>check: the certificate of the device<br/>check: a policy rule to exit:eu-1<br/>(local_cidr: the public ranges only)"]
        F["nftables table magrathea<br/>drop: its private networks and its own addresses<br/>NAT (masquerade; not in the mode protect)"]
    end
    I["Internet"]
    L["Local network of the device"]
    D ==>|"Nebula tunnel (encrypted)"| N
    N -->|"decrypted"| F
    F --> I
    D -->|"directly (not with -block-local-network)"| L
```

To add an exit node:

1. Make the exit node (high):

   ```sh
   magrathea admin exit put -name eu-1 -device exit1
   ```

2. Offer it to a group or a profile (high):

   ```sh
   magrathea admin exit offer -group remote -mode default-on -exits eu-1
   ```

3. Add a policy rule to the exit node, and set the policy:

   ```sh
   echo 'allow from group:remote to exit:eu-1 any' >> net.mgpolicy
   magrathea admin policy set net.mgpolicy
   ```

4. Set `dns.servers` for the group of the offer (refer to
   [The DNS while an exit node is in use](#the-dns-while-an-exit-node-is-in-use)).

To check the result, run `magrathea admin exit list`. On a device of the group, `magrathea status` shows the line
`Exit node:` when the exit node is in use.

To remove the exit node: `magrathea admin exit remove eu-1` (high). This also removes it from the offers.

The user selects the exit node on the device (refer to [Daily use](../user/daily-use.md#exit-node)).

**macOS and Windows have no exit node and no kill switch.** A Mac or a Windows computer sends its internet traffic
directly, also in the mode `required`; `magrathea exit` and `magrathea status` say so. The review of a change of
settings, exit offers, the policy, groups, profiles, exit nodes or routes names each such device (by its last report)
that gets an exit mode. A Mac or a Windows computer can not be an exit node or a subnet gateway: the review of an exit
node or a route with such a device as the gateway shows a warning.

- Modes: `off`; `optional` (the user selects one, default none); `default-on` (the first offered exit node; the
  user can turn it off); `required` (the user can not turn it off; a compliance setting, not a security control).
- Of the offers of the profile and the groups, the highest `-priority` wins, then the profile, then the first group
  name (as for the [client settings](client-settings.md)). `exit offer -clear` removes an offer.
- `exit:<name>` gives access to the public address ranges only, never to the private networks of the exit node (its
  LAN, link-local, the metadata service of a cloud). The exit node blocks them, each network of its routing table
  (also a global IPv6 LAN, and the hosts on its uplink), and the services on its own addresses (not on its overlay
  address). On OpenBSD and FreeBSD the host admin loads the rules, and they block only the networks of the interfaces
  ([pf](#pf-on-openbsd-and-freebsd)).
- The certificate of an exit node has only the public address ranges, so that an exit node can not send with a
  private source address (for example the address of a WireGuard peer).
- The local network does not go through the exit node, unless the offer has `-block-local-network`.
- For a conflict with other policy routing on the device: `magrathea nebula` makes route table 4647 with the
  default route through the Nebula interface, and the rules of WireGuard. Nebula marks its own packets (`0x4d47`) to
  keep them out of the tunnel.

### The kill switch

The kill switch (`-kill-switch on`; default on for `required`): an nftables chain blocks all traffic outside the
tunnel, except Nebula, DHCP and the local network.

- Without it, the traffic goes directly after 30 seconds without the exit node, and back through it when it is
  reachable, on Linux and Android. The DNS falls back too: names outside the zone go to the resolver of the local
  network (so a captive portal still answers). `magrathea status`, the other frontends and the app say it. A network
  that blocks the exit node thus moves the traffic out of the tunnel: when this must not occur, use the kill switch.
- The Android app makes a new VPN interface for the fallback and for the return: all its tunnels start again, and open
  connections can end. The app does not fall back when "Block connections without VPN" of Android is on.
- With it, the traffic and the DNS stay on the exit node.
- With it, a device whose network access ended (a confirmation limit of 24 hours or shorter) can not reach an IdP:
  its user logs in through the IdP with a browser on another device (`magrathea login -idp <name> -device` or
  `-web`), or with a password ([Devices](devices.md)).
- It stays when Nebula stops (a disconnect, a stop of the unit): the device fails closed until the next reboot.
  Nothing makes it at boot: after a reboot of a disconnected device, and at each boot until Nebula runs, the traffic
  goes directly.
- "Forget network" removes it before Nebula stops (when Nebula does not run, the forget says that it stays). The
  removal of the packages and `magrathea uninstall` remove it with `sudo magrathea gateway release` (the table, the
  rules of the full tunnel and the IP forwarding of Magrathea).
- Before you remove the NixOS module, stop Nebula, then run `sudo magrathea gateway release`
  ([Remove Magrathea](../installation.md#remove-magrathea)).

### The DNS while an exit node is in use

- With `dns.servers`, all names go to these servers through the stub resolver of the agent (as in the mode `full`),
  so the local resolver does not see them. Without it, the other names go to the local resolver; `magrathea status`
  says so.
- The client setting `exit.dns` (rule `advanced`) changes this: `default` is `servers` when `dns.servers` has a
  server; `keep` leaves the DNS of the device.
- A policy rule must let the devices reach the servers.
- Set `dns.servers` for each device with an exit offer, for example public resolvers for the group of the offer:
  `magrathea admin setting set -group home dns.servers 1.1.1.1,9.9.9.9` (risk high). They are public addresses, so
  the `exit:<name>` rule lets the devices reach them.
- In the mode `split`, `dns.servers` has an effect only while an exit node is in use.
- Android uses the same configuration. In a test on an Android phone without `dns.servers`, the exit node operated,
  but the names did not resolve. With `dns.servers`, they resolved.
- Tested: the VM test `dns` (the mode `full`) and unit tests (the change with the exit node).

## The firewall of a gateway or an exit node

On Linux, `magrathea nebula` writes the nftables table `inet magrathea`. nftables runs the chains of all tables on a
hook, and a `drop` in one table wins over an `accept` in another. Thus the host firewall can stop the traffic of a
gateway or an exit node, and the rules of Magrathea can stop traffic of the host.

**The mode.** The host admin sets it; the network can not change it: `magrathea nebula -firewall <mode>`, in NixOS
`services.magrathea.firewall.mode`. Set `-forward-other` (below) in the same way. On other hosts:

- Alpine (OpenRC, `magrathea service`): set `MAGRATHEA_SERVICE_ARGS="-firewall <mode>"` in `/etc/conf.d/magrathea`,
  then run `rc-service magrathea restart`. Not tested.
- The packages and `magrathea install` (systemd): follow the steps below. Not tested.

  1. Show the line `ExecStart=` of the unit:

     ```sh
     systemctl cat magrathea-nebula
     ```

  2. Run `sudo systemctl edit magrathea-nebula`. In the section `[Service]`, add an empty `ExecStart=`. Then add the
     line `ExecStart=` of step 1 with `-firewall <mode>` at the end.
  3. Restart the unit:

     ```sh
     sudo systemctl restart magrathea-nebula
     ```

| Mode | Magrathea writes | You set |
|------|------------------|---------|
| `managed` (default) | the table with all rules, the NAT, the IP forwarding | nothing |
| `protect` | the table without the NAT: the site block, the limit of the input from the overlay, the kill switch | the NAT and the IP forwarding, and the accept of the forwarded traffic in your firewall |
| `off` | nothing | all: also the site block, the limit of the input and the kill switch |

- `off` removes protections: without your rules, the site hosts can open connections into the overlay with the
  groups of the gateway, and the overlay can reach the other addresses of the host. Use `off` only when your ruleset
  has the same rules. The frontends show `off` on the device as a warning.
- The mode applies to each host, also to a device that only uses an exit node. With `off`, Magrathea does not
  enforce the kill switch (the chain `output`): `magrathea status`, `magrathea exit`, the TUI and the local web GUI
  say "kill switch not enforced by Magrathea", and your rules must drop the traffic outside the tunnel.
- A change to `protect` or `off` turns the IP forwarding off if Magrathea turned it on. Then turn it on yourself.
- The Nebula firewall of the gateway still enforces the policy of the network.
- `magrathea gateway rules` writes the rules of Magrathea for the current routes of this host, for your ruleset
  (`-mode protect`: without the NAT). The script replaces the table `inet magrathea_host` (`nft -f`).
- Do not put your rules into the table `inet magrathea`: `magrathea nebula` owns it in each mode, and `off` removes
  it.
- [Local hooks](hooks.md) can load your rules at the events of the agent. The event `routes-changed` has the
  interface, the overlay networks and the routes with NAT or routed.

**The forwarding of the other interfaces.** When `magrathea nebula` turns the IP forwarding on (it was off), it
forwards only the overlay traffic: the table drops the other forwarded traffic of that IP version. When the
forwarding was on before, the table does not change the other traffic.

- On a host with Docker, libvirt or LXD that start after Magrathea, start `magrathea nebula` with `-forward-other`
  (NixOS: `services.magrathea.firewall.forwardOther = true;`), else their containers have no network.
- The counter of the rule with the comment `other forwarding` shows the dropped packets (`nft list table inet
  magrathea`).
- After a flush of the ruleset while `magrathea nebula` does not run, `magrathea nebula` sets the drop again and later
  turns the forwarding off. It records the IP versions whose forwarding it turned on until the next reboot.

**The diagnosis.** Each 10 seconds, `magrathea nebula` reads the ruleset of the host (`nft -j list ruleset`). The
device reports warnings; the device lists of the CLI, the TUI, the web GUI, MCP and the Android app show them
("firewall: …"):

- Another firewall of the host can drop the forwarded traffic: a base chain of another table on the hook `forward`
  with the policy `drop`, or with a rule that drops all. Rules in chains that a base chain jumps to are not examined.
- Forwarded traffic of other interfaces was dropped in the last 10 minutes (refer to `-forward-other` above).
- The IP forwarding is off (the modes `protect` and `off`, when the routes or the exit node need it).

The warnings contain no names of tables, chains or rules, and no addresses: the ruleset can be sensitive. On the
host, `sudo magrathea gateway check` shows the mode, the warnings and the names of the chains ("no current status"
when the status is older than 2 minutes: `magrathea nebula` does not run). The log names them too (`journalctl -u
magrathea-nebula`). The device reports the warnings itself: they are information, not a control.

## pf on OpenBSD and FreeBSD

On OpenBSD and FreeBSD, Magrathea does not change pf: the firewall mode is `off`, and `magrathea nebula -firewall
managed` or `protect` stops with a message. The host admin loads the rules of Magrathea into pf, and turns the IP
forwarding on.

- `magrathea gateway rules -format pf` (the default format on these systems) writes the pf rules for the current
  routes of this host: the NAT of the overlay to the sites, the accept from the overlay to the routes and to the
  overlay addresses of this host, the block of the other input from the overlay, and the block of new connections from
  the sites (except with `-site-connections`). `-mode protect`: without the NAT. `-nat-interface` sets the interface
  of the NAT (default: the group `egress` on OpenBSD, the interface of the default route on FreeBSD; without a default
  route the command stops and asks for `-nat-interface`).
- An exit node: the rules block the addresses of the host, the private networks, and the networks of all interfaces
  of the host (the table `<magrathea_local>`, also a public network of another interface). The other networks of the
  routing table (static routes through a router of the LAN) are not in the table, but the nftables rules of Linux
  block them: block them in the ruleset of the host.
- `magrathea nebula` puts its device (the next free `tunN`) into the interface group `magrathea`; the rules use the
  group.
- pf expands `self` and the interfaces when it loads the rules. Load the rules again after a change of the addresses
  or of the routes: a [local hook](hooks.md) does it at the events of the agent.
- The forwarding: `sysctl net.inet.ip.forwarding=1` (and `net.inet6.ip6.forwarding=1`), and the same lines in
  `/etc/sysctl.conf`. `magrathea status` warns when the routes need it and it is off.
- `magrathea gateway check` and `gateway release` do not read or change pf on these systems.
- pfSense and OPNsense own `pf.conf`: enter the rules in their web interface, not with a hook. Not tested.

An example for OpenBSD (tested in a VM: a site behind the gateway). The base rules and the anchor in `/etc/pf.conf`,
after the rules of the system:

```
block on magrathea
pass in on magrathea to (magrathea)
pass out on magrathea from (magrathea)
anchor "magrathea"
```

The base rules fail closed: while the anchor is empty (after the boot until the first event of the hook, or after an
error), only the traffic of this host on its overlay addresses passes, not the traffic of the routes, of an exit node
or of the site. The rules of the anchor are `quick`: when they are loaded, they decide. `magrathea nebula` stops when
it can not put its device into the group `magrathea` (the supervisor starts it again).

On FreeBSD, also `nat-anchor "magrathea"` before the filter rules, and `pf_enable=YES` (`sysrc`). The hook
`/etc/magrathea/hooks.d/10-pf` (mode 0755; `magrathea install -hooks` turns the hooks on) loads the rules only when
`gateway rules` succeeded:

```sh
#!/bin/sh
case "$1" in
start|connected|routes-changed|addresses-changed)
  rules=$(/usr/local/sbin/magrathea gateway rules -format pf) || exit 1
  printf '%s\n' "$rules" | pfctl -a magrathea -f - ;;
esac
```

`magrathea hooks -run routes-changed` runs the hooks once, for a test. `pfctl -a magrathea -sr` shows the rules.

## A server node as a gateway or an exit node

When the gate of the network is on, a server node (for example a lighthouse with a public address) can be a gateway
and an exit node. Then a host with a CA key forwards the traffic of other hosts.

```sh
magrathea admin node routing on                                         # critical: step-up, four-eyes
magrathea admin route put -name office -cidr 192.168.2.0/24 -gateway n1   # critical with a server node
magrathea admin exit put -name eu-1 -device n1                            # critical on a server node
magrathea admin node routing off       # the routes and exit nodes stay, but the nodes stop the routing
```

- `-gateway` and `-device` take the name of a device or of a server node. The lists show "server node".
- The node renews its certificate at once; on Linux its `magrathea nebula` sets forwarding and the table
  `magrathea`, as on a device. Tested in the VM test `node-routing`.
- The firewall mode and `-forward-other` also apply to the `magrathea nebula` of a server node. A server node does
  not report the warnings of the diagnosis to the frontends: read its log (`journalctl -u magrathea-server-nebula`).
- OpenBSD and FreeBSD: as on a device, Magrathea does not change pf and the forwarding
  ([pf](#pf-on-openbsd-and-freebsd)). Use the base rules of pf; `magrathea gateway rules -format pf` reads the file of
  the node (`/var/db/magrathea-server/nebula/current/routing.json`). A server node has no local hooks: load the rules
  again after each change of the routes, the exit nodes or the addresses, for example each minute with cron. The log
  is `/var/log/magrathea-server.log`. Not tested.

## Networks with older server nodes

- With a server node of release 0.49 or older, the certificate of an exit node has `0.0.0.0/0` and `::/0`. After the
  update of all server nodes, the exit node gets the certificate with only the public ranges at its next renewal.
