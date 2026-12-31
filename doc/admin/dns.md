# Overlay DNS

With systemd-resolved, each device resolves the names of the overlay zone (`<network>.internal`, for example
`home.internal`). You can add your own records (admin records). When a name does not resolve, refer to
[Check or turn off DNS](#check-or-turn-off-dns).

## Names

- `<device>.<login>.<zone>` for the devices of users (for example `laptop.alice.home.internal`), `<device>.<zone>`
  for the devices of profiles, `<node>.<zone>` for the server nodes, and the admin records.
- The names of devices, server nodes and WireGuard peers are unique in the network. A login and such a name also
  exclude each other: a new login can not be the name of a device, a node or a peer. A new name of a device, a node or
  a peer can not be a login, also not the login of a removed user. Names that were equal before stay.
- **A device knows only its own names, the names of the hosts that it can reach under the policy, the server nodes and
  the admin records.**
- The names also resolve when no server node is reachable: the agent has the zone view of the last configuration.
- A full name has at most 253 characters. The agent leaves out a record that is not valid (for example a longer
  name) and writes a warning into its log; the other names of the zone view stay.
- A name that has no record but has names below it gets an empty answer (NODATA), not "no such name" (NXDOMAIN).

## Admin records

```sh
magrathea admin dns record add -name gitlab -type A -value 10.87.0.30     # gitlab.<zone>; -ttl 300
magrathea admin dns record list
magrathea admin dns record remove gitlab
```

`-type` is `A`, `AAAA` or `CNAME`. The name is relative to the zone. An admin record hides an automatic name with the
same name. The admin records can also be in the network document in git, as the type `dns`
([The network configuration as a document](config.md)).

### Wildcard records

A wildcard record has the name `*.<parent>`, for example for a reverse proxy:

```sh
magrathea admin dns record add -name '*.apps' -type A -value 10.87.0.30   # each name below apps.<zone>
```

- Each name below the parent that has no record of its own gets the records of the wildcard, also with more labels
  (`a.b.apps.<zone>`). A name with its own record wins. The parent itself, and a name that has only names below it,
  get no answer of the wildcard.
- Only `A` and `AAAA`. The `*` is the full first label; `*.<name>` only.
- Not directly below the zone (`*`), and not below a login, a device, a server node or a Kubernetes cluster label.
- A wildcard owns its subtree: no other owner can have a name at or below the parent. The state refuses a wildcard
  when a Kubernetes Service has a name there. Later, it refuses a name of a Service, a device, a node or a login there.
  Admin records below the parent are permitted (the same owner).
- A search domain (`dns.search`, refer to [Client settings](client-settings.md)) at or below the parent of a wildcard
  is refused, and the opposite: each name of one label would then resolve to the wildcard.
- Only an agent that reads wildcards gets the record. `magrathea admin dns record list` shows the number of active
  devices with an older agent; they do not get the record. The server nodes get it.

## Check or turn off DNS

- To see the state on a device: `magrathea status` (the line `DNS:`).
- To turn DNS off on a device: `magrathea agent -dns=false`, or the NixOS option `services.magrathea.agent.dns =
  false`.
- To turn DNS off on a server node: `magrathea server run -dns=false`, or the NixOS option
  `services.magrathea.server.dns = false`.

The host of a server node also resolves the zone: its own names and the hosts that the node can reach under the
policy. The node answers on its overlay address, port 53.

## How it works on a device

The diagram shows which name goes to which resolver on Linux, in the mode `split` (the default) and in the mode
`full` (also while an exit node is in use and `dns.servers` has a server, refer to
[Routing](routing.md#exit-nodes)):

```mermaid
flowchart LR
    A["Application"]
    R["systemd-resolved"]
    S["Stub resolver of the agent<br/>check: query from this host or the overlay"]
    L["Usual resolver of the device"]
    D["DNS servers of the admin"]
    A --> R
    R -->|"the names of the zone"| S
    R -->|"other names, mode split"| L
    R -->|"other names, mode full"| S
    S -->|"other names, mode full"| D
```

- The agent answers the zone on its overlay address, port 53. `magrathea nebula` tells systemd-resolved to send only
  the zone there. A polkit rule permits this to the user `magrathea-nebula`; `magrathea install` and the NixOS module
  install the rule. In `magrathea up`, root does it.
- **The agent answers only queries from this host and from the overlay networks.** A host of the local network gets no
  answer. On Linux, the agent also drops a UDP query that comes in on an interface other than the Nebula interface or
  loopback. Thus a host of the local network can not send a query with a false overlay source address.
- With the client setting `dns.mode full` ([Client settings](client-settings.md)), the stub resolver sends the other
  names to the DNS servers of the admin (`dns.servers`). It sends at most 256 concurrent queries; over this limit, a
  query gets SERVFAIL. A UDP client gets at most the size of its query (512 bytes without EDNS) and the TC flag; it then
  asks again over TCP. The Android app has similar limits and drops the query; the client asks again.

## macOS

The agent answers on port 15353, because macOS gives a port below 1024 on one address only to root.
`magrathea nebula` (root) writes the file `/etc/resolver/<zone>` with this port, and removes it when Nebula stops.
Each local user can open a port above 1023. Thus root writes the file only while the user of the agent holds the port
on each overlay address, and removes it when a different user holds it. On a Mac, the mode `full` covers only the
names of the zone; the review warns about it.

## Windows

The service `Magrathea` sets a rule of the Name Resolution Policy Table (NRPT) for the zone while the agent listens on
port 53 of the overlay address, and removes it when Nebula stops (also at its start, after an unclean end). Refer to
[Windows](../installation/windows.md).

## OpenBSD and FreeBSD

The agent and the server node answer on port 15353 of the overlay addresses: the systems give a port below 1024 only
to root. When unbound runs with its control socket, `magrathea nebula` adds the zone to it at runtime
(`unbound-control forward_add`, and a transparent local zone with the same name) and removes it when Nebula stops. It
changes no file. As on macOS, the zone goes to unbound only while the user of the agent holds the port on each overlay
address.

- FreeBSD: `local_unbound` (`sysrc local_unbound_enable=YES`, `service local_unbound start`); the program is
  `local-unbound-control`.
- OpenBSD: `unbound` of the base system (`rcctl enable unbound`, `rcctl start unbound`), and `nameserver 127.0.0.1` in
  `/etc/resolv.conf`; the program is `unbound-control`.
- OpenBSD with DHCP or SLAAC: `resolvd` writes the name servers of the local network into `/etc/resolv.conf`, before
  `127.0.0.1`. Then the names of the zone go to the DNS of the local network. Stop it (`rcctl disable resolvd`,
  `rcctl stop resolvd`) and keep only `nameserver 127.0.0.1`; unbound resolves the other names itself. Not tested (the
  tests ask unbound directly).
- Without unbound, the names of the zone do not resolve on the host. `magrathea status` tells it (`DNS:`), and a
  resolver of your own can forward the zone to `<overlay address>@15353`.
- The agent runs no program on these systems: `magrathea nebula` writes the result of each step into
  `/var/run/magrathea/dns-status.json`, and the web GUI, the TUI and MCP show it (no result when it is older than 2
  minutes).
- The client setting `dns.mode full` covers only the names of the zone; the other names use the DNS of the host. The
  review warns about it.
- After a restart of unbound, `magrathea nebula` adds the zone again within some seconds.

## Tests

The VM test `dns` covers the whole path on NixOS. Other Linux distributions are not tested.

## Networks with older server nodes

- A login and the name of a device, a node or a peer exclude each other only when all server nodes have release 0.51
  (the feature gate `check/login-names`).
- A wildcard record needs release 0.51 on all server nodes (the feature gate `dns/wildcard`).
