# Overlay DNS

With systemd-resolved, each device resolves the names of the overlay zone (`<network>.internal`, for example
`home.internal`). The VM test `dns` covers the whole path on NixOS; other distributions are not tested. The admin
records can also be part of the network document in git, as the type `dns` (refer to
[The network configuration as a document](config.md)).

## Names

- `<device>.<login>.<zone>` for the devices of users (for example `laptop.alice.home.internal`), `<device>.<zone>`
  for the devices of profiles, `<node>.<zone>` for the server nodes, and the admin records.
- A device knows only the names of the hosts that it can reach under the policy, its own names, the server nodes and
  the admin records.
- The names resolve also when no server node is reachable: the agent has the zone view of the last configuration.

## Admin records

```sh
magrathea admin dns record add -name gitlab -type A -value 10.87.0.30     # gitlab.<zone>; -ttl 300
magrathea admin dns record list
magrathea admin dns record remove gitlab
```

`-type` is `A`, `AAAA` or `CNAME`; the name is relative to the zone. An admin record hides an automatic name with
the same name.

## How it works on a device

- The agent answers the zone on its overlay address, port 53. `magrathea nebula` tells systemd-resolved to send only
  the zone there (a polkit rule permits this to the user `magrathea-nebula`; `magrathea install` and the NixOS
  module install it). In `magrathea up`, root does it. All other names use the normal resolver of the device.
  The agent answers only queries from this host and from the overlay networks; a host of the local network gets no
  answer.
- With the client setting `dns.mode full` (refer to [Client settings](client-settings.md)), all names go to the stub
  resolver, and it sends the other names to the DNS servers of the admin. It sends at most 256 queries at the same
  time; over this limit a query gets SERVFAIL. The Android app has similar limits and drops the query: the client
  asks again.
- On macOS, the agent answers on port 15353 (macOS gives a port below 1024 on one address only to root), and `magrathea
  nebula` (root) writes the file `/etc/resolver/<zone>` with this port instead, and removes it when Nebula stops. Each
  local user can open a port above 1023: root writes the file only while the user of the agent holds the port on each
  overlay address, and removes it when another user holds it. The mode `full` covers only the names of the zone on a
  Mac; the review warns about it.
- `magrathea status` shows the state (`DNS:`). To turn it off on a device: `magrathea agent -dns=false`, or the
  NixOS option `services.magrathea.agent.dns = false`.
- The host of a server node also resolves the zone: its own names and the hosts that the node can reach under the
  policy. The node answers on its overlay address, port 53. To turn it off: `magrathea server run -dns=false`, or
  the NixOS option `services.magrathea.server.dns = false`.
