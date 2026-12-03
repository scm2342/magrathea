# Client settings

The admin sets client settings in layers: the network, a profile or a group, a device. The user can change a
setting on the device when the admin permits it. The VM test `settings` covers it on NixOS. The design is in
[plan 10](../../plans/10-network-services-and-client-settings.md).

```sh
magrathea admin setting set -group remote -rule locked tun.mtu 1400   # locked: high; else medium
magrathea admin setting list                                           # all layers
magrathea admin setting list -device laptop                            # the effective settings and their source
magrathea admin setting clear -group remote tun.mtu
```

- Settings: `exit.selection`, `exit.kill_switch`, `exit.local_network`, `exit.mode` and `exit.nodes` (the exit
  offers are this layer), `routes.unused`, `routes.excluded`, `routes.additional`, `tun.mtu`, `log.level`,
  `dns.mode`, `dns.servers`, `dns.search`; from release 0.15 `exit.dns` (the DNS while an exit node is in use,
  refer to [Routing](routing.md#exit-nodes)), `relay.use` (`off`: the device does not use the
  relays, refer to [server nodes](server-nodes.md#relays)), `routes.forced` (routes through the overlay also on
  a local network with the same prefix, refer to [Routing](routing.md#subnet-gateways)), and `listen.port` and
  `listen.advertise` (refer to the next item); from release 0.28 `punchy` (`off`: the device does not punch holes
  for direct tunnels; refer to [Server nodes](server-nodes.md#direct-paths-first-release-028); the setting needs
  release 0.28 on all server nodes; before release 0.30 the agent kept `punch` and `respond` of the node on, S-34);
  from release 0.33 `connection.user_disconnect` (refer to the next item).
- `connection.user_disconnect` (release 0.33, ADR-0066): `allow` (the default) lets the user disconnect the device
  (`magrathea disconnect`); `deny` keeps it always on. On a device with
  `exit.mode required` or the kill switch on, the default is `deny`, unless an admin sets the key. Example:
  `magrathea admin setting set -network -rule locked connection.user_disconnect deny`. The agent knows the value
  from its last configuration: a lock that comes while a device is disconnected applies at its next connect. It is
  not a security control: root on the device can always stop Nebula. The setting needs release 0.33 on all server
  nodes (the gate). Tested in the VM test `switch`.
- `listen.port` and `listen.advertise` (from release 0.15; only the admin; risk medium, locked: high): a device
  behind a port forward of its router (for example a home server). `listen.port` is the UDP port of Nebula on the
  device (default `0`: random); `listen.advertise` is the public address with the port of the forward (a list of
  `host:port`), which the device reports to the lighthouses. Example:
  `magrathea admin setting set -device homeserver listen.port 4243` and
  `magrathea admin setting set -device homeserver listen.advertise home.example.org:4243`. On Linux, Nebula starts
  again when the port changes (some seconds without tunnels); on Android, the new port applies at the next start of
  the VPN. Open the port in the firewall of the host. The kill switch and the full tunnel work with a fixed port
  (VM test `gateway-exit`).
- `dns.mode full` (with `dns.servers`): systemd-resolved sends all names to the stub resolver of the agent; it
  answers the overlay zone and sends the other names to these servers. Write a policy rule that lets the devices
  reach the servers (udp/53, tcp/53); the review warns when it is missing. In the mode `split`, `dns.search` can
  only have the zone and names in it.
- Override rules (`-rule`): `simple` (the user can change it), `advanced` (only in the advanced mode), `locked` (not
  on the device; the admin's lock removes the value of the user). A rule is not a security control: the user
  controls the device.
- In the layer of the profiles and groups, the highest `-priority` wins, then the profile, then the first group
  name. The review warns about two values with the same priority.
- The posture report: each agent reports its effective settings and the values of the user (with each new
  configuration and each hour). `magrathea admin device list`, the TUI and MCP show "custom settings" for a device
  with the advanced mode or a value of the user. This is information only: the user controls the device.

The user changes the settings on the device with `magrathea settings` (refer to
[Daily use](../user/daily-use.md#settings)).
