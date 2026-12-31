# Client settings

The admin sets client settings in layers: the network, a profile or a group, a device. The user can change a
setting on the device when the admin permits it ([Override rules](#override-rules)). The
[network document](config.md) can contain the settings of the network, the profiles and the groups (the type
`settings`).

```sh
magrathea admin setting set -group remote -rule locked tun.mtu 1400   # locked: high; else medium
magrathea admin setting list                                           # all layers
magrathea admin setting list -device laptop                            # the effective settings and their source
magrathea admin setting clear -group remote tun.mtu
```

The user changes the settings on the device with `magrathea settings` (refer to
[Daily use](../user/daily-use.md#settings)).

## Override rules

The override rule (`-rule`) of a setting tells what the user of the device can do:

- `simple`: the user can change it.
- `advanced`: the user can change it only in the advanced mode.
- `locked`: the user can not change it on the device. The lock removes the value of the user.

A `locked` setting is a change of risk high; else the risk is medium. With the grant of the locked settings, a lock on
a device of a user applies only after the device accepts it (refer to
[The grants of a device](device-grants.md#the-grants-of-a-device)).

**A rule is not a security control: the user controls the device.**

In the layer of the profiles and groups, the highest `-priority` wins, then the profile, then the first group name. The
review warns about two values with the same priority.

## All settings

| Key | Default | Values | Rule | Meaning |
|-----|---------|--------|------|---------|
| `connection.end_session` | `off` | `on`, `off` | simple | End the network access at a disconnect: only with a confirmation limit of 24 hours or shorter (the next items). Not a control. |
| `connection.user_disconnect` | `allow` | `allow`, `deny` | simple | The user may disconnect the device; `deny` keeps it always on (the next items). |
| `debug.capture` | `allow` | `allow`, `deny` | simple | The user may start a local diagnostic capture on the device (the next items). Not a control. |
| `dns.mode` | `split` | `split`, `full`, `off` | advanced | `split`: only the overlay zone; `full`: all names to `dns.servers`; `off`: Magrathea does not change the DNS. |
| `dns.search` | `[]` | up to 8 DNS names | advanced | The search domains of the overlay link. |
| `dns.servers` | `[]` | up to 4 IP addresses | advanced | The DNS servers of the mode `full`. |
| `exit.dns` | `default` | `default`, `servers`, `keep` | advanced | The DNS while an exit node is in use: `servers` sends all names to `dns.servers` (the default when there are servers); `keep` (refer to [Routing](routing.md#exit-nodes)). |
| `exit.kill_switch` | `default` | `default`, `on`, `off` | advanced | `default`: on for the mode `required`, else off. |
| `exit.local_network` | `allow` | `allow`, `block` | simple | `block`: the local network goes through the exit node too. |
| `exit.mode` | `off` | `off`, `optional`, `default-on`, `required` | locked, only the admin | The exit node mode (the exit offers are this layer). |
| `exit.nodes` | `[]` | up to 16 names of exit nodes | locked, only the admin | The exit nodes that the network offers. |
| `exit.selection` | `default` | `default`, `off`, or the name of an exit node | simple | The exit node in use. |
| `listen.advertise` | `[]` | up to 4 `host:port` | locked, only the admin | The public addresses of the device (a port forward to `listen.port`), for the lighthouses. |
| `listen.port` | `0` | 0 to 65535 | locked, only the admin | The UDP port of Nebula on the device; `0`: random. |
| `log.level` | `info` | `error`, `warning`, `info`, `debug` | simple | The log level of Nebula. |
| `punchy` | `on` | `on`, `off` | advanced | `off`: Nebula does not punch holes for direct paths (refer to [Server nodes](server-nodes.md#direct-paths-first)). |
| `relay.use` | `on` | `on`, `off` | advanced | `off`: the device does not use the relays, and other devices do not reach it through them (refer to [Server nodes](server-nodes.md#relays)). |
| `routes.additional` | `[]` | up to 16 networks (CIDR) | advanced | Networks through the exit node in use, also without the full tunnel. |
| `routes.excluded` | `[]` | up to 16 networks (CIDR) | advanced | Networks that do not go through the exit node. |
| `routes.forced` | `[]` | up to 32 names of routes | advanced | Routes through the overlay also when their network is a local network of the device (refer to [Routing](routing.md#subnet-gateways)). |
| `routes.unused` | `[]` | up to 32 names of routes | advanced | Routes that the device does not use. |
| `tun.mtu` | `1300` | 1280 to 9000 | advanced | The MTU of the Nebula interface. |

The column "Rule" is the default [override rule](#override-rules). In the command, separate the items of a list
(`[]`) with commas (`magrathea admin setting set -network dns.servers 192.0.2.53,192.0.2.54`).

## Connect and disconnect

- `connection.user_disconnect`: `allow` lets the user disconnect the device (`magrathea disconnect`); `deny` keeps
  it always on. On a device with `exit.mode required` or the kill switch on, the default is `deny`, unless an admin
  sets the key. Example: `magrathea admin setting set -network -rule locked connection.user_disconnect deny`.
  - The agent knows the value from its last configuration: a lock that comes while a device is disconnected applies
    at its next connect.
  - **It is not a security control: root on the device can always stop Nebula.**
- `connection.end_session`: with `on`, an explicit disconnect of the user ends the network access on this device. The
  device must then log in again. Example: `magrathea admin setting set -network -rule locked connection.end_session on`.
  - The setting has an effect only with a confirmation limit of 24 hours or shorter on the device.
  - All frontends count as an explicit disconnect: the CLI, the TUI, the tray, the web GUI, the NetworkManager menu
    and the Android app. A sleep, a reboot, a loss of the network or a stop by the operating system does not end the
    network access.
  - After the next connect, the device reaches only the server nodes and the login. A login on the device (the user of
    the agent, a member of `magrathea-users`, or the user who joined) starts the network access again at once. The
    user sees the messages in [Daily use](../user/daily-use.md#connect-and-disconnect). Before the connect, the status
    shows "Network access ended at the disconnect. Connect, then log in on this device to start it again.".
  - **It is not a control: a modified client keeps its certificate until the end of the network access.**

## The local diagnostic capture

`debug.capture`: `allow` lets the user of the device start a local diagnostic capture
([The local diagnostic capture](capture.md)); `deny` refuses a start, and stops a capture that runs. The
file of an earlier capture stays until the user deletes it. Example:
`magrathea admin setting set -network -rule locked debug.capture deny`.

**It is not a security control: root on the device can capture the same data with other tools.**

## A device behind a port forward

`listen.port` and `listen.advertise` are for a device behind a port forward of its router (for example a home
server). Only the admin sets them (risk medium; locked: high). `listen.advertise` is the public address with the port
of the forward; the device reports it to the lighthouses.

```sh
magrathea admin setting set -device homeserver listen.port 4243
magrathea admin setting set -device homeserver listen.advertise home.example.org:4243
```

- Open the port in the firewall of the host.
- On Linux, Nebula starts again when the port changes (some seconds without tunnels). On Android, the new port
  applies at the next start of the VPN.
- The kill switch and the full tunnel work with a fixed port.

## DNS

- `dns.mode full` (with `dns.servers`): systemd-resolved sends all names to the stub resolver of the agent. It
  answers the overlay zone and sends the other names to these servers. Write a policy rule that lets the devices
  reach the servers (udp/53, tcp/53); the review warns when it is missing.
- In the mode `split`, `dns.search` can only have the zone and names in it.

## The posture report

Each agent reports its effective settings and the values of the user, with each new configuration and each hour.
`magrathea admin device list`, the TUI and MCP show "custom settings" for a device with the advanced mode or a value of
the user. This is information only: the user controls the device.

## Tests

- Tested on NixOS: the settings (VM test `settings`), `connection.user_disconnect` (VM test `switch`), a fixed port
  with the kill switch and the full tunnel (VM test `gateway-exit`), a capture (VM test `debug-mode`).
- `connection.end_session`: tested in the VM tests `auto-restricted` (the CLI) and `nm-plugin` (the NetworkManager
  menu). Not tested: the disconnect in the TUI, the tray, the web GUI and the Android app, and the devices on macOS,
  Windows, OpenBSD and FreeBSD.
- `debug.capture deny`: tested only in the unit tests of the agent.

## Networks with older server nodes

A key applies only when all server nodes have this release or later:

- `punchy`: 0.28.
- `connection.user_disconnect`: 0.33.
- `connection.end_session`: 0.55. An agent before release 0.55 ignores the key.
- `debug.capture`: 0.59. An agent before release 0.59 ignores the key.
