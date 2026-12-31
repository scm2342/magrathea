# Local hooks

A local hook is a program of the host admin. `magrathea hooks` runs it at an event of the agent. Examples: load
firewall rules for the Nebula interface when the device connects, or start a service only with the overlay. The hooks
are local files of root. The network can not start, name, change or send a hook: Magrathea does not run code of the
network on a host.

Platforms: Linux with systemd, Alpine (OpenRC), macOS, OpenBSD and FreeBSD. A server node on OpenBSD or FreeBSD has
no hooks.

## Turn it on

The service `magrathea-hooks.service` is off by default.

- NixOS: set `services.magrathea.hooks.enable = true;`. Give the hooks with `environment.etc` and a `mode`: a file
  without a mode is a link into the Nix store, and the service does not run links. `services.magrathea.hooks.path`
  adds programs to the `PATH` of the hooks (coreutils, nftables, iproute2 and systemd are in it).

  ```nix
  services.magrathea.hooks.enable = true;
  environment.etc."magrathea/hooks.d/50-local" = {
    mode = "0755";
    text = ''
      #!/bin/sh
      case "$1" in
        connected) logger "magrathea: connected" ;;
      esac
    '';
  };
  ```

- `magrathea install` and the packages: run `sudo systemctl enable --now magrathea-hooks.service`.
- Alpine: `magrathea service` runs the hooks as its child. Add `-hooks` to `MAGRATHEA_SERVICE_ARGS` in
  `/etc/conf.d/magrathea` (for example `MAGRATHEA_SERVICE_ARGS="-hooks"`), then run `rc-service magrathea restart`.
  The hooks get the restrictions of the service: no new privileges, and only the root capabilities that the service
  keeps. `CAP_NET_ADMIN` is one of them; `CAP_SYS_ADMIN` (for example a mount) is not. The log of the hooks is in
  syslog, with the service.
- macOS: run `sudo magrathea install -hooks`. The launchd daemon then runs `magrathea service -hooks`, and the service
  runs the hooks as root. `sudo magrathea install -hooks=false` turns them off. `sudo magrathea install` without the
  flag (for example after `brew upgrade`) keeps the choice. The log of the hooks is in `/var/log/magrathea.log`. A
  hook on a Mac uses the programs of macOS (`pfctl` for firewall rules; the interface: refer to
  [The input](#the-input)).
- OpenBSD and FreeBSD: run `magrathea install -hooks` as root. The rc.d service then runs `magrathea service -hooks`,
  and the service runs the hooks as root. `magrathea install -hooks=false` turns them off; `magrathea install` without
  the flag keeps the choice. The log of the hooks is in `/var/log/magrathea.log`. The Nebula device is in the interface
  group `magrathea`: a pf hook uses the group (refer to [pf](routing.md#pf-on-openbsd-and-freebsd)).

### Test your hooks

1. To see the input of the current state, run `sudo magrathea hooks -print`.
2. To run the hooks once with the current state, run `sudo magrathea hooks -run connected`.
3. Read the log of the hooks: `journalctl -u magrathea-hooks` on Linux with systemd; on Alpine, macOS, OpenBSD and
   FreeBSD, the log of the service (above).

## The hooks

For each event, the service runs each file of `/etc/magrathea/hooks.d/`, one after the other, in the order of the
names. One script can do all. A package, the NixOS module and you can each add a file (for example `10-firewall`,
`90-notify`). A hook must ignore the events that it does not know: a later release can add events.

The service runs a file only when all of these conditions are true. Else it logs the reason and does not run the file
(`journalctl -u magrathea-hooks`; on Alpine, macOS, OpenBSD and FreeBSD, the log of the service):

- The name has only letters, digits, `-` and `_` (no `.bak`, no `.dpkg-old`, no `~`).
- It is a regular file (not a link), root owns it, root can run it, and the group and the others can not write it.
- Root owns each directory above it, and the group and the others can not write the directory. When the directory
  (or a directory above it) is a link, the service checks the real path and runs the hooks from there.

A hook runs as root, with a timeout of 30 seconds (`magrathea hooks -timeout`). After the timeout, the service stops
the hook and its children. A hook that fails or runs too long does not stop the next hook. The agent does not wait
for the hooks.

## The input

- `argv[1]`: the name of the event.
- The environment: only `PATH` and `MAGRATHEA_HOOK_VERSION` (now `1`).
- stdin: the event as one JSON object. A new version can add fields; the meaning of a field does not change.

| Event | When |
|-------|------|
| `start` | the service started: the current state |
| `connected` | Nebula runs and the device is connected |
| `disconnected` | the user disconnected the device, or Nebula stopped |
| `addresses-changed` | the overlay addresses of the certificate in use changed |
| `routes-changed` | the routes of this host as a gateway, or its role as an exit node, changed |
| `exit-changed` | the exit node that this device uses changed |

The service reads the status of the agent at least each 30 seconds, so an event can come up to 30 seconds late. The
rules that a hook loads come after the event. When the rules protect the host (the firewall modes `protect` and
`off`), load a ruleset that fails closed at the boot (for example with `nftables.service`), and let the hooks only
change it. When one status read has more events, `disconnected` comes first and `connected` last.

```json
{
  "version": 1,
  "event": "routes-changed",
  "time": "2026-12-10T12:00:00Z",
  "device": "gw1",
  "network": "home",
  "connected": true,
  "interface": "mg0",
  "addresses": ["10.87.0.5"],
  "exit": {"name": "home", "kill_switch": false, "block_local_network": false},
  "gateway": {
    "overlay": ["10.87.0.0/16"],
    "routes": [{"name": "office", "networks": ["192.168.10.0/24"], "nat": true, "site_connections": false}],
    "exit_node": false
  }
}
```

- `interface`: not on a Mac, because Nebula takes the next free `utun` device there. A hook on a Mac finds the device
  by an address of `addresses`, for example
  `ifconfig | awk -v a="$addr" '/^utun/{i=$1} $1=="inet" && $2==a {sub(":","",i); print i}'`.
- `exit`: only when this device uses an exit node. `firewall_mode` is in it only when the firewall mode of this host
  is not `managed`. With `off`, Magrathea does not enforce the kill switch: your rules do.
- `gateway`: only when this host is a gateway (`routes`) or an exit node (`exit_node`). `nat: false` is a route with
  `-routed`. With the firewall mode `protect` or `off`, these are the data for your own rules (refer to
  [Routing](routing.md#the-firewall-of-a-gateway-or-an-exit-node)).

The values come from the agent, which runs without privileges. The service checks them before a hook runs:

- The names (`device`, `network`, `exit.name`, the routes) are DNS labels.
- The addresses and networks have a prefix length (the addresses of the device do not).
- `interface` is an interface name.

When a value fails the check, no hook runs, and the log gives the reason. Still, quote each value in your scripts,
and do not give a value to `eval` or `sh -c`. The service reads at most 1 MiB of `routing.json` of the agent. It keeps
at most 2 KiB of the output of a hook for the log.

## Tests

The VM test `gateway-exit` covers the hooks on NixOS, the VM test `pkg-alpine` covers them on Alpine, and the level B
tests of the BSDs cover them on OpenBSD and FreeBSD (a pf hook). The hooks on macOS are not tested on a Mac.
