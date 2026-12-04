# Spike: nm-plugin

- Date: 2026-12-04
- Nebula version: 1.12.0 (patched, ADR-0040); NetworkManager 1.56.0, systemd-resolved (nixpkgs `nixos-26.05`)
- Test: `nix/tests/spike-nm-plugin.nix` (`vm-test spike-nm-plugin`; not part of `check`); the plugin:
  `spikes/nmplugin/plugin.py` (Python and dbus-python: the spike tests NetworkManager, not the Go code)

## Question

Plan 42 §3.2, before the code of the NetworkManager VPN plugin (release 0.36, step f):

1. Can a VPN plugin report the state "activated" without an IP configuration that NetworkManager then applies to the
   TUN of Nebula?
2. When the agent connects or disconnects without NetworkManager (the CLI, the tray), can the profile show the
   state? Which source of the state wins? What occurs at a refused disconnect and at a crash of the plugin?
3. Do GNOME Shell and KDE show a VPN connection of a plugin without an editor? (Not in this spike: a test by hand.)

## Method

One VM: NetworkManager, systemd-resolved, and a Nebula lighthouse in the unit `nebula-a` (the tun device `mg0` with
`10.87.0.1/16`, the link DNS `10.87.0.1` and `~home.internal`, as the agent sets it). The plugin is only the switch:
`Connect` starts `nebula-a`, `Disconnect` stops it. The `.name` file is in `/etc/NetworkManager/VPN/` (the NixOS
option `networking.networkmanager.plugins`), the D-Bus policy permits root to own
`org.freedesktop.NetworkManager.magrathea`. The profile: `nmcli connection add type vpn vpn-type
org.freedesktop.NetworkManager.magrathea vpn.data network=home`.

The reference is `mg0` with Nebula alone (addresses, routes of all tables, MTU, the link DNS, the main tables, the
global DNS). For each configuration that the plugin sends (the signals `Config` and `Ip4Config`), the test activates
the profile and compares. Then Q2: Nebula starts outside of NetworkManager; Nebula stops outside of NetworkManager;
the plugin refuses `Disconnect` (the admin setting `deny`, ADR-0066); `kill -9` of the plugin.

## Result

Found first: NetworkManager starts the plugin with an empty `PATH` (the plugin did not find `ip`).

`nmcli connection add` makes the profile without an editor plugin. Nebula alone: NetworkManager adopts `mg0` as
"connected (externally)" (a generated connection `mg0`) and changes nothing on it.

Q1, the configurations:

| `Config` (and `Ip4Config`) | Result | `mg0` | Other routes |
|----------------------------|--------|-------|--------------|
| `has-ip4` and `has-ip6` false, no gateway | refused: "The VPN service returned invalid configuration" | – | – |
| `tundev` `mg0`, an address, no gateway | refused (the same) | – | – |
| `tundev` `mg0`, `Ip4Config` with the address of `mg0`, a gateway | activated | changed: a second route `10.87.0.0/16 metric 50` | as below |
| no `tundev`, `has-ip4` false, `has-ip6` false, a gateway | activated | unchanged | as below |
| no `tundev`, `Ip4Config` only `never-default`, a gateway | activated | unchanged | as below |

The external gateway (`gateway` in `Config`) is necessary. For each value, NetworkManager adds two routes on the
device of the default route, with metric 50, and removes them at the deactivation:

```
10.0.2.2 dev eth0 proto static scope link metric 50
<gateway>/32 via 10.0.2.2 dev eth0 proto static metric 50
```

- A public address (for example a lighthouse) pins the traffic to it to the current default route.
- An overlay address (`10.87.0.2`) is wrong: the /32 route through `eth0` takes the traffic to that host away from
  `mg0`.
- `127.0.0.1`: the route is in the table `main`; the table `local` comes first and has `127.0.0.1`, so the route has
  no effect.

The DNS of NetworkManager ("DNS configuration did not change") leaves the link DNS of `mg0` and the global DNS as
they are.

Q2 (with the configuration "no `tundev`, no IP, a gateway"):

| Case | Profile | Nebula |
|------|---------|--------|
| Nebula starts without NetworkManager | stays inactive | runs |
| then the agent activates the profile (`nmcli connection up`; D-Bus `ActivateConnection`) | activated; the plugin sees that Nebula runs | not restarted |
| Nebula stops without NetworkManager while the profile is active (the plugin watches it and sends `StateChanged` stopped) | inactive; no automatic reconnect (10 s) | stopped |
| `Disconnect` refused (a D-Bus error from the plugin) | inactive: NetworkManager ignores the error | **still runs** |
| `kill -9` of the plugin | inactive; the routes of the gateway go | still runs (the agent owns it) |

## Decision

- Q1: yes. The plugin sends `Config` with no `tundev`, `has-ip4` and `has-ip6` false, and the gateway `127.0.0.1`;
  NetworkManager does not touch `mg0`, its routes or its DNS. Not `tundev` and not an overlay address.
- Q2: the agent is the source of the state. NetworkManager does not follow the agent alone, and it ignores a refused
  disconnect and the crash of the plugin. Thus the agent keeps the profile equal to its own state: when the tunnel
  is up and the profile is not active (a connect by the CLI or the tray, a refused disconnect, a crash of the
  plugin), the profile is activated through D-Bus; the plugin then only reports "started". When the agent
  disconnects, the plugin reports "stopped". Who activates: the tray (ADR-0072), because the polkit defaults of
  NetworkManager give `network-control` to the user of the active session, and a system user (the agent) needs the
  password of an admin.
- The Go plugin calls no programs (empty `PATH`): only the agent socket.
- Q3 stays a test by hand (plan 14).
- ADR-0072 records the design with these results (question 309), before the code.

## Effect on ADRs and ideas

- ADR-0072 (new): the design of the plugin (plan 42 §3.1) with the configuration of Q1 and the state rules of Q2.
- ADR-0066 (the switch): a refused disconnect through NetworkManager shows "disconnected" for a short time, then the
  tray activates the profile again; the menu of NetworkManager has no field for the reason, so the tray and the
  notification give it.
- ADR-0069 (polkit): NetworkManager starts the plugin as root, so the agent does not know the user who switched
  through the menu. Question 353.
- No idea changes.
