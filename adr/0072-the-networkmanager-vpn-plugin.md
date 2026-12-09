# ADR-0072: The NetworkManager VPN plugin

- Status: Accepted (the design: question 301; the authorization: question 353; the technical defaults from the spike
  nm-plugin: the agent, 2026-12-04); the rule of `Disconnect` for a deactivation by NetworkManager itself: superseded
  by ADR-0084
- Date: 2026-12-04

## Context

On a Linux desktop, the user switches the VPN connections in the network menu of the desktop (GNOME Shell, KDE).
Magrathea has its own switch "connected / disconnected" (ADR-0066) in the CLI, the tray and the web GUI. Plan 42 §3
(question 301) puts the switch also into the menu of NetworkManager with a VPN plugin, and keeps Nebula, its TUN, its
routes and its DNS (plan 21) under the control of the agent (ADR-0009). Question 309: this ADR comes after the spike
(`plans/spikes/nm-plugin.md`). The results of the spike that decide the design:

- NetworkManager activates a VPN connection only with an external gateway. With the TUN (`tundev`) or an address,
  it adopts `mg0` and adds its own routes. With no `tundev`, no IP configuration and a gateway, it does not touch
  `mg0`, its routes or its DNS. It always adds a host route to the gateway through the default route (metric 50).
- NetworkManager does not follow the agent: a connect outside of it, a refused disconnect (it ignores the error of
  `Disconnect`) and a crash of the plugin leave the profile inactive while Nebula runs.
- NetworkManager starts the plugin as root with an empty `PATH`.
- Polkit of NetworkManager: the user of the active local session may activate connections (`network-control`) and
  change the own connections (`settings.modify.own`) without a password; a system user without a session needs the
  password of an admin.

## Decision

- **The plugin**: `magrathea nm-plugin`, a D-Bus service in pure Go (`github.com/godbus/dbus/v5`), the interface
  `org.freedesktop.NetworkManager.VPN.Plugin` with the name `org.freedesktop.NetworkManager.magrathea`. The package
  `magrathea` (not the minimal `magrathea-agent`) installs the `.name` file (`/usr/lib/NetworkManager/VPN/`) and the
  D-Bus policy (only root owns the name). No editor plugin: the profile has no settings to edit.
- **Only a client of the agent socket**: `Connect` is `SetConnected(true)`, `Disconnect` is `SetConnected(false)`
  (ADR-0066). The plugin has no key and no configuration of Nebula, and it calls no programs. It reports
  `has-ip4` and `has-ip6` false, no `tundev`, and the gateway `127.0.0.1` (the route to it is in the table `main`,
  the table `local` comes first: the route has no effect). It reports "started" when the tunnel of the agent is up,
  and "stopped" when the agent reports the tunnel down (the status of the agent socket).
- **Who can switch** (question 353, the owner): the agent accepts the switch from the plugin (root). The polkit action
  `org.freedesktop.NetworkManager.network-control` decides who can use the menu; the setting
  `connection.user_disconnect` of the network still applies (the agent enforces it, ADR-0066). The profile has
  `connection.permissions` with one user, so NetworkManager shows it and switches it only for that user (and root).
  S-132 (SR-2026-12-05): another user can add an own profile with the service type of Magrathea; thus the plugin
  switches only for the one user of `connection.permissions` of the profile (`SetConnectedRequest.for_user`), and the
  agent accepts it only from root and applies the rule of the joiner to that user (without polkit).
  The documentation says that an admin who restricts `org.magrathea.agent.switch` must also restrict NetworkManager.
- **The profile and its state come from the tray** (`magrathea tray`, ADR-0061): it runs in the session of the user,
  so the defaults of NetworkManager permit it without a password; the agent (a system user) gets no polkit rule for
  NetworkManager. The tray adds the profile (type `vpn`, the name of the network, `connection.permissions` with its
  own user, no autoconnect) when the device is joined, NetworkManager runs, the plugin is installed and the agent
  permits this user the switch. The tray removes it at "Forget network" and when the device is not joined. A user
  who deletes the profile turns it off: the tray records it and does not add it again.
- **The agent is the source of the state**: when the tunnel is up and the profile is not active (a connect by the
  CLI or the tray, a refused disconnect, a crash of the plugin), the tray activates the profile. When the tunnel goes
  down, the plugin reports "stopped". A refused disconnect thus shows "disconnected" for a short time in the menu;
  the tray gives the reason in a notification (the menu has no field for it).
- The NixOS module gets an option for the plugin (`networking.networkmanager.plugins`).

## Consequences

- The user switches Magrathea in the network menu of the desktop, with the same rules of the network as in the tray.
- Without the tray, the menu can show "disconnected" while the tunnel is up (until the tray runs). The tray starts
  with the session (XDG autostart, plan 42 §2.2), so this occurs only when the user stops it.
- NetworkManager adds a host route to `127.0.0.1` and one to the gateway of the default route while the profile is
  active (metric 50); both have no effect on the traffic.
- Attackers (plan 39): A7a (another OS user): the menu does not give a switch to another user, because the profile
  has the permissions of one user; a local admin who changes the polkit rules of NetworkManager can give the switch
  to others (as with the rules of Magrathea). The switch is not a security control (ADR-0014). The plugin runs as
  root: it reads only the D-Bus calls of NetworkManager and calls only the agent socket; a fault in it can not change
  the keys or the configuration of Nebula.
- Tests: the VM test `nm-plugin` (a user with an active session: the autologin of a getty), the menus of GNOME and KDE
  by hand (plan 14).

## Related ideas

- IDEA-0033 (the external mode): not changed; the plugin needs the agent.
- None other.
