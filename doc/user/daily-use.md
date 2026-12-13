# Daily use

This page is for the users of a device. It tells how to see the status, connect and disconnect, and forget the
network. It also tells about the names, the exit node, the settings and the debug mode.

## The status of your device

```sh
magrathea status         # with magrathea up
sudo magrathea status    # with the systemd installation or NixOS
```

`status` shows the device, its overlay addresses, its certificates (and which one is in use), the tunnels of Nebula
(how many are direct and how many go through a relay) and the state of the overlay DNS.
`magrathea status -peers` also lists each tunnel: the peer, its overlay addresses, and the path: `direct` (with the
underlay address of the peer), `via n1` (through the relay of the server node n1, for example when both devices are
behind NAT), or `no path yet`. The TUI, the web GUI ("This device") and MCP (`device_status`) show the path too.
The line `Manifest:` shows when the voters last confirmed the list of server nodes of your device; a warning after
7 days means: tell your admin. A line `Update:` means that your version of Magrathea is too old for the network:
install the new release before the date that it shows, else the device gets no new certificate after that date
("NECESSARY NOW": at once). The TUI and the GUI show the device, its
certificates and the same update notice on the page "This device".

The device continues to operate when no server node is reachable: the agent renews the certificates when a node
is reachable again. If the device was offline for a long time, it uses its bootstrap certificate to get a new one.

A line `Confirm:` (the TUI and the web GUI: the same text; the Android app: the card "Confirm
this device") means that the network wants you to log in on this device: after a long time without use (the idle
limit, by default 30 days), or at the latest every 180 days (the confirmation limit). Log in on the device
(`magrathea login`, or the login of the TUI, the web GUI or the app); the device continues at once, without a new
join. Before the login, the device gets no new certificate, and its tunnels end when its certificate expires.

### Reconnect a tunnel (`magrathea tunnel close`)

A tunnel that started through a relay stays on the relay, also when a direct path is possible later (for example
after a change of a firewall). Reconnect it: the agent closes the tunnel, and the next packet builds it again, with
a new choice of the path.

```sh
magrathea tunnel close nas        # the tunnel to nas (a device name, a server node, or an overlay address)
magrathea tunnel close -all       # all tunnels, but not the ones to the server nodes
magrathea status -peers           # the new path, after the next packet
```

It needs root (sudo), the user of the agent, or the settings group (NixOS: `services.magrathea.agent.settingsUsers`),
as `magrathea exit`. The TUI has the keys `t` (reconnect a tunnel) and `T` (reconnect all) in "This device". The
web GUI has "Reconnect" for each tunnel and "Reconnect all" on "This device". The Android app has "Reconnect" in the
tab Network (tap a peer). The agent writes each close into its log. It is a function of this device only: no change
of the network, no review.

## Connect and disconnect

```sh
magrathea disconnect     # Nebula stops; no tunnels, no names of the zone, no exit node (a kill switch stays)
magrathea connect        # the agent renews the certificates, gets the configuration, then starts Nebula
```

A disconnect stays after a restart and a reboot, until you connect again. When the exit node of the device has
a kill switch, the kill switch stays on after a disconnect: no traffic goes outside the tunnel (on Linux until you
connect again, forget the network or restart the computer). After a restart of a disconnected computer, there is no
kill switch: the traffic goes directly to the local network and the Internet. At each start of the computer, the
kill switch begins when Nebula starts, not before. While the device is disconnected, the
agent does not contact the network at all (it sends one last report "disconnected by the user" first), so your admin
sees the device as "disconnected by the user". After a long disconnect the certificates can be expired: the connect
renews them first; after the idle limit of your network you must log in on the device (refer to
[Your account](account.md)). `magrathea status` shows the line "Connection". The user who joined the device, root and
the members of `magrathea-users` can switch; another user of the host needs the password of an admin (polkit). On a
Mac: the user who joined, root and the administrators of the Mac (the group `admin`), without a password dialog. Your
admin can keep a device always on (the setting `connection.user_disconnect`): then `magrathea disconnect` says
"always on". The TUI has the key `C` in "This device", the tray has the item "Connect" or "Disconnect", and the web
GUI has the card "Connection" on "This device". The TUI and the web GUI show the switch only when the setting permits
it or when the device is disconnected; the tray always has the item, disabled when the setting does not permit it.
With `magrathea up`, the switch is the same: `up` does not start Nebula while the device is disconnected (it checks
every 5 seconds, so a connect can take some seconds). Tested in the VM tests `switch` (the systemd installation) and
`up-mode`; the TUI, the tray and the web GUI: unit tests.

The network menu of the desktop: with NetworkManager and the package `magrathea` (or the
NixOS option `services.magrathea.tray.networkmanager`), the tray adds the VPN connection "Magrathea <network>" for
your user. Connect and disconnect in the menu of GNOME or KDE (or `nmcli connection up` and `down`) are the same
switch as `magrathea connect` and `disconnect`. The agent is the source of the state: when you connect or disconnect
in another frontend, the menu follows (after some seconds). When the setting of your admin keeps the device always
on, a disconnect in the menu shows "disconnected" for a short time; then the tray connects the entry again and
tells you the reason. Only the user who can switch without the password of an admin gets the entry; other users of
the computer do not see it. Delete the entry (in the settings of the desktop, or `nmcli connection delete`) if you
do not want it: the tray does not add it again until a new join. NetworkManager does not change the interface of
Nebula, its routes or its DNS.

When NetworkManager stops the entry itself (before a sleep, when the Wi-Fi or the cable goes away, `nmcli networking
off`), the switch does not change: Nebula continues, and the tray activates the entry again when the tunnel is up.
NetworkManager does not manage the Nebula interface `mg0` (the file `90-magrathea.conf` in
`/usr/lib/NetworkManager/conf.d/` of the packages; the NixOS module sets it): else a sleep removes its addresses.
If the menu must not control Magrathea at all, select "only stops the entry" under "The network menu" on the page
Desktop of the web GUI of the tray: a disconnect in the menu then only stops the entry, the device stays connected,
and you switch in the tray, the web GUI or the CLI. The tray writes the choice into the entry (`vpn.data
disconnect=ignore`; without the tray: `nmcli connection modify "Magrathea <network>" +vpn.data disconnect=ignore`).
Tested in the VM test `nm-plugin` (with `nmcli`, `networking off` and the choice of the tray); a real sleep and the
menus of GNOME and KDE are not tested yet.

## Forget network

"Forget network" removes this device from its network, for example before you give the computer to another person:

```sh
magrathea forget                    # shows the network, then asks for its name
magrathea forget -network home      # for a script: the name as the confirmation
```

The device signs a self-revocation, and a server node revokes the device (your admin sees it in the audit log). Then
the agent removes the rules of the host of Magrathea (the kill switch and the full tunnel of an exit node; it waits up
to 15 seconds), stops Nebula and deletes its state on the device: the keys, the certificates and the configuration;
the frontend deletes your session file. The session files of other users of the computer stay, but they are bound to the deleted key
of the device and can not be used. The agent starts again in the mode "not joined": `magrathea join` or the guided
onboarding joins a network again. If this device is a subnet gateway or an exit node, the routes of the other devices
through it stop.
Nebula removes the rules of the host; when Nebula does not run (after `magrathea disconnect`, or a stopped service),
the rules stay, and the forget says so: run `sudo magrathea gateway release`, or restart the computer.

When no server node answers, nothing is deleted, and `magrathea forget` asks again: "Delete the network on this host
only?". After "y" (or with `-local`), the agent deletes the state on this device, but the device stays in the network
until an admin revokes it. Give the text that starts with `MGL1:` to an admin: `magrathea admin device left <text>`
revokes the device ([Devices](../admin/devices.md#groups-names-states)).

Who may forget: the user who joined the device (polkit asks for your password), root and the members of
`magrathea-users`; another user needs the password of an admin. On a Mac: the user who joined, root and the
administrators of the Mac (the group `admin`). With a declarative join (a join file, for example
`services.magrathea.agent.joinFile`), the agent writes the marker `forgotten`, so that the join file does not join the
device again after a reboot; `magrathea forget` names the join file, and root must delete it. A new join removes the
marker. With `magrathea up`, `up` stops after the forget, as after `magrathea down`. An agent that you started by hand
(without a unit or `up`) can not stop Nebula: it refuses "forget". When a server node took the self-revocation, the
state is deleted also when Nebula does not stop (its certificates are revoked); an interrupted "forget" completes at
the next start of the agent.

The TUI has the key `F` in "This device", the web GUI has the card "Forget network" on "This device", and the tray has
"Forget network…" (it opens this card). On Android, "Block connections without VPN" stays on after "Forget network":
the screen says it, because other apps then have no internet until you turn it off ([Android](android.md)). Tested
in the VM test `forget`; the TUI, the web GUI and the tray: unit tests.

## Your devices

`magrathea admin device list` (after `magrathea login`) shows your devices, also without a role: the state, the address,
and whether a server node sees the device now ("online via …") or when it saw it last ("seen … ago"). The admins can
turn this view off for the network.

## Names

With systemd-resolved, your device resolves the names of the overlay zone, for example `nas.home.internal` (a
device of a profile) or `laptop.alice.home.internal` (a device of the user `alice`). Your device knows only the
names of the hosts that it can reach. Refer to [Overlay DNS](../admin/dns.md).

## Exit node

When the admin offers exit nodes to your device, you can send your internet traffic through one of them (not on a
Mac: there, `magrathea exit` says that macOS has no exit node, and the traffic goes directly):

```sh
magrathea exit                 # the offer and the exit node in use
magrathea exit use eu-1        # or: use off, use default
```

- `use off` is not possible when the admin set the mode `required`.
- The local network does not go through the exit node, unless the admin blocks it.
- With the kill switch of the admin, all traffic outside the tunnel is blocked when the exit node is not
  reachable.

## Settings

```sh
magrathea settings                                    # each setting with its value, rule and source
magrathea settings set routes.excluded 203.0.113.0/24  # your value (a list: separated by commas)
magrathea settings advanced on                         # after a warning
magrathea settings reset                               # remove your values
```

The admin decides which settings you can change: `simple` (you can change it), `advanced` (only in the advanced
mode), `locked` (no change). In the advanced mode, a wrong value can stop the network of this device;
`magrathea settings reset` removes your values. The admin sees that the device has custom settings.

In the web GUI, the page "This device" links the settings ("show and change"): the same table, your values, "Reset
all my values" and the advanced mode (after the warning).

A change of the settings (`settings set`, `settings advanced`, `settings reset`, `exit use`) changes the whole host:
it needs root (`sudo`), the group `magrathea-settings` (NixOS: `services.magrathea.agent.settingsUsers`), or
`magrathea up` (the user of `up`). Reading them needs the group `magrathea-users`, or (with polkit) an active local
session at the screen of the host. On a Mac, the administrators of the Mac (the group `admin`) read and change them.

## Debug mode

When an admin helps you with a problem, you can let a user with the role `debugger` read the state, the network,
the logs and the metrics of this device, for a limited time:

```sh
sudo magrathea debug on -for 1h        # default 4 hours, all scopes; -scope state,logs: fewer
magrathea debug status                 # who read what
magrathea debug off
```

The data never contains keys or traffic, and the debugger cannot change the device. The device ends the session by its
own clock, and `debug off` ends it on the device at once, also when no server node answers. `debug off` needs only
the right to use the agent, not the right of the settings. When your network has a debug grant and you accept it on
this device, an admin can start a session without you, in the limits of the grant (refer to
[Documents](documents.md#the-debug-grant)). Refer to [The debug mode](../admin/debug.md).

## Add another device of yours

- In the TUI: "This device", key `a`. In the GUI: "Add a device". Both show a QR code, a join file and the
  `MGJ1:` text for one new device, valid for 24 hours.
- Without a role, the new device waits for the approval of an admin.
- Then join the new device (refer to [Join a device](join.md) or [Android](android.md)).
