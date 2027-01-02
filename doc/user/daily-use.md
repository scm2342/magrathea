# Daily use

This page is for the users of a device: the status, connect and disconnect, forget the network, the names, the exit
node, the settings and the debug mode. The functions of the TUI, the web GUI and the tray are in
[Frontends](../frontends.md); the app is in [Android](android.md). Who can do what on a computer with more persons is
in [Who can use this device](security.md#who-can-use-this-device).

## The status of your device

```sh
magrathea status         # with magrathea up
sudo magrathea status    # with the systemd installation or NixOS
```

`status` shows the device, its overlay addresses and its certificates (and which one is in use). It also shows the
Nebula tunnels (how many are direct and how many go through a relay) and the state of the overlay DNS.

- Without `sudo`, a member of the group of the agent gets the same lines from the agent, but without `Signer:`, the
  routes, the exit node and the gateway. The line `Agent:` names the socket.
- With `sudo`, the line `Directory:` names the state directory.

The TUI, the web GUI (**This device**, also through the tray) and MCP (`device_status`) show the same data. The TUI
and the GUI show the device, its certificates and the notices below on the page **This device**.

### The notices

- `Manifest:` shows when the server nodes last confirmed the list of server nodes of your device. After 7 days, a
  warning shows: tell your admin.
- `Update:` means that your version of Magrathea is too old for the network. Install the new release before the date
  that it shows, else the device gets no new certificate after that date (`NECESSARY NOW`: at once).
- `Access:` means that the network wants you to log in on this device. This happens after a long time without use
  (the idle limit, by default 30 days), or at the latest at the end of the confirmation limit (by default 180 days).
  The text gives the date (`Confirmation due on 2027-01-10. Log in on this device before this date.`). With a
  confirmation limit of 24 hours or shorter, the line always gives the end of your network access
  ([Your network access](#your-network-access)).
- `Warning:` names a route of your network that overlaps a local network of the device, for example the route
  `192.168.0.0/16` and the Wi-Fi `192.168.1.0/24`. It tells which part stays on the local network and which part goes
  into the tunnel ([Routing](../admin/routing.md#a-route-that-overlaps-a-local-network)). Your admin sees the route in
  the device list, without your local network.

The other frontends show `Access:` as follows: the TUI with the same text; the web GUI as **Network access** on the
page **This device**; the tray in the first line of the menu; the Android app as the card **Confirm this device** or
**Network access** on **Home**. The Android app shows `Warning:` as the card **Routes and the local network**.

When no server node answers, refer to [No server node answered](problems.md#no-server-node-answered).

### The paths of the tunnels

`magrathea status -peers` also lists each tunnel: the peer, its overlay addresses, and the path:

- `direct`, with the underlay address of the peer;
- `via n1`: through the relay of the server node n1, for example when both devices are behind NAT;
- `no path yet`.

Below the tunnels, `status -peers` lists the newest tunnels that this device started (at most 20, the newest first).
It shows them when you run it as root, as the user of the agent, or as the user who joined the device:

```
New tunnels (the newest first; the time until the tunnel carried traffic):
  09:02:03  nas  2.3 s  through a relay  4 tries, an old address
```

Use it when the first connect to a machine is slow: a relay, many tries or an old address show the cause. Each line
has these parts:

- the time and the peer;
- the time from the first packet until the tunnel carried traffic;
- the path: `direct`, `through a relay`, or `no answer`;
- the number of handshake messages;
- a note. `an old address`: the first addresses of the peer did not answer. `after a network change` and `started by
  Nebula` tell why the tunnel started. Without a note, a program on this device sent a packet to the peer.

**The values stay on this device.** Root and the group of the agent can read them.

### Your network access

Your admin can make you log in on each device again after some hours (a confirmation limit of 24 hours or shorter,
for example "log in each work day"). The time from your login to this end is the **network access** of the device:

| State | The text | What to do |
|-------|----------|------------|
| From the login | `Network access until 17:30` | nothing |
| In the last quarter of the limit (2 hours of 8 hours) | `Network access until 17:30. Log in to continue.` | log in on this device before the end |
| After the end | `Network access ended. Log in to connect again.` | log in on this device |

To continue the network access, log in on the device: `magrathea login`, or **Log in** in the TUI (`L`), the web GUI,
the tray or the Android app.

- **Log in** shows also when your login session is still valid: only a new login with your credentials continues the
  network access. A step-up does not continue it.
- The login tells the result: `Network access until 01:30.`, or `The network access did not change (it started less
  than 1 h ago).` for a login soon after the last one. Then the CLI shows `Renewing the network access …` and `The
  network access is renewed.` when the device has its new certificate. For the other results, refer to
  [Messages and problems](problems.md#the-network-access).
- With the login of your organization (an IdP), the network access starts at the time of the login at the IdP. Thus
  the IdP can ask for your password again, also when you logged in there a short time before.

After the end:

- The tunnels to your other devices and to the services end. The device keeps its bootstrap certificate: it reaches
  the server nodes, and the login works.
- When the agent asks the server nodes after the end and no server node answers for 2 minutes, the text is `Network
  access ended, and no server node answers. You can not log in now. Tell your admin.`
- Your WireGuard peers can end with the network access too: renew them after the login
  ([WireGuard peers](wireguard.md)).
- The device can not renew its bootstrap certificate either. When the bootstrap certificate ends before your next
  login (after some weeks; its life is 90 days by default), the device must join again.

On a device of another user (for example, you use a computer of a colleague), the text names the owner: `The network
access of this device ends at 17:30. Its owner bob must log in on it.` Your login does not continue it.

Your admin can also end the network access at each disconnect ([Connect and disconnect](#connect-and-disconnect)).

With a longer confirmation limit (for example 180 days), the same rules apply. But the device warns in the last
quarter of the limit, at most 14 days before the date (with 180 days: 14 days; with 7 days: 42 hours). The text gives
the date (`Confirmation due on 2027-01-10. Log in on this device before this date.`).

Not tested: the network access on the TUI, the web GUI and the tray (only unit tests), on the Android app, and on the
devices on macOS, Windows, OpenBSD and FreeBSD.

### Reconnect a tunnel (`magrathea tunnel close`)

A tunnel that started through a relay stays on the relay, also when a direct path becomes possible (for example after
a change of a firewall). To reconnect it, close it: the next packet builds it again, with a new choice of the path.

```sh
magrathea tunnel close nas        # the tunnel to nas (a device name, a server node, or an overlay address)
magrathea tunnel close -all       # all tunnels, but not the ones to the server nodes
magrathea status -peers           # the new path, after the next packet
```

It needs the same rights as `magrathea exit use`: root (sudo), the user of the agent, or the settings group. The
agent writes each close into its log. The function changes only this device: no change of the network, no review.
The Android app has **Reconnect** in the tab **Network** (tap a peer).

## Connect and disconnect

```sh
magrathea disconnect     # Nebula stops; no tunnels, no names of the zone, no exit node (a kill switch stays)
magrathea connect        # the agent renews the certificates, gets the configuration, then starts Nebula
```

- `magrathea connect` waits until Nebula runs (at most 30 s), then prints `Connected: Nebula runs.`. When Nebula does
  not run in this time, the agent continues, and `magrathea status` shows the progress or the error of Nebula. When
  Nebula still has an error at the end of this time, the command prints it and ends with the exit code 1.
- `magrathea disconnect` first prints that Nebula stops and that the agent sends its last report: this takes up to
  10 s.

A disconnect stays after a restart and a reboot, until you connect again. While the device is disconnected, the agent
does not contact the network. It sends one last report first, so your admin sees the device as "disconnected by the
user". `magrathea status` shows the line `Connection`.

After a long disconnect, the certificates can be expired: the connect renews them first. After the idle limit of your
network, log in on the device ([Your account](account.md)).

With `magrathea up`, the switch is the same: `up` does not start Nebula while the device is disconnected. It checks
every 5 seconds, so a connect can take some seconds.

### The kill switch of an exit node

- After a disconnect, the kill switch stays on: no traffic goes outside the tunnel. On Linux, this continues until
  you connect again, forget the network or restart the computer.
- **After a restart of a disconnected computer, there is no kill switch**: the traffic goes directly to the local
  network and the internet.
- At each start of the computer, the kill switch begins when Nebula starts, not before.

### When your admin controls the switch

- Your admin can keep a device always on (the setting `connection.user_disconnect`). Then `magrathea disconnect` says
  `always on`. The TUI and the web GUI show the switch only when the setting permits it or when the device is
  disconnected. The tray always has the item, but disables it when the setting does not permit it.
- When your admin turned on the setting `connection.end_session` and your network access is 24 hours or shorter, a
  disconnect also ends your network access. `magrathea disconnect` tells `You must log in at the next connect.`. After
  the next connect, the device reaches only the server nodes, and `magrathea status` shows `Network access ended at the
  disconnect. Log in to start it again.`. Log in on the device to continue. A login before the connect does not start
  the network access: connect first.
- A sleep, a reboot, the loss of the network or a stop by the operating system does not end the network access.

## The network menu of the desktop

With NetworkManager and the package `magrathea` (or the NixOS option `services.magrathea.tray.networkmanager`), the
tray adds the VPN connection `Magrathea <network>` for your user. Only a user who can switch without the password of
an admin gets the entry.

- Connect and disconnect in the menu of GNOME or KDE (or `nmcli connection up` and `down`) are the same switch as
  `magrathea connect` and `disconnect`. When you switch in another frontend, the menu follows after some seconds.
- When your admin keeps the device always on, a disconnect in the menu shows "disconnected" for a short time. Then the
  tray connects the entry again and tells you the reason.
- After the end of your network access, a connect in the menu fails ("login failed"), and the tray gives the
  notification `Magrathea: network access`. After your login on this device, the tray connects the entry again.
- When NetworkManager stops the entry itself (before a sleep, when the Wi-Fi or the cable goes away, `nmcli networking
  off`), the switch does not change. Nebula continues, and the tray activates the entry again when the tunnel is up.
- NetworkManager does not change the interface of Nebula, its routes or its DNS.

When a connect in the menu fails, the tray gives the notification `Magrathea: the network menu did not connect` with
the reason that the agent knows (for example `Log in on this device`). Without a known reason, the log of the system
has it: `sudo journalctl -b -g component=nm-plugin`.

To remove the entry, delete it (in the settings of the desktop, or `nmcli connection delete`). The tray then does not
add the entry again. To get the entry again, delete the file `~/.config/magrathea/nm-profile`. A new join also adds the
entry again.

When the menu must not control Magrathea, select **only stops the entry** under **The network menu** on the page
**Desktop** of the web GUI of the tray. A disconnect in the menu then only stops the entry, and the device stays
connected; switch in the tray, the web GUI or the CLI. Without the tray:
`nmcli connection modify "Magrathea <network>" +vpn.data disconnect=ignore`.

Not tested: a real sleep, the menus of GNOME and KDE, and the notification of a failed connect with a real
NetworkManager.

## Forget network

**Forget network** removes this device from its network, for example before you give the computer to another person:

```sh
magrathea forget                    # shows the network, then asks for its name
magrathea forget -network home      # for a script: the name as the confirmation
```

1. The device signs a self-revocation, and a server node revokes the device (your admin sees it in the audit log).
2. The agent removes the host rules of Magrathea (the kill switch and the full tunnel of an exit node; it waits up to
   15 seconds).
3. The agent stops Nebula and deletes its state on the device: the keys, the certificates and the configuration. The
   frontend deletes your session file. The session files of other users of the computer stay, but they are bound to
   the deleted key of the device and can not be used.
4. The agent starts again in the mode "not joined": `magrathea join` or the guided onboarding joins a network again.

If this device is a subnet gateway or an exit node, the routes of the other devices through it stop. Nebula removes
the host rules. When Nebula does not run (after `magrathea disconnect`, or a stopped service), the rules stay, and the
forget says so: run `sudo magrathea gateway release`, or restart the computer.

### When no server node answers

Nothing is deleted, and `magrathea forget` asks again: `Delete the network on this host only?`.

1. Type `y` (or give `-local`). The agent deletes the state on this device, but the device stays in the network until
   an admin revokes it.
2. Give the text that starts with `MGL1:` to an admin. The admin revokes the device with it
   ([Devices](../admin/devices.md#a-device-that-leaves)).

### Special cases

- With a declarative join (a join file, for example `services.magrathea.agent.joinFile`), the agent writes the marker
  `forgotten`, so that the join file does not join the device again after a reboot. `magrathea forget` names the join
  file; root must delete it. A new join removes the marker.
- With `magrathea up`, `up` stops after the forget, as after `magrathea down`.
- An agent that you started by hand (without a unit or `up`) can not stop Nebula: it refuses "forget".
- When a server node took the self-revocation, the state is deleted also when Nebula does not stop (its certificates
  are revoked). An interrupted "forget" completes at the next start of the agent.
- On Android, **Block connections without VPN** stays on after **Forget network**. The screen says so, because other
  apps then have no internet until you turn it off ([Android](android.md)).

## Your devices

`magrathea admin device list` (after `magrathea login`) shows your devices, also without a role: the state, the
address, and whether a server node sees the device now (`online via …`) or when it saw it last (`seen … ago`). The
admins can turn this view off for the network.

## Names

With systemd-resolved, your device resolves the names of the overlay zone, for example `nas.home.internal` (a device
of a profile) or `laptop.alice.home.internal` (a device of the user `alice`). Your device knows only the names of the
hosts that it can reach. Refer to [Overlay DNS](../admin/dns.md).

## Exit node

When the admin offers exit nodes to your device, you can send your internet traffic through one of them. A Mac has no
exit node: there, `magrathea exit` says so, and the traffic goes directly.

```sh
magrathea exit                 # the offer and the exit node in use
magrathea exit use eu-1        # or: use off, use default
```

- `use off` is not possible when the admin set the mode `required`.
- The local network does not go through the exit node, unless the admin blocks it.
- With the kill switch of the admin, all traffic outside the tunnel is blocked when the exit node is not reachable.
- Without the kill switch, your traffic goes directly after 30 seconds without the exit node, until it is reachable
  again. `magrathea exit` and `magrathea status` then say `not reachable: the traffic goes directly`.

## Settings

```sh
magrathea settings                                    # each setting with its value, rule and source
magrathea settings set routes.excluded 203.0.113.0/24  # your value (a list: separated by commas)
magrathea settings advanced on                         # after a warning
magrathea settings reset                               # remove your values
```

The admin sets the rule of each setting: `simple` (you can change it), `advanced` (only in the advanced mode), or
`locked` (no change). In the advanced mode, a wrong value can stop the network of this device; `magrathea settings
reset` removes your values. The admin sees that the device has custom settings. The meaning of each setting is in
[Client settings](../admin/client-settings.md#all-settings).

In the web GUI, the page **This device** links the settings (**show and change**): the same table, your values,
**Reset all my values …** (it asks first) and the advanced mode (after the warning).

A change of the settings (`settings set`, `settings advanced`, `settings reset`, `exit use`) changes the whole host.
It needs root (`sudo`), the group `magrathea-settings` (NixOS: `services.magrathea.agent.settingsUsers`), or
`magrathea up` (the user of `up`). For macOS and Windows, and for the right to read the settings, refer to
[Who can use this device](security.md#who-can-use-this-device).

## Debug mode

When an admin helps you with a problem, you can let a user with the role `debugger` read the state, the network, the
logs and the metrics of this device for a limited time:

```sh
sudo magrathea debug on -for 1h        # default 4 hours, all scopes; -scope state,logs: fewer
magrathea debug status                 # who read what
magrathea debug off
```

**The data never contains keys or traffic, and the debugger can not change the device.** The device ends the session
by its own clock. `debug off` ends it on the device at once, also when no server node answers. `debug off` needs only
the right to use the agent, not the right of the settings. With the debug grant of your network, accepted on this
device, an admin can start a session without you, in the limits of the grant
([Documents](documents.md#the-debug-grant)). Refer to [The debug mode](../admin/debug.md).

## The proof of the device ID

Another system (for example, the device management of your company) can ask for a proof that it talks to this device
of the network. The other system gives you a command with its name (the audience), its data and a nonce:

```sh
magrathea device prove -audience mdm -data 3f7a…(64 hex digits) -nonce 9c41…
magrathea device prove -forget mdm     # withdraw the consent for the audience mdm
```

- The first proof for an audience needs your consent. The command shows the audience and asks. After your consent, the
  agent gives proofs for this audience without a question, until `-forget`. `-yes` gives the consent without a
  question (for a script of root). The agent keeps at most 64 audiences.
- The proof (`MGD1:…`) contains the ID of this device and the statements of the server nodes about the key of the
  device. It contains the public key, but not the private key, your name or other data of the device. With the proof,
  the other system knows the device also later: the ID stays the same after a new key of the device, and changes only
  with a new join.
- The user who joined the device and root can consent and withdraw the consent. On Linux, polkit asks the user who
  joined for the own password, except for a member of `magrathea-users`. Another user needs the password of an admin,
  also as a member of `magrathea-users`, and also for each proof after your consent. The other systems are in
  [Who can use this device](security.md#who-can-use-this-device).
- The agent gives a proof only when the device is active and a majority of the server nodes signed its key. The server
  nodes sign the keys only of the devices in the scope of a [gatekeeper](../admin/gatekeepers.md). A new device or a
  new key waits for the next round of signatures of the server nodes.
- Not on Android.
- Not tested: the proof on macOS, Windows, OpenBSD and FreeBSD, and the dialog of polkit on a graphical desktop.

## Add another device of yours

1. Make an invitation. In the TUI: **This device**, key `a`. In the GUI: **Add a device**. Both show a QR code, a join
   file and the `MGJ1:` text for one new device, valid for 24 hours.
2. Join the new device ([Join a device](join.md) or [Android](android.md)).
3. Without a role, the new device waits for the approval of an admin ([After the join](join.md#after-the-join)).

## Devices with an older agent

- An agent older than 0.55 shows `The confirmation of this device is due on …` for the whole network access.
