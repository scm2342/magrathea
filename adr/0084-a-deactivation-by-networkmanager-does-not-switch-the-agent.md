# ADR-0084: A deactivation by NetworkManager itself does not switch the agent

- Status: Accepted (the owner: the bug report of 2026-12-09 goes into release 0.40, with the choice switch or ignore;
  the signals and the page Desktop: the agent, 2026-12-09)
- Date: 2026-12-09

## Context

ADR-0072 says: `Disconnect` of the VPN plugin is `SetConnected(false)`, the switch of the user (ADR-0066), which the
agent keeps on disk. The D-Bus method `Disconnect` has no argument. NetworkManager also calls it when it deactivates
the profile itself: before a sleep, and when the device of the base connection goes away (another Wi-Fi, a hotspot,
a captive portal). Then the switch of the user turns off, Nebula stops, and after the wake the device stays
disconnected until the user connects again. A device on the field test of 2026-12-08 and the laptop of the owner
had this bug after each sleep.

The switch is a function of the user. A deactivation that no person made must not change it. Nebula continues after
a change of the network (ADR-0009), so a stop of Nebula is not necessary.

## Decision

1. At each `Disconnect`, the plugin asks logind and NetworkManager on the system bus for the reason. The questions do
   not depend on the order of the signals:
   - logind `PreparingForSleep` is true (from `PrepareForSleep(true)` until the wake; NetworkManager deactivates in
     this time under its delay lock);
   - the state of NetworkManager is `asleep` (10), or its networking is off;
   - the device of the active connection of the profile (found by `connection.uuid`) is not `activated` (100).
   With one of these reasons, the plugin only reports "stopped": it does not call the agent, and Nebula continues.
   The tray activates the profile again when the tunnel is up (the rule of ADR-0072). Without a reason, or when a
   question fails, the plugin switches the agent as before (ADR-0072), and the log of the plugin has the reason.
2. The property `disconnect` of `vpn.data` of the profile: `switch` (the default, ADR-0072) or `ignore` (a disconnect
   in the network menu only stops the profile; the agent stays connected, and the tray activates the profile again;
   the user switches in the tray, the web GUI or the CLI). Another value: the plugin refuses `Connect`. The user
   selects it on the page "Desktop" of the web GUI of the tray (the preference `nm_disconnect` in `tray.json`); the
   tray writes it into its profile (without the tray: `nmcli connection modify <profile> +vpn.data
   disconnect=ignore`). It is a local choice of one user about one frontend; it is not a client setting.
3. The admin setting `connection.user_disconnect` `deny` stays stronger than both values: the agent refuses the switch.
4. NetworkManager does not manage the Nebula interface (`contrib/networkmanager/90-magrathea.conf`: `[device-…]
   match-device=interface-name:mg0, managed=0`; the packages install it in `/usr/lib/NetworkManager/conf.d/`, the
   NixOS module sets `networking.networkmanager.unmanaged`). The VM test found that NetworkManager else deactivates the
   interface (it saw it as "managed externally") before a sleep and at "networking off", and removes its addresses:
   the overlay stayed dead after the wake also without the switch.

This decision supersedes the rule "`Disconnect` is `SetConnected(false)`" of ADR-0072 for these cases. The rest of
ADR-0072 stays.

## Consequences

- After a sleep or a change of the network, the device is connected again without an action of the user.
- A person who deactivates the profile in the network menu while the base device also goes down (for example in the
  same second as a Wi-Fi loss) does not turn off the switch: the profile stops, Nebula continues, and the tray
  activates the profile again. The user turns the switch off in the tray or the CLI. This is the safe direction for
  the resilience; the disconnect removes access and adds none, so security does not change (no attacker of plan 39
  gets a new capability: the plugin calls less, never more).
- `nmcli networking off` is a reason too: it is a change of the whole network, not of Magrathea.
- The plugin reads two more D-Bus services (logind, NetworkManager); the D-Bus policy of the system bus permits root to
  read their properties.
- The VM test `nm-plugin` tests `networking off` and `disconnect=ignore`. A real sleep is a test by hand (a VM can not
  sleep in the test).

## Related ideas

None.
