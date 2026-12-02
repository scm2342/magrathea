# ADR-0066: The user switch "connected / disconnected" and "Forget network"

- Status: Accepted (amended by ADR-0070)
- Date: 2026-12-02

## Context

The tray shows whether a device is connected, but a user of Linux can not turn the overlay off without root, and no
frontend can remove a device from a network. Android has "Connect" and "Disconnect". A user who leaves an
organization, sells a device or tries a network needs to remove the device; today only an admin can revoke it, and
the local state stays.

## Decision

- **The switch.** "Disconnect" stops Nebula of the device and keeps it stopped after a restart and a reboot, until
  the user connects again. The disconnect is silent (the review of the owner, question 292): the agent sends one last
  report "disconnected by the user", then it does not contact the server nodes (no renewal, no configuration, no
  presence) until the user connects again. The members of
  `magrathea-users` and root can switch through the agent socket (as the join, ADR-0065). On Linux, the agent starts
  and stops the unit `magrathea-nebula` through a polkit rule for this unit only.
- **"Always on".** The setting `connection.user_disconnect` (`allow` by default, or `deny`) of the catalogue (plan
  24) lets an admin keep devices connected. It is not a security control (ADR-0014): root on the device can always
  stop Nebula.
- **"Forget network".** The user types the network name. The device revokes itself with a request signed by its
  own key (a new operation of the state machine, with the reason "left by the device" in the audit log), then deletes
  its local state and goes into the mode "not joined". When the revocation fails, a second confirmation deletes the
  local state only. Android also asks for the lock of the phone. No step-up of the user: "forget" must work without
  the network. Not for server nodes. On a gateway or an exit node, the confirmation warns that the routes of the other
  devices stop; the revocation removes the role (question 288).
- The admin sees "disconnected by the user" (with the time of the last report) and "left by the device". A
  disconnected device can get idle (ADR-0059) and its certificates can expire: at the connect, the agent renews; after
  the idle limit, the owner must log in on the device as for each idle device (question 292).

## Consequences

- A user can stop the overlay and all traffic of Magrathea without root; for an admin who needs devices always on,
  the setting `deny` covers the normal case (the agent knows the setting from its last configuration); the
  documentation states that root can still stop Nebula.
- A connect after a long disconnect can take longer (the renewal), and after the idle limit it needs a login.
- A device can revoke itself, also a stolen device by its thief: the device is lost in that case anyway.
- A local "forget" without a revocation leaves a device in the network until an admin revokes it, or until the idle
  limit (ADR-0059) stops its renewals; the frontend says so.
- Attackers of plan 39: A4 (a user without a role) can disconnect its own host and remove it from the network; A7a
  (another OS user) needs the group `magrathea-users`.
- A new operation of the state machine: a feature gate (plan 23).

## Related ideas

- IDEA-0027 (Android renewal while the VPN is off, rejected): not changed; a disconnected Android device renews when
  the app runs, as before.
