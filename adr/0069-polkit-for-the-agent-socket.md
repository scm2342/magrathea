# ADR-0069: Polkit decides the calls of the agent socket

- Status: Accepted (amended by ADR-0070)
- Date: 2026-12-02

## Context

On a Linux host with the installation, the agent socket has the mode 0660 and the group `magrathea-users`
(ADR-0065): the admin of the host adds each user to the group (`sudo usermod`), and the user logs in again. Until
then, the user can not join, log in or use the tray. Desktop programs that change the network (NetworkManager) use
polkit instead: the user of the active local session may do it, and a remote user needs the password of an admin.
The owner wants no root step for the end user after the installation (2026-12-02).

## Decision

- The agent socket gets the mode 0666. For each call, the agent finds the caller (`SO_PEERCRED`: the PID and the
  UID) and asks polkit (D-Bus, `CheckAuthorization` with the subject `unix-process`) for the action of the call.
- The actions: `org.magrathea.agent.use` (the status, the login, the admin and change calls, the debug consent),
  `org.magrathea.agent.join` (the guided onboarding), `org.magrathea.agent.switch` (connect, disconnect, ADR-0066),
  `org.magrathea.agent.forget` (ADR-0066), `org.magrathea.agent.settings` (the settings of the host, today the group
  `magrathea-settings`).
- The defaults: the user of the active local session may do `use`, `join`, `switch` and `forget`; `settings` needs
  the password of an admin; a remote or inactive session needs the password of an admin for each action (question
  291). The shipped polkit rules keep the groups: a member of `magrathea-users` may do `use`, `join`, `switch` and
  `forget` in each session, and a member of `magrathea-settings` may do `settings` (question 290).
- Root may always. Without polkit (no D-Bus, a minimal host), the agent falls back to the groups as today.
- `magrathea up` stays as it is (the socket of the user, mode 0700).

## Consequences

- A desktop user joins, connects and forgets without `usermod` and without a new login; an admin can make it
  stricter or wider with a polkit rule, as for NetworkManager.
- Each call has a D-Bus round trip to polkit (a cache for each PID and action for the life of the connection keeps it
  small).
- The socket is open to all local users; the agent must check each call (a test for each call of the service).
- This changes the right to join of ADR-0065 (the group is no longer the only way); ADR-0065 stays for the engine and
  the mode "not joined".
- Attackers of plan 39: A7a (another OS user) can now reach the socket; polkit decides (a remote session needs the
  password of an admin). A4 (a user without a role) of the active session may join the host to a network.

## Related ideas

- IDEA-0030 (a graphical first start): with this ADR, the installation is the only root step.
- IDEA-0031 (a userspace mode without root): not changed.
