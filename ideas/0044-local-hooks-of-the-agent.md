# IDEA-0044: Local hooks of the agent

- Status: New
- Date: 2026-12-10
- Related ADRs: ADR-0014 (the hooks are a function of the host, not a control of the network)

## Idea

The agent runs local programs at events, as the dispatcher of NetworkManager: for example after the start of
Nebula (the overlay interface exists), after a connect or a disconnect, when the exit node changes, before a stop.
The program gets the event and some values (the interface, the overlay addresses, the exit node) in the
environment.

- Only local files: a directory such as `/etc/magrathea/hooks.d/<event>/`. The network can not start, change, name
  or send a hook. Magrathea is not a code executor for the network (the owner, 2026-12-10).
- The agent runs a file only when root owns it and each parent directory, and the group and the others can not
  write them. It runs them with a timeout, and logs the result.
- The agent can report the names and the hashes of the hooks (IDEA-0042), for transparency.

## Reason

A host admin can set things that depend on the state of the overlay: firewall rules for the Nebula interface
(IDEA-0043, mode `external`), routes, a service that starts only with the overlay, a notice. Now they need a
systemd unit with a timer or a watch of the interface.

## Notes

- The hooks run as root (the agent is root on Linux). The checks of the owner and of the modes are the security;
  test them as the checks of the signer files.
- A slow or failing hook must not stop the agent or the connection: a timeout, and no wait for the result, except
  for a hook that the admin marks as required before the connect (option; risk: no connection).
- The events must be stable: they are an interface for admins (a change is a breaking change).
- Platforms: Linux and macOS; not Android.
