# IDEA-0044: Local hooks of the agent

- Status: Promoted to plan 54 (draft for release 0.41)
- Date: 2026-12-10
- Related ADRs: ADR-0014 (the hooks are a function of the host, not a control of the network)

## Idea

The agent runs local programs at events, as the dispatcher of NetworkManager: for example after the start of
Nebula (the overlay interface exists), after a connect or a disconnect, when the exit node changes, before a stop.
The input of a hook:

- stdin: the event as one JSON object, with a version (the interface for the admins; new fields can come, the
  meaning of a field does not change in a version). Example:
  `{"version":1,"event":"nebula-up","time":"…","device":"laptop","interface":"nebula1","addresses":[…],"exit":{…}}`.
- `argv[1]`: the name of the event (as the dispatcher of NetworkManager), so that a shell script can select the
  event without `jq`.
- A clean environment: only `PATH` and `MAGRATHEA_HOOK_VERSION`, not the environment of the agent.

Reasons (the owner and the agent, 2026-12-10): JSON has lists and nested values without a fragile encoding, and a
version; stdin has no limit of the size; the arguments of a process are visible to all users of the host
(`/proc/<pid>/cmdline`), stdin is not. The agent writes the event and closes stdin; a hook that does not read it
is permitted (the agent ignores a broken pipe).

- Only local files: one directory, `/etc/magrathea/hooks.d/`, no directory for each event. The agent runs each file
  of it for each event, in the order of the names; the hook selects the events with `argv[1]` and ignores the
  others (also the events of a later release). One script can do all; a package, the NixOS module and the host
  admin can each add their file (for example `10-firewall`, `90-notify`). The events are rare: one start of each
  hook for each event is not a problem. (The model of the dispatcher of NetworkManager; the owner, 2026-12-10.)
- The network can not start, change, name or send a hook. Magrathea is not a code executor for the network (the
  owner, 2026-12-10).
- The agent runs a file only when root owns it and each parent directory, and the group and the others can not
  write them. It runs them with a timeout, and logs the result.
- The agent can report the names and the hashes of the hooks (IDEA-0042), for transparency.

## Reason

A host admin can set things that depend on the state of the overlay: firewall rules for the Nebula interface
(IDEA-0043, mode `external`), routes, a service that starts only with the overlay, a notice. Now they need a
systemd unit with a timer or a watch of the interface.

## Notes

- The agent runs as the user `magrathea` (no root): the hooks run in a separate service as root (plan 54 §6).
  The checks of the owner and of the modes are the security; test them as the checks of the signer files.
- A slow or failing hook must not stop the agent or the connection: a timeout, and no wait for the result, except
  for a hook that the admin marks as required before the connect (option; risk: no connection).
- The events must be stable: they are an interface for admins (a change is a breaking change).
- Platforms: Linux and macOS; not Android.
