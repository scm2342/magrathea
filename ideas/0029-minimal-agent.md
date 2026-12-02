# IDEA-0029: Minimal builds: a small binary without the frontends, for servers and small devices

- Status: Promoted to ADR-0067 / plan 41 (release 0.33; the minimal client only)
- Date: 2026-12-02
- Related ADRs: ADR-0067 (promotes the minimal client), ADR-0004 (one binary, no cgo: the minimal agent is a second
  build of the same module, with build tags; the release builds are in plans/09), ADR-0025 (the frontends are in the
  binary: this variant leaves them out on purpose), ADR-0061 (the tray is one of the parts that it leaves out)

## Idea

A second build of the `magrathea` binary that has only what a managed host needs to operate: the agent (join,
renewal, the configuration, the dead-man check), the in-process or separate Nebula, `magrathea status` and the
local commands of the device (`exit`, `tunnel close`, `settings`). Without the web GUI, the TUI, the tray, MCP and
the admin commands. Build tags select the parts, as the mips build already leaves out `magrathea server` (plans/09).

Open (the owner, 2026-12-02): whether `magrathea server` is in it. It depends on how much size the server adds. A
possible result is two minimal builds:

- a minimal client: only the agent and the local commands of the device;
- a minimal server: the server node (Raft, the state, the signer, the lighthouse) without the frontends.

A minimal server is less sure: a server node probably runs on a host that does not need such a small binary. To be
discussed later (the owner, 2026-12-02); not now.

## Reason

- Servers and small devices (routers, single-board computers, appliances) need no frontend. A smaller binary uses
  less storage and memory and starts faster.
- Less code on the host: a smaller attack surface (ADR-0002), no listener of the web GUI, fewer dependencies (for
  example no D-Bus library of the tray, plan 37).

## Notes

- The admin of such a host uses the frontends on another device; the host needs only the agent socket for local
  commands.
- First step: measure the size of the binary with and without each part (the server, the frontends, the edge),
  then decide between one minimal build and two.
- Open points: which parts exactly (the overlay DNS stub, the debug mode, the posture report: probably yes);
  the name of the release artifact (for example `magrathea-agent-<version>-<os>-<arch>`); the NixOS module and
  `magrathea install` with this binary; a check that the build tags leave no dead references; the size gain (measure
  it first).
- The device features of the gate (plan 23) must stay the same as in the full binary, so that the minimal agent is
  not "too old" for the network.
- Something for later (the owner, 2026-12-02).
