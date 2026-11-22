# ADR-0009: Two processes: control plane and Nebula

- Status: Accepted
- Date: 2026-11-22

## Context

In Go, a goroutine cannot recover a panic of a different goroutine. Thus, an error in the control plane can stop
Nebula in the same process. Nebula tunnels must continue to operate when Magrathea has a failure.

## Decision

On desktops and servers, run the control plane (`magrathea agent` or `magrathea server`) and Nebula
(`magrathea nebula`) as two processes from one binary. Android uses one process (VpnService), with a small
control loop.

- The interface between the two processes is the **local control socket of Nebula** (`local_api.control`):
  find the running process, reload, read the state. The configuration and the certificates are local files.
- **With systemd, two units**: `magrathea-nebula.service` (`Restart=always`) and `magrathea-agent.service` (or
  `magrathea-server.service`). systemd supervises Nebula. The agent controls Nebula only through the control
  socket. A crash or a restart of the agent does not touch Nebula.
- **Without such a service manager**, the agent starts Nebula as a child process in a new session, and
  re-adopts it after a restart of the agent (through the control socket).
- The output of Nebula goes to journald or to a file, never through a pipe of the agent.

## Consequences

- A failure of the control plane does not stop the tunnels.
- The local interface is the control socket of Nebula (verified by the spike re-adopt, 2026-11-22,
  `plans/spikes/re-adopt.md`).
- The packages and the NixOS module have two systemd units.
- A pipe for the output of Nebula would let an agent crash kill Nebula (SIGPIPE). The spike showed this.
- This decision answers question 67 in `plans/06-open-questions.md`.
