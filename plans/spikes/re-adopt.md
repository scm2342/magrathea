# Spike: re-adopt

- Date: 2026-11-22
- Nebula version: 1.12.0
- Test: `nix/tests/spike-readopt.nix` (`vm-test spike-readopt`, approximately 70 seconds)
- Spike agent: `spikes/readopt/main.go` (throwaway code)

## Question

Can the Nebula process continue when the agent fails, and can a new agent re-adopt it (ADR-0009)? What must the
service configuration and the agent do for this?

## Method

A throwaway agent starts Nebula as a child process (`Setsid`), or, if a Nebula already answers on the control
socket (`nebula -config <file> ctl version`), re-adopts it and sends `ctl reload`. Then it checks the control
socket each second and restarts Nebula after 3 failures. The agent runs as a systemd unit with `Restart=always`
in namespace `b`. A lighthouse runs in namespace `a`. A continuous ping b → a (5 packets per second) measures the
loss when the test kills the main process of the agent (`systemctl kill -s KILL --kill-whom=main`).

## Result

| Scenario | Lost packets (of 75) | Nebula process | Notes |
|----------|---------------------|----------------|-------|
| S1: `KillMode=control-group` (default), child logs to a file | 5 | new | systemd stops the whole cgroup, also Nebula, when the main process fails. |
| S2: `KillMode=process`, child logs to a file | **0** | **same** | The new agent re-adopts Nebula through the control socket. `ctl reload` operates. |
| S4: the re-adopted Nebula crashes (`kill -9`) | – | new | The agent detects it through the socket and restarts it. Tunnel back after 3.1 s. |
| S3: `KillMode=process`, child logs **through a pipe of the agent** | 15 | new | Nebula dies at its first log line after the agent dies (SIGPIPE on stdout). |

## Decision

Facts for ADR-0009:
1. **The control socket is a sufficient interface** between the agent and Nebula: find a running Nebula
   (`version`), reload (`reload`), and supervise it without a parent-child relation. It has more commands for
   later (`identity`, `print-cert`, `list-hostmap`, `close-tunnel`). The socket is 0600 for the user of Nebula,
   or 0660 for a group (`local_api.control.group`).
2. **Nebula must never write to a pipe of the agent.** Its output goes to journald or to a file. Otherwise a
   crash of the agent kills Nebula (S3).
3. **With systemd, the default kills Nebula with the agent** (S1). Two options:
   - a) `KillMode=process` on the agent unit, and re-adoption as in S2. systemd documents `KillMode=process` as
     not recommended, because processes can stay after the unit stops.
   - b) **Two units**: `magrathea-nebula.service` (runs `magrathea nebula`, `Restart=always`) and
     `magrathea-agent.service`. systemd supervises both. The agent controls Nebula only through the control
     socket. A crash or a restart of the agent never touches Nebula. No re-adoption code is necessary on Linux.
   - Re-adoption (as in S2) stays necessary on platforms without such a service manager.
4. A supervisor that is not the parent detects a crash only through the socket (here: 3 s). With option b,
   systemd restarts Nebula at once.

ADR-0009 (two processes) is feasible. The choice between 3a and 3b is a question for the user (refer to
`plans/06-open-questions.md`, question 67).

## Effect on ADRs and ideas

- ADR-0009: verified; its "local interface" is the Nebula control socket. Add: no pipe for the output of Nebula.
- Plan 08 G1 and plan 09 (NixOS module, packages with systemd units): depend on question 67.
- No effect on ideas.
