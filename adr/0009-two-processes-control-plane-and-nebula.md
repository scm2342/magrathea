# ADR-0009: Two processes: control plane and Nebula

- Status: Proposed
- Date: 2026-11-22

## Context

In Go, a goroutine cannot recover a panic of a different goroutine. Thus, an error in the control plane can stop
Nebula in the same process. Nebula tunnels must continue to operate when Magrathea has a failure.

## Decision

On desktops and servers, run the control plane (`magrathea agent` or `magrathea server`) and Nebula
(`magrathea nebula`) as two processes from one binary. The agent supervises the Nebula child process and can
re-adopt it after a restart. Android uses one process (VpnService), with a small control loop.

## Consequences

- A failure of the control plane does not stop the tunnels.
- We need a local interface between the two processes (files, SIGHUP, local socket).
- Phase 0 must verify the re-adoption of the child process.
