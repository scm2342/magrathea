# ADR-0067: A minimal build of the agent

- Status: Accepted (amended by ADR-0070)
- Date: 2026-12-02

## Context

The `magrathea` binary has all parts: the agent, the server node, the edge, the web GUI, the TUI, the tray and MCP
(ADR-0004, ADR-0025). Servers, routers and small devices need only the agent; the other parts use storage and memory,
and each part is more code on the host (ADR-0002). IDEA-0029 proposes a second build.

## Decision

- A second build of the same Go module, `magrathea-agent`, with build tags: the agent, Nebula (in-process or
  separate), `magrathea status` and the local commands of the device. Without the server, the edge, the web GUI, the
  TUI, the tray, MCP and the admin commands.
- No minimal build of the server node (question 287; IDEA-0029 keeps that part).
- The full binary stays the default; the release adds the tarballs of `magrathea-agent`. The NixOS module and
  `magrathea install` accept it.
- The device features of the gate (plan 23) are the same in both builds; a check tests it.
- First the size is measured; the plan records it.

## Consequences

- Less code and fewer dependencies on managed hosts; the build gets one more variant to test (a check and a VM test).
- ADR-0004 stays: one module, one code base, no cgo; only the build tags differ.
- Attackers of plan 39: A10 (supply chain) gets one more artifact to sign and to verify; A7 has less code on the host.

## Related ideas

- IDEA-0029 (minimal builds): promoted by this ADR (the client part); the minimal server stays in the idea.
- IDEA-0016 (router support): easier, a router can use the minimal agent.
