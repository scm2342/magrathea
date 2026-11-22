# ADR-0028: Smaller phases

- Status: Accepted
- Date: 2026-11-22

## Context

The first roadmap had too much work in Phase 1: Raft, the compiler with a reachability diff, DNS, local users,
change sets with risk classes, an MCP server with OAuth 2.1, debug mode and monitoring. ADR-0027 added more work.
A phase of this size does not give a usable result early. It also delays the test of the riskiest assumptions.

## Decision

- Each phase gives a usable result and has an exit criterion.
- Data formats and trust anchors start in Phase 1: the device signing key, versioned Raft commands, signed change
  sets, the cluster manifest and the hash chain. Their later change needs a migration of networks that operate.
- Functions come in thin slices. A function can start with fewer options, but its format is final.
- The order: 0 spikes, 1 one node (Linux, CLI), 2 daily administration, 3 more than one node, 4 routing and
  settings, 5 Android, 6 frontends on more devices, 7 optional public parts and OIDC, 8 other platforms,
  9 hardening.
- The platform order of ADR-0013 does not change.

## Consequences

- Phase 1 is approximately half of its old size.
- DNS, the TUI, MCP, debug mode, `magrathea monitor`, risk classes and subnet gateways come later. They do not
  need a format change.
- The reachability diff starts in Phase 2, not in Phase 1 as ADR-0021 says.
- OIDC and MCP over Streamable HTTP start in Phase 7. The core operates without them (ADR-0024, ADR-0026).
- This decision answers question 60 in `plans/06-open-questions.md`.
- Refer to `plans/05-roadmap.md`.
