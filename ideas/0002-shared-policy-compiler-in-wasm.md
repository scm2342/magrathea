# IDEA-0002: Shared policy compiler in WASM

- Status: Parked
- Date: 2026-11-22
- Related ADRs: ADR-0004 (Go; a WASM build of the Go compiler is possible, a Rust compiler adds a language),
  ADR-0025 (the local web GUI already has a Go server, so it needs no WASM)
- Also related: ADR-0055 (the identity rules: the same compiler could check them in a frontend)

## Idea

Compile the policy compiler to WASM. The web GUI can then calculate the effects of a change in the browser,
before it sends the change set.

## Reason

Faster feedback while the admin edits the policy.

## Notes

- Plan 04 named this as a later option ("Rust only for special parts").
- With ADR-0025, the local web server can calculate the effects. Thus, the advantage is small at this time.
- It is possibly useful for a web GUI on the server nodes or for an offline policy editor.
