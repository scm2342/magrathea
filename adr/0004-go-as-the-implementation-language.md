# ADR-0004: Go as the implementation language

- Status: Accepted
- Date: 2026-11-22

## Context

The developer prefers Rust. But Nebula is written in Go. Magrathea must sign Nebula certificates, embed the
Nebula data plane and run on Android. Refer to `plans/04-language-decision.md`.

## Decision

Use Go for the server, the agent, the TUI and the Go core of the mobile apps.

## Consequences

- Magrathea imports the certificate code and the data plane of Nebula. There is no second implementation of
  the certificate formats. This is an advantage for security.
- One binary for server, lighthouse and agent. One core for desktop and Android (gomobile).
- We do not get the stronger type and memory safety of Rust.

## Related ideas

(Added 2026-12-02; the ADR is older than ADR-0031.)

- IDEA-0029 (minimal builds without the frontends): a second build of the same module with build tags; it does
  not change this decision.
- IDEA-0050 (WireGuard clients through a bridge): no change; the bridge controls WireGuard with a Go library
  without cgo.
- IDEA-0057 (an SDK for applications): the Go SDK does not change this decision; a C ABI of the SDK needs cgo for
  that library and thus a new decision.
- IDEA-0083 (a Go package for an instance of a workload class): no effect; the package needs no cgo.
