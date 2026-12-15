# ADR-0030: Order of the stage 3 platforms

- Status: Superseded by ADR-0086
- Date: 2026-11-22

## Context

ADR-0013 sets the order Linux, Android, then all other platforms. It does not set the order in stage 3.

## Decision

Support the stage 3 platforms in this order:

1. macOS
2. Windows
3. FreeBSD
4. OpenBSD and NetBSD

iOS stays delayed until the purchase (ADR-0011).

## Consequences

- Admin workstations (macOS, Windows) come first. Homebrew and Scoop already exist as channels.
- FreeBSD comes before the other BSDs, because it is common on routers and servers.
- This decision completes ADR-0013. It answers question 19 in `plans/06-open-questions.md`.
