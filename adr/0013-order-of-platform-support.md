# ADR-0013: Order of platform support

- Status: Accepted
- Date: 2026-11-22

## Context

Magrathea must support the same platforms as Nebula. We cannot start all platforms at the same time. Some
platforms also need a purchase (ADR-0011).

## Decision

Support the platforms in this order:

1. Linux (all architectures of Nebula)
2. Android
3. All other platforms: macOS, Windows, FreeBSD, OpenBSD, NetBSD, iOS. The order in this stage is not yet decided.
   (Note: ADR-0030 sets this order.)

The order is for support: tests, packages and documentation. The code must not prevent a platform of a later
stage. CI builds the stage 3 binaries from the start.

## Consequences

- The first releases are for Linux only. Android follows. macOS and Windows users must wait.
- Platform-specific code (service management, TUN, key storage) must use interfaces from the start.
- Refer to `plans/09-build-and-distribution.md` and `plans/05-roadmap.md`.
