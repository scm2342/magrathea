# ADR-0098: cgo only for the C ABI library

- Status: Accepted (2026-12-25, the owner, question 570); the sentence "the only artifact … with cgo" of decision 1 is
  changed by ADR-0102 (a second library, `libmagrathea-embed`)
- Date: 2026-12-25

## Context

ADR-0004, ADR-0005 and plan 09 build Magrathea without cgo: static binaries, the same binary in all package formats,
pure cross builds on Linux. Only the Android core uses cgo (gomobile). A backend in another language than Go needs a
library to read and verify the identity of the caller (ADR-0095, ADR-0097). A Go library with a C ABI
(`-buildmode=c-shared`) needs cgo. ADR-0004 says that a C ABI needs a new decision.

## Decision

1. The library `libmagrathea-serviceid` (plan 66 §9) is built with cgo and `-buildmode=c-shared`. It is the only
   artifact of the release that uses cgo, together with the Android core.
2. `magrathea`, `magrathea-agent`, `magrathea-edge`, the images and all other builds stay with `CGO_ENABLED=0`. A check
   on the release build fails when another Go binary has cgo in its build information (plan 66 §10).
3. The library has its own derivation with a pinned C toolchain, a reproducible build (a check builds it two times),
   and its files in the signed release (`SHA256SUMS`, the minisign signature, the package repositories).
4. The library uses the Go code of Magrathea for each format (ADR-0004: no second implementation). It does not
   contain a hand-written C parser.

## Consequences

- A backend in C, Python, Rust or another language with a C FFI can read and verify the identity.
- The Go runtime runs in the process of the backend: its threads and signal handlers; not safe in a child after
  `fork()` without `exec`; no unload. The documentation says it (plan 66 §9).
- The build needs a C toolchain for this derivation, and the SBOM includes the C runtime.
- The library has an ABI (the soname `.so.0` and an ABI version). Before 1.0 the API can change, but each
  incompatible change gets a new soname.
- The first platforms are Linux amd64 and arm64 with glibc; musl only after a spike (question 575).
- The Go runtime starts threads and signal handlers at the load; a child after `fork()` without `exec` hangs (measured
  in the design review, plan 66 §9). The library returns an error in a forked child, and the documentation gives the
  sidecar for prefork servers.
- The ELF file has a soname, a version script and no RUNPATH.

## Related ideas

- IDEA-0057 (an SDK for applications): makes part 4 (the C ABI of the SDK) easier: the build, the release and the
  prefix of the names exist; the embedded SDK still needs its own design.
- IDEA-0048 (the Apple signature): makes a `.dylib` more difficult; not in this ADR.
