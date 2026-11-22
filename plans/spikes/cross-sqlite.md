# Spike: cross and sqlite

- Date: 2026-11-22
- Versions: Nebula 1.12.0, Go 1.27.4, modernc.org/sqlite v1.63.0 (SQLite 3.54.1), hashicorp/raft v1.8.0,
  raft-boltdb/v2 v2.4.2, raft-wal (latest), QEMU user mode 10.2.4
- Code: `spikes/xbuild/` (separate Go module; probes `agent`, `server`, `serverwal`, `sqliteonly`;
  `matrix.sh`)

## Questions

1. **cross**: Do the Nebula library and our dependencies build without cgo for all targets of plan 09?
2. **sqlite**: On which targets can `magrathea server` run (SQLite and the Raft log store)?

## Method

Probe programs link the libraries of each role: `agent` (Nebula), `server` (Nebula, modernc.org/sqlite,
hashicorp/raft, raft-boltdb/v2), `serverwal` (the same, with hashicorp/raft-wal instead of raft-boltdb). They
build with `CGO_ENABLED=0` for each target. On Linux targets, QEMU in user mode runs the probes: SQLite
(create, insert, query) and the Raft log store (store and read a log entry).

## Result

Build (`CGO_ENABLED=0`, stripped):

| Target | agent | server (raft-boltdb) | server (raft-wal) |
|--------|-------|----------------------|-------------------|
| linux amd64, arm64, 386, armv6, armv7, ppc64le, s390x | ok (7–8 MiB) | ok (11–13 MiB) | ok |
| linux riscv64, loong64 | ok | **fails** (old `boltdb/bolt`) | ok |
| linux mips, mipsle, mips64, mips64le | ok (8–9 MiB) | fails (SQLite) | **fails (SQLite)** |
| darwin amd64, arm64; windows amd64, arm64 | ok | ok | ok |
| freebsd amd64, arm64; openbsd amd64, arm64; netbsd amd64 | ok | ok | ok |
| netbsd arm64 | ok | fails (SQLite) | **fails (SQLite)** |
| android arm64 | ok (dynamic, bionic) | fails (bbolt) | – |
| android amd64 | needs cgo | needs cgo | – |

Run with QEMU user mode (Linux): `serverwal` and `agent` operate on arm64, 386, armv7, riscv64, ppc64le, s390x
(big-endian) and loong64. `agent` operates on mips, mipsle, mips64, mips64le.

Notes:
- `raft-boltdb/v2` still imports the archived `github.com/boltdb/bolt` v1.3.1. It does not build on riscv64,
  mips64le and loong64.
- OpenBSD binaries use the libc of the system (Go requires this on OpenBSD). They are not static.
- Android uses gomobile with cgo (Phase 5); the plain Go build is not the delivery path.

## Decision

- **cross**: All agent targets build without cgo. The plan 09 matrix is valid for the agent.
- **Raft log store**: use `hashicorp/raft-wal` instead of `raft-boltdb`. It builds and runs on more targets.
- **Server targets** (`magrathea server`): Linux amd64, arm64, 386, armv6, armv7, riscv64, ppc64le, s390x,
  loong64; macOS; Windows; FreeBSD; OpenBSD; NetBSD amd64. **Not**: the mips family and NetBSD arm64 (no
  modernc.org/sqlite). Routers on mips can be agents, gateways and lighthouses without Magrathea, but not
  Magrathea nodes.
- The agent is approximately 8 MiB (stripped, with Nebula). This is input for question 64 (routers). Frontends
  (TUI, GUI) will add to the size.
- A later Nix check can run `matrix.sh` for each dependency upgrade.

## Effect on ADRs and ideas

- ADR-0008: no change (it names hashicorp/raft and SQLite). Plan 07 changes from raft-boltdb to raft-wal.
- Plan 09: list the server targets; OpenBSD binaries are dynamic (libc).
- Question 64 (routers): agent size known; Magrathea nodes are not possible on mips.
- No effect on ideas.
