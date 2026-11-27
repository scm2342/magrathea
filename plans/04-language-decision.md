# 04 – Language: Go or Rust

## Requirements that depend on the language

| Requirement | Go | Rust |
|-------------|----|------|
| Sign and parse Nebula certificates (v1 protobuf, v2 ASN.1, curve25519 and P-256) | import `github.com/slackhq/nebula/cert`. It is always the same as upstream | write the two formats again, and monitor all upstream changes. This is possible, but it is a continuous risk to correctness and security |
| Embed the Nebula data plane (one binary, reload, status) | import `github.com/slackhq/nebula` as a library | not possible directly. The options are a subprocess (only external mode) or cgo/FFI to a Go library, with two toolchains and two runtimes |
| Android client (and iOS at a later time) | gomobile. `mobile_nebula` already uses this method | the VPN core must be Go. Rust adds a third language to Go and Kotlin |
| Server and lighthouse from one binary | easy: the server is a Nebula node | sidecar or FFI |
| Cross-compilation to all Nebula targets (linux/amd64/arm/arm64/mips/riscv, darwin, windows, freebsd …) | easy, the same targets as upstream | good, but Windows, BSD and mips have problems, and the Go FFI part makes it difficult |
| Raft | hashicorp/raft, etcd/raft (tested in many products) | openraft (good, but newer) |
| TUI | bubbletea / lipgloss (very good) | ratatui (very good) |
| Web backend | net/http + connect-go | axum + tonic/connect |
| Web frontend | a separate SPA for the two languages (TypeScript) | the same, or Leptos/Dioxus for only Rust |
| Memory safety, type safety | sufficient | better |
| Preference of the developer | – | **preferred** |

## Decision: **Go** (2026-11-22)

Nebula is the product that Magrathea manages. Go supplies the certificate library, the data plane, the mobile
bindings and the platform support of Nebula as one import. In Rust, each of these items is new code or an FFI
boundary. An error in the certificate code is a security problem. The advantages of Rust are real, but they
are general. The advantages of Go apply directly to this project. Examples: one binary for server, lighthouse
and agent, and one core for desktop and Android.

### Alternatives that we examined

- **Rust server + Go agent**: The server must sign Nebula certificates. Thus, it needs new certificate code or a
  Go signing sidecar. This gives two ecosystems and few advantages.
- **Only Rust, only external Nebula**: This is possible on Linux and on servers. But we lose the embedded mode.
  Windows and macOS become more difficult. Android still needs Go.
- **Rust only for special parts**, for example a WASM policy compiler for the web GUI and the server. This is
  possible at a later time. At the start, it adds too much complexity.

### Stack

- Go 1.27 or later (Nebula 1.12 needs Go 1.27.3), one module (`github.com/scm2342/magrathea`), one `magrathea`
  binary with subcommands (`server`, `agent`, `nebula`, `tui`, `join`, `admin …`)
- One binary, but two processes on desktops and servers: `agent`/`server` and `nebula` (refer to 08)
- `slackhq/nebula` as a library (a pinned version; we do upgrades deliberately)
- `hashicorp/raft` + `raft-wal` (spike cross-sqlite), SQLite (`modernc.org/sqlite`, without cgo) as the state
  machine (refer to 07)
- connect-go + protobuf (buf) for the API; the web GUI uses the Go client library (ADR-0041); Android uses the
  Go core through gomobile (plan 28)
- bubbletea for the TUI
- Web: ~~SvelteKit (static adapter, SPA)~~ pages from the Go server (`html/template`), embedded through `embed.FS`
  (ADR-0041, question 132)
- Android: Kotlin + Jetpack Compose UI, Go core through gomobile (VpnService)
- Build: Nix flake with flake-parts and numtide/devshell (refer to 09)
- OIDC: `coreos/go-oidc` + `golang.org/x/oauth2` (with device flow)
