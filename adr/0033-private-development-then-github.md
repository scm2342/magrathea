# ADR-0033: Private development first, then GitHub

- Status: Superseded by ADR-0034
- Date: 2026-11-22

## Context

The plans use GitHub for releases, the OCI registry, CI and keyless signatures (refer to 09). The development
must start privately. The first `go mod init` needs the final module path.

## Decision

- Develop on a private Gitea instance of the maintainer. CI uses Gitea Actions (the workflow syntax is the same
  as GitHub Actions). The workflows only call Nix commands (`nix flake check`, `nix build`). Thus, they move to
  GitHub without large changes.
- The Go module path is `github.com/scm2342/magrathea` from the first commit. Imports in the module resolve
  locally. Thus, the move to GitHub does not change import paths.
- No public releases before the move. The release channels of 09 (GitHub Releases, `ghcr.io`, keyless cosign,
  F-Droid) start with the move to GitHub.
- Private builds before the move can have a `minisign` signature with a local key.

## Consequences

- No Go proxy can fetch the module before the move. Other modules cannot import it until then. This is not
  necessary, because Magrathea is one module with one binary.
- Each tool that downloads the module (for example, a later separate module) needs `GOPRIVATE` until the move.
- CI on Gitea needs a runner with KVM for the VM tests (ADR-0032).
- The move to GitHub is a task before the first public release.
- This decision answers question 66 in `plans/06-open-questions.md`.

## Related ideas

None.
