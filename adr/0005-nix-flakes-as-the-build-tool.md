# ADR-0005: Nix flakes as the build tool

- Status: Accepted
- Date: 2026-11-22

## Context

Magrathea must build for all Nebula platforms. The builds must be reproducible. Developers and CI must use the
same tools.

## Decision

Use a Nix flake as the build tool:
- `flake-parts` with one module for each subject.
- `numtide/devshell` for the development shell.
- `treefmt-nix`, `git-hooks.nix` and NixOS VM tests in `nix flake check`.
- Static Go binaries (`CGO_ENABLED=0`). Nix puts the same binary into all package formats.
Refer to `plans/09-build-and-distribution.md`.

## Consequences

- Reproducible builds. Users can verify the release hashes.
- NixOS VM tests give a test environment for the resilience tests (ADR-0009, `plans/08-resilience.md`).
- F-Droid does not use Nix. Thus, the Android build must also operate without Nix.
