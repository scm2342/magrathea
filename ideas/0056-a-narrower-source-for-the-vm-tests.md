# IDEA-0056: A narrower source for the VM tests

- Status: Promoted to plan 14 (release 0.52, question 536)
- Date: 2026-12-19
- Related ADRs: ADR-0020 (the MCP server gives the documentation from the binary: the reason for the embed),
  ADR-0032 (network tests in NixOS VM tests), ADR-0034 (the full check runs locally; its cost is the time of the
  maintainer)

## Idea

Make the VM tests depend only on the files that change their result. Two steps:

1. **`mobile/` out of the source of the binary.** `nix/magrathea.nix` has `mobile/` in the source only for the vendor
   directory and for the check `go-test`. The binary `cmd/magrathea` does not import it. Give the binary (and thus
   the VM tests) a source without `mobile/`; `go-test`, `golangci-lint` and the vendor directory keep it. The vendor
   directory is a fixed-output derivation with one name (`magrathea-go-modules`): its path does not change.
2. **The documentation out of the binary of the VM tests.** `docs.go` embeds `README.md` and `doc/` (`magrathea
   docs`, the MCP server). This is a real dependency, not a source that is too wide. Possible way: a build tag (for
   example `magrathea_nodocs`) that replaces `Docs` with an empty file system or one stub page. The VM tests use this
   build. The release, the packages, `go-test` (with `internal/userdocs`) and one VM test that calls `magrathea docs`
   and the MCP tool use the full build.

## Reason

Each change of `README.md`, `doc/` or `mobile/` builds all VM tests again: a full check of approximately 85 minutes
instead of some minutes. With a branch for each task (the work funnel of happiest, or more parallel sub-agents), a
change of the documentation then costs a full VM run on each branch.

The measured effect is smaller than "all doc changes": of the 856 commits from 2026-12-05 to 2026-12-19, 637
change Go code or Nix (all VM tests build again in any case), and 70 (approximately 8 %) change only `doc/`,
`README.md` or `mobile/`. Step 1 is cheap. Step 2 helps these 70 commits and the release commits (the status in
`README.md` comes last, after the code is tested: today the release commit needs a new full check only for that).

## Notes

- Risk of step 2: the VM tests do not test the exact binary of the release; the difference is only the embedded
  documentation. A check can compare the two builds: the same version, the same commands (`magrathea -h` of both).
- The larger lever for a branch for each task is not this idea: it is to run only the VM tests that a task touches,
  and the full check once for each release (the rule of plan 14 and the levels of the work funnel).
- Other narrower dependencies are possible (for example, a VM test that needs no Android, no Windows parts), but each
  VM test uses the one binary: a Go change builds all VM tests again. A split of the binary is not proposed.
- Measure before and after: the duration table of plan 14 ("The duration of the check").
- Done in release 0.52 step (e): both steps, as described above. Plan 14 ("The source of the VM tests") has the
  details and the measured effect.
