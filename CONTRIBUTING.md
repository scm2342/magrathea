# Contributing

Magrathea is early software from one maintainer (refer to the [README](README.md)). Reports and changes are welcome.
Read this page before you open an issue or a pull request.

## Security problems

Do not open a public issue for a vulnerability. Use the steps of [SECURITY.md](SECURITY.md).

## Issues

- A **bug**: use the template "Bug". Give the version (`magrathea version`), the platform, the steps, what you expected
  and what occurred. Remove the secrets from logs (tokens, keys, passwords, join files).
- A **feature request**: use the template "Feature request". Tell the problem first, then the solution that you
  want. The design rules of [AGENTS.md](AGENTS.md) apply: security and resilience first, ease of use very close.

## Changes

1. Open an issue first for a large change, so that we can agree on the design before you do the work. A change of a
   core concept (the trust model, the state machine, the wire formats, the cryptography) needs a decision in the plans
   (`plans/`) and often an ADR (`adr/`).
2. Get the development shell: `nix develop` (or direnv with `.envrc`). It has Go, the linters and the pinned Nebula.
3. A bug fix starts with a test that fails without the fix.
4. Run the tests of the packages that you changed (`go test ./internal/<package>/...`). GitHub runs the fast checks
   for each pull request: the build, the unit tests, the lint, `govulncheck` and the checks of the generated files.
   The maintainer runs the full `check` (with the VM tests) before the merge.
5. Generated code: change `proto/`, then run `gen-proto`. Do not edit `gen/`. After a change of `go.mod` or `go.sum`,
   run `update-vendor-hash` (it also writes the license notices, `internal/notices/notices.txt`).
6. Documentation: a change of a behavior changes `doc/` in the same commit. The writing rules are in
   [AGENTS.md](AGENTS.md) (ASD-STE100 Simplified Technical English, lines of at most 120 characters).
7. Commits: [Conventional Commits](https://www.conventionalcommits.org/) (`fix(agent): …`, `feat(gui): …`), one
   logical change for each commit, and the tests that you ran in the body (`Tested: …`).
8. Sign off each commit (`git commit -s`): the line `Signed-off-by: <name> <email>` says that you agree to the
   [Developer Certificate of Origin 1.1](https://developercertificate.org/) (you have the right to give the change
   under the licenses of the project). Use your real name. The maintainer does not merge a change without the line.
   The check `DCO` of each pull request looks for it. `cog commit -s` (cocogitto) signs the commit and does not add
   the line: add it with `git commit --amend -s --no-edit`.

## Dependency updates

Renovate opens the updates of the Go modules, of the Android app, of the flake inputs and of the actions. Nothing
merges automatically. An update of the cryptography or of the consensus (the label `security-sensitive`) gets a
careful review. Nebula has patches (`third_party/`): its updates are manual.

## AI agents

Agents that work in this repository read [AGENTS.md](AGENTS.md) first. Their rules apply to human contributors too.

## License

A contribution has the licenses of the project: the [MIT License](LICENSE-MIT) or the [Apache License
2.0](LICENSE-APACHE), at the option of the user (as the README says). The sign-off (step 8 above) records that you
can give it so. A new dependency must have a license that permits this; the Android build stops at a library group
whose license is not reviewed (`android/app/build.gradle.kts`).
