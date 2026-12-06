# ADR-0034: Local checks, and git hosting on a private Gitea

- Status: Accepted
- Date: 2026-11-22
- Supersedes: ADR-0033

## Context

ADR-0033 put the development and the CI (Gitea Actions with a KVM runner) on a private Gitea. A runner is more
infrastructure to operate and to protect. All checks are Nix commands, and they run on the machine of the
developer (ADR-0032).

## Decision

- The private Gitea instance of the maintainer is only the git hosting. There is no CI server and no runner.
- All checks run locally: `check` in the devshell (`nix flake check -L`). Until the move to GitHub, "CI" in the
  plans means this local run before each push.
- An optional pre-push hook runs `check` (devshell command `install-hooks`).
- The Go module path is `github.com/scm2342/magrathea` from the first commit (as in ADR-0033).
- No public releases before the move to GitHub. The release channels of 09 and the CI on GitHub start with the
  move.

## Consequences

- No runner to operate. Developers and agents use the same commands (ADR-0032).
- A check that nobody runs does not protect. Thus, run `check` before each push, and agents run the relevant
  tests before each commit (AGENTS.md).
- Long tests (resilience matrix, scale, fuzz) run on the developer machine. They can take more time.
- macOS and Windows tests need their own machines until the move to GitHub (refer to 09, Tier 2).
- This decision supersedes ADR-0033 and answers question 66 in `plans/06-open-questions.md`.

## Addition (2026-12-05, question 364, plan 48 §4)

With the move to GitHub (release 0.38), GitHub Actions runs the fast checks for each push to `main` and each pull
request (`.github/workflows/fast-checks.yml`): the build, the unit tests, the lint, `govulncheck`, and the checks of
the generated files, of the Helm chart and of the release tool. It does not run the VM tests. The full `check` stays
on the machine of the maintainer before each push, as this ADR says. The Nix store of the fast checks is in the cache
of GitHub Actions (question 377).

## Addition (2026-12-06, the move)

The git hosting moved to GitHub (`github.com/scm2342/magrathea`, private until the soft release). The flake inputs of
the old releases (the upgrade tests) come from GitHub. The private Gitea is not the git hosting of Magrathea any more.

## Related ideas

None.
