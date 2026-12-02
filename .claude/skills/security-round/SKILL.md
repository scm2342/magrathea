---
name: security-round
description: Run a Magrathea security round - Fable reviewers make a comprehensive security and maturity review of the code and the documentation against a fixed classification standard; the findings are verified, assigned to releases (asked in normal mode, decided by the agent in auto mode), fixed with failing tests first, checked, and summarized with the release commands. Use when the owner asks for a security round, a security review, a security assessment or a maturity review of Magrathea.
---

# Security round

A security round has 8 steps. Do them in order. Keep the owner informed with short notes between the steps.

Files of this skill:

- `classification.md` – **the standard**: attackers, properties, severity, confidence, maturity levels, release
  rules. Every rating in the round uses it. Do not change ratings by feeling; quote the rule that gives the rating.
- `review-prompt.md` – the prompt for the reviewers (fill the placeholders `{{…}}`).
- `report-template.md` – the format that the reviewers return and the round report.

## Mode

- **Auto mode**: the session runs in auto mode, or the owner invoked the skill with the argument `auto`. The agent
  decides the release of each finding with the rules of `classification.md` §6, records each decision as "decided by
  the agent (auto mode)", and does not stop for questions. It stops only for actions that only the owner can do.
- **Normal mode**: everything else. The agent asks the owner which findings go into which release (step 5), with a
  recommendation from the rules of §6 for each one.

## Step 0: preparation

1. Read `AGENTS.md`, `plans/39-threat-model.md` (the threat model: the base of the review; the round updates it),
   `plans/30-security-fixes.md` (the earlier findings, the accepted risks, the last round and its baseline commit),
   the last question number of `plans/06-open-questions.md`, `VERSION`, `git tag --sort=-creatordate`, and `git
   status`. Another session may work on `main`: never commit files that you did not change, and commit with explicit
   paths.
2. Round ID: `SR-<YYYY-MM-DD>`. Workspace: `.cache/security-round/<round ID>/` (git-ignored). The next finding ID is
   the next free `S-<n>` of plan 30 (the IDs continue across rounds; never reuse one).
3. Baseline: the commit of the last round (plan 30) or, for the first round, the whole tree. The review covers the
   whole tree in each round; the diff since the baseline gets extra attention.

## Step 1: the review (Fable reviewers)

Start the reviewers with the Agent tool, `model: "fable"`, `subagent_type: "general-purpose"`, in parallel, one for
each area (one reviewer per area gives more depth than one reviewer for all):

| Area | Content |
|------|---------|
| A – core trust | `internal/fsm`, `internal/server` (API, auth, sessions, step-up, change sets, four-eyes), the signer, Raft, manifests, PKI, backup and restore, migrations, the feature gate |
| B – devices and data plane | `internal/agent`, `internal/generation`, `internal/nebula*`, `third_party/patches`, `mobile/`, `android/`, DNS, routing, exit nodes, relays, join and enrollment |
| C – frontends and public parts | `internal/gui`, `internal/tui`, `cmd/magrathea`, `internal/mcp`, the edge, OIDC, SCIM, the debug mode, the tray |
| D – documentation, build and supply chain | `doc/`, `README.md`, `contrib/`, `nix/` (module, tests, checks), `release/`, `go.mod`, the Helm chart, the SBOM; each statement of the docs against the code |
| E – maturity | the maturity dimensions of `classification.md` §5 over the whole repository, with evidence |

Each reviewer gets `review-prompt.md` with the placeholders filled (area, round ID, baseline, workspace path, the
path of this skill) and writes `<workspace>/review-<area>.md` in the format of `report-template.md` §A. Wait for all
reviewers. Do not do their work while they run.

## Step 2: verification (the agent, not the reviewers)

For each finding:

1. Read the code and the docs that it cites. Reproduce the failure scenario in thought or with a small test.
2. Set the verdict: `CONFIRMED` (the code shows it), `PLAUSIBLE` (likely, not shown completely), `REJECTED` (wrong,
   or already handled; give the reason and the code that shows it).
3. Check for duplicates: earlier findings and accepted risks in plan 30, ADRs with a documented trade-off, other
   findings of this round. A duplicate of an accepted risk is `REJECTED (accepted risk, <reference>)` unless the
   code changed the risk.
4. Rate it again with `classification.md` §3 and §4. Write the rule that gives the level. When your level differs
   from the reviewer's level, keep yours and write both.

Merge the areas into `<workspace>/report.md` (`report-template.md` §B): the verified findings, the rejected ones with
reasons, and the maturity table. Give the next free `S-<n>` to each confirmed or plausible finding.

## Step 3: record

1. `plans/30-security-fixes.md`: a new section "The security round of <date> (<round ID>; questions N to M)" with
   the baseline commit, the verdict, and each finding as a checklist item in the style of the earlier sections
   (`- [ ] S-<n> (<severity>, <property>): <what>. <fix>. Tests: …`), in ASD-STE100.
2. `plans/06-open-questions.md`: one question for each release decision (step 4), with the recommendation.
3. The report files stay in the workspace (AGENTS.md: no temporary reports in git).

## Step 4: assign the releases

Apply `classification.md` §6 to each finding. The result is a list of releases (patch releases on the branches of
the maintained versions, and the next minor release on `main`), each with its findings.

- **Normal mode**: ask the owner with AskUserQuestion, in batches of at most 4 questions. Each question names the
  findings (ID, severity, one line), the recommended release (from §6) and the alternatives. Ask the critical and
  high findings first. Record each answer in plan 06 immediately.
- **Auto mode**: take the recommendation of §6 for each finding. Record each one in plan 06 as "Decision by the
  agent (auto mode, <round ID>)". Several releases are permitted.

Commit the records (plan 30, plan 06) in one `docs(plans): …` commit with explicit paths.

## Step 5: fix

For each finding of each release, in the order of severity:

1. A test that fails first (AGENTS.md). Security behavior goes through the API or the real entry point, not only the
   state machine.
2. The fix, the documentation of the same behavior in the same commit, and a feature gate when the behavior of the
   state machine changes (`check/fixes-<version>` as in plan 30).
3. One commit for each finding: `fix(<scope>): S-<n> <subject>`, body with the round ID, the severity and
   `Tested: …`.
4. Mark the item `[x]` in plan 30 with "Done: …".
5. Patch releases: the branch `release-<major>.<minor>` from the last tag of that version (`release/README.md`) in a
   worktree under `.cache/`, cherry-pick the fix commits, set `VERSION` to the patch version.
6. Findings of the documentation only: fix them in the round, also without a release (docs are part of `main`).

## Step 6: check

Run `nix develop -c check` on `main` and on each release branch (in its worktree). A failure that the round caused
is fixed in the round. Do not run `fuzz-long` or `vm-test chaos` (the owner runs them); recommend them in the summary
when §6 says so.

## Step 7: the summary for the owner

Use `report-template.md` §C:

1. The verdict (classification.md §5.2) and the maturity table with the change since the last round.
2. What was found: counts by severity and verdict; the confirmed findings, one line each.
3. What was fixed, in which release and commit; what was deferred, and why.
4. The rejected findings, one line each with the reason (so that the owner can disagree).
5. The release commands for each release, in the order to run them (from `release/README.md`): the tag, the
   signature, the push, the `VERSION` of `main`, the rotation of the upgrade test, and the long tests when §6
   requires them. The agent does not tag, sign or push.
