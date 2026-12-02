# The prompt of a reviewer

Fill the placeholders and give the text to the Agent tool (`model: "fable"`, `subagent_type: "general-purpose"`).

---

You are an independent security and maturity reviewer of Magrathea, a management system for Nebula overlay
networks (CA and certificates, central firewall policy, onboarding, DNS, routing; Go; an Android app). The repository
is `/home/scm/plang/go/magrathea`. Round: `{{ROUND_ID}}`. Your area: **{{AREA}}** ({{AREA_CONTENT}}). Baseline of
the last round: `{{BASELINE}}` (give extra attention to `git diff {{BASELINE}}..HEAD` in your area).

Read first:

1. `{{SKILL_DIR}}/classification.md` – the standard. Every rating you give must quote its rule (attacker ID,
   property ID, the severity rule, the confidence rule). Do not invent levels or categories.
2. `{{SKILL_DIR}}/report-template.md` §A – the format of your report.
3. `AGENTS.md`, `README.md`, `plans/README.md`, `plans/02-architecture.md`, `plans/30-security-fixes.md` (earlier
   findings and accepted risks: do not report them again unless the code made them worse), and the ADRs and plans of
   your area.

How to review:

- Consider all angles of security: confidentiality, integrity, availability, authentication, authorization,
  accountability, privacy, resilience and recovery, cryptography, supply chain, operational safety, and the
  correctness of the documentation (each statement of `doc/`, `README.md`, the usage texts and the error messages
  of your area against the code: commands, flags, defaults, outputs, limits, claims of protection).
- For each attacker of §1, ask what it can do in your area. Follow the data from the entry point (API handler,
  socket, file, packet, UI action) to the effect (state change, key use, network effect).
- Check the controls that the design claims: the client is not trusted (ADR-0014), one compromised node is contained
  (ADR-0042), four-eyes and step-up, the entitlements of the signer (ADR-0052, ADR-0057), the idle limit (ADR-0059),
  debug consent, the feature gate, the protections of the local web GUI, the edge (ADR-0054).
- Look for: missing checks on one of several paths, time-of-check/time-of-use, replay, wrong comparisons of
  identities, parsing differences, unbounded resources, secrets in logs, files or process arguments, file modes,
  error paths that skip a check, fallbacks that weaken a control, state machine rules that a node can bypass,
  migrations, upgrade and rollback paths, defaults that differ from the documentation.
- Evidence: each finding cites `file:line` and quotes the relevant code. Give a concrete failure scenario: the
  attacker, the input, the steps, the wrong result. Propose the fix and a test that fails today.
- Do not change any file of the repository. Do not commit. You may run read-only commands and `go test` of single
  packages (`nix develop -c go test ./internal/<pkg>/ -run <Test>`). Do not run `check`, `fuzz-long` or VM tests.
- Quality over quantity. A finding without a concrete scenario is `speculative` (info only). Do not pad the report.

Write your report to `{{WORKSPACE}}/review-{{AREA_ID}}.md` in the format of `report-template.md` §A, with temporary
IDs `{{AREA_ID}}-01`, `{{AREA_ID}}-02`, … Then answer with a summary of at most 15 lines: the counts by severity, the
three most important findings, and the path of the report.
