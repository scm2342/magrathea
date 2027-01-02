# AGENTS.md

Instructions for AI agents (and humans) who work in this repository.

## Project

Magrathea is a management system for [Nebula](https://github.com/slackhq/nebula) overlay networks: CA and
certificates, central firewall policy, onboarding, DNS, routing. It runs on the lighthouses and has the same
resilience as Nebula.

**Status: Phases 1 to 3 implemented: releases 0.2 (governance in the CLI, plan 19), 0.3 (TUI, plan 20), 0.4 (overlay
DNS, plan 21), 0.5 (MCP server, plan 22) and 0.6 (more server nodes, plan 23); Phase 4: releases 0.7 (subnet gateways
and exit nodes) and 0.8 (client settings), plan 24; release 0.9 (unmanaged Nebula clients, plan 25); releases 0.9.2
and 0.9.4 (server nodes as participants: `node:`, groups of users and nodes, DNS on the node, views, strict outbound;
plan 26); release 0.9.5 (a server node as a gateway and an exit node, plan 27); Phase 5: release 0.10 (the Android
client, plan 28); Phase 6: releases 0.11 (the local web GUI) and 0.12 (passkeys), plan 29; releases 0.13 and
0.14 (the fixes of the security review, and the backup and restore, plan 30); release 0.15 (the migration of a
plain Nebula network, plan 31; the first release with a network in use: its features are the base features of the
gate, and each new feature needs its gate, plan 23); release 0.16 (all admin functions in the web GUI, plan 29;
the device features with a quota, a notice and a grace period, plan 23; a token address in an IP pool lease, plan
07); release 0.17 (the Android admin functions, the debug mode, `auto-restricted`; plan 29); release 0.18 (a
security release: the signer only with entitlements that the voters signed, a numbered issue log; plan 30,
ADR-0052); release 0.19 (which devices are connected, the versions and the feature gate in all frontends; plan
33); release 0.20 (hardening after the maturity review: the root key backup, a security page for users, an SBOM,
fuzz-long and a chaos test outside check; plan 30); Phase 7: release 0.21 (OIDC without the edge: IdPs, login and
enrollment, identity rules in CEL, the liveness; plan 32); release 0.22 (the edge: the discovery by domain, the
access requests, OIDC through the edge, back-channel logout, the TLS mode acme, the Helm chart; plan 32); release
0.23 (SCIM 2.0 through the edge with the mass brake; plan 32; the end of Phase 7); the security releases 0.23.1
(the patch release on the branch `release-0.23`) and 0.24 (the signer without a legacy mode, ADR-0057), the fixes of
the assessments of 2026-12-01 (plan 30); release 0.25 (the topology view: the paths of a device, the intended
topology and the live paths; plan 34, ADR-0056); the security release 0.25.1; release 0.26 (the backlog of plan 30,
ADR-0058, and the new designs of the frontends); release 0.27 (the live paths as a graph, plan 34 level 4; the state
filter of the device tables; read-only on a device of another user; the Android connect after an expired
certificate); on `main` for 0.28: the idle limit and the confirmation limit of devices (plan 35, ADR-0059), direct
paths first and closing a tunnel (plan 36, ADR-0060); release 0.29: the desktop app for Linux, `magrathea tray`
(plan 37, ADR-0061); release 0.30 (the fixes of SR-2026-12-02); release 0.31 on the branch `release-0.31` (hardening,
plan 38: the device keys in systemd credentials, the guard against old voters, edge replicas, the threat model plan
39; the guided onboarding on Linux, plan 40); release 0.32 (the guided onboarding on Android, in the web GUI and in
the tray, plan 40); both with the fixes of SR-2026-12-02b (plan 30); the patch release 0.32.1 (the Android choices);
release 0.33 (plan 41: the user switch, "Forget network", webhooks, runbooks, the minimal build `magrathea-agent`,
polkit for the agent socket; the fixes of SR-2026-12-03); the patch release 0.33.1 on the branch `release-0.33` (the
OIDC login of the Android app in the background, the QR scanner reads the links of invitations); the patch release
0.33.2 (the device list after the removal of a user); release 0.34 (Phase 8a part 1, plan 42 steps a to d: the
deb, rpm and apk packages; the Android kill-switch settings; the GUI review; the fixes of SR-2026-12-04); release 0.35
(question 344: plan 42 step e, the packages in the signed release; the Android device reports its kill-switch
settings; plan 46, the web GUI in the Android app; plan 47 steps a and b, consent documents; the fixes of
SR-2026-12-04b); the patch release 0.35.1 on the branch `release-0.35` (the Android app reports its version); release
0.36 (plan 42 step f, the NetworkManager plugin, ADR-0072; the parity of MCP, question 348; no local credentials for
the users of an IdP, questions 349 to 352; the fixes of SR-2026-12-05); release 0.37 (plan 48 §3: plan 42 steps h and i,
the packages magrathea-server and magrathea-edge; plan 44, the automatic backups, ADR-0074; the fixes of
SR-2026-12-05b); release 0.38 (the hosting on GitHub; S-157, the credential key statement, ADR-0078; plan 50, the
approval requirements, ADR-0079; the fixes of SR-2026-12-06); release 0.39 (macOS as a device, plan 51: the
launchd daemon, the tray in the menu bar, no exit node; ADR-0080, ADR-0081); the patch release 0.39.1 (no pipeline in
the Raft replication, question 409); the patch release 0.39.2 (all fixes of SR-2026-12-08, two bugs of the field test); release 0.40 (plan 43, the
network configuration as a file: export, plan, propose, proposers, managed scopes, ADR-0073; plan 47 steps c to g:
the generated documents, the debug grant, the carrier grant and the locked settings for each device, the attestations;
ADR-0084, the NetworkManager plugin after a sleep; the fixes of SR-2026-12-09 and SR-2026-12-09b); the patch release
0.40.1 on the branch `release-0.40` (a usability round of all frontends and the docs, questions 426 to 433; the
search in the documentation, question 434); release 0.41 (plan 54, the host integration: the firewall mode
of a host, the diagnosis of another firewall, local hooks in the service `magrathea-hooks`; the fix of S-243; question
436; the follow-up of question 431; the fixes of SR-2026-12-10); release 0.42 (the preparation of the public repository:
the license notices, the privacy page, the signed apt and dnf repositories, question 444; a security release with the
fixes of SR-2026-12-12; the patch release 0.42.1); release 0.43 (plan 55, the parity of the frontends: each function in
the CLI, the web GUI, the TUI and MCP; the fixes of SR-2026-12-13); release 0.44 (macOS: the join through an IdP or an
access request through the agent, the local hooks, the Time Machine exclusion; the backlog S-175, S-205, S-273; the
fixes of SR-2026-12-13b); release 0.45, the soft release (plan 48: the installation from the public channels; the
findings of the tests on a Mac and on a phone; the fixes of SR-2026-12-13c); release 0.46 (the edge image on ghcr.io,
question 455; post-quantum backup keys, question 457; the TUI on charm v2, question 458; the fixes of
SR-2026-12-14); release 0.47 (plan 56, ADR-0085: Kubernetes Services as devices of the overlay, questions 460 to
476; the fixes of SR-2026-12-15); release 0.48 (Phase 8b, plan 57, ADR-0086, ADR-0087: OpenBSD and FreeBSD as a
device, a gateway and a server node, questions 479 to 483; the fixes of SR-2026-12-15b, question 484); release 0.49
(Phase 8c, plan 52, ADR-0082, ADR-0083, ADR-0088: Windows as a device, questions 412 to 420 and 485; the fixes of
SR-2026-12-17, question 486); release 0.50 (plan 58, ADR-0090: the WireGuard bridge, questions 493 to 498; S-291 and
S-399; the fixes of SR-2026-12-18, question 513); release 0.51 (plan 59, ADR-0091: more names for a
Kubernetes Service, HTTPS; plan 60, ADR-0092: attachments of documents; plan 61, ADR-0093: services of a device;
questions 499 to 520; the fixes of SR-2026-12-19, question 521); release 0.52 (plan 64, ADR-0095: the identity of
the caller for the backend of a service; the Android local networks and the diagnosis data, questions 534 to 544;
S-430, S-442, S-443; the fixes of SR-2026-12-22, question 545); the patch release 0.52.1 on the branch `release-0.52`
(S-485: the Android app took its own VPN as the underlay; question 546); release 0.53 (plan 65, ADR-0096: the
measurement of the first connect, the reporting grant, the required debug grant, questions 547 to 567; the fixes of
SR-2026-12-23, question 568); the patch release 0.53.1 on the branch `release-0.53` (the vendor directory with the
Nebula patch 0002: the tries of the measurement); release 0.54 (plan 66, ADR-0097, ADR-0098: the identity of the caller
in Kubernetes, the C ABI library `libmagrathea-serviceid`; plan 67, the second usability round; questions 569 to 588;
the fixes of SR-2026-12-25, question 589); release 0.55 (plan 68, ADR-0099: the network access limit; the stale relays of
the live paths; questions 590 to 606; the fixes of SR-2026-12-26); release 0.56 (plan 69, ADR-0100: the encrypted
keys of the server process; the size limit of the Nebula log of `up`; `serviceid.FileListener`; diagrams in `doc/`;
questions 607 to 615; the fixes of SR-2026-12-26b); release 0.57 (plan 70: the fixes of the external assessment of
2026-12-27, the limits of the API, the device limit; plan 71, ADR-0101: the signed identity for a TCP backend of a
device service; questions 616 to 623; the fixes of SR-2026-12-28); release 0.58 (plan 73, ADR-0102: dark services, the
workload classes, the C library `libmagrathea-embed`; plan 74: one format of the identity; the Android fallback of the
exit node; questions 624 to 638; the fixes of SR-2026-12-29); release 0.59 (plan 75, ADR-0103: the local diagnostic
capture; plan 74: the readers refuse the old format of the signed identity; questions 637, 639 to 646; the fixes of
SR-2026-12-29b); release 0.60 (plan 77, ADR-0104: the identity of the caller from the certificate; plan 78, ADR-0106:
`magrathea workload run`; plan 79, ADR-0105: an external gatekeeper restricts a device; the Nebula patches 0004 and
0005; questions 648 to 678; the fixes of SR-2027-01-02)**
(Linux: CLI, TUI, web GUI and MCP; Android: the app in `android/` with the Go core in `mobile/`; macOS: a device;
OpenBSD and FreeBSD: a device and a server node; Windows: a device).
The exit tests of Phases 1 to 6 run on a real network and on phones.
Phase 8 has all its platforms (NetBSD only after a request). Next: Phase 9, hardening (plan 05);
the self-update (plan 42 step g) has no release yet. The parts of Phase 7 that moved out are IDEA-0022 to IDEA-0024.

## Layout

| Path | Content |
|------|---------|
| `plans/` | The current design. `plans/README.md` lists the documents. |
| `plans/06-open-questions.md` | Questions without a decision. Decided questions are struck through, with the decision. |
| `adr/` | Architecture Decision Records (ADR-0001). |
| `ideas/` | Ideas for a later time (ADR-0031). |
| `doc/` | The user documentation: the tutorial, the concepts, the installation, the guide for admins (`doc/admin/`) and for users (`doc/user/`). `doc/README.md` lists the pages. |
| `docs/` | The presentation and the logo (`docs/README.md`; `docs/logo/build.py` makes the logo and the Android launcher icon). |
| `cmd/magrathea/` | The `magrathea` binary (subcommands). |
| `mobile/` | The Go core of the Android app (gomobile bind; plan 28). |
| `internal/` | Go packages of Magrathea (for example `nebularun`: `magrathea nebula`; `nebulactl`: control socket client). |
| `proto/` | API and wire formats (protobuf; `buf lint` in `checks`). |
| `gen/` | Generated Go and Connect code. Do not edit; run `gen-proto`. The check `gen-up-to-date` compares it. |
| `nix/` | Flake modules, pinned Nebula, VM tests (`nix/tests/`). |
| `contrib/` | Installation files for systemd (embedded; `magrathea install`): units, sysusers, `magrathea-join`. Keep them equal to `nix/module.nix`. |
| `README.md` | The entry point: what Magrathea is, the disclaimer, an honest status for the decision to use it, links to `doc/`. |
| `release/` | Release public key (`minisign.pub`) and the release procedure. `VERSION` is the next release. |
| `third_party/` | Patches of other projects: Nebula (`third_party/README.md`, ADR-0040). `third_party/nebula` is a link to the patched source (not in git; the devshell makes it). |
| `spikes/` | Throwaway code of the spikes re-adopt (the VM test `spike-readopt`) and ca-trust (plan 60 step a), separate Go modules. Not part of Magrathea. The code of the other spikes is in the git history (`plans/spikes/README.md`). |

## Writing rules

- Write plans, ADRs, ideas and the presentation in **ASD-STE100 Simplified Technical English** (ADR-0003). The
  rules are in `plans/README.md`. Technical names and code are permitted.
- Prose lines have a maximum of 120 characters (tables can be longer).
- Refer to other documents by number (for example, "refer to 08") or by ADR number.

## Design rules

- Priorities (ADR-0002): security and resilience first, ease of use very close, then all other properties. If
  security and resilience conflict, the default is the secure option, and the admin can select the other one.
  Write each conflict down.
- Security does not depend on the client (ADR-0014). Each control is on a host that the client does not control.
- Do not change core concepts or requirements without the agreement of the user.

## How we work

### Decisions

- A decision goes into the plans. An important decision also gets an ADR.
- Do not change the decision of an **Accepted** ADR. Write a new ADR, and set the old one to "Superseded by …".
  A **Proposed** ADR can change.
- Each new ADR has the section "Related ideas" (ADR-0031).
- When a question is decided, strike it through in `plans/06-open-questions.md` and add the decision and a
  reference. Do not renumber the questions.

### Open questions

- Put each unclear point into `plans/06-open-questions.md`, with the document that has the context.
- Ask the user in **batches, phase by phase**, in the order of the roadmap. Each question must stand alone and
  give a recommendation.
- Decide small technical defaults yourself, write them into the plans, and tell the user.
- Record the answers immediately, then commit the batch.

### Flow of the work

- When a step is done, start the next step of the current plan at once. Stop only for open questions whose answer
  changes the next step, or for actions that only the user can do (keys, secrets, hardware, phones, accounts). A
  push, a tag or a release is not a reason to stop: the user does them later.
- Report the progress in short notes on the way; give a full summary at a real stop.

### Rules for agents

These rules come from earlier work with the owner. They are in addition to the rules above.

- Decisions:
  - A finding (of a review, a test or a report) whose fix is worth its cost goes into the current release, not into a
    backlog or a later release. The size of the fix alone is no reason to wait. Write the reason for each deferral:
    a decision of the owner is necessary first, the fix has more risk than the defect, or it needs work that is not
    there yet. New functions are not findings: they go into `ideas/` or a plan (ADR-0031).
  - Examine a report or a suggestion of the owner against the code and the design rules. Take the parts that are
    correct. For the other parts, say no and give the reason, or write an open question with a recommendation.
- Tests:
  - A test does not use the agent of the host. The sandbox of an agent session can open
    `/run/magrathea-agent/agent.sock`, so such a test passes there and fails in the Nix build. Test a command through a
    function or with a fake backend. A test file next to a file with a build tag (for example `!magrathea_agent`) gets
    the same tag.
  - Before the full `check`, run `go test` of each changed package and of `internal/mcp` (`TestParity` fails when a
    new API field is not in MCP), gofmt and the lint, also with `--build-tags magrathea_agent` for `cmd/magrathea`.
  - Run the full `check` only before a release, not after each step of a plan or a security round.
  - Run one heavy VM test at a time (`flock .cache/vm.lock nix build …`), and stop the development VMs that you do
    not use. Parallel VM tests use all the memory of the host.
  - Run `nix develop -c …` from the root of the repository: the devshell puts its caches into `$PWD/.cache`. A test
    with a unix socket in a deep worktree can fail with "bind: invalid argument" (the path is too long).
  - No tests by hand for a release, except in an exceptional case: automate the test, or mark the part as not tested.
- Releases:
  - At a release stop, give the owner the exact commands in their order, ready to copy: the message of the signed
    tag in `.cache/tag-v<version>.txt` (a summary in ASD-STE100), `git tag -s v<version> <commit> -F
    .cache/tag-v<version>.txt`, then `release all` (or its single steps) and the push.
  - Update the presentation in the status commit of each release (refer to Presentation).

### Ideas

- Put possible later work into `ideas/` (template: `ideas/template.md`). Do not put it into the plans.
- Ideas must not change a decision implicitly. Flag the relation in the ADR and in the idea (ADR-0031).

### Testing

- `nix develop` (or direnv with `.envrc`: `direnv allow`) gives the devshell (Go, gopls, golangci-lint, the
  pinned `nebula` and `nebula-cert`). The Go caches are in `.cache/` (ignored by git), so that Go also operates
  in the sandbox. Commands:
  `check` (all checks; at most 4 builds at once, `MAGRATHEA_CHECK_JOBS`; the log in `.cache/check/`),
  `check-status` (the progress of the running or last check: the running, finished and failed builds),
  `check-remote` (all checks on a remote store: nixbuild.net or `MAGRATHEA_REMOTE_STORE`; `plans/14-testing.md`),
  `check-darwin` (the unit tests on the Mac of the owner through its remote builder; not in `check`; plan 51),
  `check-bsd [openbsd|freebsd]` (the tests of OpenBSD and FreeBSD in their VMs with KVM: level A, and level B of the
  device and of the server node; not in `check`; plan 57),
  `check-windows` (level A of Windows: the Go tests in a VM of the Windows test image, built in the Nix sandbox from
  the ISO of the owner; not in `check`; plan 52), `windows-image` and `windows-run <test>` (the same outside the Nix
  sandbox, with the QEMU monitor for a diagnosis), `darwin-level-b` (the integration test on the Mac as
  root, through the test account of question 390), `darwin-level-c` (builds the guided test of the desktop session on
  the Mac and gives the command that the owner runs there), `vm-test <name>` (one VM test),
  `fuzz-long [duration]` (each fuzz target for a long time, default 1h; not in `check`: the user runs it and
  `vm-test chaos` every few releases; agents do not run them),
  `gen-proto`
  (code in `gen/` from `proto/`),
  `update-vendor-hash` (`vendorHash`, the hash of the Go modules of the Android core and of the check `go-mod-tidy`;
  after each change of `go.mod`/`go.sum`, and after the first import of a package from a module that is already a
  dependency, because the vendor directory has only the imported packages; else Nix uses old dependencies),
  `update-notices` (`internal/notices/notices.txt`, the licenses of the Go modules in the binaries; `update-vendor-hash`
  runs it; the check `notices-up-to-date`),
  `update-vulndb` (a new pinned copy of the Go vulnerability database for the check `govulncheck`; before a release),
  `install-hooks` (pre-push hook that runs `check`),
  `release all [tag]` (all steps of a release: the tag, the signature, the push, publish, Homebrew, Scoop; the keys
  from `.env`), `release sign <minisign key> <APK keystore>
  <GPG home> [tag]` and `release apk-key <file>` (the signed release of a tag, `release/README.md`).
- Run the devshell commands through `nix develop -c <command>` (for example `nix develop -c check`) in a shell
  that may be older than the flake, for example the shell of an agent session (it keeps the `PATH` of its start).
  Else an old version of a command runs: on 2026-11-29 an old `check` ran without the limit of 6 builds, and the
  overload made tests fail.
- Nix sees only the files that git tracks. Run `git add` on new files before `check`, else the checks do not
  include them.
- The test plan is `plans/14-testing.md`. Network tests run in NixOS VM tests (ADR-0032).
- Do not weaken the sandbox (for example, nono) to run tests. The Nix daemon runs the VM tests:
  `nix build -L .#checks.x86_64-linux.<test>` or `nix flake check -L`.
- Print diagnostic data into the test log. The log is the only output of a VM test.
- Write the tests that ran into the commit message (`Tested: …`). A bug fix includes a failing test first.

### User documentation

- `README.md` is the entry point: what Magrathea is, the disclaimer (early software, no guarantees), the facts
  for the decision to use it (honest: also the limits, the open security points, how it is made), and links. Keep
  its status section short (facts, no history) and up to date with each release. The changes of each release go
  into `CHANGELOG.md` (a section for each release, the newest first; "Unreleased" until the tag).
- The documentation is in `doc/`, by role: the general pages (`getting-started.md`, `concepts.md`,
  `installation.md`, `frontends.md`), the guide for admins (`doc/admin/`) and the guide for users (`doc/user/`).
  One topic has one page; other pages link to it. Write all of it in ASD-STE100 too.
- The rules for the content and the structure of `doc/` are in `plans/76-documentation-rules.md` (IDs L, S, W,
  E, G, C). The main aim: a low load on the reader. A documentation review quotes the IDs.
- `doc/` describes the code of the same commit: no history ("from release 0.21", "(release 0.25)", "since …"),
  and no references to plans, ADRs, questions, findings or ideas. A reader of an older release reads the `doc/` of
  its git tag. A version number stays only where the reader compares it with a version in the own network (older
  agents or server nodes, the update from an older release, the feature gate). The history is in `README.md`
  (the status) and in the plans.
- Each feature delivers its documentation in the same commit, and the review of a feature includes it. Each
  statement must be correct: commands, flags, defaults, outputs, options and links. When a change makes a
  statement wrong, correct the statement in the same commit.
- The tutorial `doc/getting-started.md` and the VM test `getting-started` have the same steps: change both
  together. Check other commands against the code (`-h` of each command) or a VM test. Mark parts that are not
  tested (for example, an installation without NixOS) as not tested.
- Diagrams (IDEA-0067):
  - A page or a section that explains how two or more parts work together has a diagram. The diagram comes after
    the first paragraph (`magrathea docs` and MCP show the source text), and the sentence before it says what it shows.
  - A flow with three or more steps between parts has a sequence diagram. An object with states has a state diagram.
  - A diagram shows where each check is. It has at most approximately 7 parts; else make two diagrams.
  - The text near the diagram becomes shorter: do not say the same thing two times. Keep the limits, the defaults
    and the exceptions in the text.
  - A security statement is always in the text too. The diagram is an aid, not the only source.
  - A change of the behavior changes the diagram in the same commit. Compare each diagram with the code, not only
    with the text.
  - The format: Mermaid in a fenced block (` ```mermaid `); only `flowchart`, `sequenceDiagram` and
    `stateDiagram-v2`; no colors (`style`, `classDef`, `linkStyle`, `%%{init`), no links (`click`, `href`), no icons
    (`fa:`), no `box` (older hosts do not render it). The lines of a Mermaid block can be longer than 120 characters.
  - The checks: the Go test `TestMermaidRules` (`internal/userdocs`) checks the format; the Nix check
    `doc-diagrams` renders each block with `mermaid-cli`.

### Presentation

- Edit `docs/presentation/build.py`, then run `docs/presentation/build.sh` (needs only Nix: the build
  `legacyPackages.<system>.presentation` has python-pptx, LibreOffice and the fonts; it also runs in an agent session).
  Check the layout in the pages of the build (`pages/slide-NN.png` of the store path).
- Commit `build.py`, `magrathea.odp` and `magrathea.pdf` together.
- Keep the slides up to date with the decisions (lifetimes, roadmap, open questions, ADR list).

### Git

- The git hosting is GitHub (`github.com/scm2342/magrathea`, public; the remote `github`).
  GitHub Actions runs only the fast checks; the full `check` runs locally before each push (ADR-0034). Commit on
  `main`. Agents do not push: the sandbox has no SSH keys, and the user pushes. Tell the user when `check` passed for
  the commits.
- One commit for each logical change. The subject says what was decided or changed; the body lists the
  question numbers or ADRs.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/) (from 2026-11-27):
  `<type>(<scope>): <subject>`. Types: `feat`, `fix`, `docs` (also plans, ADRs, decisions and slides), `test`,
  `refactor`, `perf`, `build` (Nix, release), `chore`. The scope is the area, for example `cli`, `agent`,
  `server`, `fsm`, `gui`, `tui`, `android`, `plans`. A finding of the review goes into the subject
  (`fix(fsm): F15 …`); `!` after the scope, and `BREAKING CHANGE:` in the body, mark an incompatible change (for
  example of the state, the wire formats or the commands).
- Do not commit temporary reports (for example, assessments in Typst or PDF) unless the user asks.

## Implementation

- Go, one module `github.com/scm2342/magrathea`; the binary `magrathea` (and its minimal build `magrathea-agent`)
  and `magrathea-serviceid`; no cgo (ADR-0004, ADR-0034). The only exceptions: the C ABI library
  `cmd/libmagrathea-serviceid` and `cmd/libmagrathea-embed` (ADR-0098; the check `cgo-only-in-the-library`) and the
  Android core (gomobile).
- Nix flake with flake-parts and devshell (ADR-0005, `plans/09-build-and-distribution.md`).
- Phase 0 spike results go into `plans/spikes/` (template: `plans/spikes/template.md`). Pinned versions are in
  `plans/spikes/README.md`.
