# 48 – The way to the soft release (releases 0.37 to 0.39)

The owner wants a soft release (2026-12-05): not public yet, for friends and other early users, but set up as a
public project (hosting, packages, the documentation, the security contact). This plan gives the releases to it and
the gate. The decisions are questions 356 to 366; the questions of the design of the releases are 367 to 390
(the reviews of 2026-12-05 in plans 42, 43, 44 and 47).

## 1. Goals

- Early users install Magrathea from public channels, without help, on the platforms that they use: Linux (devices
  and server nodes on the usual distributions), Android, macOS.
- The project runs as a public project: a public repository, the updates of the dependencies by a bot, a check of
  each change, signed releases and package repositories, a security contact.
- The servers of a network have automatic backups.

## 2. The releases (question 358)

| Release | Content | Plans |
|---------|---------|-------|
| 0.37 | Server nodes and the edge as packages on Debian, Ubuntu and Fedora (VM tests on the images of these distributions, the update path); the automatic encrypted backups (spool, S3, WebDAV); the flaky tests of the check | 42 (new steps), 44 |
| 0.38 | The public setup: the hosting on GitHub, the bot for the dependency updates, a check of each change, the files of a public project (the package repositories with the soft release, question 374); S-157 (ADR-0078); the approval requirements for each risk class (plan 50, question 403) | 09, 50, this plan §4 |
| 0.39 | macOS: the agent and the tray, a Homebrew tap (not notarized) | 09, ADR-0030, ADR-0011 |
| 0.39.1 | No pipeline in the Raft replication (a deadlock of hashicorp/raft v1.8.0; question 409) | 07, 23 |
| 0.39.2 | The fixes S-177 and S-178 of SR-2026-12-08 (question 410) | 30 |
| 0.40 | After the soft release: the declarative configuration (with the documents of the admins, question 382); plan 47 steps c to g (the notices, the debug grant, the carrier grant and the locked settings; role attestations, access reviews, break-glass reasons; questions 383 and 424) | 43, 47 |
| later | Windows; FreeBSD (phase 8b moves after the soft release); OpenTofu (plan 45) | 45 |

The soft release follows release 0.39 (macOS), before the declarative configuration (question 365, changed by the owner
on 2026-12-05).

## 3. Release 0.37: server nodes on other distributions, the backups

- Today a server node outside NixOS uses `magrathea install -server`; the packages have only the units of a device,
  and the update of such a server node has no test (`doc/installation.md`). Release 0.37 adds the package
  `magrathea-server` (question 360: the units of the server, the signer and the Nebula of the server; it needs the
  package `magrathea`; a device does not get the server units), with the VM tests of
  plan 42 §2.5 on the images of Debian 13, Ubuntu 24.04 and Fedora 43: the installation, `server init`, a second
  server node, the join of a device, the update of a package to a second build, the removal.
- The package `magrathea-edge` (question 361), with its VM test on a distribution image; the Helm chart stays.
- Plan 44 (ADR-0074): the automatic encrypted backups to targets: the spool, S3 and WebDAV (question 362).
- The flaky tests of the round SR-2026-12-05 (E-07 of plan 30): `TestStepAfterRefusedRenewal`, `edge-k3s`,
  `TestParallelPreviews`.

## 4. Release 0.38: the public setup (question 356)

- Also in 0.38: the fix of S-157 (ADR-0078), and the approval requirements for each risk class (plan 50, ADR-0079;
  question 403: the owner wants them before the soft release).
- The hosting: GitHub (question 356; question 17), a private repository with invited users until the soft release,
  then public (question 366). The app ID `io.github.scm2342.magrathea` stays (AppStream, Android). The private Gitea
  becomes a read-only mirror until the first release from GitHub, then it goes (question 363).
- The bot for the dependency updates: Renovate (question 363); the Go modules, the Gradle dependencies of the app,
  the flake inputs (Nix), the CI files. Each update is a change with the check, never an automatic merge of a
  change of the state machine or of the cryptography.
- A check of each change (question 364): GitHub runs the fast checks (the build, the unit tests, the lint,
  `govulncheck`); the full `check` with the VM tests stays on the machine of the owner before a push, as today.
  ADR-0034 gets an addition for the fast checks on GitHub.
- No package repositories before the soft release (question 374): the invited users download the release files from
  the private repository. The signed package repositories (apt and dnf; Alpine keeps the files, question 302) come
  with the soft release, public; their key: question 375.
- The account: the personal account `scm2342` (question 376). The fast checks use the cache of GitHub Actions for Nix
  (question 377). The key of the package repositories: a new offline GPG key (ed25519), signed by `release sign`
  (question 375). The security contact: the e-mail address, and the private vulnerability reports of GitHub from the
  soft release (question 378).
- The files of a public project: CONTRIBUTING, issue and change templates, the security contact and the private
  advisories (`SECURITY.md`), the branch protection, signed tags, the OpenSSF Scorecard.

## 5. Release 0.39: macOS (question 357)

- The owner has a Mac for the tests; no Apple Developer Program yet (ADR-0011): the build is not signed and not
  notarized. A Homebrew tap installs it; the documentation says how a user permits the binary.
- The agent (ADR-0030: macOS first of the other platforms), the tray, the web GUI. The TUN and the routes of macOS,
  the DNS of macOS: a spike first.
- A spike first (questions 379, 381): calls into the frameworks of macOS from Go without cgo (`purego`): the menu bar
  icon (AppKit) and the system keychain (the Security framework). If it works: the tray and the keys in the keychain in
  0.39; else no tray in 0.39 (the web GUI in the browser) and the keys as files of root with mode 0600.
- The agent socket: root, the group `admin` and the user who joined; no polkit, no password prompt (question 380).
- The builds: the cross-build on Linux (no cgo; `purego` too) in `check`.
- The tests on the M1 of the owner (questions 387 to 390), in three levels:
  - A, the agent at any time when the Mac is on: the unit tests of the macOS code through the Mac as a Nix remote
    builder (`check-darwin`, not a part of `check`).
  - B, the agent: the integration tests with root, without a desktop: a server node on the Mac, the launchd daemon,
    `utun`, the overlay ping, `/etc/resolver`, disconnect and connect, the update, the removal; through a test account
    with a forced command (the darwin test of a given build as root, the report back). Before the Mac joins the real
    network, the owner removes the key of the test account.
  - C, the owner: the menu bar icon, the notifications, the keychain, the installation from the Homebrew tap
    (Gatekeeper), the real network for some days; a script guides and writes a report to `.cache/darwin-test/`.

## 6. The gate of the soft release (question 359)

- A security round (the skill `security-round`) on the release of the soft release.
  Status (2026-12-13): done. SR-2026-12-13c (S-302 to S-315, question 454) on the release 0.45: all fixed in 0.45.
  Release 0.45 is the soft release.
- Not a condition (question 408): `fuzz-long` and `vm-test chaos`; they are conditions of the releases from 1.0 on.
  The owner can run them before the soft release.
- A test of the installation from the public channels: on clean images, the steps of a new user with the package
  repositories (they start with the soft release), the release files and the Homebrew tap, as a friend does it.
  Status (2026-12-13, release 0.44.0): done for Linux. Clean cloud images in QEMU, the documented steps: the apt
  repository on Debian 13 and Ubuntu 24.04, the dnf repository on Fedora 43 (the key fingerprint, the signed
  metadata, the installation, the agent "not joined"), the release files on Alpine 3.23 (minisign, the checksum,
  `apk add`, the OpenRC service). Two corrections of `doc/installation.md`: `gnupg` on a minimal Debian, the warning
  of dnf about the skipped OpenPGP check. The APK of the release page: installed by the owner on a phone
  (`adb install`), done. The Homebrew tap on a Mac: done (the owner, 2026-12-13; plan 51 step m: five findings,
  all fixed on `main` for 0.45 and confirmed on the Mac).
- The actions of the owner before the repository is public (E-05 of SR-2026-12-12):
  - The GPG key of the package repositories (`release/README.md`): commit `release/repo-key.asc`, and its fingerprint
    in `release/README.md` and in `doc/installation.md` (`release sign` stops without them; S-270).
  - The tap repository `scm2342/homebrew-magrathea`; GitHub Pages from the branch `gh-pages` (after the first
    `release publish`).
  - In the settings of the repository: the private vulnerability report (`SECURITY.md` names it), the rulesets of
    `main` and of the tags, and the DCO app (`CONTRIBUTING.md`). The owner signs the release tags with gitsign; there
    is no rule for the signatures of the commits (question 451).
    Status (2026-12-13, the owner): done. The private vulnerability report is on; the rulesets of `main` and of the
    tags were there already (checked); the DCO app is installed for the repository. The DCO check on a pull request
    is tested: it refuses a commit without `Signed-off-by` and passes one with it. `cog commit -s` signs the commit
    (gitsign) and does not sign off: `CONTRIBUTING.md` says it. The ruleset of `main` requires the checks
    `fast-checks` and `DCO`.
  - After the repository is public: the input of the upgrade test becomes a `github:` URL (S-175), then `nix flake
    lock`. Done in 0.44.
- Not in the gate (question 359): a website of the documentation, the external security review (Phase 9), exit tests
  on real hosts for some weeks.

## 7. Related

- Questions 17, 302, 356 to 390; ADR-0011, ADR-0030, ADR-0034, ADR-0071, ADR-0074; plans 09, 42, 43, 44, 45, 47.
