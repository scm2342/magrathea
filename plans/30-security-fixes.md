# 30 – Security fixes from the assessment (releases 0.13 and 0.14)

The security review of release 0.11.0 (`assessment/`, not in git; 2026-11-27, commit fe2fc15) found 46 points: 3 high,
24 medium, 19 low. Release 0.13 fixes groups A and B (decision of the user, 2026-11-27). The features that plan 29 had
for 0.13 (the Android admin functions, the debug mode, `auto-restricted`) move to release 0.14. The user does not
follow the recommendation of the review to stop the work on features; the fixes of groups A and B come first.

## Rules

- Each fix starts with a test that fails (AGENTS.md); the commit names the finding (`F15`).
- A fix that changes the FSM keeps the result the same on each node: a new check behind the feature gate, when an
  older node would decide otherwise (plans/23).
- The report of the review stays as it is; this plan records what is done.

## Group A: before anyone else uses it

- [x] F15 (high): one malformed change set halts every node, also after a restart. The state machine must be total:
  each error that depends only on the entry is a rejection; only a real I/O failure halts the node. Unknown fields
  are refused before the feature gate; integer ranges are checked. Done: only ErrUnknownCommand, a cancelled
  context and the SQLite errors of the storage, the memory and the locks halt; each other error and a panic of a
  handler is a rejection ("internal error"); a known operation with the wrong wire type is refused.
- [x] F01: parallel previews take the write lock; SQLITE_BUSY halts the state machine. A read-only handle for the
  previews and the reads; SQLITE_BUSY in Apply is retried. Done otherwise: a preview runs the operations and
  rolls them back, thus it needs the write lock (no read-only handle); at most 2 previews run at the same time, and
  the state machine waits for a locked database (up to 5 minutes, with a warning in the log) instead of halting.
- [x] F16 (high): a Raft snapshot is restored without a check. Decision of the user: the full fix in 0.13 (ADR-0042):
  checkpoints every 1024 entries with a canonical state hash, attestations of the voters, a snapshot is the last
  checkpoint and the entries after it, the restore needs the attestations of a majority of the voters and replays
  the entries through FSM.Apply; Raft connections only from voters. Steps:
  - F16a: the canonical state hash (stable across a copy and a restore of the database);
  - F16b: the checkpoints in the FSM (state migration), the copy and the signed attestation of each voter;
  - F16c: the attestations between the nodes (a request on the cluster connection);
  - F16d: the snapshot (checkpoint and entries) and the checked restore;
  - F16e: Raft connections only from voters; the tests (a forged snapshot is refused; a new node catches up).
  Done: all steps; the test of a new node with a snapshot with a checkpoint is TestJoinBySnapshot.
- [x] F34 (high): a disabled user keeps working devices. The renewal refuses the devices of a disabled owner, and
  their certificates go on the blocklist. Done: the disable suspends the active devices of the user (feature gate
  `check/disable-suspends`), the enable makes active again only these; the renewal refuses a suspended device; the
  certificates of the suspended devices go on the blocklist.
- [x] F19: a group named `any` is a wildcard in Nebula. `any` is reserved as a group name and a login; the compiler
  refuses `any` in its output that it did not make. Done: feature gate `check/reserved-any`; `magrathea init`
  refuses the owner login `any`; `group:any` of an older group matches nothing (with a warning), and the compiler
  refuses an inbound rule with the group or the host `any`. Until all nodes have the gate, the FSM keeps the old
  effects (the same on each node); the configurations of the hosts have the new output at once.
- [x] F17, F02: a user without a role can reject each proposal and read each change set. A decision needs a role
  that can approve (and a step-up for medium and higher); reading needs a reading role (or the own proposals).
  Done: feature gate `check/decision-roles` (owner or admin for a decision on the change set of another user; the
  step-up for a rejection of medium and higher; the author can withdraw); the GUI and the TUI ask for the step-up
  of such a rejection; `GetChangeSet` and `ListChangeSets` give a user without a reading role only the own ones.
- [x] F25: `sudo magrathea up` does file operations as root in the directory of the user. No root file operation
  there: the files are opened without following symbolic links in a checked directory, or by the user. Done
  (refer to 18): `openat2` without symbolic links below the home directory, new pid files, the owner by the file
  descriptor, a checked log; signals only to `up` or a process of the user (pidfd); of a join file only a valid join
  text; `dns.json` only below the state directory.

## Group B: local attackers (malware, AI tools in the account of the user)

- [x] F40: the cookie of the GUI goes to each server on localhost. The session is bound to the origin (a token in a
  header or a form field), not only to a cookie. Done otherwise (refer to 29): the pages are below a random path
  and the cookie has this path, as plan 13 says; a token in each request needs a script for each navigation, and
  a host name of its own breaks the passkeys with the RP ID `localhost`.
- [x] F41: the start secret of the GUI is in the arguments of the browser process. The secret goes through a file
  (mode 0600); a second use of the secret is a theft: the GUI stops and warns.
- [x] F31: a process of the user (for example an AI agent with a shell) can approve its own proposals. An approval
  needs a fresh human factor, and `magrathea change approve` needs a terminal. Done (refer to 22): the approval of
  an MCP proposal needs a step-up for this change set, checked in the FSM; no terminal check (the factor is the
  control; automation gives it with `-password-file` and stdin). Open: question 141 (the CLI of such a process).
- [x] F26: the members of `magrathea-users` change the DNS and the routes of the whole host. Separate methods (and
  rights) for the signatures and for the settings of the host. Done (refer to 18): the group `magrathea-settings`
  (default no members) or root for the changes of the settings; the socket group keeps the signatures.
- [x] F32, F33: control characters from unauthenticated input reach the audit log, the node log and the terminals of
  the admins. Logins are checked; one function cleans each output. Done (refer to 11): `textsafe.Clean`; an unknown
  login is not in the audit log; the FSM stores clean text; the outputs of the CLI, the TUI and MCP are clean.

## Process (decision of the user)

- [x] `govulncheck` in `check` (with a pinned copy of the vulnerability database). Done: the check `govulncheck`,
  `nix/vulndb.nix`, `update-vulndb`. The first run: no called vulnerability.
- [x] Fuzzing of the Raft commands (FSM.Apply: all command types and operations) and of the snapshot restore; a
  short run in `check`. Done: `FuzzApply`, `FuzzRestore`, the check `fuzz` (30 s each). The fuzzing found that the
  restore allocated the length of a part from the header (1 GiB for a snapshot of 24 bytes): fixed.
- [x] `golangci-lint` in `check`. Done: `.golangci.yml` (the standard linters; without the usual unchecked errors
  and the quick fixes of staticcheck), the check `golangci-lint`; the 66 findings are fixed.

## Release 0.14: groups C, D, E of the review (questions 142 and 147)

C: one compromised node is contained (F06, F09, F28, F20, F21, F08, F23). D: F27, F42, F18, F07. E: the key
lifecycle (F10, F11, F12, F29), the audit (F22, F36), the upstream report (F46, question 130 is open), backup and
restore. Decision of the user: all three groups in release 0.14, before the functions of plan 29 (0.15). Group E needs
designs (the key lifecycle, backup and restore), with ADRs. Also in 0.14: the setting `auth.step_up.each_change`
(question 141).
