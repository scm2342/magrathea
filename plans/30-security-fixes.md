# 30 – Security fixes from the assessments (releases 0.13, 0.14, 0.20, 0.23.1 and 0.24)

The security review of release 0.11.0 (`assessment/`, not in git; 2026-11-27, commit fe2fc15) found 46 points: 3 high,
24 medium, 19 low. Release 0.13 fixes groups A and B (decision of the user, 2026-11-27). The features that plan 29 had
for 0.13 (the Android admin functions, the debug mode, `auto-restricted`) move to release 0.17 (questions 142, 157 and
173; 0.14 has groups C, D and E; 0.15 the migration of plan 31, 0.16 the admin functions in the web GUI, 0.17 the
functions of plan 29, question 173). The user does not follow the recommendation of the review to stop the work on
features; the fixes of groups A and B come first.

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

Decision of the user: all three groups in release 0.14, before the functions of plan 29 (0.15 and 0.16). The
decisions of the concept are questions 148 to 155 (ADR-0043 to ADR-0046); the other fixes are technical defaults.
Each new check of the FSM is behind a feature gate; a new gate stays on (the ratchet, question 152).

### Group C: one compromised server node is contained

- [x] F28, F09, F06 (ADR-0043): the agent makes `nebula.yml` from a typed allowlist, refuses an older configuration
  version, and takes the CA bundle from the manifest; a second node agrees on the hash of the compiled configuration
  (question 148, on by default); the agent asks two nodes for the manifest and drops old endpoints of the join
  descriptor; the hourly freshness statements of the voters (question 149). Steps: C1 the local checks (done,
  refer to 18), C2 the agreement of a second node (done without the switch of the admin, which needs the signed
  manifest; refer to 18), C3 the manifest from two nodes (done, refer to 18), C4 the freshness statements (done,
  refer to 16, 18, 23); the switch of the admin in the signed manifest (`admin node config-agreement`,
  operation 41; refer to 18).
- [x] F20, F08: each envelope of a node has the signature of the node over the type, the signer and a sequence
  number; the FSM keeps a high-water mark of the time of the commands; an applied credential change can not be
  applied again (a counter of the record). Done otherwise (refer to 16): a seal of the submitting node over the whole
  envelope with its time (not a sequence: the entries of one node can be in another order in the log), the digests
  of 24 hours against a replay, the newest time as the high-water mark, the digest of each credential change
  (state migration 15, feature gate `check/envelope-seal`).
- [x] F21: the enrollment needs a proof with a key from the token secret (the state has its public key, not only a
  hash); with the policy `auth.step_up.critical webauthn`, a critical approval contains a passkey assertion over the
  approval, checked in the FSM; the policy can also include high (question 150). Done: the proof of the token (refer
  to 16; state migration 17, feature gate `check/token-proof`), and a node never gets the value (the descriptor has
  the hash). Done also: the passkey assertion in the approval (refer to 13; state migration 18, feature gate
  `check/passkey-approval`, the value `webauthn-high`).
- [x] F23: the ratchet of the feature gate (question 152). Done (refer to 23): the feature `gate/ratchet`, the table
  `enabled_features` (state migration 16), the stop of a binary that does not know an enabled feature.

### Group D

- [x] F27: the isolation of an exit node from the routes of the host at run time (also IPv6; nftables `fib`), and an
  input chain for `mg0`. Done (refer to 10): the networks of the main routing table (`ip -j route`, each 10 s), the
  input chain with `fib daddr type local`; the VM tests `routing` and `node-routing` have the "internet" behind a
  router now (the hosts on the link of the exit node are blocked).
- [x] F42: a certificate of an unmanaged client goes on the blocklist when its groups, its owner or the certificate
  change; the review warns. Done: each node blocks an older certificate of an unmanaged device after a newer one,
  and a certificate with a group that the device no longer has (the groups of the issue: the replicated
  `issued_cert_groups` and the local issue log); a disabled owner suspends the device (F34). The review warns when
  an unmanaged device loses a group. No gate: the blocklist is of each node, the warning is text.
- [x] F18: the membership of a group that is a source in the policy is high; a join token for another user is high
  (question 151). Done (refer to 19; feature gate `check/risk-groups`).
- [x] F07: the overlay database of the queue in a private directory, not in `/tmp`. Done: a new directory of mode
  0700 for each copy (`os.MkdirTemp`), removed with the copy.

### Group E: the keys, the audit, backup and restore

- [x] F10 (ADR-0044): `magrathea root init`, `server init -root-pub`, the detached signing flow, the rotation of the
  root; `-root-on-node` for a lab. Technical defaults: the private root key signs only messages (manifest 1 and
  the NodeCert at `server init`, the manifest of `server recover`, the manifests and break-glass approvals of the
  admin commands). Thus one detached signer for all of them: it writes the message into a request file and waits
  for the signature file; `magrathea root sign <request>` on the machine with the root shows the purpose and the
  content (for a manifest: its version, nodes and root), asks, and writes the signature. Steps: F10a `root init`,
  `root sign` and the detached signer (done: `internal/rootsign`, `magrathea root init|pub|sign`; `change show`
  prints the hash that a break-glass approval signs); F10b `server init -root-pub` and `server recover -root-detached`
  (`-root-key` on a node only with `-root-on-node`; done: one request for the manifest and the NodeCert of the
  init, `sign.SignBodies`; the recovery signs before Raft changes, refer to 18 and 23); F10c `-root-detached` for
  the admin commands (done: `node add|promote|demote|remove|recommendation|config-agreement`, `change approve`; the
  admin client takes a `sign.Signer` of the root); F10d the rotation (the old and the new root sign the manifest;
  feature gate; done: operation 42 `SetRoot` behind its gate, the rule in the manifest chain, `admin root set`).
- [x] F11: the rotation of the node CAs (plan 08: six months before the end), a rotation of the node key, an alert
  before the end; separate keys for the TLS identity, the API signatures and the manifest votes. Steps: F11a the
  alert (done: `node list` warns and the Prometheus alerts, from F11b at 150 and 30 days before the end of the
  newest CA of a node); F11b the rotation of the CA of a node (done, ADR-0047: `next_ca_certificate` in the
  manifest node, the node commands `ProposeCARotation` (27) and `SignCARotation` (28), operation 44
  `ApproveCARotation` and `admin node rotate-ca` with an offline root, state migration 21, the switch after L since
  the acceptance, the alert `MagratheaCARotationWaiting`); F11d (questions 158, 159): an identity key and a vote
  key in the manifest node; the identity key signs a short-lived TLS key, which the clients check; F11c (question
  160): the rotation of both keys on a command of the admin (`admin node rotate-keys`), a warning after 2 years.
  The order (question 161): F11d, F11c, then F12. F11d done: the TLS keys of 7 days (`tlspin.Identity`,
  `magrathea-tls-chain/1`), the vote key (`vote_pubkey`, feature `key/vote`, state migration 22). F11c, the
  design (as the CA rotation of ADR-0047): (1) `admin node rotate-keys <node>` is a change set with operation 45
  `RequestNodeKeys` (risk high); (2) the node sees the request, makes `keys/node-next.key` and
  `keys/vote-next.key`, and proposes the next manifest with its new keys (node command `ProposeNodeKeys`, with the
  proof of the new node key); (3) the voters sign it automatically (`SignNodeKeys`); with an offline root,
  `rotate-keys` again signs it with the root (operation 46 `ApproveNodeKeys`, with a new NodeCert); (4) the node
  sees its new keys in the manifest, keeps the old node key as `keys/node-old.key`, and starts again with the new
  keys; during an overlap of 30 days its TLS chain also has the new identity certificate signed by the old key
  (`tlspin.Identity.Previous`), so that clients with the old pin connect; the other nodes accept the client
  certificate of the old key too. F11c done; the sessions that the node issued end with its old key (log in
  again).
- [x] F12, F29 (ADR-0045, now ADR-0049; questions 162, 163): `magrathea signer`, systemd credentials, the sandbox of
  all units, the helpers with full paths. Done (F29): the sandbox of the four units (contrib/systemd and the NixOS
  module; exposure 1.9 and 2.4 in `systemd-analyze security`); `internal/syscmd` (ip, nft, resolvectl not from PATH).
  F12 steps: (1) done: `internal/keystore` (the encrypted key files); (2a) done: `tlspin.CertKeys`; (2b) done:
  `pki.Issuer`; (2c) done: `internal/signer.Keys` for all uses of the keys of a node (the node key and the vote key as
  `sign.Signer` with the fixed purposes, the TLS handshake of the old clients, the CAs, and the key files of the
  rotations: next keys, the switch, the old key, the proposed CA), first in the process; (3) done: the socket of
  `magrathea signer`, its client and its issue log; (4) done: the units, the user `magrathea-signer`, the credential
  of the wrapping key (`magrathea install -server`, the NixOS module), the migration of the plain key files, the VM
  tests. Done: `magrathea signer` with the units `magrathea-signer` and `magrathea-signer-key` (contrib and the NixOS
  module), `server run -signer-socket`; the import at the start of the signer; VM tests e2e-basic, plain-systemd and
  cluster. Open: the comparison of the issue log of the signer with the replicated issue log (a later step).
- [x] F22, F36: a hash chain of the audit events (in the attested state hash, ADR-0042); the export through OTLP and
  syslog; a retention of one year (a setting); no logins in the operational logs. Done: no typed logins in the
  operational logs (the user ID, else "(unknown login)"); the chain (state migration 20, feature gate
  `check/audit-chain`, `internal/auditchain`: the number, the hash of the previous event and the fields; the FSM
  refuses an event more than the tolerance after the time of its entry; `audit list` checks it); the retention
  (the command `PruneAudit` with the freshness statement of a majority of the voters: a time of one node could
  delete the history; the leader submits each new statement; the events up to the newest one before the cut go,
  and `audit_chain` keeps it as the anchor; operation 43 `SetAuditRetention`, at least 30 days, high below 365
  days; `admin audit retention <days>`); the export (`internal/auditexport`: each node exports its own events
  of the chain, with a cursor for each target in the local database; OTLP to the endpoint of the network, with
  a synchronous export; syslog RFC 5424 by the flag `server run -audit-syslog`, TLS to another host, plain only
  to the loopback).
- [x] Backup and restore (ADR-0046): `magrathea admin backup`, the age recipients, `server recover -from-backup`. The
  design: (1) operation 47 `SetBackupRecipients` (age X25519 recipients of the network, at least one; risk critical);
  (2) `magrathea admin backup -out <file>` (role owner, a step-up, an audit event): the node that answers gives its
  newest checkpoint of ADR-0042 (the database, its state hash, the attestations of the voters) and the Raft entries
  after it, encrypted to the recipients; without a checkpoint (a new network: the first one comes at entry 1024), the
  node first sends the node command `Checkpoint` (31; the state after it is a checkpoint on each node); (3) `magrathea
  server recover -from-backup <file> -identity <age identity> -root-key|-root-detached` on a new host: it checks the
  attestations with the voters of the manifest of the checkpoint (a file of somebody with the public recipients alone is
  refused), replays the entries with the state machine, makes the keys of a new node, and sends `RecoverCluster` version
  2: the join request of the new node and the next manifest signed by the offline root, with the new node as the only
  voter and the old nodes as non-voters (a lost node with the name of the new node gets the name `<name>-lost`); the
  devices renew at the new node with their signing keys. Without an offline root, a restore is not possible (ADR-0046).
  The credentials (question 165, ADR-0050): a new credential key, the local users "invited", a new owner invitation.
  Done: operation 47, `admin backup`, `internal/backup`, RecoverCluster version 2, `server recover -from-backup`
  (TestRestore); the devices find the new node: when no node of its manifest answers, the agent asks the underlay
  endpoints of its manifest for the manifest chain without the TLS pin (at most each 5 minutes) and accepts only a chain
  that verifies (then it pins the new node; TestRediscover). The VM test `restore`.
- [x] F46: the upstream report stays open (question 130); a check warns when a new Nebula release does not take the
  patches. Done (refer to `third_party/README.md`): `nebula-patches` (the patches apply, their tests pass) and
  `nebula-patches-needed` (for each patch, a test of it fails on the unpatched release; else the patch can go).
- [x] The setting `auth.step_up.each_change` (question 141). Done (refer to 13).

## The review of 2026-11-29 (question 177)

A second review (`assessment/magrathea-security-review-2026-11-29.typ`, not in git; commit 10c0891, after release
0.17.0) found 3 process risks and 7 points in the code and the design: no defect of the severity high or critical in
the code.

Release 0.17.1 (a patch on the branch `release-0.17`; each fix on `main` first):

- [x] S-05: the login time shows whether a login exists (the check returns before Argon2id). Fix: a dummy Argon2id
  hash with the same parameters for an unknown login. Done: also for a user without a password; the test compares
  the medians of 7 logins of each kind (before: 41 to 48 ms faster; after: the same time).
- [x] S-04: no limit on connections and long-polls. Fix (defaults decided by the agent; many devices can be behind
  one NAT, for example phones: the app reaches the nodes on their public endpoints): on the listener of the API and
  the cluster (one port), at most 256 open connections and 16 TLS handshakes in progress of one source address, and
  1024 handshakes in progress of all sources (`internal/cluster`; a connection waits up to 10 s for a free handshake
  slot: the first version closed it at once, and the check of the branch found that a burst of one client, and the
  connections of three nodes on one address, failed); at most 2 parallel `WatchConfig` long-polls of one
  device (a third one ends the oldest with an answer without a configuration); `GetNetworkManifests` with its own
  rate limit for each source (60 at once, then one each second; more than the enrollment: after a restore, the
  devices behind one NAT ask for it). Done, with the tests TestSourceLimits, TestSourceConnLimit,
  TestWatchConfigLimit and TestManifestsLimit.
- [x] S-03: documentation: for a network with more than one person, the recommended setup is
  `auth.step_up.each_change` on, passkeys with `webauthn-high`, and two admins (refer to 13); the default stays.
  Done: `doc/admin/users.md`; `WhoAmIResponse.recommend_each_change` (two or more active owners and admins, the
  setting off), shown by `admin auth show`, the web GUI (Account) and the TUI (This device).
- [x] S-06: documentation: the minimum length of a password is a check of the client (the server sees only the
  Argon2id hash); passkeys are the recommended method for admins. Done: `doc/admin/users.md`.

Release 0.17.2 (a patch of 0.17.1): the limits of S-04 showed two problems of the clients. The first fix of 0.17.1
gave all clients with the same pins one transport; it made dials of the agent hang (a join failed with a timeout in
3 of 8 runs of a test). 0.17.2 takes it back: a frontend makes a client for each call, as before, and closes its idle
connections at the end, so that no call leaves a connection on the node.

Release 0.18 (a security release; design questions first):

- [x] S-01a: one compromised server node can issue any certificate; a comparison of the logs on the same node does
  not help (its server process makes it). Decided (question 178, ADR-0052): the signer numbers each certificate and
  signs the line of its issue log; the server replicates the signed lines; the state machine of each node reports a
  gap in the numbers; an alert when a node issues nothing while its devices renew elsewhere.
- [x] S-01b: decided (question 178, ADR-0052): the signer issues only with an entitlement that a majority of the
  voters signed (renewals without quorum); the voters also sign the profile tokens and the IP pool leases, for the
  enrollment without quorum; on by default when all nodes have 0.18, an admin can turn it off (critical). Steps:
  (1) the entitlements in the state and the signature round of the voters, (2) the check in the signer (with the
  manifest chain), (3) the tokens and the leases, (4) the numbered issue log and the gap detection, (5) the switch,
  the documentation and the VM tests (a node whose server asks for a certificate without an entitlement).
  Technical defaults (decided by the agent, 2026-11-29): an entitlement is valid for a limited time, else a
  compromised server could show its signer the old entitlement of a revoked device (the blocklist has only the
  fingerprints of issued certificates). The time is `max_replica_staleness` (plan 08 G3; by default the outage
  budget of the profile; at most 30 days, also with `off`): after it, a node refuses renewals already today, so the
  resilience does not change. Each voter signs the current entitlement of each device and server node with its vote
  key (the signed body: the content, its time and its end) and signs again after half of the time or at a change
  (changed after the VM test `cluster`: a signature is valid for 1.5 × the time, at most 30 days, and the voter
  signs again when less than 1.25 × is left; with half of the time, the signatures of a node without quorum ended
  before its staleness limit, and the renewals stopped too early);
  node command 38 `SignEntitlements` (a batch); the state machine checks that the signer is a voter of the current
  manifest, that the content is the content that it computes from the state, and the time; it keeps the newest
  signature of each voter. A bootstrap certificate needs the entitlement too (its name is the device ID; only the
  group `mg:bootstrap`); a pending device has an entitlement without the operational certificate.
  Done: step 1 for the devices (state migration 33, `internal/statemodel/entitlement.go`, command 38, the round of
  the voters in the loop of the node, the purpose `entitlement` of the vote key). The server nodes have no Nebula key
  in the state yet: their entitlements are a later step.
  Step 2 (question 179): the switch is a field of the manifest (on for new networks; `admin node entitlements on`
  after the upgrade, critical, with the root key when the network has one). The signer verifies the manifest chain
  from the network fingerprint in its directory (written by `server init`/`join` of 0.18, by `magrathea install`
  and by the NixOS module for an existing node), keeps the newest verified manifest, and refuses an older one. With
  the field on, `Issue` needs the signatures of a majority of the voters of that manifest on an entitlement with the
  same content as the request, before their end (the clock of the signer).
  Done in step 2 so far: the field `entitlements_required` (manifest field 10), operation 57 `SetEntitlements`
  (critical; `admin node entitlements`, the web GUI in Advanced), the comparison of the field in each manifest
  operation (behind the gate `check/entitlements`), the guard of the signer (`internal/signer/guard.go`: the
  fingerprint file, the newest verified manifest, the majority on the same content); the server sends the proof
  (the chain and the signatures) with each certificate of a device, of an unmanaged device and of the node; it runs
  the round soon after each change of the state (at most each 2 s), and with the field on a certificate waits up to
  15 s for a majority (then unavailable: the agent tries again). The server nodes: the version report carries the
  Nebula key of the node; the state machine keeps it behind the gate `check/entitlements` (state migration 34); the
  entitlement of a node has its ID as the name, its addresses, groups and unsafe networks; the round signs it. The
  fingerprint: the root step before the start of the signer (`-import`) copies it from `node.json` of the node only
  when the signer has none; `magrathea signer -fingerprint` and the NixOS option `networkFingerprint` give it
  explicitly (then a different one is an error). New networks have the field on in manifest 1 (the first certificate
  of the node comes from `server init` with the local keys, before the signer). A certificate waits for the
  signatures only when the keys are in the signer (`Guarded`). Step 2 is done; the documentation is in
  `doc/admin/server-nodes.md`.
  Step 3 (technical defaults, decided by the agent, 2026-11-29): two more kinds of entitlement, in the same message
  (its field `kind`) and table. A **token** (subject: the token ID): a profile token that is valid and has no fixed
  address: its hash, its proof key, its approval mode, its end, the zone, and the groups of a new device of its
  profile (`auto`: the groups of the profile; `auto-restricted`: `mg:new-device`; `approval` and `holding`: none, only
  the bootstrap certificate). A **lease** (subject: `lease:<node ID>`): the host numbers of the IP pool lease of the
  node. For a device of its local queue, the server sends the queued `EnrollDevice` (the `EnrollBody` and the token
  proof) and the signatures on the token and on the lease of the node. The signer checks: a majority on both; the
  token proof over the `EnrollBody` with the proof key; the hash of the token; the Nebula key and the network
  fingerprint of the body; the time of the body before the end of the token; the lease of its own node (its node key
  in the manifest) and the address in it; the name `<device>.<zone>` and the groups of the token. A compromised node
  can thus enroll only a device that knows a valid token, with the groups of its profile. Done: step 3 (the kinds
  `token` and `lease`, the round signs them, the proof of a queued device, the check in the guard).
  Step 4 (technical defaults, decided by the agent, 2026-11-29): the signer counts in `issued.seq` in its directory;
  each line (`IssueLine`: the number, the fingerprint, the time and the end of the certificate) is signed with the
  node key, purpose `issue-log` (not a purpose of the socket: the server can not sign one). A renewal in the same
  second gives the same certificate and the same line. The server replicates the line with the certificate
  (`IssuedCert.line`). The state machine (gate `check/issue-log`, state migration 35) verifies the line with the key
  of the node (or the key of its last line, after a rotation), and keeps for each node the next number, the lines
  after a missing number, and the missing ranges. A missing number becomes an anomaly when a line that is
  `IssueLogGrace` (10 minutes, by the clock of the signer) newer comes; a late line resolves it. A wrong line, a
  number that came before, and a certificate without a line after lines are anomalies of the certificate. The tail
  can not be proven: the metric `magrathea_issue_log_last_line_seconds{issuer}` and the alert
  `MagratheaIssueLogSilent` (no line for a day, while another node issued in the last hour). Done: step 4.
  Step 5 done: the VM test `e2e-basic` sends a request of the server process (its user, the socket of the signer)
  without an entitlement: the signer refuses it (`permission_denied`) and gives it no number; the state has the
  numbered lines. `upgrade-v0.17.0` turns the switch on after the upgrade of a network of 0.17.0 (the signer pinned
  the fingerprint of `node.json`), the devices renew with entitlements, and the same request is refused. The VM test
  `node-routing` found a bug: the version report that opens the gate did not store the Nebula key of the node, so
  its own certificate never got an entitlement (fixed: a second report).
- [x] S-01b: steps 1 to 5 are done.

Accepted (no change): S-02 (the upstream report is question 130; the documentation of the limit for unmanaged
clients is not added now), S-07 (`update-vulndb` before each release; no CI server, ADR-0034), P-01 to P-03 (process
risks; the user decides about a stop of new functions).

## The maturity review of 2026-11-29 (question 207)

An AI agent (another model) made a security and maturity review of 0.18 from the documentation and the code
(`SECURITY-AND-MATURITY-REVIEW.md`, not in git). It found no new defect. Its verdict is the status of the README:
a sound design, a very young code base, not for production. Some of its statements were wrong or old (MCP over
Streamable HTTP is not implemented yet; the socket of the signer has mode 0660; there is no CI server; the gate
counts all active server nodes, not only the voters). Question 207 decided the actions, release 0.20:

- [x] M-01: the offline root key is a single point of loss: without it, a backup can not be restored and a
  recovery can not add nodes. The documentation (server nodes, getting started) and the output of `root init` say:
  keep an offline backup of the key file and of its passphrase, in a second place.
- [x] M-02: a page for the users (`doc/user/security.md`): what the confirmation screen of a join protects, what the
  operator of a network can see (the overlay addresses, the DNS names, the traffic through an exit node, which
  devices are connected, the posture reports), and what Magrathea does not do (no access to the data in the
  tunnels between devices).
- [x] M-03: long fuzz runs: the devshell command `fuzz-long [duration]` runs each fuzz target (state machine,
  restore, policy parser, manifest chain, signed request headers, signatures, Base45) for the duration (default
  1h each); not in `check`.
- [x] M-04: a chaos VM test (not in `check`; `vm-test chaos`): a node stops during an enrollment, a partition
  during a staged rollout of a policy, packet loss during a Raft election; the cluster converges, the devices keep
  their tunnels, the hash chain stays complete.
- [x] M-05: an SBOM of each release: `release sign` writes `sbom.cdx.json` (CycloneDX, the modules of the binary)
  next to the tarballs; minisign signs it with the other files.
- The release procedure (`release/README.md`): run `fuzz-long` and `vm-test chaos` every few releases (at least
  before a release that changes the state machine, the enrollment or the signer).
- Done (2026-11-30). The first run of the chaos test found a bug: under packet loss, a client that did not get the
  answer submitted an applied change set again and reported the refusal of the copy as a failure; the node now
  answers with the state of the first submission (95f844f). Limit of the test: the moment of the death of the
  leader in the enrollment is not certain (the join can go to another node, or end before); the result (the device
  is enrolled, the cluster converges) is checked. The SBOM: the build information of a vendor build has no
  `go.sum` hashes; the patched Nebula is a note on its module (`go:replace`).


## The security assessment of 2026-12-01 (questions 226 and 227)

An AI agent (another model) made a security and maturity assessment of the working tree between 0.22 and 0.23
(`SECURITY-ASSESSMENT.md`, not in git). Its verdict: suitable for an isolated home lab; not ready to protect a
production network. It found 11 points; the agent checked each one against the code (2026-12-01): all are correct.
Some severities are lower in the view of the agent (noted). Each fix starts with a test that fails; the tests of SCIM
and OIDC go through the API, not only through the state machine (the SCIM test of 0.23 had the same wrong assumption
as the code).

### Release 0.23.1: the patch release (question 226)

On the branch `release-0.23` from `v0.23.0`, and on `main` (`release/README.md`, patch releases). Only fixes:

- [x] S-01 (finding 1, high): the debug consent. `SetDebugSession` refuses a device with a user owner, also with a
  profile (question 195 made both possible in 0.21; the check took "no profile" as "a user"). The agent collects and
  sends debug data only with a current local grant of its user for the scope and the time (and for MCP), also when
  the node is not honest. Tests: a device with only a user, only a profile, both; an expired grant.
  Default by the agent: a service device (no user) answers the queries of a session of an admin only with the local
  consent `magrathea debug service on` (root or the settings group on the device; MCP also needs `mcp-always on`).
- [x] S-02 (finding 8, high): a user that SCIM deactivated gets no session. `CompleteOidcLogin` checks `ScimActive`
  and the lapse before it signs a session or a step-up; a refusal of the state machine is a refusal, and only "no
  quorum" is an exception. Tests through the API: a login, a step-up, an existing session, a shared active device,
  the brake, a reactivation.
  Done: the node checks SCIM at the login, the step-up and each session; RecordIdpLogin comes before the session; a
  SCIM lapse sets `sessions_after_ms` (the sessions before it stay invalid after a reactivation). The checks of the
  state machine of 0.23.1 are behind one gate, `check/fixes-0.23.1` (a node of 0.23.0 has a different result).
- [x] S-03 (finding 9, high for adopted groups): the order of a SCIM PATCH. The server sends the member operations in
  their order (a list), and the state machine applies them in that order. Test: add, replace, remove in one request;
  the SCIM members and the members of the Magrathea group.
  Done: `ScimGroupChange.member_ops` (the server sends it when the gate `check/fixes-0.23.1` is open, else the old
  fields); an unknown member operation is HTTP 400.
- [x] S-04 (finding 10, medium): a malformed `active` is HTTP 400 and changes nothing; an omitted `active` is
  unchanged (on a create: true); the boolean strings of Entra ID stay.
- [x] S-05 (finding 4, high where logout matters): back-channel logout finds the user. The node keeps the `sub` of
  each IdP account (from the login, next to the configured key claim) and finds the user of a logout token by it; an
  unmatched logout token is an audit event. The state machine checks `sessions_after_ms` for each session that it
  checks (approvals, credentials, debug queries), as the HTTP check does. Tests: a key claim `oid` with a different
  `sub`, two clients, a replay, the effects `sessions` and `devices`.
  Done: `RecordIdpLogin.subject`, the column `idp_proofs.subject` (state migration 50, behind the gate
  `check/fixes-0.23.1`); `verifySession` of the state machine checks `sessions_after_ms` and SCIM; the audit event
  `logout.unmatched`; the audit event of a logout has the effect of the IdP.
- [x] S-06 (finding 5, high with SCIM): the SCIM token does not cross the relay. The edge sends only the SHA-256 of
  the bearer token (field `bearer_hash`; the field `bearer` is no longer set); the node compares the hash. The edge
  accepts an answer only from the node that holds the lease of the request. Tests: a relay request has no token; an
  answer of another node is refused.
- [x] S-07 (documentation): the password (the server keeps an Argon2id verifier; a credential node checks the
  password at a login), the debug consent (personal and service devices, until S-01), the edge (the TLS terminator
  sees the requests and the SCIM requests; the ACME state is on disk; the queue is in memory), SCIM (until S-02, and
  the held deactivations), the revocation of a device (after each peer has the blocklist), the Android page (the
  admin functions that the app has), the test status (a tested feature on a named phone, OS or IdP, with a date and
  a tag).

### Release 0.24: the signer (question 227)

A new ADR (it changes what the voters authorize, ADR-0052): ADR-0057. The checks of the state machine of release
0.24 are behind the gate `check/fixes-0.24`.

- [x] S-08 (finding 2): when the network uses entitlements, the signer serves an issue only with a trusted pin and a
  verified manifest; a missing or unreadable state is a refusal, never the legacy mode. Tests: the first start, an
  upgrade, a lost kept manifest, a refusal after a good installation.
- [x] S-09 (finding 3): the signer takes the time from its own clock (the issue and the issue log), and the voters
  authorize a maximum lifetime for each kind of certificate (operational, bootstrap, unmanaged, the renewal without
  quorum); the signer refuses a longer one.

### Later (a backlog)

- [x] S-10 (finding 5, the rest): the role "credential node" in the manifest that the voters sign; the edge accepts
  the bundle, the poll and the answer only from these nodes.
  Done (release 0.26, ADR-0058): `ManifestNode.credential` and `Manifest.credential_roles`; operation 73
  `SetCredentialNodes` (the first one turns the marks on; after it, `SetNodeCredentials` is refused); `admin node
  credential-roles` one time after the update; the gate is `op/73`; a new network has the marks.
- S-11 (finding 6): moved to release 0.23.1 (question 228; refer to the second assessment).
- [x] S-12 (finding 7, low): the Android app reads a join file of at most 64 KiB, not on the UI thread.
  Done (release 0.26): `readJoinFile` on the IO dispatcher, for "open with" and the file picker.
- [x] S-13 (finding 11, low): SCIM counts and pages in SQL, and reads the members only for the page.
  Done (release 0.26): `count(*)`, `LIMIT` and `OFFSET`; the members only for the groups of the page and only
  without `excludedAttributes=members`.
- The process points of the assessment (an independent build of the release, a signed image of the edge, a public
  channel for security reports, an independent review before production) stay with the user; the README keeps the
  status "not for production".


## The second security assessment of 2026-12-01 (question 228)

A second assessment (an AI agent, static reading only) replaced the file `SECURITY-ASSESSMENT.md` (not in git). Its
tree is `main` at `dbcb7ac`. It has 17 findings: H-1, M-1 to M-7, L-1 to L-7, I-1 and I-2. Its verdict is the same:
good for a test network or a home lab. The agent checked H-1, M-1, M-2, M-3, M-5, M-6 and L-7 against the code
(2026-12-01): all are correct. The other findings are not checked yet: check each one before its fix. The second
assessment did not see S-01 to S-06, which stay. It did not read most of `internal/fsm`, the policy compiler and the
gateway code.

Findings that the first plan has: M-3 (S-09), M-4 (S-08, the legacy mode), M-5 (S-07), M-1 (S-11), the process
points of M-7 (with the user), the pinned vulnerability database of L-6 (accepted: `update-vulndb` before a release).

### More fixes in release 0.23.1

- [x] S-11 (M-1, medium; moved from the backlog): a caller of the edge without authentication causes a replicated
  write for each callback. The node records the hash of the `state` when the flow web begins, and `RECORD_WEB_CODE`
  is refused for an unknown hash. A limit on the rows of `oidc_web_codes` (default by the agent: 1000) and on the
  begun logins. Tests through the API: a callback without a begun login writes nothing; the limit.
  Done: `RecordWebCode.begin` (gate `check/fixes-0.23.1`); the begin and the codes share the limit of 1000 rows; the
  callback takes the IdP from the begun row.
- [x] S-14 (M-2, medium): the queue of the edge. (a) A quota for each kind: the open kinds (`oidc-callback`) can not
  use the places of `scim` and `backchannel-logout` (a suppressed logout or deactivation is a security effect).
  (b) Remove the route `access`: the node has no handler for it (plan 32 §12 lists it as optional; the access request
  of a device goes to the API of a node). (c) The rate limit for each client address also before the relay API
  (`/edge/v1/…`), which is on the public listener when `relay_listen` is empty. Tests: a full queue of callbacks
  and a SCIM request; the limit on the relay API. Default by the agent: the callbacks get at most 3/4 of `limits.waiting`; the rate
  limit before the relay API only on the public listener (a separate `relay_listen` has no limit).
- [x] S-06 (more, question 230): no compatibility between 0.23.0 and 0.23.1 on the relay. A 0.23.1 node refuses a
  relay request with the clear token. `doc/admin/edge.md` gives the order of the update: the edge first, then the
  nodes; SCIM waits between the two steps. Done: HTTP 502 for a request with the clear token.
- [x] S-22 (M-7, L-7; questions 232 and 233): `SECURITY.md` (reports to `magrathea@sven.cc` by email, not in a public
  issue; the supported version is the last release; no promise of a response time), with a link in the README.
  `release sign` also makes the image tarball of the edge, adds it to `SHA256SUMS` and signs it;
  `release/README.md` and `doc/admin/edge.md` describe the verification.
- [x] S-15 (L-3, low): the edge sends `Strict-Transport-Security` when it serves TLS. TLS 1.2 stays (IdP clients).
- [x] S-07 (more documentation): the limit of H-1 (`doc/admin/server-nodes.md`, `doc/admin/users.md`: until S-16,
  owners and admins are local users, and OIDC devices get the mode `approval` or `holding`); the entitlements protect
  from two voters (README, M-4); the admins can force the exit node, the DNS mode and routes
  (`doc/user/security.md`, L-2); `release/README.md` names a self-update that is not built (L-7); the state of a
  node is not encrypted at rest, and the replay memory is in memory (I-1, I-2); `relay_listen` on an address that
  only the nodes reach (`doc/admin/edge.md`).

### More fixes in release 0.24

- [x] S-16 (H-1, high): an OIDC enrollment trusts one credential node. `ENROLL_OIDC_DEVICE` has the signature of one
  node, and the account key, the mode, the profile and the new user come from that node. One compromised server
  process then enrolls a device for each OIDC user and signs a session for it: a way around ADR-0052. Fix: the state
  machine applies the setting `oidc.role_device` (question 229) to an OIDC device of a user with a role, and to a
  new user whose rules give a role or a group with critical access: `role-waits` (default: the device is active
  with the mode of the rules, but the roles of the user have no effect on this device until an approver approves
  the device, or break-glass with the root key), `device-waits` (the device waits in the mode `approval`), `none`
  (no limit; the review warns, risk critical). The state machine checks the mark of the device where it checks a
  role (change sets, approvals, sessions with a step-up). The new ADR of
  S-08 and S-09 contains the decision. The full fix (a majority of the credential nodes checks the ID token) is
  IDEA-0025. Tests: a forged entry of one node for an admin; a user without a role stays `auto`.
  Done (defaults by the agent): each OIDC device of an enrollment after the gate `check/fixes-0.24` gets the mark
  `oidc_unconfirmed` (state migration 52); the state machine (`verifySession`) and the node refuse a session of a
  marked device while its user has a role; operations 70 `SetOidcRoleDevice` (critical) and 71 `ConfirmOidcDevice`
  (high, an approver); `admin idp role-device`, `admin device confirm-oidc`, the web GUI, `device list` and MCP.
- [x] S-08 (more, question 231): no way back to the legacy mode. A repair command on the node sets the pin again
  from a fingerprint that the admin gives (as at `server join`); the status shows a signer that refuses.
- [x] S-09 (M-3, more): `TLSLeaf` accepts only a window that starts near the time of the signer and has the
  lifetime of a TLS leaf.
- [x] S-17 (M-6, medium; in the view of the agent low): the verification code has 30 bits, and a search of keys
  finds an equal code. Fix: 8 digits (40 bits, `XXXX-XXXX`; default by the agent) behind the feature gate, in all
  frontends; a warning when two waiting devices or requests have the same code.
- [x] S-18 (M-4): `magrathea status` and `admin node list` show when the entitlements have no effect (one voter).

### Later (a backlog)

- [x] S-19 (L-4, low): `magrathea join` reads the join text from stdin when no argument is given; `-yes` without
  `-fingerprint` gives a warning.
  Done (release 0.26): one line of at most 64 KiB; `magrathea up -` too; `up` gives the text to the join through
  a pipe (`-join-fd 3`), not as an argument.
- [x] S-20 (L-5, low): the endpoints of the discovery document of an IdP must be HTTPS; an option to refuse internal
  addresses.
  Done (release 0.26): `jwks_uri` and each `*_endpoint` (plain HTTP only with `insecure_http`);
  `server run -oidc-public-only` (NixOS: `services.magrathea.server.oidcPublicOnly`; off by default).
- [x] S-21 (L-6, low): run `gosec` one time; add it to the lint set if the noise is small.
  Done (release 0.26): 417 points, nearly all false (G104, G115, G402 of the pinned TLS, G202 of the table names).
  Fixed: `chownTree` of `magrathea signer -owner` in an `os.Root` (G122: root could change the owner of a file
  outside the directory when the signer user swaps a directory for a link); `-uses` of `token create` and the
  numbers of the web GUI without a wrap to 32 bits (G115: `-uses 4294967296` was 0, no limit); the pins of the TLS
  clients in `VerifyConnection` (G123: also for a resumed session). The lint set has gosec with the rules G110,
  G112, G114, G122, G123, G401, G403 and G601 (not for the tests).
- Ideas: IDEA-0025 (H-1, the full fix), IDEA-0026 (L-1, the keys of a Linux device in a TPM).
- Accepted (no change): a password protocol without the password on the server (OPAQUE, M-5): passkeys are the
  answer for users with a role. The other process points of M-7 (an independent
  review, the Nebula patch upstream: question 130) stay with the user.

## The security round of 2026-12-02 (SR-2026-12-02; questions 259 to 261)

The first round with the skill `security-round` (`.claude/skills/security-round/`; the standard is its
`classification.md`). Baseline: `dbcb7ac` (the tree of the second assessment of 2026-12-01); HEAD `a550ae8`. Five
reviewers (Fable; areas A core trust, B devices, C frontends, D documentation and build, E maturity); the agent
verified each finding. Verdict: **home lab** (no change). Maturity (0 to 4): tests 3, fuzzing 3, documentation 3,
threat model 2, operability 3, release and supply chain 3, code health 3, dependency hygiene 3, incident response
2, external review 2. Found: 2 high, 8 medium, 12 low (22 with an ID), 10 info, 1 rejected (C-09: the accepted risk
of ADR-0061). The report stays in `.cache/security-round/SR-2026-12-02/` (not in git).

### Patch release 0.29.1 and release 0.30 (question 259)

- [x] S-23 (high, P-AUTHZ; A-01, B-01): the idle limit and the confirmation limit (ADR-0059) are only in `Renew`.
  `GetEnrollmentStatus` and `RotateKeys` give an operational certificate to an idle device (the key of a lost device).
  Fix: the check of `Renew` for each path that issues an operational certificate (in `issue`); also the staleness
  and the device features in `GetEnrollmentStatus`. Tests: through the API, the three paths of an idle device.
  Done (0.29.1): `checkIdle` in `Renew`, `GetEnrollmentStatus` (also the staleness) and `RotateKeys` (before the
  rotation changes the state); the request of `GetEnrollmentStatus` has no features.
- [x] S-24 (high, P-AUTHZ; D-01; the reviewer: medium): the signer unit imports the key files of the server
  directory at each start, and `signer.Import` overwrites the keys of the signer. A compromised server process plants
  `node-next.key` or `vote-next.key`; the next rotation (the recovery after a compromise) gives it the new keys.
  Fix: the import only into a signer without keys (the migration, a new node); later files stay, with a warning.
  Tests: `Import` into a signer with keys changes nothing.
  Done (0.29.1): `Import` returns the ignored files; `magrathea signer` logs them as a warning;
  `doc/admin/server-nodes.md`.
- [x] S-31 (medium, P-DOC; D-03): the update of a systemd installation does not restart `magrathea-signer` (and
  `magrathea-edge`): after a release of the signer the old signer runs. Fix: `doc/installation.md`.
  Done (0.29.1): the restart of `magrathea-signer` and `magrathea-edge` in `doc/installation.md`.
- [x] S-42 (low, P-DOC; C-08, D-05, E-02): the status of the README names 0.27.0 as the current release.
  Done (0.29.1): the status section names 0.29.1, and 0.30 as the next release.
- [x] S-43 (low, P-SUPPLY; D-06, E-01): the pinned vulnerability database is of release 0.17, and
  `release/README.md` does not have the step `update-vulndb` (the condition of the accepted pin, S-07 of
  2026-11-29). Fix: `update-vulndb`, and the step in the release procedure.
  Done (0.29.1): a new pin (2026-12-02; govulncheck: no called vulnerability), and step 1 of `release/README.md`.

### Release 0.30 (question 260)

- [x] S-25 (medium, P-AUTHZ; A-02): the end of an OIDC lapse sets `state_since_ms`, and the idle computation counts it
  as a confirmation: a login on another device confirms a lost device. Fix: the end of a lapse does not count.
  Done (0.30, gate `check/fixes-0.30`): the approval writes `confirmed_ms`; the idle computation does not read
  `state_since_ms` after the gate; at the gate the approvals of before move into `confirmed_ms` (not for lapsed devices).
- [x] S-26 (medium, P-I; B-02): after a refused renewal (idle, confirmation, update) the agent stops reading the
  configuration, the manifests and the blocklist. Fix: `Step` continues with the long-poll after a refusal.
  Done (0.30): `Step` runs `configStep` after a refusal (FailedPrecondition) and returns the refusal after it.
- [x] S-27 (medium, P-AUTHZ; B-03): `magrathea debug off` keeps the local consent when the report to the node fails.
  Fix: "off" is saved first; the report follows.
  Done (0.30): the end is saved on the device before the report; an error says that the session is off on the device.
- [x] S-28 (medium, P-AUTHZ; C-03): the end of the debug consent uses the clock offset of a node (its `Date`
  header, no bound); the local check uses the local clock. Fix: the local end with the local clock.
  Done (0.30): `debugTimes`: the signed session in the time of the node, the local end in the local clock.
- [x] S-29 (medium, P-A; C-01): with an empty `relay_listen` (the default) the rate limit of S-14 also counts the
  signed calls of the nodes; the node does not read the status of an answer. Fix: a signed relay call is not
  counted; the node logs and retries a refused answer.
  Done (0.30): the edge counts only the relay calls that fail the signature (401, 403); the node reads the status of an answer and tries 429 and 5xx two more times.
- [x] S-30 (medium, P-A; C-02): back-channel logout requests (no authentication at the edge) can take all places of
  the queue, also the reserved quarter. Fix: a quota for the logouts too; the reserved places for SCIM.
  Done (0.30): the logouts share the open places with the callbacks; SCIM keeps the reserved quarter. The pre-filter of logout tokens and the limit of JWKS fetches: not done (the backlog).
- [x] S-32 (medium, P-OPS; D-02): the Helm chart selects the image tag of its `appVersion` 0.22.0. Fix: the chart
  version follows `VERSION`, with a test.
  Done (0.30): the chart 0.30.0; the check `helm-version` compares it with `VERSION`; steps 2 and 4 of
  `release/README.md`.
- [x] S-33 (low, P-I; A-03): a limit value that overflows `time.Duration` wraps (to a short limit or to off). Fix:
  a maximum (10 years; default by the agent) behind the gate `check/fixes-0.30`.
  Done (0.30, the same gate): `idleValue` refuses a value above `statemodel.IdleMaximum` (10 years).
- [x] S-34 (low, P-DOC; B-04): the client setting `punchy off` has no effect: the node always sends punch and respond.
  Fix: `Complete` sets them to false.
  Done (0.30): `Complete` sets `punch` and `respond` of the configuration of the node to false. The context of ADR-0060 ("Magrathea did not set hole punching") is not exact: the change of 0.28 was the delay 0 s.
- [x] S-36 (low, P-A; B-06): Android: a failed start does not close the TUN descriptor. Fix: close it on an error.
  Done (0.30): the Go core closes the descriptor when `Start` fails before Nebula takes it, and in `Restart` without
  a running core (the app detaches it; the core owns it).
- [x] S-37 (low, P-AUTHZ; C-04): `debug service on` is permanent and for all scopes; the page does not say it. Fix
  in the round: `doc/admin/debug.md`. The scopes and a time of the consent: the backlog (question 261).
  Done (the round, the documentation): `doc/admin/debug.md`; the code part stays in the backlog.
- [x] S-38 (low, P-PRIV; C-05): notifications of the tray can show the names of peers (an error of "Reconnect") and
  of an exit node. Fix: fixed texts; the details in the log and the web GUI.
  Done (0.30): fixed texts for a failed exit change and a failed reconnect (the error in the log). The name of an
  unreachable exit node stays (decision by the agent, auto mode: an exit node is a host of the admin, not a person).
- [x] S-39 (low, P-OPS; C-06): the idle stop of the web GUI counts requests without the cookie. Fix: only requests
  with a valid cookie or secret.
  Done (0.30): the time of the last use only in `withCookie` and `auth`.
- [x] S-40 (low, P-OPS; C-07): the autostart entry of the tray: no quotes, the flags are lost, root, a store path.
  Done (0.30): the quotes of the specification, the flags, no root, `magrathea` of the `PATH` when it is the same file.
- [x] S-41 (low, P-OPS; D-04): `agent.openFirewall` sets `extraCommands` also with the nftables firewall (the
  evaluation fails). Fix: each backend its rules.
  Done (0.30): `extraCommands` only without nftables, `extraInputRules` only with it; the check `module-firewalls`
  evaluates both backends.
- [x] S-44 (low, P-DOC; E-03): "tested on a phone" in two pages without a row in the table of plan 14. Fix: the row,
  and a test of `internal/userdocs`.
  Done (0.30): the row of 043b99b in plan 14 (the phone model is not recorded: the owner can add it); the check
  `tested-records` (a Nix check: plan 14 is not in the source of the Go tests).

### The backlog (question 261)

- [x] S-35 (low, P-A; B-05, plausible): a device path report with a device as the relay makes the node submit each
  path as one entry. Fix: check the device paths before the batch, and limit them.
  Done (0.31, plan 38 §2.1): the node drops a device path with an unknown peer, a relay that is not an active server
  node, or a second path to the same peer, before the batch; a report keeps at most 100 paths; after a refused batch,
  only the paths of the node go alone. Test: TestReportPathsDeviceRelay.
- [x] S-37 (the code part): scopes and a time for `debug service on`; refused on a user device.
  Done (0.31, plan 38 §2.1, question 266): `debug service on [-scope S|all] [-for D]`, default the scope `state` and no
  end; the agent checks the scopes and the end (the local clock); refused on a device of a user; a consent of an
  earlier release stays (all scopes, no end) and the status says it. Tests: TestDebugServiceScopes, TestServiceText.
- Both items go into release 0.31 (plan 38 §2.1, question 264).
- Info (no ID): A-04 (the confirmation by an OIDC login without `prompt=login`), B-07 (a limit of `WatchStatus`),
  D-07/E-06 (`go.mod` not tidy; a check), D-08 (the SBOM scope, `git verify-tag` in `release sign`, the tray unit in the
  VM test), E-04 (fuzz targets of the join texts; a record of `fuzz-long`), E-05 (a threat model document), E-07
  (tests of the Kotlin code), E-08 (time between a change and its release; an upgrade test of more steps).
