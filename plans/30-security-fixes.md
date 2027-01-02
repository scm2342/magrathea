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

## The security round of 2026-12-02, second run (SR-2026-12-02b; questions 277 to 280)

The second round with the skill `security-round`, before the joint release of 0.31 and 0.32. Baseline: `a550ae8` (the
HEAD of SR-2026-12-02); HEAD `fb4f801`. Five reviewers (Fable; areas A to E); the agent verified each finding and
merged the duplicates (B-02 = C-03, B-06 in C-02, B-07 in D-01, B-09 in D-05, C-05 = D-04, D-06 = E-01, E-02 in
D-09). Verdict: **home lab** (no change). Maturity (0 to 4): tests 3, fuzzing 3, documentation 3, threat model 3 (was
2: plan 39), operability 3, release and supply chain 3, code health 3, dependency hygiene 3, incident response 2,
external review 2. Found: 3 high, 10 medium, 11 low (24 with an ID), 9 info, none rejected. The report stays in
`.cache/security-round/SR-2026-12-02b/` (not in git). Long tests: the round changes the Raft node and the
enrollment; the owner runs `fuzz-long` and `vm-test chaos` before the tags (plan 14).

### Release 0.31 and release 0.32 (questions 277 to 279)

Release 0.31 gets each fix whose code is in 0.31 (the branch `release-0.31`); release 0.32 (`main`) gets all of them.

- [x] S-45 (high, P-A; A-01): the divergence check of `fb4f801` halts the node and writes the marker of an old voter
  on each deletion of applied entries. Raft does not check that the sender of `AppendEntries` is the leader of the
  configuration: one compromised voter (A6) stops each honest node with one request, and the advice `server rejoin`
  removes its state. Fix: refuse the deletion without a halt (the node keeps its applied state and Raft goes on); the
  refusal starts the guard at once; only a newer manifest of the root that demotes the node writes the marker. Tests:
  a voter that sends a conflict does not stop the others; the old cluster of TestOldClusterAfterRecovery still stops
  when the guard confirms it.
  Done (0.31, 0.32): `divergeGuard` refuses the deletion and reports it (`Node.Diverged`), without a halt; the guard
  of servernode runs at once (at most each 30 seconds) and stops the node only with a newer manifest of the root.
  Tests: TestDivergeGuard (no halt), TestOldClusterAfterRecovery (refused, the state of the old voter stays), the VM
  test `cluster` (the old voters stop by the manifest).
- [x] S-46 (high, P-A; A-02, plausible): the guard reads the answer of another node without a size limit and without
  the pin of the node (ADR-0063 says "with the pins of its manifest"). A hostile peer or an on-path attacker exhausts
  the memory of each node at its start and each 5 minutes. Fix: the pin of the node from the manifest, and a limit of
  the answer. Tests: a peer with another key and a peer with a too large answer give no result.
- [x] S-47 (high, P-I; B-01): the agent reads the node of a configuration bundle from `lastNode` after the calls
  `GetManifests` and `ReportDebug`. A compromised node X refuses `GetManifests`, the next call goes to node V, and the
  agent asks X for the agreement with its own bundle (ADR-0043 does not hold). In 0.30 and later. Fix: the node of the
  answer of `WatchConfig`, kept before the other calls. Test: the proof of the reviewer (X refuses `GetManifests`).
  Done (0.31, 0.32; no 0.30.1, question 277): `configStep` keeps the node of the answer of `WatchConfig` before the
  other calls; the rule of ADR-0063 uses it too. Test: TestAgreementOriginOfBundle.
- [x] S-48 (medium, P-RES; A-03): `server recover` keeps the marker `stale-voter`; the recovered node does not start
  and the message says "rejoin". Fix: recover removes the marker. Test: recover on a node with the marker.
  Done (0.31, 0.32): `Recover` removes the marker after the recovery of Raft. Test: TestRecoverRemovesMarker.
- [x] S-49 (medium, P-DOC; A-04): `doc/admin/server-nodes.md` says that old voters follow the recovered cluster as
  non-voters; they stop (marker, 78). Fix: the text.
  Done (0.31, 0.32): the text says that they refuse the log, see the manifest, and stop; rejoin.
- [x] S-50 (medium, P-A; B-02, C-03): a guided onboarding session of the agent has no end and no takeover: a closed
  tab of the web GUI, a stopped TUI or a member who does not answer blocks each later join of the host until root
  restarts the agent. Fix: a session without a watch for 2 minutes, or an open question for 15 minutes, ends; the
  user who started it can start again (the old session ends). Test: the session ends without a watch.
  Done (0.31, 0.32): `Session.Abandoned` (no watch for 2 minutes, or a question open for 15 minutes); `StartOnboard`
  of the agent ends an abandoned session and waits for its end; a session that is watched stays (also for its own
  user: a second start is refused, as before). Tests: TestSessionAbandoned, TestNotJoined.
- [x] S-51 (medium, P-OPS; B-03): the confirmation says "Verified: from your invitation (the network signed it)" for
  each `MGJ1:` text and each join link, also a public one without a token, and drops the line "compare the
  fingerprint" (plan 40 §3.1). Fix: the three cases of plan 40: a given fingerprint, a descriptor with a token, and
  "not verified: compare the fingerprint with the admin" for the others; `doc/user/join.md`. Test: the lines of each
  case.
  Done (0.31, 0.32): "from your invitation" only with a token; else "no … Compare the fingerprint"; the line "Offline
  root: none" again. Tests: TestToken, TestInviteLinkAndFile, TestDomainRequest.
- [x] S-52 (medium, P-AUTHZ; B-04): a pending access request continues without a question, also for another user of
  the host, and can not be abandoned. Fix: the engine asks "continue or start again" and shows the network; "start
  again" removes the request; only the user who made it continues it (the agent keeps the UID). Test: the question
  and another user.
  Done (0.32): the question `resume` with the network ("continue" or "start again"; `Env.Abandon`); the agent writes
  the user of the socket into `access-request.json`, and another user does not see, continue or end it. Tests:
  TestResume, TestPendingOwner, the VM test `edge` (the answer of the question).
- [x] S-53 (medium, P-A; C-01): the requests of a peer of the edge (a lease) go around the queue quota (`place`), so
  that with two or more replicas a flood of unauthenticated requests takes the places that S-14 and S-30 keep for
  SCIM. Fix: `place` counts only the requests of this replica; the requests of peers have their own limit. Test: the
  proof of the reviewer.
  Done (0.31, 0.32): `place` counts only the requests of this replica; `peerPlace` limits the requests of peers to
  `limits.waiting` (checked before the lease and before the request goes into the queue). Test:
  TestReplicasScimPlaces.
- [x] S-54 (medium, P-AUTHN; C-02, B-06): the confirmation and the notices print the network name, the IdP name and
  the display name of a foreign network without `textsafe.Clean`: escape sequences can forge the fingerprint line in a
  terminal. Fix: clean each text of the network in the engine and in `agent.go`. Test: a name with an escape sequence
  and a new line.
  Done (0.31, 0.32): the engine gives each frontend its texts through `cleanUI` (questions, details, labels, notices;
  the values of the answers stay); `magrathea join` with flags cleans the network and the IdP. Test: TestCleanTexts.
- [x] S-55 (medium, P-I; D-01, B-07): the root unit `magrathea-agent-key` writes into the data directory of the agent
  user (`os.WriteFile` follows a link): a compromised agent makes root overwrite any file at the next boot. Fix: write
  with `O_NOFOLLOW` into a new file and rename it; refuse links; a sandbox for the unit. Test: a link in place of
  `key-protection`.
  Done (0.31, 0.32): `systemd-creds encrypt` writes to stdout, and `writeNoFollow` writes each file as a new file and
  renames it (a link is replaced, not followed; also the signer credential); the unit has `ProtectSystem=full`,
  `ProtectHome`, `PrivateTmp`, `PrivateNetwork` and `NoNewPrivileges` (module and contrib). Tests: TestWriteNoFollow,
  the VM test `device-keys`.
- [x] S-56 (medium, P-RES; D-02, plausible): the device units of 0.31 need `systemd-creds` (systemd 250); the update
  stops the agent and Nebula on an older systemd. Fix: `magrathea install` checks `systemd-creds` and else installs
  the units without key protection, and says it; the requirements name the version. Test: the install decision.
  Done (0.31, 0.32): `credsSupported` (`systemd-creds` and `systemctl --version` 250 or later); else the device units
  without `LoadCredentialEncrypted` and without `magrathea-agent-key`, and a warning; the docs name the version. Test:
  TestWithoutKeyProtection (the path on an old systemd is not tested in a VM).
- [x] S-57 (medium, P-DOC; D-03): the docs of the right to join do not say that the member of `magrathea-users`
  selects the network (its DNS, routes and exit node apply to the host). Fix: the text in `doc/admin/devices.md` and
  `doc/installation.md`; plan 39 A4.
  Done (0.31, 0.32): the text in both pages and in plan 39 A4.
- [x] S-58 (low, P-I; A-05, plausible): the divergence check permits a conflict that starts at the first index of the
  log. Fix: compare the term of the entry with the term of the snapshot. Test: a conflict at the first index.
  Done (0.31, 0.32; with S-45): the guard permits the removal of all entries only after the restore of a snapshot of
  the leader, and no more the condition "after the first index". Test: TestDivergeGuard.
- [x] S-59 (low, P-AUTHN; B-05, plausible): the login link of a node opens without a check of the scheme (Android
  opens it by itself). Fix: only `https` (and `http` to the loopback) in the engine. Test: a `javascript:` and an
  `intent:` link.
  Done (0.31, 0.32): `cleanUI.Tell` gives a link only when it is https or http to the loopback (no user part); else
  the notice says that the link is not shown. Test: TestSafeLink.
- [x] S-60 (low, P-AUTHN; B-08): the first request to the loopback callback of the OIDC login uses the login up before
  `state` is checked. Fix: check `state` first. Test: a request with a wrong state, then the right one.
  Done (0.31, 0.32): the handler compares `state` with the state of the authorization URL (constant time) before the
  first use; another state gets 400. Test: TestLoopbackState.
- [x] S-61 (low, P-A; C-04): each view of the page "Invitations" makes a signed descriptor for one year and an audit
  record for each IdP. Fix: make them on a button. Test: a view makes no audit record.
  Done (0.31, 0.32): the page shows a button "Make the invitation" for each IdP (`POST /invitations`); only the button
  makes the descriptor. Test: TestInvitationsPage.
- [x] S-62 (low, P-A; C-05, D-04, plausible): the Helm chart makes a new peer key at each render without a cluster
  (`helm template`, Argo CD). Fix: the key from a secret that the admin can give (`peers.existingSecret`), documented;
  the generated key only with `lookup`. Test: the chart test with `existingSecret`.
  Done (0.31, 0.32): `peers.existingSecret` (no Secret of the chart then), documented for `helm template` and Argo CD.
  Tests: the check `helm-lint`, the VM test `edge-k3s`.
- [x] S-63 (low, P-DOC; C-06): `doc/user/join.md` names `-fingerprint` for `magrathea up`. Fix: the text.
  Done (0.31, 0.32): the text names `magrathea-join -fingerprint` and `magrathea join -fingerprint`, not `up`.
- [x] S-64 (low, P-C; D-05, B-09): `magrathea-join` writes the device keys as plain files first on a host with key
  protection; the agent encrypts them at its start, but the free blocks of the disk can keep them. Fix: the docs, and
  the join of `magrathea-join` with the credentials. Test: the VM test `device-keys` (no plain file at the join).
  The docs part is done (0.31, 0.32): `doc/admin/devices.md` says it, and that the join through the agent socket makes
  encrypted keys at once. The code part (for example `systemd-run` with `LoadCredentialEncrypted` and the join file
  on standard input) is not small: the backlog (classification §6, low).
  The code part is done (0.33, plan 41 §2.6): `magrathea join -agent-socket` runs the join as a session of the agent
  in the mode "not joined"; `magrathea-join` (contrib and the NixOS module) passes the socket; without such an agent,
  the join runs as before. The declarative join unit already loads the credentials. Test: the VM test `device-keys`
  (an inotify watch: no plain key file at the join through the agent; the migration with the agent stopped).
- [x] S-65 (low, P-SUPPLY; D-06, E-01): the long-test rule of `release sign` accepts a failed run and one of the two
  tests. Fix: a row of each test with the result "passed". Test: a test of the rule (the check of the release tool).
  Done (0.31, 0.32): `long_tests_rule` needs a passed run of each test; `release check-long-tests` and the check
  `release-tool-rules` test it with example tables.
- [x] S-66 (low, P-DOC; D-07): the device list shows nothing for "not reported" and for `tpm`; the docs do not say
  that the device reports the value. Fix: the output and the docs.
  Done (0.31, 0.32): `admin.WeakKeyText` for the CLI and the web GUI ("not reported" for an agent before 0.31); the TUI
  says it too; also found: Android reported "none" (plain files): a key store can say its protection
  (`agent.KeyProtector`), and the Android core reports `keystore`. Tests: TestWeakKeyText, TestKeyProtectionOfKeyStore.
- [x] S-67 (low, P-C; D-08): with two or more replicas the NetworkPolicy permits egress to each address on port 53.
  Fix: `to` the DNS of the cluster (kube-system), a value to change it. Test: the chart test.
  Done (0.31, 0.32): `peers.dnsTo` (default: `k8s-app: kube-dns` in `kube-system`). Tests: the check `helm-lint`, the
  VM test `edge-k3s` (k3s enforces the NetworkPolicy).
- [x] S-68 (low, P-DOC; D-09, E-02): the README status does not describe 0.31 and 0.32 and says that the chart is not
  tested in a cluster. Fix: the status with the releases.
  Done (0.31, 0.32): the status names 0.31 and 0.32, the Helm chart tested on k3s, and the rounds of 2026-12-02.
- Info (no ID): B-10 (the old-voter rule covers only the long-poll), C-07 (remarks on the peers of the edge; the flag
  `magrathea edge -peers` of ADR-0064 does not exist: the text), D-10 (the start after `rejoin` of an old voter: the
  docs), D-11, E-03 (the pin of the vulnerability database has no date), E-04 (plan 39 has no entry for the backup,
  DNS, gateways, relays and the migration), E-05, E-06 (Kotlin tests: the owner action of the Gradle lock), E-07 (a
  corpus of fuzz inputs).
- [x] E-03 (info, release 0.33, plan 41 §2.6): `update-vulndb` writes the date of the database (`modified` of
  `index/db.json`) into `nix/vulndb.nix`; the check `govulncheck` prints it; `release sign` refuses a pin that is more
  than 30 days older than the tagged commit. Test: the check `release-tool-rules`.
- [x] E-07 (info, release 0.33, plan 41 §2.6): fuzz targets for the identity rules, `dns.json`, `routing.json` and the
  Nebula configuration of a server (no panic; a round trip keeps a valid file); the check `fuzz` runs each target
  (the five that ran only their seeds: 5 s each); `fuzz-long` copies the 50 smallest inputs of each corpus into
  `testdata/fuzz/<target>/` for the owner to commit. Tests: the check `fuzz`; the copy on a real corpus.
- [x] E-04 (info, release 0.33, plan 41 §2.6): plan 39 §4 has the backup and the restore, the overlay DNS, the
  gateways and the exit nodes, the relays and the migration; `adr/template.md` asks for the attackers of plan 39 that a
  decision changes. The functions of 0.33 get their rows with their implementation.

## The security round of 2026-12-03 (SR-2026-12-03; questions 298 to 300)

The third round with the skill `security-round`, before release 0.33 (plan 41). Baseline: `fb4f801` (the HEAD of
SR-2026-12-02b); HEAD `2374b48`. Five reviewers (Fable; areas A to E); the agent verified each finding and merged the
duplicates (B-03 = D-04, C-03 = D-06, D-03 into E-01, D-07 with E-05, D-08 = E-04). Verdict: **home lab** (no change).
Maturity (0 to 4): tests 3, fuzzing 3, documentation 3, threat model 3, operability 3, release and supply chain 3,
code health 3, dependency hygiene 3, incident response 3 (was 2: `SECURITY.md` and the runbooks, three of them in VM
tests), external review 2. Found: 1 high, 6 medium, 16 low (23 with an ID), 8 info, none rejected. The report stays
in `.cache/security-round/SR-2026-12-03/` (not in git). Long tests: release 0.33 changes the state machine and the
enrollment; the owner decided on 2026-12-03 to skip `fuzz-long` and `vm-test chaos` for 0.33 (optional before 1.0,
question 297).

### Release 0.33 (questions 298 to 300)

Each finding of the round goes into release 0.33 (a security release; no patch release of 0.32).

- [x] S-69 (high, P-RES; A-01): `WebhookStep` (0.33) and `TakeRefresherLease` (0.21) accept a time far in the future:
  `fresh` is only a lower bound. One compromised credential node (A6) takes a lease for years; it stays after the
  removal of the node, and the OIDC refresher (the lapses, the identity rules) and the webhook sender stop. Fix: the
  time of the command at most the tolerance after the time of the seal of the node (`submitted_ms`); a lease of a node
  that is not an active credential node is free (a gate). Tests: through `Apply`: a lease with a time 10 years ahead is
  refused; after the removal of the holder, another credential node takes the lease.
  Done (0.33): `notAhead` (the time at most 10 minutes after `submitted_ms`) and `activeCredentialNode` (the lease of
  another node is free) in `WebhookStep` and, behind the gate `check/fixes-0.33`, in `TakeRefresherLease`. Tests:
  TestLeaseTime, TestWebhook.
- [x] S-70 (medium, P-AUTHZ; B-01): `SignRequestHeader` signs the calls of the `AgentService` (`ReportStatus`, `Renew`,
  `WatchConfig`) for each caller of `use`; with polkit, each user of an active local session (A7a) can report a false
  rollback (an alert; a halted rollout when the device is a canary), a false posture, read the bundle, and use up the
  renewal bucket. Fix: the node refuses an `AgentService` call with an OS user in the request signature; the agent
  signs only the paths of the services of the frontends (an allow-list). Tests: `SignRequestHeader` with the path of
  `ReportStatus` is refused; `ReportStatus` with an OS user is refused by the node.
  Done (0.33): `agentOnly` in front of the `AgentService` of the node (403 with an OS user); `SignRequestHeader` signs
  only the Auth, Admin, Change, Monitor and Enroll services (not `LeaveNetwork`). Tests: TestAgentServiceWithoutOSUser,
  TestSignRequestHeaderServices.
- [x] S-71 (medium, P-AUTHN; B-02, plausible): `Sign` with the purpose `credential` and no session needs only `use`;
  the state machine accepts the first credentials of a user with the signature of the device. Plan 13 accepted it for
  the group; polkit gives `use` to each user of an active local session. Fix: without a session, only root, the user
  of the agent, the members of the socket group and the user who joined the host; another caller needs a polkit action
  with the password of an admin. Docs: plan 39 (A7a), `doc/admin/devices.md`. Test: a caller with only polkit `use`
  can not sign the first credentials.
  Done (0.33): `joinerRight` (the rule of the switch and of "forget") also for `Sign` of a credential change without
  a session; another caller needs the new polkit action `org.magrathea.agent.credential-other` (`auth_admin`). Docs:
  `doc/admin/devices.md`. Test: TestSignFirstCredentials.
- [x] S-72 (medium, P-C; C-01, plausible): the webhook URL is plain text in the state, in the change set and in
  backups; each read role and each node can read it. For a chat receiver the URL is the credential (anyone with it
  posts false alerts). Fix: the frontend seals the URL with the secret to the credential key; the state keeps the
  host (for the address rule and the display) and the sealed URL; the sender opens both. Docs: `doc/admin/webhooks.md`.
  Test: `GetWebhook`, `GetChangeSet` and the state have no path or query of the URL.
  Done (0.33): `SetWebhook.url` is the origin (the state machine refuses a path or a query), `sealed_url` the full URL
  (migration 56 has the column; webhooks were not released before); the sender checks that the opened URL has the
  origin of the state. Docs: `doc/admin/webhooks.md`. Tests: TestWebhook, TestWebhookAddrRule, TestWebhookSender, the
  VM test `webhook` (show has no path).
- [x] S-73 (medium, P-DOC; D-01): `doc/user/security.md`, `doc/user/daily-use.md`, `doc/admin/devices.md` and
  `doc/installation.md` say that the group `magrathea-users` limits the agent socket; with polkit (the default of
  0.33) each user of an active local session has `use` and `join`. The option `agent.polkit` has no row in the table.
  Fix: the statements and the table row, with the effect of `use` (after S-70 and S-71).
  Done (0.33): the four statements name polkit and the active local session; the option table of
  `doc/installation.md` has `agent.polkit`; "Update Magrathea" says that 0.33 opens the socket to that session.
- [x] S-74 (medium, P-RES; E-02, plausible; older than the baseline): a new credential key seals only the table
  `credentials` again. The OIDC refresh tokens, the client secrets of the IdPs and the webhook secret stay sealed to
  the old key: the refresher lapses the users as `refused` (only the mass brake limits it), the logins with a
  confidential client fail, the webhook stops. Fix: the rotation seals all of them again (one command, a gate), and the
  sender raises an alert when the secret does not open. Test: a rotation; then a refresh, an OIDC login and a webhook
  post work.
  Done (0.33): `RotateCredentialKey` has the client secrets, the refresh tokens and the two webhook fields, sealed to
  the new key (behind the gate `check/fixes-0.33`); a value that does not open is cleared (a refresh token: a new
  login; the webhook is removed, with a log entry). The sender counts a secret that does not open (the metric; no new
  alert kind). Docs: `doc/admin/webhooks.md`. Tests: TestCredentialRotation (the S-74 part), TestRotationReseals.
- [x] S-75 (medium, P-DOC; E-01, D-03): `doc/admin/runbooks.md`: "A compromised server node" has the step `node
  credentials <name> off` after `node remove` (refused), and does not name the secrets that such a node could read (the
  client secrets of the IdPs, the refresh tokens, the SCIM token, the webhook secret); "A device revoked by mistake"
  has no step to delete the old state. Fix: the steps in the right order, the list of the secrets, the deletion.
  Done (0.33): "A compromised server node": the role to a clean node first, then the removal (it makes the new key;
  no "off"), then the list of the secrets to change; "A device revoked by mistake": `magrathea forget` deletes the old
  state.
- [x] S-76 (low, P-DOC; B-03, D-04): `doc/user/daily-use.md` says that "forget" deletes the sessions; the session
  files of the users stay (bound to the deleted device key, so not usable). Fix: the frontends delete the session file
  of the caller after "forget", and the page says what stays.
  Done (0.33): `admin.Client.Forget` drops the session and deletes its file (`SessionFile`, set by the CLI); the CLI
  deletes the session file of its user; the page says what stays. Test: TestForgetSession.
- [x] S-77 (low, P-OPS; D-02, plausible): without the polkit rule of the units, "forget" sends the self-revocation and
  then fails at the stop of Nebula: the device is revoked, its keys stay. Fix: after a sent self-revocation, a failed
  stop does not keep the state (it is deleted; Nebula ends with its revoked certificates); the requirements name
  polkit.
  Done (0.33): `deleteNetwork(revoked)`: after a sent self-revocation a failed stop is a warning, and the state is
  deleted; a forget on this host only keeps the state when Nebula does not stop. Docs: `doc/user/daily-use.md`. Test:
  TestForgetStopFails. (The requirements: the polkit rule comes with the installation; not changed.)
- [x] S-78 (low, P-RES; B-04, plausible): a disconnect whose caller goes away (Ctrl-C, a closed tab) can leave Nebula
  stopped while the agent says "connected". Fix: the switch does not use the context of the caller for the stop and
  the start. Test: a cancelled call ends in a consistent state.
  Done (0.33): the disconnect runs with `context.WithoutCancel` (its own timeouts); the connect does not use the
  context of the caller (the loop starts Nebula). Test: TestSwitchCallerGone.
- [x] S-79 (low, P-RES; B-05): "forget" does not complete after an interruption, and without a Switcher it deletes the
  files while Nebula runs. Fix: the marker `forgotten` first; the agent completes the deletion at its start; without
  a Switcher, "forget" is refused with a text.
  Done (0.33): the marker is written before the stop; `completeForget` at the start of `Run`; `Forget` without a
  Switcher is refused. Docs: `doc/user/daily-use.md`. Test: TestForgetInterrupted.
- [x] S-80 (low, P-A; B-06, plausible): the 0666 socket has no limit of connections for each UID and no rate limit
  for refused callers. Fix: a limit for each UID; refused callers count.
  Done (0.33): at most 16 open connections of one UID (root: no limit); a connection over the limit is closed. The
  refused calls already have the limit of polkit (4 checks at once for each UID); no other rate limit. Test:
  TestConnLimit.
- [x] S-81 (low, P-RES; A-02): `alert.unlogged_certificate` gets `first_seen` as its time: the sender gives up after
  less than an hour. Fix: the time of the state; `first_seen` in the objects.
  Done (0.33): the event has the time of the state (`a.hwm`); first_seen stays in the reason of the anomaly. Test:
  TestIssueAnomalies (the S-81 part).
- [x] S-82 (low, P-ACC; A-03): a long `os_user` of a self-revocation makes the audit details of `device.left`
  "truncated". Fix: `LeaveNetwork` clips the OS user (64 bytes).
  Done (0.33): `clipOSUser` in `LeaveNetwork`. Test: TestLeaveNetworkAuditOSUser.
- [x] S-83 (low, P-A; A-04, plausible): the webhook sender runs in the main loop of the node; a slow receiver delays
  the other steps. Fix: its own goroutine (as the edges).
  Done (0.33): the posts of the kinds of a step run at the same time (one timeout of 10 s for the step, not one for
  each kind). Test: TestWebhookParallel.
- [x] S-84 (low, P-AUTHZ; C-02, plausible): the web GUI puts the signed self-revocation into the URL of the page (the
  browser history); the text has no end, and no frontend warns that it stays valid while the device is kept. Fix: the
  page gets the text by a POST, not in the URL; the frontends warn.
  Done (0.33): the web GUI renders the offer in the answer of the POST (no URL, no refresh); the web GUI, the CLI,
  the TUI and the Android app say that the text stays valid. Test: TestForgetNetwork.
- [x] S-85 (low, P-A; C-03, D-06): `/readyz` of the edge is ready with the bundle of one network of several. Fix:
  ready when each attached network has a bundle (or the peers had the time).
  Done (0.33): `readyz` needs a bundle of each attached network (or 20 seconds). Docs: `doc/admin/edge.md`. Test:
  TestReadyzAllNetworks.
- [x] S-86 (low, P-DOC; C-04): the minimal build has no `magrathea debug`; `doc/admin/debug.md` sends service devices
  to it. Fix: the page names the full build for it.
  Done (0.33): `doc/admin/debug.md` says that `magrathea debug` is in the full build, and what the minimal build does.
- [x] S-87 (low, P-RES; C-05): `magrathea connect` reports success for a `disconnected` file that the agent can not
  read, while the units keep Nebula stopped. Fix: the agent treats a damaged file as "disconnected" and the connect
  removes it.
  Done (0.33): `disconnected` reports a damaged file as a disconnect. Test: TestSwitchDamagedState.
- [x] S-88 (low, P-DOC; C-06): the example of `doc/admin/webhooks.md` writes the secret with the umask mode. Fix:
  `umask 077`.
  Done (0.33): the example uses `umask 077`.
- [x] S-89 (low, P-DOC; D-05): `doc/admin/webhooks.md` does not say which bytes are the HMAC secret (the file without
  its line end). Fix: the sentence and the example.
  Done (0.33): the sentence after the example.
- [x] S-90 (low, P-DOC; D-07, E-05): the usage of the minimal build offers `install [-server]`; no usage lists
  `tunnel`; three `admin node` lines have their descriptions in reverse order. Fix: the usage texts.
  Done (0.33): the usage lists `tunnel`; the minimal build shows `install` and `uninstall` without `-server`; the
  `admin node` lines have their descriptions.
- [x] S-91 (low, P-DOC; E-03): `doc/admin/webhooks.md` says that the runbooks have the steps for each alert; four
  alerts have none, and one runbook quotes a log text that does not exist. Fix: the runbooks or the sentence.
  Done (0.33): the runbook "A log that differs, a signer that refuses, a rollback" and rows of the webhook events in
  the table "The alerts"; the sign of "The state machine stopped" quotes the real log text.

Info (no ID): A-05 (the accepted time denial of service of plan 16 is not in plan 39 and has no runbook), A-06, B-07
(ADR-0070 states the old order of the disconnect and the subject `pidfd`; the cache of polkit lengthens
`auth_admin_keep`), C-07, D-08 and E-04 (no run of the long tests recorded; plan 39 still names them as a control of
`release sign`), D-09, E-06, E-07.

## The security round of 2026-12-04 (SR-2026-12-04; questions 313 to 316)

The fourth round with the skill `security-round`, before release 0.34 (plan 42 steps a to d, the fixes of the web GUI,
the kill switch of Android, the polkit check of `magrathea install`). Baseline: `v0.33.0` (78a00b3); HEAD `cb0dd4d`.
Five reviewers (Fable; areas A to E); the agent verified each finding and merged the duplicates (B-01 = C-04, B-02 =
D-07, B-04 = C-06, D-03 = E-01, B-03 = E-02, B-05 with D-06, A-03 into A-01). Verdict: **home lab** (no change).
Maturity (0 to 4), all unchanged: tests 3, fuzzing 3, documentation 3, threat model 3, operability 3, release and
supply chain 3, code health 3, dependency hygiene 3, incident response 3, external review 2. Found: 1 high, 10
medium, 6 low (17 with an ID), 10 info, none rejected. The report stays in `.cache/security-round/SR-2026-12-04/`
(not in git).

### Release 0.34 (questions 313 to 316)

Each finding goes into release 0.34; no patch release of 0.33 (the owner, also for the high finding S-92).

- [x] S-92 (high, P-AUTHZ; C-01): an approval in the web GUI and the TUI signs the change set of a second fetch by its
  ID (`admin.PrepareDecision`), not the body of the review: one compromised node (A6) shows a harmless change set and
  gets the approval of another proposal (a bypass of four-eyes). In 0.33 too. Fix: the decision gets the hash of the
  reviewed body and refuses another ID, body or effects hash; the client checks the signature of the author before
  the display. Tests: a fake change service that answers two bodies; the decision fails and sends no approval.
  Done (0.34): `PrepareDecision` and `DecideReviewed` get the SHA-256 of the reviewed body (`Decoded.BodyHash`) and
  refuse another body; each decision refuses a body with another ID. The GUI and the TUI pass the hash of their
  review; the CLI shows the review of the body that it signs. No check of the signature of the author (the client
  does not know the keys; the state machine compares the hash of the approval with the stored change set). No gate:
  only the client changes. Docs: `doc/admin/changes.md`. Tests: TestDecideReviewed (failed first), the GUI and the
  TUI pass the hash (TestChangesApproveAndReject, TestDecideProposals).
- [x] S-93 (medium, P-A; A-01, A-03): `qUser` accepts a removed user: `SetUserState`, `SetUserRoles`,
  `SetGroupMembers`, `AddUnmanagedDevice` and a user token. A device of a removed user makes the policy model fail
  for the whole network (each preview, each change set of version 2, `WatchConfig`). `AddUnmanagedDevice` also
  accepts a disabled owner. Fix: these operations refuse a removed user (and `AddUnmanagedDevice` a disabled one),
  behind a gate. Tests: through `Apply` and the API.
  Done (0.34): the gate `check/fixes-0.34`; `mustBeUser` refuses a removed user in `SetUserState`, `SetUserRoles`,
  `SetGroupMembers` and `AddUnmanagedDevice` (there also a disabled owner). A user token needs an active user
  already, so a removed user gets no token or device. Docs: `doc/admin/users.md`. Test: TestRemovedUserOperations
  (through `Apply`; failed first).
- [x] S-94 (medium, P-AUTHZ; C-02): `duration()` of the web GUI cuts digits ("3" for 30 minutes, "1" for 10 seconds);
  the review page uses it for each duration of an operation. Fix: a correct format. Tests: a table of durations.
  Done (0.34): `duration` cuts only the zero units at the end ("1h30m0s" is "1h30m"); the values read back with
  `parseDuration`. Docs: `doc/frontends.md`. Test: TestReviewValues (failed first).
- [x] S-95 (medium, P-AUTHZ; C-03): the review page shows keys and pins as "32 bytes" (`SetRoot`,
  `AddUnmanagedDevice`, `SetEdgeAttachment`). Fix: binary values in base64, as in 0.33. Tests: the fields of these
  operations.
  Done (0.34): each binary value in base64 (a long one as a block). Docs: `doc/frontends.md`. Test: TestReviewValues
  (failed first).
- [x] S-96 (medium, P-A; B-01, C-04): with `magrathea service` (Alpine), "Forget network" can not stop Nebula: the
  supervisor watches only `disconnected`, the switcher has no pid file. Fix: the supervisor also stops Nebula for the
  marker `forgotten`. Tests: a Go test of the decision; `pkg-alpine` with a forget.
  Done (0.34): `serviceNebulaWanted` also stops Nebula for the marker `forgotten`. Test: TestServiceNebulaWanted
  (failed first); `pkg-alpine` with a forget.
- [x] S-97 (medium, P-I; D-01): the Alpine `magrathea-join` runs the join as root; when the agent socket does not
  answer, the direct join writes the keys as root into the directory of the user magrathea. Fix: a join through the
  socket only (no fallback) in the wrapper. Tests: the join without a running agent fails and writes nothing.
  Done (0.34): the flag `magrathea join -agent-only` (no direct join when no agent answers in the mode "not
  joined"); the OpenRC `magrathea-join` uses it. Docs: `doc/installation.md`. Test: TestJoinAgentOnly (failed
  first).
- [x] S-98 (medium, P-A; B-02, D-07): `/var/log/magrathea.log` of the OpenRC service has no limit; Nebula logs
  packets without authentication. Fix: a size limit with rotation. Tests: `pkg-alpine`.
  Done (0.34): the OpenRC service sends the output to syslog (`output_logger`, `error_logger`: `logger -t
  magrathea`); busybox `syslogd` of Alpine rotates `/var/log/messages` by its size. Docs: `doc/installation.md`.
  Test: `pkg-alpine` (the lines of the tag in syslog, no `/var/log/magrathea.log`).
- [x] S-99 (medium, P-DOC; D-03, E-01): `doc/installation.md` says "No daemon runs as root" (Alpine has the root
  supervisor), has the bullets of the systemd packages under the Alpine heading, and says "as the systemd units do".
  Fix: the statements.
  Done (0.34): the page names the root processes (`magrathea up`, `magrathea service`), the list of the deb and rpm
  packages is before the heading of Alpine, and the Alpine part says what the supervisor sets and what it does not.
- [x] S-100 (medium, P-OPS; B-03, E-02): `magrathea service` starts the agent and Nebula without the restrictions of
  the units. Fix (question 316): `no_new_privs`, the capability bounding set with only the necessary capability,
  umask 0027; the read-only system and the system call filter are the accepted limit of Alpine (plan 42, the docs).
  Tests: `pkg-alpine` reads the status of the processes.
  Done (0.34): `serviceHarden` after the setup: umask 0027, `no_new_privs` and the bounding set of
  `serviceKeepCaps` on each thread (`AllThreadsSyscall`); the children inherit them. Docs: `doc/installation.md`,
  plan 42 §2.4. Test: `pkg-alpine` reads `NoNewPrivs`, `Umask` and `CapBnd` of the agent and of Nebula.
- [x] S-101 (medium, P-RES; A-02): a restore keeps the refresh tokens, the client secrets of the IdPs and the webhook
  sealed to the lost credential key: the refresher lapses users as refused, the mass brake holds. Fix: the restore
  clears these values (a new login, the owner sets the secrets again), behind a gate; the docs name them. Tests:
  through `Apply`.
  Done (0.34): behind the gate `check/fixes-0.34`, the restore clears the client secrets of the IdPs and the refresh
  tokens, and deletes the webhook with its waiting events. Docs: `doc/admin/server-nodes.md`. Test:
  TestRestoreCluster (failed first).
- [x] S-102 (medium, P-RES; D-02): `apt purge` deletes `/etc/magrathea` with `edge.yaml` of an edge on the host. Fix:
  purge deletes only the files of the device. Tests: `pkg-debian`.
  Done (0.34): purge deletes `/var/lib/magrathea`, `join.mgjoin` and `join.env`, and `/etc/magrathea` only when it is
  empty; it keeps the state while the other package or the units of `magrathea install` use it. Docs:
  `doc/installation.md`. Test: `pkg-debian` (`edge.yaml` stays; a purge of the old package after the change keeps
  the state).
- [x] S-103 (low, P-A; C-05): the OIDC callback of the web GUI uses the pending login up before it checks `state`.
  Fix: compare `state` first. Tests: a callback with a wrong state keeps the pending login.
  Done (0.34): the GUI keeps the `state` of the authorization URL and compares it (constant time) before it uses up
  the pending login. Test: TestOidcLoginGUI (failed first).
- [x] S-104 (low, P-A; B-04, C-06): the loop of the supervisor sleeps with a backoff that never resets (up to 30 s).
  Fix: a reset after a run of some time, and a sleep that a stop ends. Tests: a Go test.
  Done (0.34): the loop does not sleep: it sets the time of the next start; `serviceBackoff` starts again at 1 second
  after a run of a minute. Test: TestServiceBackoff (failed first).
- [x] S-105 (low, P-OPS; D-04): the package scripts decide "first installation" wrongly after `apt remove` and a
  reinstall, and for an rpm change between the two packages. Fix: the scripts. Tests: `pkg-debian`, `pkg-fedora`.
  Done (0.34): deb: preremove writes the marker `package-removed`, and the next installation enables the units;
  rpm: preremove does nothing while both packages are installed (`dnf swap`). Test: `pkg-debian` and `pkg-fedora`
  (a new installation after the removal; the change between the packages).
- [x] S-106 (low, P-OPS; D-05): `magrathea install` and `uninstall -purge` run on a host with the package. Fix: they
  refuse the binary of a package (`/usr/bin/magrathea` of dpkg or rpm). Tests: `pkg-debian`.
  Done (0.34): `install` and `uninstall` of a device refuse a host with the unit of the package
  (`/usr/lib/systemd/system/magrathea-agent.service`); `-server` and `-edge` are not affected. Docs:
  `doc/installation.md`. Tests: TestInstallRefusesPackage (failed first), `pkg-debian`.
- [x] S-107 (low, P-DOC; B-05, D-06): ADR-0071 says that the agent runs Nebula as its child; plan 42 names checks that
  no test has; a self-update that does not exist; usage texts; `doc/user/android.md`. Fix: the statements.
  Done (0.34): the status line of ADR-0071 names question 310; plan 42 §2.4 and §2.5; the error text of "forget"
  names `-nebula-supervised`; the usage of `install` and `uninstall`; the examples use `<version>`; the list of
  `doc/user/android.md`; `pkg-alpine` checks that another user is refused at the agent socket.
- [x] S-108 (low, tests; E-03): the root supervisor has no Go test (the refusal of a symlink and of running systemd
  units). Fix: the tests.
  Done (0.34): TestServiceRefusals (a symbolic link, not root, running systemd units), TestServiceNebulaWanted,
  TestServiceBackoff.

Info (no ID): A-04 (a comment of the signer guard), A-05, B-06 (the scanner stops at each https link with a
fragment), C-07 (the join text in `sessionStorage` of the GUI), C-08, D-08, E-04 (plan 39 has no entry for 0.34: the
supervisor, the packages, the plain keys of Alpine), E-05 (the Raft and agent tests fail under the load of `check`),
E-06 (no guard for the status of the README), E-07 (no process for the update of the cloud images).

Done (0.35, question 344): E-04: plan 39 §4 has rows for the Linux packages, the root supervisor on Alpine and the
plain device keys on Alpine.

Done (0.35, question 344): E-05: the waits for a Raft leader and for the rounds of the CA rotation in the Go tests
are 2 to 3 minutes, not 30 to 60 seconds (`TestJoinAndLoop`, `TestCluster`, `TestCARotationRun` and the helpers of
`cmd/magrathea`, `internal/admin` and `mobile`): the check of 294ed15 had these three failures, and all VM tests
passed. `TestParallelPreviews` (`internal/admin`) fails also alone in the session sandbox of the agent (a dial
timeout); it passed in the check of 928f0df, so the next checks show whether it is the load or a defect.

## Findings outside a round (2026-12-04; question 343)

The review of plan 46 (the web GUI in the Android app, §4.6) found two gaps of `magrathea gui` on Linux. The lead
checked the code; a browser test is not done yet. Attacker: A7a (another OS user on the same host).

### Release 0.35 (question 343)

- [x] S-109 (medium, P-C; plausible): `Server.Listen` (`internal/gui/gui.go`) binds `127.0.0.1:0` and ignores a failed
  bind of `[::1]` on the same port; the link uses `localhost`. Another user who holds `[::1]:<port>` (from before, or
  in the time between the two binds) can get the request of a browser that tries `::1` first; the script of that
  page reads the single-use secret from `location.hash`, before the GUI sees a use (F41 does not apply). Fix: when
  the bind of `[::1]` fails with "address in use", close both and take another port (a few tries); when the host has
  no IPv6 loopback, continue with IPv4 only. Tests: a Go test that holds `[::1]:<port>` first.
  Done (0.35): `Listen` takes another port (at most 10 tries) when `[::1]` is in use, and continues with 127.0.0.1
  only on another error. Docs: `doc/frontends.md`. Tests: TestListenAvoidsTakenIPv6 (failed first),
  TestListenWithoutIPv6.
- [x] S-110 (medium, P-I; plausible): `refresh` in `internal/gui/static/gui.js` puts each `text/html` answer of the
  port into `main.innerHTML`. After the GUI stops (the idle stop, the end of the tray), another user who binds the
  free port controls the content of an open tab (for example a false login form that asks for the password and the
  TOTP code). Fix: each start of the server gets a random key; the parts of a page carry it in a header, and
  `gui.js` uses an answer only with the key of the page; else it stops the updates and shows "The GUI stopped".
  Tests: a Go test of the header; the VM test `gui` (a stopped GUI, a foreign answer on the port).
  Done (0.35): each start has a random key (not in the path, so no request contains it): the attribute
  `data-instance` of the page and the header `X-Magrathea-Instance` of each answer; `gui.js` stops the updates at an
  answer without the key and shows "The GUI stopped". Docs: `doc/frontends.md`. Tests: TestInstanceKey (failed
  first); the VM test `gui` (the step S-110 failed with the old `gui.js`).

## The security round of 2026-12-04, second (SR-2026-12-04b; questions 345 and 346)

The fifth round with the skill `security-round`, before release 0.35 (question 344). Baseline: `v0.34.0` (928f0df);
HEAD `1c0b8ed`. Five reviewers (areas A to E). Verdict: **home lab** (no change); the maturity table has no change
(plan 47 is below the level of the rest: E-03). Found: 1 high, 7 medium, 12 low with an ID, 9 info; 1 rejected (A-04:
the grace period from the join of each device is the design of plan 47 §4.4). All findings are in code of release 0.35
on `main` (not released); S-114 is also in the released mode `auto-restricted` (`mg:new-device`). The report stays in
`.cache/security-round/SR-2026-12-04b/`. Recommended to the owner before v0.35.0: `fuzz-long` and `vm-test chaos` (the
release changes the state machine).

- [x] S-111 (high, P-AUTHZ; A-01, B-02): the gate of the documents sets `consent_restricted_ms` to the hour of the
  freshness statement (`freshness.Hour`), and the blocklist blocks only the operational certificates with `not_before`
  before it minus the clock tolerance. A device that renews between the top of the hour and the step keeps a
  certificate with all its groups for its lifetime. Fix: block each operational certificate of a restricted device
  whose groups (`issued_cert_groups`) are not exactly `mg:restricted`. Test: a renewal after the hour, before the step.
  Done (0.35): the clause by the groups in the state and in the local issue log; `TestRestrictedBlocklist`.
- [x] S-112 (medium, P-I; C-01, B-01): `X-Magrathea-Instance` (S-110) is on each answer that passes the `Host` check,
  also the 404 outside the base and the 403 without the cookie: another OS user reads the key and answers the updates
  of a stopped GUI with it. Fix: the header only on answers to requests with the cookie. Test: no header without it.
  Done (0.35): `TestInstanceKeyOnlyWithCookie`; the VM test `gui` (a request without the cookie gets no key).
- [x] S-113 (medium, P-C; C-02, plausible): `gui.js` checks the key only in the timed updates; the pages without
  updates (Login, Account, the review with the step-up fields, Credentials) never show "The GUI stopped", and a form
  post with the password goes to the program on the port. Fix: each page checks the key with a light request each
  few seconds and disables its forms when it changed. Test: the VM test `gui` (the step S-110 on the page Account).
  Done (0.35): `GET /alive` (not a use for the idle stop), `gui.js` checks each 5 seconds and before each form post;
  `TestAlive`; the VM test `gui` failed first on the page Account, then passed.
- [x] S-114 (medium, P-AUTHZ; A-02): a policy rule with the source `device:<name>` compiles to the certificate name,
  so it reaches a device with only `mg:restricted` (and an auto-restricted device with only `mg:new-device`, release
  0.17); the docs say "only the server nodes". Fix: the compiler gives no rule to a host whose groups are only a
  reserved group of restriction. Test: `internal/policy`.
  Done (0.35): `restrictedHost` in the compiler (source, destination, the gateways of routes); for `mg:new-device`
  behind the gate `check/fixes-0.35` (a node of 0.34 compiles the old output); `TestRestrictedDeviceByName`.
- [x] S-115 (medium, P-OPS; A-03): `magrathea admin document put -id <doc>` (the next version, as documented) sends
  the defaults of the flags: it turns "required" off, sets the target to `network` and removes the end of the
  acceptances. Fix: the CLI keeps the current values of the flags that the command line does not set. Test: the CLI.
  Done (0.35): `mergeDocument` (CLI) and the same in the web GUI; `TestNextVersionKeepsSettings`, `TestDocumentsPage`.
- [x] S-116 (medium, P-ACC; E-02): no audit event, webhook event, metric or runbook section when the gate restricts
  devices; an admin learns of a mass restriction from the users. Fix: the webhook event `consent.restricted` and the
  audit events of the step, the gauge `magrathea_consent_restricted_devices`, a runbook section. Test: `internal/fsm`.
  Done (0.35): the webhook event (the state machine: "enforce now" and the step), the audit event of the leader for
  each device of its step, the gauge, the runbook "Devices restricted by the documents"; `TestConsentRestrictedEvent`.
- [x] S-117 (medium, P-DOC and P-OPS; E-01): `device/consent` moves to `enabled` by itself (the quota, then the grace
  period) also in a network without documents, and then the agents before 0.35 get no certificate;
  `doc/admin/server-nodes.md` says that no device feature exists. Question 346 (the owner): keep the rule of plan
  23; the fix is the documentation. Done (0.35): `doc/admin/server-nodes.md` (the first device feature, the hold),
  `doc/installation.md` (the update to 0.35); the release notes of v0.35.0 name it (`README.md` at the release).
- [x] S-118 (medium, P-DOC; D-01): `sha256sum -c --ignore-missing` of `doc/installation.md` fails with the busybox of
  Alpine, the only check of the apk. Fix: the documented form `grep ' <file>$' SHA256SUMS | sha256sum -c`.
  Done (0.35): the Alpine section has the minisign check and the line check. Not tested on Alpine.
- [x] S-119 (low, P-DOC; D-02): `doc/user/security.md` has no row for the records of the documents, the kill switch
  report and `key_protection`. Fix: the rows. Done (0.35).
- [x] S-120 (low, P-PRIV; C-03): in the mode `InApp` the texts "wrong host" and "wrong origin" name Magrathea (plan 46
  §3.2: no sign). Fix: no text in the mode `InApp`. Test: `internal/gui`. Done (0.35): `refuse`; `TestInAppNoSign`
  (the key of S-112 is not on these answers either).
- [x] S-121 (low, P-DOC; C-04, D-03): the usage texts and `doc/admin/consent.md` show flags after the arguments
  (`accept <document> -hash`, `document require <doc> on -grace`), which the parser refuses; "120 characters" is
  checked as bytes. Fix: the texts with the flags first; "bytes". Done (0.35): `magrathea consent` also parses the
  flags after the document; the admin texts and `doc/admin/consent.md` have the flags first; `TestConsentFlagsAfterDocument`.
- [x] S-122 (low, P-I; C-05): `magrathea consent` prints the text of a document as it comes from the node; a node (A6)
  can give a text with a matching hash of its own and terminal escapes. Fix: `textsafe.Clean` before the terminal.
  Done (0.35): `cleanLines` for each title and text of `magrathea consent` and `admin consent`; `TestShowDocumentClean`.
- [x] S-123 (low, P-AUTHZ; A-05): "enforce now" just after the top of the hour is undone by the next step (its time is
  before the enforcement). Fix: an enforced version is overdue at each time. Test: `internal/fsm`. Done (0.35):
  `TestEnforceBeforeStep`.
- [x] S-124 (low, P-PRIV; A-06): `GetDocument` returns each document, also a retired one or one of another group, to
  each session. Fix: the reading roles, or a document of the own devices. Test: `internal/server`. Done (0.35):
  `TestGetDocumentAccess`.
- [x] S-125 (low, P-A; A-07): `RECORD_CONSENT` records an acceptance of a document that does not apply to the user, and
  the records have no limit. Fix: the target check. Test: `internal/fsm`. Done (0.35): the document must apply to the
  device of the acceptance; at most 200 records of one user for one document; `TestConsentTarget`.
- [x] S-126 (low, P-DOC; A-08, E-06): the error text names `magrathea admin feature device` (it is `features
  enable`); plan 39 names A7c, which the classification does not list. Fix: the text; A7c into the classification.
- [x] S-127 (low, P-DOC; B-03): the app reads the kill switch when the VPN starts and when the app is open, not "at a
  change" (`doc/admin/devices.md`). Fix: the statement. Done (0.35).
- [x] S-128 (low, P-A; B-04): a late `onDestroy` of a closed web GUI screen stops the GUI of a new screen. Fix:
  `CloseWebGUI` only for the GUI of the screen. Test: `mobile`. Done (0.35): `CloseWebGUIOf(link)`; the screen closes
  only its GUI; `TestCloseWebGUIOf`; the check `android-emulator`.
- [x] S-129 (low, P-OPS; D-04): `release sign` of `main` needs the packages also for a patch tag of 0.34 or older.
  Fix: `release/README.md`: the tool of the branch for a patch release. Done (0.35).
- [x] S-130 (low, tests; E-03): the server calls of the documents, the purpose `consent` of the agent socket, the hash
  check of the client and the blocklist clause have no Go test. Fix: the tests (with S-111, S-124). Done (0.35):
  `TestSignConsent`, `TestDocumentHashCheck`, the role checks in `TestGetDocumentAccess`, `TestRestrictedBlocklist`.

Info (no ID): C-06 (another user can delay the start of the GUI by holding `[::1]` ports), D-05 (the VM test
`consent` has no withdrawal; plan 14 has no row; the autostart file stays after `apt remove`), B-05, B-06, E-04
(`FuzzDocumentText` is not in the check `fuzz`), E-05 (`TestParallelPreviews` fails also alone in the session
sandbox: cause not found), E-07 (a user with only the minimal build can not end a restriction), A-09.

## The security round of 2026-12-05 (SR-2026-12-05; question 355)

The sixth round with the skill `security-round`, before release 0.36 (auto mode). Baseline: `1c0b8ed` (the HEAD of
SR-2026-12-04b); HEAD `fed7698c`. Five reviewers (areas A to E). Verdict: **home lab** (no change); the maturity table
has no change. Found: 1 high, 2 medium, 11 low with an ID, 9 info; none rejected. All findings but S-138 (the limit of
S-80, release 0.33) and S-139 (release 0.35) are in code of release 0.36 on `main` (not released). The report stays in
`.cache/security-round/SR-2026-12-05/`. Recommended to the owner before v0.36.0: `fuzz-long` and `vm-test chaos` (the
release changes the state machine).

- [x] S-131 (high, P-PRIV; C-01, E-01): the MCP tool `get_revision` (release 0.36) gives each operation as raw
  protojson (`admin.OpText`): the display names and the e-mail addresses of users without `-show`, the sealed values
  (the webhook, the client secrets of an IdP) and the hashes of tokens. `doc/admin/mcp.md` and plan 22 say MCP hides
  them. Fix: the tool removes the sensitive fields of each operation (the list of plan 22; names and e-mail addresses
  only with `-show`). Test: a revision with these operations; no value in the answer. Done (0.36):
  `internal/mcp/redact.go`; `TestParityTools`, `TestRevisionShow`.
- [x] S-132 (medium, P-AUTHZ; B-01, C-02, D-01, E-03): the NetworkManager plugin runs as root and does not read the
  settings of `Connect`; the agent accepts uid 0. Another user with a local session can add an own profile with the
  service type of Magrathea and switch the device without `switch-other`. ADR-0072 says the permissions of the profile
  prevent it. Fix: the plugin requires exactly one user in `connection.permissions` and gives it to the agent
  (`SetConnectedRequest.for_user`, only from root); the agent applies the rule of the joiner to that user (without
  polkit) and records the user. Test: the agent refuses another user; the plugin refuses a profile without one user.
  Done (0.36): `TestSwitchForUser`, `TestConnectUser`; the VM test `nm-plugin` (a profile of bob and one without a
  user, activated by root, do not start Nebula). Found with it: a plugin that ended kept its D-Bus name for 500 ms, and
  NetworkManager gave it the next connection; it now releases the name first.
- [x] S-133 (medium, P-DOC; A-03, E-04): the review warns about "no local user with the role owner" only at the change
  of `oidc.local_credentials`; `doc/admin/users.md` says it warns when there is none. A new network has `refused`: the
  link of the only owner to an IdP gives no warning. The runbook "The IdP does not answer" does not name the setting.
  Fix: the warning at each change set that changes the users (IdP account, roles, state, removal) while the setting is
  `refused` and no local owner remains; the runbook. Test: `SetUserIdp` of the only owner. Done (0.36):
  `localOwnerWarnings` in the review; the runbook; `TestLocalOwnerWarning`.
- [x] S-134 (low, P-PRIV; A-01, C-03, E-02): with `refused`, `Login` answers "log in with <IdP>" before the check of
  the factors, and the answer is not a failure of the limits: an active device can list the logins of the users of an
  IdP without a delay. Fix: the refusal after the check of the factors (a wrong factor stays `errLogin`). Test: a
  wrong password of a user of an IdP. Done (0.36): `Login` and `StepUp`; `TestLocalCredentialsRefused`.
- [x] S-135 (low, P-AUTHN; A-02): the sessions of a login with a password stay valid after the change to `refused`
  (up to 12 hours). Fix: the change to `refused` and a new IdP account under `refused` set `sessions_after_ms` of the
  users of an IdP with local credentials. Test (fsm). Done (0.36): `endLocalSessions` (not the author: the approvals
  of the change set need its session); `TestLocalCredentialsSessions`.
- [x] S-136 (low, P-AUTHN; B-02): `Core.LoginIdp` gives the authorization URL of the node to the Custom Tab without the
  check of S-59 (only https, or http to the loopback). Fix: the same check. Test (mobile). Done (0.36):
  `onboard.SafeLink` in `openIdpLink`; `TestIdpLink`.
- [x] S-137 (low, P-PRIV; B-03): the loopback listener of a login with an IdP answers a wrong state with a text that
  names Magrathea. Fix: a plain 404 as for other paths. Test (oidcflow). Done (0.36): `TestLoopbackState`.
- [x] S-138 (low, P-A; B-04): the limit of S-80 counts each UID; a user with subordinate UIDs (user namespaces) opens
  more connections, and the agent socket has no total limit. Fix: a total limit of the connections of other users
  than root. Test (agent). Done (0.36): 256 (`connLimitTotal`); `TestConnLimitTotal`.
- [x] S-139 (low, P-A; A-04): `consentGate` reads `res.RowsAffected()` before it checks the error of the `UPDATE`: a
  failed update panics in `Apply`. Fix: check the error first. Test: an `UPDATE` that fails (a trigger). Done
  (0.36): `TestConsentGateUpdateError`.
- [x] S-140 (low, P-PRIV; C-04): the MCP tool `list_users` shows the key of the IdP account without `-show`; the key
  can be an e-mail address. Fix: only with `-show email`. Test (mcp). Done (0.36): `TestParityTools`.
- [x] S-141 (low, P-DOC; A-05): `doc/admin/users.md` says that a user can remove the own local credentials;
  `admin user remove-credentials` needs the list of the users. Fix: the own login works without it (WhoAmI). Test (cmd).
  Done (0.36): `Client.RemoveLocalCredentialsOp`; `TestRemoveOwnLocalCredentials` (admin, through the API).
- [x] S-142 (low, P-DOC; D-02, E-05): `README.md` and `AGENTS.md` name 0.34.0 as the current release. Fix: the status of
  0.35 and 0.36. Done (0.36): also the note of S-117 (the device feature `device/consent`) in `README.md`.
- [x] S-143 (low, P-SUPPLY; D-03): the files of the plugin in the deb and rpm packages (the `.name` file, the link,
  the D-Bus policy) have no test. Fix: the VM tests of the packages check them. Done (0.36): `nix/tests/pkg.nix` (the
  files, the link, the program name, and a user who is not root can not own the name); `pkg-debian`, `pkg-fedora`.
- [x] S-144 (low, P-DOC; D-04): `doc/admin/server-nodes.md` names the VM test `upgrade-v0.30.0`, which does not exist.
  Fix: the text. Done (0.36).
- Info: A-06 (the order of the objects of `consent.restricted`), A-07 (`RemoveLocalCredentials` under `permitted`),
  B-05, C-05 (a slow agent and the tray), C-06 (a test with a second session), D-05, E-06 (`FuzzDocumentText` is not in
  `fuzz-long`), E-07 (`TestParallelPreviews` fails outside the Nix sandbox: the dials of 64 parallel connections time
  out in the shell of the agent, also with 5 s; the server makes each handshake in its own goroutine; it passes in
  `check`), E-08 (rows of plans 14 and 39).

## Found at the planning of release 0.37 (2026-12-05)

- [x] S-145 (medium, P-I; found by the review of plan 44): `SetWebhook` (operation 77, release 0.33) accepts the event
  kind `consent.restricted` (release 0.35) without a gate (`WebhookKinds = hookevent.Kinds`). In a cluster with a node
  of 0.34 and a node of 0.35 or later, a change set with this kind is refused on the old node and applied on the new
  one: the replicas differ. Fix (0.37): the kind only when the gate `check/fixes-0.35` is open; each new kind gets a
  gate (plan 44: `check/backup-events`). Test: a `SetWebhook` with the kind before the gate is refused. Done (0.37):
  `webhookKindGate`; `TestWebhookKindGate`, `TestWebhookKindsHaveGates` (each kind after 0.33 has a gate).

## The security round of 2026-12-05, second (SR-2026-12-05b; question 391)

The seventh round with the skill `security-round`, before release 0.37 (auto mode). Baseline: `fed7698c` (the HEAD of
SR-2026-12-05); HEAD `4a6f7461`. Five reviewers (areas A to E). Verdict: **home lab** (no change); the maturity table
has no change. Found: 2 high, 11 medium, 7 low with an ID, 6 info; none rejected. The findings S-146 to S-155 are in
code of release 0.37 on `main` (not released); S-156 is in release 0.36 (medium: the next minor release). The report
stays in `.cache/security-round/SR-2026-12-05b/`. Recommended to the owner before v0.37.0: `fuzz-long` and `vm-test
chaos` (the release changes the state machine).

- [x] S-146 (high, P-C, A5): the secret of a WebDAV target is opened with `OpenBytes` and sent as the password of the
  Basic authentication. `OpenBytes` opens each value sealed to the credential key, also a credential record (a TOTP
  seed, a refresh token): two owners (one on a network with one owner) put a sealed record from a backup into a
  target and get it in clear at their target; a new secret at the same location does not wait. Fix: the secret of a
  target is sealed with its purpose and the ID of the target (`credential.SealFor`, `OpenFor`); the leader refuses
  another value. Tests: `TestSealFor`, `TestBackupScheduler` (a sealed record as a secret: the reason
  `credentials`, nothing sent). Done: `credential.SealFor`/`OpenFor` (the purpose `backup-target` and the ID); the
  admin client seals with it, the leader opens with it.
- [x] S-147 (high, P-RES, A6): one voter records a good upload with the name of an old object: the leader makes no
  backup, the stale alert stays off, and the check of a second node finds the old object. Fix: `RECORD_BACKUP` of an
  upload: the object name ends with `-r<revision>-i<last_index>.mgbackup`, the last index is higher than the last
  index of the newest good upload of the target and not higher than the index of the entry; no `..` in an object
  name (A-09). Tests: `TestRecordBackup`. Done: the checks in `applyRecordBackup` (the command is new in 0.37: no gate).
- [x] S-148 (medium, P-AUTHZ, A5): an owner and an admin make a new owner under four-eyes, then use the owner rule
  with it. Fix: the grant and the removal of the role owner, and a change of the state of an owner, have the approver
  role owner. Tests: `TestOwnerApproval`. Done: `ownerOperation` (CreateUser, SetUserRoles, SetUserState,
  RemoveUser of an owner).
- [x] S-149 (medium, P-AUTHZ, A5): one owner cancels new recipients and so sets the recipients of before (a
  change of the active value). Fix: the cancel of the recipients has the approver role owner; the cancel of a target
  stays for one owner. Tests: `TestOwnerApproval`, `TestBackupWaiting`. Done.
- [x] S-150 (medium, P-A, A6): `REQUEST_BACKUP` has no limit: a node makes the leader upload again and again (with
  object lock: storage that can not be deleted). Fix: at most one request in 10 minutes. Tests: `TestRecordBackup`,
  the VM test `backup-targets`. Done.
- [x] S-151 (medium, P-I, A6): two differences from release 0.36 without a gate: the object type `backup_target` of
  `RECORD_ALERT`, and the refusal of `backup_secrets` in `RotateCredentialKey` before the gate (a node of 0.36
  ignores the field). Fix: the type under `check/backup-events`; before the gate the field is ignored. Tests:
  `TestBackupBeforeGate`. Done.
- [x] S-152 (medium, P-ACC, A6, A8): a missing backup (the check of a second node) is only a webhook event: without
  a webhook nobody sees it. Fix: the audit event `backup.check_failed`, the metric
  `magrathea_backup_check_ok{target}`, the alert `MagratheaBackupMissing` and its runbook. Tests:
  `TestBackupScheduler`, the rule tests. Done.
- [x] S-153 (medium, P-AUTHZ, A5): a target with the name `recipients`: `target cancel recipients` cancels the
  recipients. Fix: the name is reserved. Tests: `TestBackupTarget`. Done.
- [x] S-154 (medium, P-OPS): the check of `-endpoint` (93786a39) is missing in `server recover -from-backup` and in
  `admin node endpoints`. Fix: the same check. Tests: `TestServerEndpointHost`. Done.
- [x] S-155 (medium, P-RES): `apt purge magrathea-server` deletes the state also when a node of `magrathea install
  -server` uses it (S-102 has the guard only for the device). Fix: the guard of S-102 in the script; the
  documentation of `apt purge magrathea` on a server node. Tests: the VM test `pkg-server-debian`. Done (also the
  edge).
- [x] S-156 (medium, P-AUTHZ, A7): the NetworkManager plugin sends the switch "disconnected" without a user when its
  `Connect` refused the profile: the agent takes it as a call of root. Fix: without a user of the profile the plugin
  does not switch the agent. Tests: `TestPluginDisconnectWithoutUser`. Done.
- [x] S-157 (medium, P-C, A6): the frontends seal secrets to the credential key that one node returns
  (`GetCredentialKey`), without a proof: a compromised node that is not a credential node can give its own key and
  read the secrets (also the credential records at a setup). Fix (release 0.38, questions 391 and 395, ADR-0078): the
  state has the current key; the voters sign a statement of it (purpose `credential-key`); the agent checks it
  against its manifest, and the frontends take the key only from the agent. Tests: `TestCredentialKeyNotFromOneNode`
  (a node that gives its own key), `TestStatement`, `TestKeeper`, `TestRecordCredentialKey`. Done.
- [x] S-158 (medium, P-DOC): the CLI and the web GUI say "a second owner or admin" for a change with the owner rule.
  Fix: the text of `second_owner`. Done: `ProposedError.Needs` (CLI, web GUI, the Android core). Tests:
  `TestProposedSecondOwner`.
- [x] S-159 (low, P-OPS): after `magrathea-join` on a host of a role package, the agent and Nebula stay off (the
  scripts disabled their path units). Fix: `magrathea-join` enables them. Tests: `TestPackageScriptsSafe`. Done.
- [x] S-160 (low, P-I, A6): the script `preremove` writes the marker as root into a directory of the user
  `magrathea`: a symlink truncates another file. Fix: no symlink is followed (`set -C`, the file removed before).
  Tests: `TestPackageScriptsSafe`. Done.
- [x] S-161 (low, P-ACC): the rule `MagratheaBackupTooOld` takes the lowest age of all nodes. Fix: `max`. Done (with S-152).
- [x] S-162 (low, P-C): `backup verify -identity` writes the clear checkpoint into `/tmp`. Fix: a private directory
  (0700) that the command removes. Done (also the detached root of the restore).
- [x] S-163 (low, P-DOC): `backup verify` without the age key does not check the content against the header. Fix:
  the documentation says it. Done (`doc/admin/backups.md`, `doc/admin/server-nodes.md`).
- [x] S-164 (low, P-A, A7): 16 subordinate UIDs with 16 connections each fill the total limit of the agent socket
  (S-138). Backlog. Done (0.46, the owner): a subordinate UID of `/etc/subuid` counts as its user (the limit of one
  user covers all its subordinate UIDs; the file is read again when it changes). Tests: agent TestSubUIDOwners,
  TestConnLimitByOwner.
- [x] S-165 (low, P-DOC): the documentation: the owner rule names only the recipients; the hint of the package with
  `-endpoint <host:port>`; the download of the web GUI named `.age`; `doc/frontends.md` without the backups; the
  tables of `adr/README.md`, `plans/README.md`, `release/README.md` (24 files) and plan 14; the runbook table.
  Done (the owner rule with S-148; the runbook table with S-152; the rest here). E-03: `FuzzDocumentText` is in
  `check` and `fuzz-long`.

## The security round of 2026-12-06 (SR-2026-12-06; question 404)

The eighth round with the skill `security-round`, before release 0.38 (auto mode). Baseline: `4a6f7461` (the HEAD of
SR-2026-12-05b); HEAD `4bbf0f9b`. Five reviewers (areas A to E). Verdict: **home lab** (no change); the maturity table
has no change. Found: 2 high, 4 medium, 5 low with an ID, info; 1 rejected (D-06: fixed before the round). S-166 is
also in release 0.37; the owner decided: no patch release 0.37.1, the fix comes with 0.38 (question 404). The other
findings are in code of release 0.38 on `main`. The report stays in `.cache/security-round/SR-2026-12-06/`.
Recommended to the owner before v0.38.0: `fuzz-long` and `vm-test chaos` (the release changes the state machine).

- [x] S-166 (high, P-A, A6): the keepers of the freshness statement and of the credential key statement merge the
  signatures of the voters without a check; one bad signature of a known key makes the merged statement fail. One
  compromised voter so stops the statements on all nodes: no backup steps, consent steps and audit retention (0.37),
  no secrets in the frontends (0.38). Fix: each part is checked against the key of its voter before the merge; a bad
  part is dropped with a log line. Tests: `TestKeeperBadVoter` (freshness, credkey). Done: `sign.Filter` before
  `Merge` in both keepers.
- [x] S-167 (high, P-I, A5): `settle` of 0.38 gives another result than 0.37 without a gate: an author with only the
  role approver and one admin approval (0.37 waits, 0.38 applies); a low change set with `step_up_each_change` and an
  approval with a passkey assertion and no session (0.37 applies, 0.38 refuses). The replicas of a cluster in an
  upgrade diverge without a notice. Fix: with the gate `check/approval-requirements` closed, the rules of 0.37.
  Tests: `TestSettleWithoutApprovalsGate`. Done: `settle` (the level, each-change and four-eyes of 0.37).
- [x] S-168 (medium, P-C, A6): the agent checks the age of the credential key statement with the clock offset from
  the header `Date` of the node that gives the statement: a former credential node replays an old statement without
  a time limit (as S-28). Fix: the local clock. Tests: `TestCredentialKeyOldStatementWithDate`. Done.
- [x] S-169 (medium, P-A, A5): the guards of plan 50 §5 read only the active table: a lowering with a stronger part
  (two owner approvers and a shorter waiting time) activates as a table that the network can not satisfy. Fix: the
  guards check the waiting table too; `SetAuthMethods` and the passkey removal read both tables. Tests:
  `TestGuardOfWaitingLowering`. Done: `tableProblems`, `anyPasskey`.
- [x] S-170 (medium, P-OPS, A5): the review of a lowering does not say that it is a lowering and what gets weaker; the
  CLI and the GUI say "applied" though it waits; the GUI form has fixed values, so a change of the waiting time
  lowers the class high. Fix: an effect line and a warning in the review; the result says until when it waits; the
  GUI form has the values of each class. Tests: `TestReviewOfLowering`, `TestApprovalsFormValues`. Done: the
  review had a warning of the lowering already; it now names the weaker parts; `change approve` and `approvals set`
  say until when it waits; the VM test `governance` checks both.
- [x] S-171 (medium, P-A, A5): the frontends decide the step-up of an author and of an approver from the old field
  `step_up_critical` and from the text `needs`: a permitted table (high: author passkey, approvers login) blocks the
  approvers without a passkey in all frontends. Fix: the requirement as a message in `Effects`; the frontends decide
  from it for the role of the caller. Tests: `TestApproverLoginUnderAuthorPasskey`. Done: `Effects.requirement`
  (a node of 0.37 does not send it: the frontends use the old settings); `admin.NeedsPasskey`, `NeedsStepUp`,
  `NeedsStepUpForChange` in the CLI, the GUI and the TUI. Tests also: `TestStepUpOfRequirement`.
- [x] S-172 (low, P-C, A6): the voters sign a statement of a credential key up to 2 hours ahead, so it is valid for 5
  hours, not 3. Fix: a voter signs only the current hour (a small margin); the agent accepts a small margin ahead.
  Tests: `TestStatement`. Done: 10 minutes ahead for a voter, 30 minutes for an agent.
- [x] S-173 (low, P-A): while the table needs a passkey, no user can remove a passkey when one owner or admin has
  none. Fix: the removal is refused only when it makes a new problem of the table. Tests:
  `TestPasskeyGuardOfApprovalTable`, `TestPasskeyRemovalWithOtherAdmin`, `TestPasskeyRemovalUnderFloorFourEyes`.
  Done; also: the count of the passkeys includes the approver of the floor when the network has two or more owners
  and admins (else the second passkey holder could remove the last own passkey).
- [x] S-174 (low, P-SUPPLY, A10): `govulncheck` of the fast checks uses the pinned database: on a cold cache the
  fetch fails after a change upstream, and it never sees a newer entry. Fix: the fast checks run `govulncheck` with
  the current database; the pin stays for `check` and the release. Done: a step of the workflow, `govulncheck` in the
  devshell.
- [x] S-175 (low, P-SUPPLY, A10): Renovate can not fetch the input `git+ssh://` of the upgrade test. Backlog: from
  the soft release, `github:scm2342/magrathea/<tag>`. Done (0.44): `github:scm2342/magrathea/v0.43.0`, the same
  `narHash`; plans/14 and release/README.md step 4.
- [x] S-176 (low, P-DOC): `doc/frontends.md` has no approval requirements; "72 hours" as a fixed value in
  `doc/admin/users.md` and `doc/admin/README.md`; messages name `auth.step_up.*` when the table is the cause; the MCP
  text names a tool that does not exist. Done (`doc/frontends.md`, `doc/admin/users.md`, `doc/admin/README.md`, the
  messages of the node, the CLI and the TUI, the MCP text).
- Info: B-03 (no limit of `GetCredentialKey`; the socket limits of S-138 apply); A-06 (no guard for SCIM, the
  liveness and the restore; an alert of the problems of the table is an idea); A-07 (the old step-up commands need
  only an admin, as question 401: they stay, the documentation says it); C-06 (the frontends drop an error of
  `GetApprovals`); D-05 (the settings of GitHub are not in the files); E-01 (Renovate and `vendorHash`), E-02 (plan 39
  without the entry points of GitHub), E-03 (`FuzzApply` seeds 25 of 58 commands), E-04 (gofmt not before the push),
  E-05 (plans 09 and 14 before the move), E-06 (large commits without a human review).

## The security round of 2026-12-08 (SR-2026-12-08; questions 410 and 411)

The ninth round with the skill `security-round`, before the soft release (auto mode). Baseline: `4bbf0f9b` (the HEAD
of SR-2026-12-06); HEAD `e9089f2a`. Five reviewers (areas A to E). Verdict: **home lab** (no change); the maturity
table has no change. Found: 2 high, 5 medium, 5 low with an ID, info; none rejected. S-177 and S-178 are also in the
code of release 0.39.1: the patch release 0.39.2 and `main` (question 410). The owner put all findings of the round
into 0.39.2 (question 411). The report stays in `.cache/security-round/SR-2026-12-08/`.

- [x] S-177 (high, P-A, A6): the time of the state is the largest seal time of all entries (`max(time_ms)` of
  `envelope_seen`), and a seal time has no upper bound. One node seals one entry 100 years ahead: each later entry of
  each honest node is older than the time of the state and is refused, also the removal of the node and
  `RECOVER_CLUSTER`. The cleanup of the digests also uses the seal time of the entry. Fix (gate
  `check/fixes-0.39.2`): the state keeps the newest seal time of each node; the time of the state is the time that a
  majority of the active nodes reached (with a floor from the time before the gate), so one node can not move it;
  the cleanup uses the time of the state only. The leader refuses a forwarded entry with a seal time more than the
  tolerance after its clock. Tests: through `Apply`: after an entry of one node 100 years ahead, a change set of an
  honest node applies. Done: the table `seal_times` (migration 63), `stateTime` and `StateTime` (also for the
  endpoints of the configuration), `SealAhead` on the leader, `doc/admin/server-nodes.md` (the clocks). Tests:
  `TestSealTimeAhead`, `TestSealTimeWithoutGate`, `TestSealAhead`.
- [x] S-178 (high, P-A, A6): `RECORD_TOTP_STEPS` needs only the signature of an active node, the step has no upper
  bound, and the type of the credential is not checked. One node that is not a credential node sets each TOTP step to
  2^62 and marks each recovery code as used: no local user without a passkey can log in or make a step-up. Fix (gate
  `check/fixes-0.39.2`): only an active credential node; a step at most 2 steps after the time of the seal; a step
  only for a credential `totp`, a recovery code only for `recovery`; at most 100 steps in a command. Tests: through
  `Apply`: a step 2^62, a command of a node without the credential role, and a recovery code on a TOTP credential
  are refused. Done: `verifyTOTPSteps`. Tests: `TestTOTPStepBounds`.
- [x] S-179 (medium, P-A, A6): `RECORD_POSTURES` keeps the report with the largest `reported_ms`, without an upper
  bound: one node pins false reports (the features of the quota of the device features, the key protection, the version)
  that the agents can not replace. Fix (gate `check/fixes-0.39.2`): `reported_ms` at most the tolerance after the seal
  (as the presence). Tests: `TestPostureTimeAhead`. Done: `notAhead` for `reported_ms` in `applyRecordPostures`.
- [x] S-180 (medium, P-A, A6): each node can end a canary rollout as `done` at once; `applyEndRollout` checks neither
  the reports of the canaries nor the minimum time. Fix (gate `check/fixes-0.39.2`): `done` only without a failed canary
  report and after the minimum time (the seal times of the start and of the end); a failed canary permits only `halted`.
  A node can still halt a rollout (plan 39). Tests: `TestEndRolloutWithFailedCanary`. Done: `rolloutMayEnd` (the times
  of the leader: 2 minutes with all canaries healthy, else 10 minutes).
- [x] S-181 (medium, P-I, A7a; plausible): on macOS the stub resolver listens on the port 15353, which each local user
  can bind; root writes `/etc/resolver/<zone>` without a check of who holds the port. Another OS user who binds the port
  first answers the names of the zone for all users of the Mac. Fix: root writes the file only when the agent user holds
  the port, and removes it when another user holds it. Tests: the decision with a fake holder; the level B on the Mac.
  Done: `DirKeeper.Holders` (`lsof` on macOS; the owner of `dns.json` is the agent), `doc/admin/dns.md`,
  `doc/installation.md`. Not run on a Mac: level B.
- [x] S-182 (medium, P-RES; plausible): on macOS launchd opens `/var/log/magrathea.log` for the service, and newsyslog
  rotates it without a signal: after the first rotation the lines go to a removed file that grows until a restart;
  before it, the file is readable by each local user. Fix: the service writes its log itself (mode 0640, a rotation by
  size in the service), not launchd and newsyslog. Tests: the rotation of the writer; the plist without the output
  paths. Done: `rotatingLog` and `serviceOutput` (macOS: a pipe for the children), the plist without output paths,
  `install` removes the newsyslog file of an older release, `uninstall -purge` removes the log; `doc/installation.md`.
  Not run on a Mac: level B.
- [x] S-183 (medium, P-SUPPLY, A10): the SBOM and `govulncheck` cover only the Linux build; the macOS binaries have
  other modules (`ebitengine/purego`, `ncruces/go-strftime`). Fix: `govulncheck` also with `GOOS=darwin` (in `check` and
  the fast checks); the SBOMs of the macOS binaries in the release. Tests: the check `release-tool-rules`. Done: the
  SBOMs `magrathea-<VERSION>-darwin.cdx.json` and `magrathea-agent-<VERSION>-darwin.cdx.json`, `release check-dist`
  requires them, `govulncheck` with `GOOS=darwin` in `check` and in the fast checks; `release/README.md`,
  `doc/installation.md`.
- [x] S-184 (low, P-AUTHZ, A6): a voter signs a freshness statement up to 2 hours ahead, so a waiting time (a lowering,
  a backup target) can end up to 2 hours early. Fix: as S-172, at most 10 minutes ahead. Tests: `TestAnswer`. Done:
  `ahead` (10 minutes) in `freshness.Answer`.
- [x] S-185 (low, P-OPS): `magrathea install -bin-dir` on macOS checks only the last folder: a folder of root below a
  folder of a user passes. Fix: each folder up to `/` belongs to root and only root can write it. Tests: the check of
  the path. Done: `rootOnlyFolders` (after `filepath.EvalSymlinks`), the usage of `-bin-dir`.
- [x] S-186 (low, P-DOC; plausible): `doc/installation.md` says that a join with `-idp`, `-device`, `-web` or `-request`
  operates on macOS as on Linux; on macOS it writes as the caller into the folder of `_magrathea`. Fix: the
  documentation says the supported way. Done: `doc/installation.md` (in the commit of S-182: the same paragraph): a join
  of a Mac with an invitation; a join through an IdP or a request is not supported on macOS. The support is backlog.
- [x] S-187 (low, P-DOC): the pages for users describe who can use the device only for Linux (`magrathea-users`,
  polkit); on a Mac the group `admin` has the socket. Fix: the pages say the rule of macOS or link to it. Done:
  `doc/user/security.md`, `doc/user/daily-use.md` (the group `admin` of the Mac).
- [x] S-188 (low, P-DOC): `README.md` says that plan 14 records the tests on real hardware, but plan 14 has no row for
  the Mac. Fix: the row in plan 14. Done: three rows in plan 14 (levels A, B and C of macOS; level B was before the key
  files of ADR-0081). E-03 also said that the row of the update in `doc/installation.md` is wrong: it stays "Not tested"
  (no record of an update test after ADR-0081).
- Info: A-06 (no limit of `CHECKPOINT`), B-05 (the root Nebula reads the folder of `_magrathea`), C-04 and E-02 (plan
  39 gets the rows of the root parts of macOS and of the new download channels in this round), D-05 (the forced
  command of the test account accepts `..`; sudoers stops it), D-06 (after `brew upgrade` the daemon runs the old
  binary until `sudo magrathea install`), E-04 (dead keychain code after ADR-0081), E-05 (the key of the test account
  of level B), E-06 (the remarks of the last round are open; plan 14 and AGENTS.md about the long tests), E-07 (the
  defects of Raft and Nebula are not reported upstream; the guard of the Raft workaround is a log text).

## The security round of 2026-12-09 (SR-2026-12-09; question 422)

The tenth round with the skill `security-round`, in release 0.40 after plan 43 steps a to d and plan 47 steps c and d
(auto mode). Baseline: `e9089f2a` (the HEAD of SR-2026-12-08); HEAD `4d32be27`. Five reviewers (areas A to E).
Verdict: **home lab** (no change); the maturity table has no change (E: the threat model is again one release behind,
one file of `main` was not gofmt-clean). Found: 2 high, 13 medium, 11 low with an ID, info; none rejected (merged: the
withdrawal of the grant B-01, C-02; the other OS user C-03, D-01; the hash of the join documents C-05, B-07; the mode
of the export C-06, D-04, A-09; the example `-valid 90d` D-05, E-02; the session of one node B-02, C-09). All findings
but S-195 are in code of release 0.40 only: they go into 0.40 on `main`. S-195 (medium) is also in 0.39.2: the next
minor release (§6). Decision by the agent (auto mode, SR-2026-12-09), question 422. The report stays in
`.cache/security-round/SR-2026-12-09/`.

- [x] S-189 (high, P-I, A6): `magrathea config propose` signs the operations, the document hash, the types and the
  canonical document from the answer of `Plan` of one node; the CLI does not compare them with the file of the admin.
  A compromised node gives another document with matching operations; the check of plan 43 §8.3 passes. Fix: the
  client parses its file, makes the canonical form, and refuses a plan whose document or hash or types are not the
  ones of the file (also in `Rebase` of a document proposal). Tests: a plan with another document is refused. Done:
  `checkPlan` in `PlanDocument` (the CLI, `config propose` and MCP); `Rebase` refuses a change set of a document.
  Tests: `TestCheckPlan`.
- [x] S-190 (high, P-AUTHZ, A6): the withdrawal of the debug grant needs a node: `SetGrant` calls `ListGrants` first, so
  a node error, an empty list or no node keeps the grant in the agent; the frontends offer "withdraw" only for a grant
  of the list. Fix: the withdrawal is local first and needs no node (the local copy names the document and the hash);
  the report to the node after it; the frontends offer "withdraw" for the local grant. Tests: the withdrawal without a
  node ends the grant in the agent. Done: `withdrawGrant` (local first; the user ID is in the local copy), the CLI
  withdraws the local grant, "Withdraw the grant" on "This device" of the web GUI and in the Android app. Tests:
  `TestGrantWithdrawWithoutNode`.
- [x] S-191 (medium, P-AUTHZ, A6): the local copy of the grant does not end with a new version, a retirement or a lost
  target, and its end comes from the node (`accept_valid_ms` is not in the hash). Fix: the agent drops its copy when
  the list of the grants of a node does not have its hash as accepted; the local end is at most 365 days after the
  acceptance. Tests: the agent test. Done: `syncGrant` after each list of a node (also at the first sight of a session
  of an admin); the local end at most 365 days. Tests: `TestGrantDroppedByList`.
- [x] S-192 (medium, P-AUTHZ, A6): one node puts a session of an admin into the long-poll; each new start value gives a
  new first sight, so the longest session of the grant is no bound (47 hours under a grant of 1 hour). The residual
  risk (one node opens sessions in the limits) is not recorded. Fix: after a session of an admin, the agent answers a
  new one only after the longest session plus the pause from the first sight of the last one; plan 39 and the docs
  record the residual risk (as for a service device). Tests: the agent test with two start values. Done:
  `noteAdminSession`; plan 39 (A6, release 0.40), `doc/admin/debug.md`. Tests: `TestGrantSessionRotation`.
- [x] S-193 (medium, P-AUTHZ, A7a): each OS user with the action `grant` (the members of `magrathea-users` without a
  password; another user of the session with the own password) accepts the debug grant of a device that another user
  joined. Fix: as `forget`: the user who joined the host, root or the user of the agent; another user needs the action
  `grant-other` (the password of an admin). Tests: the authz test. Done: `grantRight` (not the socket group), the
  polkit action `org.magrathea.agent.grant-other`, `doc/admin/devices.md`. Tests: `TestGrantRight`.
- [x] S-194 (medium, P-I; plausible): two parts of 0.40 have no gate: `RecordAccessRequest.enroll` (the nodes of 0.40
  check and store it, a node of 0.39.2 does not: the approval writes the acceptances on some nodes only), and
  `attachDocument` refuses fields of a document in PROPOSE versions 1 and 2, which a node of 0.39.2 applies. Fix: the
  server sends `enroll` and the state machine checks it only with `check/consent-types`; `attachDocument` refuses
  the fields of versions 1 and 2 only with `check/config-document`. Tests: the fsm tests without the gate. Done:
  `applyRecordAccessRequest` and the server (`FeatureConsentTypes`), `attachDocument`. Tests:
  `TestAccessRequestEnrollWithoutGate`, `TestDocumentFieldsWithoutGate`.
- [x] S-195 (medium, P-A, A6): the fix of S-180 does not hold: `rolloutMayEnd` measures the canary phase with the seal
  time of one node, and the longest canary phase (10 minutes) equals the tolerance of a seal ahead. Fix: the time of
  the state (`a.hwm`, S-177) for the canary phase. Tests: `TestSRRolloutDoneAtOnce` of the round. Done:
  `rolloutMayEnd` counts with the larger of the time of the state and the seal minus the tolerance (a quiet cluster
  ends at most one tolerance later). Tests: `TestRolloutDoneSealAhead`, `TestEndRolloutWithFailedCanary`.
- [x] S-196 (medium, P-A, A5): `DeleteGroup` leaves the exit offers and the group settings of the group; from then on
  each export, plan and document change set of the types `exits` and `settings` fails, and no operation can remove
  the rows. Fix: `DeleteGroup` deletes them (with a gate), and the export skips a row of a deleted group. Tests:
  `TestSRExportAfterDeleteGroup` of the round. Done: `deleteGroup` (gate `check/fixes-0.40`), the export skips the
  rows of a deleted group. Tests: `TestExportAfterDeleteGroup`.
- [x] S-197 (medium, P-AUTHZ, A6): APPLY_CHANGE_SET accepts a change set with a document hash without the document: no
  check of plan 43 §8.3, no deletion rule (its four-eyes), no record, and the drift list hides the revision. Fix:
  `verifyChangeSet` refuses `document_hash` or `document_types` without the document (gate `check/config-document`).
  Tests: `TestSRApplyWithDocumentHash` of the round. Done: `withoutDocument` in APPLY_CHANGE_SET versions 1 and 2. Tests:
  `TestApplyWithDocumentHash`.
- [x] S-198 (medium, P-A, A7a): two withdrawals of the grant at the same time dereference nil with the mutex of the
  state locked; the agent blocks for good. Fix: the check of the grant and its removal under one lock. Tests: two
  withdrawals at the same time. Done: in the commit of S-190 (`withdrawGrant` takes the grant under the lock); the test
  came after it. Tests: `TestGrantWithdrawTwice`.
- [x] S-199 (medium, P-AUTHZ, A6): the Android app gives no notification of the system for a session of an admin
  (ADR-0077 and plan 47 §6.1 require one); the card shows only in the open app. Fix: a notification of the VPN service
  with "End now", without the name of the admin. Tests: the Android core and the check `android-emulator`. Done:
  `watchDebug` of `MagratheaVpnService` (the channel "Debug sessions of an admin", "End now" ends the session), the
  permission `POST_NOTIFICATIONS` (asked at the acceptance of the grant). Tests: the build of the APK; the phone by
  hand is open.
- [x] S-200 (medium, P-AUTHZ, A7a): the key `D` of the TUI during a session of an admin turns on a session of 4 hours
  with all scopes (the session of the user replaces the session of the admin). Fix: `D` ends the session then. Tests:
  the TUI test. Done: `toggleDebug`, `doc/frontends.md`. Tests: `TestDebugKeyEndsAdminSession`.
- [x] S-201 (medium, P-DOC): the privacy notice says that the path reports have "the addresses of the internet that
  they use"; they have only the overlay addresses. Fix: the text of the generator (version 1 is not released). Tests:
  `TestGeneratedTexts`. Done: `PrivacyText`.
- [x] S-202 (medium, P-DOC): the docs say that the devices of a guest are restricted "at once" after the end; the
  restriction comes with the next step of the leader (about each hour), and not without a quorum. Fix: the docs. Done:
  `doc/admin/consent.md`, `doc/user/documents.md`, `CHANGELOG.md`.
- [x] S-203 (medium, P-DOC, A7a): `config export -out` keeps the mode of a file that exists (for example 0644);
  `doc/admin/config.md` says 0600. Fix: the mode 0600 also for a file that exists. Tests: the CLI test. Done:
  `writePrivate`. Tests: `TestWritePrivate`.
- [x] S-204 (low, P-I, A6): `join -request` signs the hashes of the documents of the node without a check against the
  texts that it shows. Fix: the agent checks the hash with the network ID of the manifests of the join. Tests: the
  agent test. Done: `checkJoinDocuments` after `fetchChain`. Tests: `TestCheckJoinDocuments`.
- [ ] S-205 (low, P-ACC, A6): `ProposeChangeSet.replace` is not signed by the author, and a withdrawn proposal gets no
  audit record. Fix: backlog (the replace in the signed change set needs a new field); an audit event for the
  withdrawal. Decision (auto mode): the backlog; the field in the signed change set changes a wire format of the
  author, and an audit record of a node does not prove more than the state (the proposal is `rejected`).
  Done in part (0.44): the server writes the audit record `change_set.rejected` (with `replaced_by`) for each proposal
  that a replace withdraws; the signature of `replace` stays in the backlog. Tests: admin TestProposerAPI.
- [x] S-206 (low, P-AUTHZ, A6): the rejection of a document proposal that is medium or high only by the deletion rule
  needs no step-up. Fix: the risk of the rejection uses the stored review. Tests: fsm. Done (in the fix): no effect;
  each operation that the deletion rule counts is medium by itself, so a rejection of medium needs the step-up
  already; the rule changes only medium to high, and the rejection threshold is medium. Tests:
  `TestRejectDocumentStepUp` (a regression test).
- [x] S-207 (low, P-I, A5): `keep_sealed` keeps the client secret when the issuer of the IdP changes. Fix: refused for
  another issuer. Tests: fsm. Done: `keepSealed` refuses another issuer or `insecure_http`. Tests: `TestKeepSealed`.
- [x] S-208 (low, P-I, A6): the time of the acceptances of an access request is the time of the body, without a bound.
  Fix: the time of the request record. Tests: fsm. Done: `recordJoinAcceptances` (at most the time of the request).
  Tests: `TestAccessRequestDocuments`.
- [x] S-209 (low, P-OPS, A6): the object types of a plan and of the drift go to the terminal and to MCP without the
  text check. Fix: `textsafe.Clean` and only known types. Tests: the CLI and MCP tests. Done: `textsafe.Clean` in
  `writePlan`, `writeDrift` and the MCP tools (the types of a plan are the types of the file since S-189). Tests:
  `TestConfigTypesClean`.
- [x] S-210 (low, P-DOC): the tray says "The debug session did not end" when only the report to the node failed. Fix:
  the text. Tests: the tray test. Done: `Run` ("ended on this device"). Tests: `TestEndDebugText`.
- [x] S-211 (low, P-DOC): the example of the debug grant has `-valid 90d`; the flag needs a Go duration. Fix: `2160h`.
  Done: `doc/admin/debug.md`.
- [x] S-212 (low, P-DOC): a guest document needs `-required` and `-valid`; the error does not name the flags, and no
  page has an example. Fix: the error and an example. Done: the error names `-required`; the example in
  `doc/admin/consent.md`.
- [x] S-213 (low, P-DOC): `config plan -detailed-exitcode` returns 2 also for a usage error. Fix: the docs name it (the
  exit code 2 of the flags package), or a usage error is 64. Tests: the CLI test. Done: a usage error with
  `-detailed-exitcode` is 1; `doc/admin/config.md` says that a flag error is 2. No test (the CLI test client fails
  before the plan).
- [x] S-214 (low, P-RES): the gates `check/debug-grant`, `check/consent-types`, `consent/privacy-1` and
  `consent/exit-notice-1` have no test with the gate closed (the tests pass by `op/78`). Fix: tests with the gate
  closed. Done: `TestConsentGatesClosed` (each gate with a node that lacks it; RECORD_GRANT too).
- Info: A-10, B-08 (`br-.*` in the underlay allow list also matches `br-lan`), C-08, D-08 (two long lines in
  `release/README.md`; `config_status` is missing in `doc/admin/config.md`), E-03 (no full `check` of 0.40 yet), E-04
  (the tests that plans 43 and 47 name), E-05 (plan 39 lacks the debug grant, `ListJoinDocuments`, the network
  document: updated in this round), E-06 (gofmt; the size of one commit), E-07 (the older remarks).

## The security round of 2026-12-09, second (SR-2026-12-09b; question 425)

The eleventh round with the skill `security-round`, the round of release 0.40 after plan 43 steps e to h, plan 47
steps e to g and the fix of ADR-0084 (auto mode). Baseline: `4d32be27` (the HEAD of SR-2026-12-09); HEAD `ac2f24f4`.
Five reviewers (areas A to E). Verdict: **home lab** (no change); the maturity table has no change (E: the threat
model is again behind for plan 47 steps e to g; two files of `main` were not gofmt-clean). Found: no critical, no
high, 16 medium, 12 low with an ID, info; none rejected (merged: the debug query A-08, E-02; the carrier grant by
name A-10, B-01; the coverage of `device-approval` A-06, C-05). All findings are in code of release 0.40 only: they go
into 0.40 on `main` (§6). Decision by the agent (auto mode, SR-2026-12-09b), question 425. The report stays in
`.cache/security-round/SR-2026-12-09b/`. Status: all findings are fixed on `main` for 0.40 (the last commit
`831352ea`); the info items: plan 39 has rows for plan 47 steps e to g, `main` is gofmt-clean, the status of ADR-0073,
ADR-0076 and ADR-0077 is a decision of the owner.

- [x] S-215 (medium, P-AUTHZ, A5): `PutDocument` with `required=false` turns a required attestation off at the risk high
  and without the owner rule (`SetDocumentRequired` off and `RetireDocument` are critical, only owners), and does not
  end the states of the roles. Fix: `PutDocument` of a required attestation with `required=false` has the risk and the
  owner rule of `SetDocumentRequired` off, and ends the states. Tests: the risk, the owner rule, the states. Done:
  attestationOff in operationsRisk, ownerOperation and putDocument (clearRoleStates). Tests: TestS215PutDocumentOff.
- [x] S-216 (medium, P-AUTHZ, A5): the owner rule (`ownerOperation`) reads the roles that act: the removal or the
  disabling of a pending or lapsed owner needs no second owner (S-148 again). Fix: `ownerOperation` reads `user_roles`
  (the roles that a user holds). Tests: a lapsed owner. Done: heldRoles in ownerOperation (SetUserRoles, SetUserState,
  RemoveUser). Tests: TestS216OwnerRuleHeldRoles.
- [x] S-217 (medium, P-RES, A5 or none): after the lapse of a review in a network with one owner and admins, the
  confirmation of an entry (high) needs a second approver that acts, and there is none; without an offline root, no high
  or critical change is possible. Fix: a change set of only `ConfirmAccessEntry` of an owner needs no second approver
  when no other owner or admin acts; the docs say it. Tests: one owner, one lapsed admin. Done: settle: a change set of
  only ConfirmAccessEntry needs no second approver when fewer than two owners or admins act (actingAdmins);
  doc/admin/consent.md. Tests: TestS217ConfirmAlone.
- [x] S-218 (medium, P-OPS, A5): the grace period of a role attestation and the periods of an access review count from
  the publication and the creation, also when the document becomes required later: the next step lapses at once. Fix:
  the time when a document became required (`documents.required_ms`); the grace period and the first period count from
  the later time; a change of the period closes the old periods without a lapse. Tests: required later. Done: migration
  73 documents.required_ms (set at the requirement and at a new period of a review, review_period 0); lapseRoles counts
  from max(published, required_ms), lapseReviews from max(created, required_ms); SetDocumentRequired asks no device
  feature for an attestation (as PutDocument). Tests: TestS218RequiredLater.
- [x] S-219 (medium, P-AUTHZ, A1, A10): a proposer can set a new sealed client secret of an IdP (plan 43 §3.4 and the
  docs say it can not). Fix: the state machine refuses a `PutIdp` of a proposer with a sealed secret (only
  `keep_sealed`); `ConfigService.Propose` too. Tests: the scenario. Done: checkProposerProposal refuses a PutIdp with a
  sealed secret (the state machine; ConfigService.Propose gets the refusal). Tests: TestS219ProposerNoSecret.
- [x] S-220 (medium, P-AUTHZ, A5): the attestation `device-approval` does not cover the approval of an access request,
  `ConfirmOidcDevice` and the promotion of an auto-restricted device (the CLI asks for a code there that nobody checks).
  Fix: the docs say what it covers; an approved access request makes a pending device when the attestation is required;
  the CLI asks for the code only where it is checked. Tests: the access request. Done: an approved access request makes
  a pending device when device-approval is required (each mode); the CLI asks for the code only for a pending or
  quarantined device; plan 47 §7.5, doc/admin/consent.md and devices.md say what it covers. Tests:
  TestAccessRequestAttestation.
- [x] S-221 (low, P-AUTHZ, A5): the lapse of a review overwrites a pending or lapsed state, so a confirmation lets a
  role act without the attestation of the holder; a retired review leaves its states. Fix: a role in another state keeps
  it; the retirement or "off" of the review ends its states. Tests: the scenario. Done: ConfirmAccessEntry ends a review
  lapse; a role without the attestation of its current required version becomes lapsed (endReviewLapse); clearRoleStates
  of the access review ends the states review. Tests: TestAccessReviewKeepsAttestation.
- [x] S-222 (medium, P-AUTHZ, A6): `DEBUG_QUERY` checks the role debugger in `user_roles`, not in the roles that act.
  Fix: `acting_roles`. Tests: a lapsed debugger. Done: acting_roles in applyDebugQuery. Tests:
  TestS222DebugQueryActingRole.
- [x] S-223 (low, P-I, A5): `DeleteGroup` changes the managed types memberships, exits and settings without a document
  of these types. Fix: `managedViolation` treats `DeleteGroup` as an operation of these types too. Tests: managed
  memberships. Done: managedViolation checks DeleteGroup as an operation of groups, memberships, exits and settings
  (managedTypes); plan 43 and doc/admin/config.md. Tests: TestManagedDeleteGroup.
- [x] S-224 (medium, P-AUTHZ, A5): the carrier grant binds the names of the routes; an admin changes the networks of an
  accepted route without a new acceptance. Fix: the content has the networks of each route (generator version 2), the
  agent compares them too. Tests: a route with new networks is a new version and is not offered. Done:
  sign.v1.Carrier.networks (the networks of each route, canonical); the text names them; CarrierHasRoute in the
  compiler, the issuance, the server and the agent. Tests: TestS224CarrierNetworks, TestGrantViewNetworks.
- [x] S-225 (medium, P-AUTHZ, A6): the withdrawal of a carrier grant or of the locked settings needs the list of a node
  in each frontend (S-190 again). Fix: the CLI and the web GUI withdraw the local copy by its type without a node.
  Tests: the withdrawal without a node. Done: the agent takes the type as the ID of a withdrawal; magrathea consent
  withdraw carrier|locked-settings without ListGrants; the web GUI page offers the withdrawal by the type when no node
  answers (the Android list still needs a node; the debug grant has its own button). Tests:
  TestDeviceGrantWithdrawWithoutNode, TestGrantPageWithoutNode.
- [x] S-226 (medium, P-ACC, A2, A6): a withdrawal whose report fails is not sent again; the state keeps the acceptance
  (the node offers a route that the device no longer carries). Fix: the agent keeps the withdrawals that wait and sends
  them again. Tests: the report fails, then succeeds. Done: State.GrantReports keeps a signed withdrawal whose report
  failed; retryGrantReports at each step of the loop (a refusal of a node drops it). Tests:
  TestDeviceGrantWithdrawWithoutNode.
- [x] S-227 (low, P-DOC): the polkit action `grant`, its text and the docs name only the debug grant. Fix: the texts.
  Done: the polkit texts of grant and grant-other, the comments in authz.go and doc/admin/devices.md name the debug
  grant, the carrier grant and the locked settings. Tests: TestPolkitGrantTexts.
- [x] S-228 (medium, P-DOC): `admin.GuardOf` finds the guard by the word "break-glass" in a warning (also the warning of
  `SetRoot`), and the proposal of a direct change does not show it. Fix: the review has the guard in its own field
  (`Effects.guard`). Tests: `SetRoot` is not a guard. Done: Effects.guard (from Review.Guard); GuardOf reads it;
  ReviewLines shows it; the CLI shows the guard at the proposal of a direct change. Tests: TestGuardOf,
  TestApproveGuarded.
- [x] S-229 (medium, P-CRYPTO, A6): the proposer client checks only the first manifest and then uses the pins of the
  token: a removed node stays trusted for the life of the token. Fix: the client checks the whole chain and uses only
  the targets whose pins are in the current manifest. Tests: a pin that the current manifest does not have. Done:
  NewProposerClient appends all manifests and keeps only the targets of the current manifest with its pins
  (proposerTargets). Tests: TestProposerTargets, TestProposerAPI.
- [x] S-230 (medium, P-PRIV, A1): `ConfigService.Plan` gives a proposer the effects with the names of the devices and
  the logins of the drift. Fix: a proposer gets the lines of its types and the risk, without device names and logins.
  Tests: the plan of a proposer. Done: ConfigService.Plan removes the reachability, the changed hosts, the new
  certificates, the warnings of the review and the drift authors for a proposer (forProposer); doc/admin/config.md says
  it. Tests: TestProposerPlanPrivacy, TestProposerAPI.
- [x] S-231 (low, P-DOC): the TUI and the Android app show a proposer by its ID, MCP shows an empty author; the docs
  promise the name and the maker. Fix: MCP shows the proposer; the docs say where the name is shown. Done:
  list_proposals of MCP has proposer_id; doc/admin/config.md says which frontend shows the name and which the ID. Tests:
  TestProposalsProposer.
- [x] S-232 (low, P-AUTHZ): the web GUI review of a new proposer has no types and expiry, and the review of the managed
  scopes has no proposers of `-only`. Fix: the titles and notes. Done: the web GUI review of a new proposer names its
  object types and its end; the review of the managed scopes names the proposers of -only. Tests: TestConfigPage,
  TestConfigProposerCreate.
- [x] S-233 (low, P-I): `consent backup-key show` prints the recipient and the challenge without `textsafe`. Fix: clean
  the recipient; print only an age armor. Done: writeBackupKeys cleans the recipient with textsafe and prints the
  challenge only when it is one age armor. Tests: TestWriteBackupKeys.
- [x] S-234 (medium, P-A, A10): `config propose -wait` of a proposer polls each 5 seconds and uses up the limit of the
  proposer; its other calls fail. Fix: the poll of a proposer each minute, and `GetProposal` has its own bucket. Tests:
  the limits. Done: GetProposal of a proposer has its own bucket (120 in an hour, burst 20); config propose -wait of a
  proposer polls each minute; plan 43 and doc/admin/config.md. Tests: TestProposerPollLimit.
- [x] S-235 (medium, P-DOC): the runbook of a stolen proposer token and the rotation of a token lock a type that is
  managed with `-only`, and `manage` or `unmanage` are then refused; the expiry does the same. Fix: `SetManagedScopes`
  checks only the proposers that a scope adds; the runbook and the docs give the order; the status warns. Tests: a
  revoked proposer in a scope. Done: SetManagedScopes checks only the proposers that a scope adds; config status warns
  about a revoked or expired proposer of -only; the runbook and doc/admin/config.md give the order. Tests:
  TestManagedScopes (a revoked proposer in a scope).
- [x] S-236 (low, P-DOC): the example of the access review fails (the CLI needs a text file). Fix: the CLI knows the
  type as generated. Done: document put knows the access review as generated (documentNeedsText) and names the missing
  -text-file instead of the usage text. Tests: TestDocumentNeedsText.
- [x] S-237 (low, P-DOC): the example `-code 12345678` is not a verification code (`XXXX-XXXX`). Fix: the example and a
  normal form of the code in the CLI. Done: statemodel.NormalCode (upper case, O/I/L, the dash); the CLI and the web GUI
  send the normal form; the example 7K3M-Q2XA. Tests: TestNormalCode, TestApproveWithCode.
- [x] S-238 (low, P-DOC): the usage text of `admin document put` lacks the new types and `role:<role>`. Fix: the text.
  Done: the flags -type, -target and -valid of document put and the usage of magrathea admin name all types, role:<role>
  and the periods. Tests: TestDocumentPutUsage.
- [x] S-239 (low, P-DOC): `role.lapsed` comes also from the access review. Fix: the docs. Done: doc/admin/webhooks.md:
  role.lapsed also comes from the access review (the name with review).
- [x] S-240 (low, P-A): the token of a proposer has the overlay addresses first; a CI job outside the overlay waits.
  Fix: the underlay addresses first. Done: localv1.Target.overlay (GetIdentity sets it); the proposer token has the
  underlay endpoints first (tokenTargets). Tests: TestTokenTargets.
- [x] S-241 (low, P-RES): the 8 new gates of 0.40 and the hold of the device features have no test with the gate closed.
  Fix: the tests (as `gates040_test.go`). Done: TestGates040Closed (each gate of plan 47 closed: the documents and
  SetBackupKeyHolder are refused with the reason) and TestDeviceGrantFeatureHold (question 384).
- [x] S-242 (low, P-A): the rate limits and the expiry of a proposer have no test. Fix: the tests. Done:
  TestProposerLimitsAndExpiry (12 proposals, 60 calls, an expired and a revoked proposer) and TestProposerPollLimit.
- Info: plan 39 does not have plan 47 steps e to g (updated in this round); VM tests of steps e to g partly missing
  (the unit tests through the API cover them); no full `check` since the last round (it runs before the release);
  `main` not gofmt-clean (fixed in the round); ADR-0073, 0076 and 0077 are still "Proposed" (the owner decides);
  the GUI token stays readable for the review time; the flag name `-tun` in `90-magrathea.conf`.

## A finding outside a round (2026-12-10; question 437)

The owner asked whether the firewall rules of an exit node conflict with a firewall of the host (plan 54). The
check of `internal/gateway` found:

- [x] S-243 (low, P-I, A1 on a network of the host): when the keeper turns on the forwarding of a gateway or an exit
  node (it was off), the host also forwards between its other interfaces: the chain `forward` of Magrathea only
  decides the traffic of the overlay interface, and its policy is `accept`. A host with two networks and without its
  own forward rules then routes between them. Rating: low (the attacker must be on a network of the host and send
  through it; a host firewall with a forward policy `drop` stops it). Fix (question 437, release 0.41, plan 54 §5):
  with the marker, a drop of the other forwarded traffic; a flag for the old behavior (Docker, libvirt and LXD
  need it when they start later); a warning when the drop counter increases. Tests: the script with and without
  the marker; the VM test `gateway-exit` with a second LAN.
  Done: the drop with the comment `other forwarding`, `magrathea nebula -forward-other`, NixOS
  `services.magrathea.firewall.forwardOther`, `doc/admin/routing.md`. Tests: `TestScriptOtherForwarding`,
  `TestKeeperForwardOther`, the VM test `gateway-exit` (the server sends to the NAS through the exit node: dropped).
  Done also: the warning `other-forwarding-dropped` in the status when the counter increases (plan 54, question 440).

## The security round of 2026-12-10 (SR-2026-12-10; question 443)

The twelfth round with the skill `security-round`, the round of release 0.41 after plan 54 (the firewall modes, the
diagnosis, the local hooks), S-243, questions 431 and 436, and the changes of 0.40.1 (auto mode). Baseline:
`ac2f24f4` (the HEAD of SR-2026-12-09b); HEAD `02d23d2c`. Five reviewers (areas A to E). Verdict: **home lab** (no
change); the maturity table has no change (E: the threat model is behind for plan 54). Found: no critical, no high,
7 medium, 10 low with an ID, info; none rejected (merged: the input of the hook service B-03, C-04, D-04, E-02; the
kill switch in the mode `off` B-04, E-01; the mode outside NixOS B-08, D-05, E-06; the exit codes A-02, C-02, D-06,
and C-01 with D-06). No patch release (§6): all findings go into 0.41 on `main`. Decision by the agent (auto mode,
SR-2026-12-10), question 443. The report stays in `.cache/security-round/SR-2026-12-10/`. Info: the MCP tool
`list_devices` shows `host_firewall` of a node without `gateway.Known` (A-03); a hook that loads rules comes after
the event, so a ruleset of the host admin must fail closed (D-08); plan 39 and plan 54 need the text of plan 54 as
built (E-03); the modes `protect` and `off` run in no VM test with a ruleset of the admin (E-05). Status: all findings
are fixed on `main` for 0.41 except S-256 and S-260 (backlog, low); plan 39 and plan 54 have the text of plan 54 as
built.

- [x] S-244 (medium, P-AUTHZ, A5): a `PutDocument` of a required access review with another period sets
  `required_ms` to now (the fix of S-218), so the periods start again. Two admins, without an owner (risk high),
  hold off the lapse of their own roles for ever. Fix: a `PutDocument` of a required access review that changes the
  period or makes the grace period longer is critical and needs an owner (as the attestation off, S-215), with the
  gate `check/fixes-0.41`; `doc/admin/consent.md` says from when the periods count. Tests: the state machine test of
  the reviewer (fails today).
  Done: `attestationWeaker` (also a longer grace period of a required attestation, also with SetDocumentRequired),
  the gate `check/fixes-0.41`, `doc/admin/consent.md`. Tests: `TestS244ReviewWeaker`.
- [x] S-245 (medium, P-AUTHZ, A7a): the checks of the hook directory follow links (`filepath.Abs`, `os.Stat`): for a
  linked `hooks.d` the real parent directories are not checked, and a user who can write such a parent selects which
  directory of root runs as root. Fix: resolve the directory (`filepath.EvalSymlinks`), check each component of the
  real path, and run the hooks by the real path; `doc/admin/hooks.md` states it. Tests: a linked directory with a
  real parent that others can write: no hook runs.
  Done: `Runner.hooks` and `checkDirs` resolve the links first. Tests: `TestRunnerLinkedDir`.
- [x] S-246 (medium, P-OPS, A1): in the mode `off` the keeper deletes each table `inet magrathea`, also the table
  that the host admin loads from `magrathea gateway rules`: the site block and the input limit go away after 10 s.
  Fix: `magrathea gateway rules` writes the table `magrathea_host` (`-table`); the keeper owns only `inet magrathea`;
  `doc/admin/routing.md` says it. Tests: the mode `off` keeps the table of the admin.
  Done: the table `HostTable` (`magrathea_host`) in `gateway.Rules`, `doc/admin/routing.md`. Tests: `TestRules`,
  `TestGatewayRules`, the VM test `gateway-exit` (`nft -c` of the script).
- [x] S-247 (medium, P-I, A6 through the agent account): the root service `magrathea hooks` reads
  `<agent-dir>/current/routing.json` through links and without a limit (a FIFO stops it, `/dev/zero` fills the
  memory), keeps all output of a hook, and gives the status fields of the agent (device, network, addresses, exit
  node) to the hooks without a check. Fix: open `routing.json` without following a link at the last component, only a
  regular file, at most 1 MiB; check the fields of the status in the event (addresses as prefixes, names as labels;
  else no hook runs and the log says why); a limit of the output of a hook and of the answer of the socket;
  `doc/admin/hooks.md` says which fields are checked. Tests: a FIFO, a large file, a hostile address.
  Done: `readRouting` (no link at the name, no FIFO, 1 MiB), `Event.check` (labels and canonical prefixes; else no
  hook runs), the output of a hook capped, `connect.WithReadMaxBytes` in `devclient`, `doc/admin/hooks.md`. Tests:
  `TestServiceRefusesUnsafeStatus`, `TestRoutingLimits`.
- [x] S-248 (medium, P-DOC, A2): the mode `off` also removes the kill switch chain of a device that uses an exit node,
  but `magrathea status`, `magrathea exit` and the event of a hook still say "kill switch on". Fix: the local status
  has the firewall mode (from the status file of the keeper); the CLI, the tray and the web GUI say "kill switch:
  not enforced by Magrathea (firewall mode off)"; the event has `firewall_mode`; the flag text and the docs say that
  the mode also applies to the kill switch of a device. Tests: the status output with the mode `off`.
  Done: `LocalExit.firewall_mode`, `killSwitchText` (CLI status from the socket and from the files, `magrathea
  exit`), the local web GUI, the event field `exit.firewall_mode`, `gateway rules` also for a kill switch, the flag
  text, `doc/admin/routing.md`, `doc/admin/hooks.md`. Tests: `TestExitLinesFirewallOff`, `TestSnapshot`,
  `TestGatewayRules`.
- [x] S-249 (medium, P-DOC): `doc/installation.md` says "No daemon runs as root", but `magrathea-hooks.service` runs
  as root (off by default). Fix: the page names the service as an exception and lists it with the units of
  `install`. Tests: none (docs).
  Done: `doc/installation.md` (the exception, the unit list of `install`).
- [x] S-250 (medium, P-DOC): `doc/admin/hooks.md` says that the service logs the reason for each file that it does
  not run; a file with another name (for example `10-firewall.sh`) is skipped without a log line. Fix: the service
  logs each skipped name once. Tests: a file with a dot: one log line.
  Done: `Runner.hooks` logs each skipped name once. Tests: `TestRunnerLogsSkippedName`.
- [x] S-251 (low, P-DOC): `magrathea change rebase` does not ask and ignores `-yes` (it only proposes; the approval
  asks), but the docs, the flag text, the CHANGELOG and question 431 say that it is refused without a terminal; it
  ends with 0 for a proposal. Fix: the texts say that `rebase` makes a proposal without a question; it ends with
  the exit code 3. Tests: the exit code.
  Done: the texts (`doc/admin/changes.md`, the flag text, the CHANGELOG, question 431): `rebase` and `config
  propose` make a proposal without a question and end with 0 (scripts and CI expect 0 for a made proposal).
- [x] S-252 (low, P-DOC): the exit codes of `doc/admin/changes.md` are wrong for `admin unmanaged add|renew` and
  `config propose` (0 for a proposal), and for a proposal that waits for the passkey of its author (1). Fix: these
  end with 3; the page says that 0 is also a change set whose manifest waits for the signatures of the voters. Tests:
  the exit codes.
  Done: `appliedTo` (the passkey proposal: 3), `proposedOrErr` (3), `doc/admin/changes.md` (the manifest that
  waits: 0; `config propose`: 0, as S-251). Tests: `TestProposedExitCode`.
- [x] S-253 (low, P-OPS): `magrathea consent backup-key attest` submits its change set without the review and
  without the question of the other admin commands. Fix: the same reviewer (`-yes`). Tests: refused without a
  terminal and without `-yes`.
  Done: `consent backup-key attest -yes` and the reviewer. Tests: `TestBackupKeyAttestReview`.
- [x] S-254 (low, P-OPS): the package scripts do not restart `magrathea-hooks.service` at an update (the old binary
  runs on as root) and do not stop it at a removal; the update table of `doc/installation.md` does not name it. Fix:
  `postinstall.sh` restarts it when it runs, `preremove.sh` disables and stops it, the docs name it. Tests: the
  package VM tests.
  Done: `postinstall.sh` (`try-restart`), `preremove.sh` (`disable --now`), `doc/installation.md`. Tests: the
  package VM tests run with the final check.
- [x] S-255 (low, P-RES, A6): the address that answered last (0.40.1) comes before the order of ADR-0063, also when
  its node is a recent old voter: the agent asks the old voter first again for about two minutes. Fix: no
  preference for the address of a recent old voter. Tests: two nodes, the old voter answered last: the other node
  comes first.
  Done: `targets` skips the preference for the address of a recent old voter. Tests: `TestTargetsOldVoterNotFirst`.
- [x] S-256 (low, P-I, A1): the marker "Magrathea turned the forwarding on" is only in the table and in the memory
  of the keeper; a flush of the ruleset while `magrathea nebula` does not run loses it, and the drop of S-243 does
  not come back. Fix: keep the markers also in a file of the runtime directory. Tests: a flush and a new keeper.
  Backlog (§6, low; the decision of the agent, SR-2026-12-10): a new state file of the keeper; not small enough for
  0.41 after the round.
  Done (release 0.42, the owner on 2026-12-11): `Keeper.MarkerPath`, the file `forwarding-markers` in the runtime
  directory (the keeper reads it at each step and writes it at each change; no markers: no file). The runtime
  directory of the nebula units stays when the unit stops (`RuntimeDirectoryPreserve=yes`, also in the NixOS module);
  a reboot removes it, as it resets the forwarding. Tests: `TestS256MarkersAfterFlush` (a flush, a new keeper: the
  drop again, and the forwarding off when the routes go).
- [x] S-257 (low, P-A): the DNS forwarder of the mode full takes the first answer of any server, also SERVFAIL or
  REFUSED of a fast second server, over a good answer of the first server 300 ms later. Fix: keep an error answer as
  the fallback and wait for a good answer until the budget ends. Tests: server 1 answers late, server 2 SERVFAIL at
  once: the answer of server 1.
  Done: `zone.Forward` keeps SERVFAIL and REFUSED as the fallback. Tests: `TestForwardPrefersAnswer`.
- [x] S-258 (low, P-DOC): the docs give no way to set `-firewall` and `-forward-other` without NixOS (a drop-in of
  the unit for the packages), and `magrathea service` (OpenRC) can not set them and writes no status file. Fix: the
  drop-in in `doc/admin/routing.md`; `magrathea service -firewall` and `-forward-other`; the status path next to the
  socket. Tests: the flags of `magrathea service`.
  Done: `magrathea service -firewall` and `-forward-other` (`serviceNebulaArgs`, the runtime directory for the
  status file), `MAGRATHEA_SERVICE_ARGS` of OpenRC, `doc/admin/routing.md`. Tests: `TestServiceNebulaArgs`.
- [x] S-259 (low, P-OPS): when `nft -j list ruleset` fails, the keeper logs the warning "no diagnosis" at each step
  (10 s). Fix: log it once for each new error. Tests: two failed steps, one warning.
  Done: `Keeper.lastDiagErr`. Tests: `TestKeeperDiagnosisWarnsOnce`.
- [x] S-260 (low, P-SC): `release publish` uploads `dist/<tag>/` without a check that it is the signed release of
  the commit of the tag. Fix: compare the commit of the tag with the commit in the files of `dist/<tag>/` and
  verify the signatures before the upload. Tests: the check `release-tool`.
  Backlog (§6, low; the decision of the agent, SR-2026-12-10): a change of the release flow that only the owner
  runs; the files have valid signatures, so a wrong upload is visible.
  Done (release 0.42, the owner on 2026-12-11): `release sign` puts the tag and its commit into the trusted comment
  of each signature; `release sign` and `release publish` refuse a `dist/<tag>/` whose signature of `SHA256SUMS` does
  not name the tag and the commit of the tag (`publish_rule`). Tests: the check `release-tool-rules`
  (`release check-publish`: the commit, another commit, another tag, no comment).


## The security round of 2026-12-12 (SR-2026-12-12; questions 445 and 446)

The thirteenth round with the skill `security-round`, the round of release 0.42 and the gate of the soft release
(plan 48 §6): the license notices, the privacy page, the signed apt and dnf repositories, S-256, S-260 (auto mode).
Baseline: `02d23d2c` (the HEAD of SR-2026-12-10); HEAD `a63eda24`. Five reviewers (areas A to E). Verdict: **home
lab** (no change); the maturity table has no change. Found: no critical, 1 high, 11 medium, 7 low with an ID, info;
none rejected (merged: the fingerprint D-02, E-01; the publish step D-04, E-03; the privacy page C-04, D-06; the
stale status file B-03, C-05). The high finding goes into 0.42, marked as a security release, not into a patch
release 0.41.1 (§6, high: the fix changes a result of the state machine and needs the gate `check/fixes-0.42`; 0.42
is ready at the end of this round). Decision by the agent (auto mode, SR-2026-12-12), questions 445 and 446. The
report stays in `.cache/security-round/SR-2026-12-12/`. Info: the tests of S-215 and S-244 call the risk helper on
the state before the change, not the entry point (A-05; the tests of S-261 go through `Preview` and a proposal); the
configuration of the join is never compared with a second node (B-05, a recorded risk of plan 18 and ADR-0043;
`doc/admin/server-nodes.md` names the exception); the union of the blocklists (B-06, a recorded risk); `release
publish` takes each file of the directory of the repositories (D-08); no procedure for a lost or compromised release
key (D-09: now in `release/README.md`); plan 39 has no row for the repositories (E-04: now added); the actions of the
owner for the gate (E-05: plan 48 §6; S-175 after the repository is public); the VM tests of the repositories do not
assert the quoted refusal texts (E-06).

- [x] S-261 (high, P-AUTHZ, A5): `runOperations` calculates the risk class after the operations ran, so the rules
  that compare an operation with the stored document (`documentRequired`, `attestationOff` of S-215,
  `documentWeaker` of S-244) read the changed row and never match. A `PutDocument` with `required` off on a required
  attestation or user document, and a `RetireDocument` of a required user document, are medium: one admin applies
  them alone in a network with one owner. A weaker attestation is high, not critical. Since 0.35 (user documents)
  and 0.40 (attestations). Fix: the classes of the documents from the state before each operation, with the gate
  `check/fixes-0.42`. Tests: through `Preview` and a proposal of one admin (fails today).
  Done (a4e44327): the risk of each operation from the state before it (`riskBefore`), with the gate
  `check/fixes-0.42`; `TestS261RiskBeforeOperations`, `TestS261OneAdminCanNotTurnOff`.
- [x] S-262 (medium, P-AUTHZ, A5): a `PutDocument` can change the target of a required role attestation
  (`role:admin` to `role:viewer`); two admins without an owner remove the attestation of their role, and the states
  `pending` and `lapsed` of the old role stay without a document. Fix: refuse a change of the target of an existing
  attestation (retire it and make a new one), with the gate. Tests: the change is refused.
  Done (bb1ae6b5): `PutDocument` refuses a new target of an attestation under the gate;
  `TestS262AttestationTargetFixed`.
- [x] S-263 (medium, P-AUTHZ, A5): a new version (another title or text) of a required role attestation starts the
  grace period again for each holder; two admins hold off their own lapse (the effect that S-244 closed for the
  access review). Fix: a new version of a required attestation is critical and needs an owner (as S-244), with the
  gate. Tests: `Preview` critical, and the owner rule.
  Done (bb1ae6b5): `roleNewVersion` makes a new version of a required role attestation critical (owners);
  `TestS263RoleNewVersionOwners`.
- [x] S-264 (medium, P-OPS, A4): the table `inet magrathea` (the kill switch), the `ip rule` entries of the full
  tunnel and the forwarding stay when `magrathea nebula` stops, after "Forget network" and after an uninstall: a
  device with the kill switch has no internet until a reboot. Fix: the keeper releases the host state when the
  routing file goes (forget) and at an uninstall; a disconnect keeps the kill switch (fail closed) and the docs say
  so. Tests: a keeper without the routing file removes the table and the rules.
  Done (cc7b1b5a): `gateway.Release` in the keeper (no routing file), in "Forget network" (it waits up to 15 s), in
  `uninstall`, in the package scripts and as `magrathea gateway release`; `TestS264ReleaseWhenRoutingGone`,
  `TestS264Release`, `TestS264ForgetReleasesHost`.
- [x] S-265 (medium, P-C, A2; plausible): the stub resolver binds to the overlay address and answers each source;
  with the weak host model of Linux a host of the same LAN reaches it, and in the mode `full` it forwards to the DNS
  servers of the admin through the tunnel. Plan 21 and plan 39 say that only Nebula reaches it. Fix: the stub
  answers only a source that is a local address of the host or in the overlay networks of the certificate (an
  answer to another overlay source goes through Nebula). Tests: a query from a LAN address is refused.
  Done (399e5b62): `dns.json` has the overlay networks; the stub answers only loopback and them;
  `TestS265StubOnlyOverlay`.
- [x] S-266 (medium, P-DOC): the TUI shows "kill switch on: no traffic outside the tunnel" in the firewall mode
  `off` (the fix of S-248 missed the TUI). Fix: one text function for all frontends. Tests: the TUI view.
  Done (52d3b9fc): `gateway.KillSwitchText` for the CLI and the TUI; `TestS266KillSwitchFirewallOff`.
- [x] S-267 (medium, P-A, A1): an Internet client makes the poll answer of the edge larger than the 4 MiB that a node
  reads (long query strings of relayed requests); the node can not parse it and waits 10 s, and all relayed requests
  of the network stop, also SCIM. Fix: a limit of the path and the query of a relayed request (HTTP 414), a limit of
  the size of one poll answer (the rest waits for the next poll), and a short log line on the node. Tests: the poll
  answer stays below the limit; a long query gets 414.
  Done (be897eba, incompatible: `limits.body` at most 1 MiB): HTTP 414 above 8 KiB of path and query, one poll answer
  at most 1 MiB, the node refuses an answer above 4 MiB with a short log line; `TestS267PollAnswerBounded`.
- [x] S-268 (medium, P-C, A7a; plausible): `/oidc/callback` of the web GUI answers a request without the cookie with
  a redirect that contains the secret base path (F40). Fix: without a pending login or with a wrong state, a fixed
  page without the base. Tests: the answer does not contain the base.
  Done (1fc8b71d): HTTP 400 without the base; `TestS268CallbackWithoutBase`.
- [x] S-269 (medium, P-SUPPLY, A10; plausible): the dnf steps of `doc/installation.md` take the GPG key from the URL
  of the repository (`gpgkey=https://…`), so who can write `gh-pages` can give a new key with the packages. Fix: a
  local key file (`gpgkey=file://…`), as for apt. Tests: `pkg-repo-fedora` with the local key.
  Done: `gpgkey=file:///etc/pki/rpm-gpg/magrathea.asc`; `pkg-repo-fedora` also refuses a forged repository.
- [x] S-270 (medium, P-DOC, A10): the documentation tells the user to compare the fingerprint of the repository key
  with `release/README.md`, but nothing ties the text to the key, and the comparison comes after the installation.
  Fix: `release sign` stops when `release/README.md` and `doc/installation.md` of the tag do not contain the
  fingerprint of `release/repo-key.asc`; the comparison before `apt update`. Tests: `release-tool-rules`.
  Done: `repo_key_rule` in `release sign`, `release check-repo-key`; the fingerprint before `apt update` in
  `doc/installation.md`; `release-tool-rules`.
- [x] S-271 (medium, P-SUPPLY, A10): the signed metadata of the repositories has no end of validity, so who can write
  `gh-pages` can serve an older signed state (a freeze); the `Date` of apt is the day of the commit, so two releases
  of one day have the same date. Fix: the `Date` is the time of the commit; the limit is an accepted risk (question
  446) in plan 39 and in `doc/installation.md`. Tests: `repo-sign-rules`.
  Done: the `Date` and the times of the files from `self.lastModified`; the limit in `doc/installation.md` and plan
  39; `repo-sign-rules`.
- [x] S-272 (medium, P-DOC): "Update Magrathea" has no row for the repositories; a routine `apt upgrade` updates and
  migrates a server node, also all nodes at once. Fix: the row, and hold the server packages (`apt-mark hold`,
  `exclude=`) and update them one after the other. Tests: none (docs).
  Done: the row "Linux package from the repositories" and the hold of the server packages in `doc/installation.md`.
- [x] S-273 (low, P-I, A5): one confirmation of the access review counts for two or more periods (the windows overlap
  by the grace period). Fix: a confirmation counts for one period. Tests: a confirmation in the overlap.
  Backlog (§6, low; the decision of the agent, SR-2026-12-12): a change of the lapse rule of the state machine with
  a gate; an owner confirms, no attacker gets more.
  Done (0.44): a late confirmation gets the last millisecond of the period that it is late for (S-294 corrected the
  first fix); the gate `check/fixes-0.44`. Tests: fsm TestAccessReviewOnePeriod.
- [x] S-274 (low, P-DOC): `firewall.json` stays after a stop (`RuntimeDirectoryPreserve`); `magrathea gateway check`
  and the status from the files show it as current. Fix: one reader with the age limit of the agent. Tests: a stale
  file.
  Done (9ffd0628): `gateway.ReadStatus` with `StatusMaxAge` for the agent, `gateway check` and the status;
  `TestS274ReadStatus`, `TestS274GatewayCheckStaleStatus`.
- [x] S-275 (low, P-RES): `TestStub` expects that a bind of a foreign address fails; with `ip_nonlocal_bind` it
  passes. Fix: test the retry without a foreign address. Tests: the test itself.
  Done (6b2d761b): the retry with a port in use.
- [x] S-276 (low, P-DOC): `doc/privacy.md` does not name the download channels on GitHub (the repositories, the tap,
  the releases). Fix: a section. Tests: none.
  Done: the section "The downloads come from GitHub" in `doc/privacy.md`.
- [x] S-277 (low, P-OPS): `release publish` can not run again after a failed push of `gh-pages`, and it replaces the
  repositories with an older version. Fix: skip an existing GitHub release; refuse an older version without
  `-force`. Tests: `release-tool-rules`.
  Done: `release publish` skips an existing GitHub release and refuses older repositories without `-force-pages`
  (`pages_order_rule`, `release check-pages-order`); `release-tool-rules`.
- [x] S-278 (low, P-SUPPLY): the dnf metadata has the time of the build: two builds of a tag differ. Fix: the time of
  the commit for the packages and `createrepo_c`. Tests: two builds are equal.
  Done: `createrepo_c --revision <time> --set-timestamp-to-revision`; `repo-sign-rules` builds twice and compares.
- [x] S-279 (low, P-DOC): `CONTRIBUTING.md` says that a change without the sign-off can not merge; nothing enforces
  it. Fix: the text. Tests: none.
  Done: "The maintainer does not merge a change without the line."

## The security round of 2026-12-13 (SR-2026-12-13; question 450)

The fourteenth round with the skill `security-round`, the round of release 0.43 (plan 55, the parity of the
frontends; auto mode). Baseline: `a63eda24` (the HEAD of SR-2026-12-12); HEAD `ceaa6ac0`. Five reviewers (areas A to
E). Verdict: **home lab** (no change); the maturity table has no change. Found: no critical, 2 high, 5 medium, 7 low
with an ID, info; none rejected (merged: the kill switch at a reboot B-02, D-01; the debug grant of MCP E-01, D-03,
C-01; the stale statements A-03, C-03, E-02, D-04; the deny list E-03, C-04). Both high findings go into 0.43, marked
as a security release: S-280 changes a result of the state machine (the gate `check/fixes-0.43`, §6 high); S-281 is
a statement of the documentation, and no host changes with a patch release (no 0.42.2). Decision by the agent (auto
mode, SR-2026-12-13), question 450. The report stays in `.cache/security-round/SR-2026-12-13/`. Info: a server test
of the monitor branch of `ListNodes`, the undo of `SetWebhook` after a rotation of the credential key, the host check
of S-154 only in the clients (A-04); `CheckDevice` does not require `disconnect_invalid` (B-06, inside the recorded
risk of the join); MCP proposes `user idp` and `idp put` (C-05, decided by question 447); plan 22 has the old limits
of the join token of MCP (C-06: now corrected); the page Monitor calls the backend outside the call lock, and the
origin of `configPlan` is cut at a byte border (C-07); the changelog, `AGENTS.md` and the `git+ssh` input of the
upgrade test (D-07, E-05: the status commit); plan 39 has no rows for the surface of 0.43 (E-04: now added); question
447 has no ADR (E-04); `TestFrontendParity` does not check that a named place exists (E-06); the backlog S-164, S-175,
S-205, S-273 (E-07).

- [x] S-280 (high, P-A, A4): a user without a role proposes change sets without a limit (version 2 without
  approvals, the path of MCP): no limit of open proposals, no rate limit, no upper bound of the expiry. The state of
  all nodes grows, and `ListChangeSets` gives only the 100 newest and ignores `page_token`: 101 proposals hide a real
  proposal that waits for its second approver. Fix: at most 10 open proposals of a user on the current revision and
  an expiry of at most 30 days (the gate `check/fixes-0.43`); a rate limit of `SubmitChangeSet` for each user; the
  list filters the state before the limit. Tests: the 11th open proposal and a proposal of one year are refused
  (accepted today); a real proposal after 150 others is in the list.
  Done: `checkUserProposals` (at most 10 open proposals of a user on the current revision) and `maxChangeSetLife`
  (30 days) in `proposeChangeSet`, with the gate `check/fixes-0.43`; `TestS280ProposalLimits`. The list counts only
  the change sets of the wanted state, so 10 users are necessary to fill it; a proposal of an older revision is a
  conflict and leaves the list. No rate limit of `SubmitChangeSet`: the limit of the state bounds the open
  proposals of each user for each revision (decided by the agent).
- [x] S-281 (high, P-DOC, A4, A2): `doc/user/daily-use.md` and `doc/admin/routing.md` say that the kill switch stays
  while the device is disconnected, also after a reboot ("fails closed"). Only the keeper of `magrathea nebula` makes
  the table, and the units do not start while the device is disconnected: after a reboot, and at each boot before
  Nebula runs, the traffic goes directly. Fix: the documentation says the boundary (until the next reboot; not at
  boot before Nebula runs). Tests: none (docs). The kill switch at boot (a unit before the network) is in the backlog.
  Done: `doc/user/daily-use.md` and `doc/admin/routing.md` say that the kill switch lives until the next start of
  the computer and begins when Nebula starts. Backlog: the kill switch at boot (a root unit before the network that
  applies the kill switch of the last `routing.json`, also while the device is disconnected; ADR-0002).
- [x] S-282 (medium, P-AUTHZ, A5): `SetUserState active` is medium, also for a disabled user with roles: one admin
  enables a disabled admin alone (the disable needed four-eyes), and the two admins then have the approvals for each
  high change. Fix: the enable of a user with a role is high (the gate). Tests: through `Preview` and a change set of
  one admin (applied today).
  Done: `enableWithRole` makes the enable of a user with a role high, with the gate `check/fixes-0.43`; the risk
  table of `doc/admin/changes.md`; `TestS282EnableUserWithRole`.
- [x] S-283 (medium, P-A, A4): "Forget network" while Nebula does not run (after a disconnect, a stopped unit) leaves
  the kill switch, the rules of the full tunnel and the forwarding: no keeper runs, the agent waits 15 s and logs a
  warning. Fix: the agent releases the host state itself when no keeper confirms, or reports it. Tests: a forget with a status file
  that no keeper removes (no release today).
  Done: the agent can not release the rules itself (no `CAP_NET_ADMIN`; a root unit for it is a larger change), so
  the forget reports them: `ForgetResponse.host_rules_stay`, and the CLI, the web GUI and the TUI show
  `gateway.HostRulesStayText` ("run sudo magrathea gateway release, or restart"); `doc/user/daily-use.md`,
  `doc/admin/routing.md`; `TestS283ForgetWithoutKeeper`. Backlog: the release by a root unit that the agent starts.
- [x] S-284 (medium, P-OPS, A4): the removal of the NixOS module leaves the kill switch and the rules of the full
  tunnel, and the binary is gone after the switch. Fix: the documented order (`sudo magrathea gateway release` after
  the stop of Nebula, before the removal) in `doc/installation.md` and `doc/admin/routing.md`. Tests: none (docs).
  Done: the row "NixOS module" of "Remove Magrathea" and a sentence in `doc/admin/routing.md`.
- [x] S-285 (medium, P-AUTHZ, A7b): `propose_document_put` with the ID of a debug grant that permits MCP sessions keeps
  the permission (and can widen the scopes and the session); the guard rail has no case for `PutDocument` with
  `mcp` and for `PutIdp` with a sealed secret, so a rebase or a rollback copies them. Plan 55 §3 and
  `doc/admin/mcp.md` say "never". Fix: the tool sets `mcp` off; the guard rail refuses both. Tests: the guard rail
  and the tool (passed today).
  Done: `propose_document_put` sets `mcp` off in each grant; `guardRail` refuses a `PutDocument` with `mcp`;
  `copiedGuardRail` also refuses a sealed client secret of an IdP in a rebase or a rollback (`propose_idp_put` copies
  only the current secret); `doc/admin/mcp.md`; `TestGuardRails`, `TestS285DebugGrantAndSecret`.
- [x] S-286 (medium, P-DOC): statements that plan 55 made wrong: the role `monitor` can not list the server nodes
  (`doc/frontends.md`), the TUI has no view of the documents and MCP only reads them (`doc/admin/consent.md`), the TUI
  does not change the backups and the approvals (`doc/frontends.md`). Fix: the statements. Tests: none (docs).
  Done: `doc/frontends.md`, `doc/admin/consent.md` and `doc/admin/monitoring.md` (an older server node refuses the
  list of the nodes for the role `monitor`).
- [x] S-287 (low, P-AUTHZ, A7b): the guard rail of MCP is a list of refused operations: a new operation type is
  proposable through a rebase or a rollback, and no test ties the list to the operation types. Fix: a test that
  each operation type of the oneof is classified (refused, or permitted with a reason). Tests: the test itself.
  Done: `TestS287EachOperationClassified` (a new operation type fails until it has a case in `guardRail` or is in
  `mcpProposable`).
- [x] S-288 (low, P-A, A6; plausible): the page Monitor, the TUI screen Monitor and `tail_logs` keep each record
  that a node streams and cut to the newest rows only at the end: a compromised node fills the memory of the
  frontend. Fix: a limit of records for each node while the stream runs. Tests: a fake node with 1 000 000 records.
  Done: the client (`admin.NodeLogs`, `NodeSpans`) stops a read without follow after `MaxStreamRecords` (20000)
  records of a node with `ErrTooManyRecords`, and reads messages of at most 1 MiB; all frontends use it;
  `doc/admin/monitoring.md`; `TestS288StreamLimit` (through a real server node, with a low limit).
- [x] S-289 (low, P-RES; plausible): `gateway.Release` makes a keeper without a logger; an unreadable marker file
  gives a nil pointer panic. Fix: a logger. Tests: a marker path that is a directory.
  Done: `Release` returns an error for a marker file that it can not read, and its keeper has a logger;
  `TestS289ReleaseUnreadableMarkers`.
- [x] S-290 (low, P-C, A7b): the kill switch accepts UDP to the ports 67, 68, 546 and 547 of each destination, a
  channel outside the tunnel for each process. Fix: only the source ports of the DHCP clients (68, 546: a process
  without a privilege can not bind them). Tests: the script of the table.
  Done: `udp sport 68 udp dport 67` and `udp sport 546 udp dport 547`; `TestFullTunnel`; the VM test `routing`.
- [x] S-291 (low, P-A, A2; plausible): with a loose `rp_filter`, a host of the local network still makes the stub
  forward a query in the mode `full` with a spoofed overlay source (the answer goes to the other device). Fix: bind
  the stub to the Nebula interface; truncate a forwarded answer for a UDP client.
  Backlog (§6, low; the decision of the agent, SR-2026-12-13): the binding to the interface is not a small change;
  the attacker reads nothing (a load and a reflection inside the overlay). Release 0.50 (question 493).
  Done: SO_BINDTODEVICE is not usable (the queries of the host itself come in on loopback); on Linux the UDP socket of
  the stub reads the interface of each packet (IP_PKTINFO, IPV6_RECVPKTINFO) and drops a packet of an interface other
  than the Nebula interface or loopback (`internal/zone/ingress_linux.go`). TCP needs no filter: the answer to a
  spoofed source goes through Nebula, so the handshake does not complete. A forwarded answer for a UDP client is cut to
  the size of its query with TC. The BSDs, macOS and Windows keep the check of the source only (S-265). Tests:
  `TestS291ForwardTruncatedForUDP`, `TestS291IngressInterface`.
- [x] S-292 (low, P-DOC; plausible): `doc/installation.md` updates the held server packages with
  `--disableexcludes=magrathea`; dnf 5 (Fedora 43) has only the option `disable_excludes`. Fix: `--setopt`.
  Tests: none (docs; the row says not tested in a VM test).
  Done: `sudo dnf upgrade --setopt=disable_excludes=magrathea 'magrathea*'` in `doc/installation.md`; the VM test
  `pkg-repo-fedora` holds the server packages with `exclude=` and lists them with the option.
- [x] S-293 (low, P-OPS, A2): `pages_version` of `release publish` gives the empty string also when the fetch of
  `gh-pages` fails, and the order check of S-277 passes. Fix: `git ls-remote --exit-code` tells "no branch" from "no
  answer". Tests: `release-tool-rules` with a remote that does not exist.
  Done: `pages_version` stops when the remote does not answer, when the fetch fails or when the subject names no
  tag; `release-tool-rules` with a remote that does not exist.

## The security round of 2026-12-13, second part (SR-2026-12-13b; question 453)

The fifteenth round with the skill `security-round`, the round of release 0.44 (auto mode). Baseline: `ceaa6ac0` (the
HEAD of SR-2026-12-13); HEAD `e1c41baa`. Five reviewers (areas A to E). Verdict: **home lab** (no change); the
maturity table has no change. Found: no critical, no high, 3 medium, 5 low with an ID, info; none rejected (merged:
the documents of `-request` through the agent B-01, C-01, D-02; the `interface` of a hook on macOS B-02, D-01; the
orphan of the hooks B-04, C-03, D-03, E-01; `-no-browser` through the agent B-05, C-02). All findings go into 0.44:
the release is not tagged, and S-294 is a regression of the fix of S-273 in it. Decision by the agent (auto mode,
SR-2026-12-13b), question 453. The report stays in `.cache/security-round/SR-2026-12-13b/`. Info: the Time Machine
exclusion starts at the next `install` (older backups keep the keys), and `tmutil` can need Full Disk Access (C-04,
D-04: the documentation says both); plan 39 has no text for the hooks as a child of the service, the Time Machine
exclusion and `StartOnboard` with the method of the caller (E-02: now added); plan 14 does not name the parity tests
(E-03: now added); the new macOS parts did not run on a Mac (E-04: `darwin-level-b` has the steps); the capability claim of the
Alpine hooks has no test (D-05).

- [x] S-294 (medium, P-A, A5): the fix of S-273 moves the window of each period after the first by the grace period.
  `access_confirmations` has one row for each entry, so a confirmation in the first days of a period (in the grace
  period of the period before) replaces the confirmation of the period before and counts only for it: an owner who
  confirms once in each period, as the documentation says, sees the roles lapse. Fix: the windows of before (the
  period and its grace period); a confirmation in the grace period of the period before that has no confirmation is
  late for that period: it is recorded at the last millisecond of that period, so it does not count for the next
  one. The gate `check/fixes-0.44`. Tests: confirmations at day 10 and day 30.5 (period 30 days, grace 2 days) keep
  the roles at day 63; S-273 still holds.
  Done: `confirmationTime` in `confirmAccessEntry`, and the windows of before in `lapseReviews`. Tests: fsm
  TestAccessReviewEachPeriod (failed before), TestAccessReviewOnePeriod.
- [x] S-295 (medium, P-DOC, A4): `magrathea join -request` through the agent (macOS, Alpine, and each `magrathea-join`
  of systemd, the packages and NixOS) shows only the titles of the required documents and never asks; with
  `-accept-documents` the device signs the acceptance of texts that the user did not see. `doc/user/join.md` and the
  help of the flag say "shows them and asks". Fix: with `-accept-documents`, the engine shows the text of each
  document before the request; the documentation and the help say the behavior through the agent. Tests: onboard.
  Done: `Callbacks.Documents` gets the texts (`onboard.DocumentText`); with the acceptance, the engine tells each line
  (through `cleanUI`); `doc/user/join.md`, the help and the changelog. Tests: onboard TestCommandLineMethod.
- [x] S-296 (medium, P-DOC): `doc/admin/hooks.md` says that the `interface` of the input of a hook on macOS is the
  `utun` device of Nebula; on macOS the agent does not know the device (`TunDev` is empty), and the input has no
  `interface`. A `pfctl` hook on that field loads wrong rules. Fix: the documentation (the hook finds the device by
  the overlay address). Tests: none (docs).
  Done: `doc/admin/hooks.md` (no `interface` on a Mac, and how a hook finds the `utun` device).
- [x] S-297 (low, P-OPS): the root child `magrathea hooks` of `magrathea service -hooks` has no parent-death signal,
  and the return after a failed restart of the agent stops Nebula but not the hooks: on Alpine a restart of the
  service gives a second runner, and each hook runs two times. Fix: the stop of the hooks on each return, and
  `Pdeathsig` as for the agent. Tests: cmd/magrathea.
  Done: `serviceHooks.command` with `serviceRootAttr` (Linux: `Pdeathsig`; macOS: launchd stops the process group),
  and `hk.stop()` before the error return. Tests: cmd/magrathea TestServiceHooksEnd.
- [x] S-298 (low, P-AUTHN, A2): `magrathea join -fingerprint ":"` passes the hex check (empty after the
  normalization); through the agent the engine compares nothing, and the CLI answers the confirmation "yes". Fix: an
  empty fingerprint is refused. Tests: cmd/magrathea.
  Done: the check of `-fingerprint` in `magrathea join` refuses an empty value after the normalization. Tests:
  cmd/magrathea TestJoinFingerprint.
- [x] S-299 (low, P-I, A4): the limit of the expiry of S-280 (`expires_ms - created_ms`) overflows for a
  `created_ms` near the minimum of int64: the proposal never expires. Fix: a negative `created_ms` or an expiry
  before the creation is refused (the gate `check/fixes-0.44`). Tests: fsm.
  Done: `proposeChangeSet` refuses a negative `created_ms` or an expiry before it with the gate. Tests: fsm
  TestS299ExpiryOverflow (failed before the fix).
- [x] S-300 (low, P-ACC): the audit record of S-205 names the author as the actor of each proposal that is rejected
  after the replace, also of a proposal that an approver rejected at the same time. Fix: only a proposal without a
  rejection of an approver gets the record. Tests: none that shows the race; the code path in admin.
  Done: `replacedProposals` (rejected, and no rejection in `change_set_approvals`). Tests: server
  TestReplacedProposals (failed before: no such check), admin TestProposerAPI.
- [x] S-301 (low, P-DOC): through the agent, `-no-browser` (or no display) starts the device grant or the edge, not
  the printed link of the help. Fix: the help and the documentation say it. Tests: none (docs).
  Done: `doc/user/join.md` and the help of `-no-browser`.

## The security round of 2026-12-13, third part (SR-2026-12-13c; question 454)

The sixteenth round with the skill `security-round`, the round of release 0.45, the soft release (plan 48; auto
mode). Baseline: `286d3e43` (v0.44.0); HEAD `5956ebd1`. Five reviewers (areas A to E). Verdict: **home lab** (no
change); the maturity table has no change. Found: no critical, 1 high, 3 medium, 10 low with an ID, info; none
rejected (merged: the window of the tray after a join B-02, C-01, E-02; the landing page C-02, E-01). All findings go
into 0.45: the release is not tagged; S-302 and S-303 change a result of the state machine (the gate
`check/fixes-0.45`). Decision by the agent (auto mode, SR-2026-12-13c), question 454. The report stays in
`.cache/security-round/SR-2026-12-13c/`. Info: the signer does not compare the kind of an entitlement (A-04, no effect
today); one approval that is no longer valid blocks later approvals (A-05); `install` handles only the tray of the
user at the screen (B-04, documented); the real launchd behavior has only `darwin-level-b` and tests by hand (B-05);
no ruleset for `release-*` and `gh-pages` (D-06); the labels of Renovate (D-07); plan 39 has no text for the landing
page and the tray of all users on macOS, and the status texts do not name 0.45 as the soft release (E-03, E-04: the
status commit); the backlog has no change (E-05).

- [x] S-302 (high, P-A, A4): the limit of S-280 (10 open proposals of a user) counts only the proposals on the
  current revision, and a user without a role makes a new revision alone (a rename of the own device). The rows of
  the older revisions stay in the state for all time: the state of all nodes grows without a bound. Fix: with the gate
  `check/fixes-0.45`, a new proposal of a user first deletes the dead proposals of this user (an older revision or
  expired: nobody can approve them; only their approvals refer to them), then counts all open proposals of the user.
  Tests: fsm (the reviewer's test of 5 rounds).
  Done: `pruneUserProposals` and `checkUserProposals` (all revisions) with the gate; `doc/admin/changes.md`. Tests:
  fsm TestS302ProposalLimitAcrossRevisions (failed before: 50 rows).
  Correction (the full check of 0.45, admin TestRebase): the first fix also deleted the proposals in conflict at each
  new proposal: a rebase lost the old change set, and the other proposals of the user in conflict went without a
  trace. Now only the expired ones go; a proposal in conflict counts in the limit until its author withdraws or
  rebases it, and `Rebase` withdraws the old one first (else a rebase at the limit is refused). Tests: fsm
  TestS302ProposalLimitAcrossRevisions (failed with the first fix: 1 row, want 10), admin TestRebase (a rebase at
  the limit; failed before the change of `Rebase`).
- [x] S-303 (medium, P-AUTHZ, A5): a change set of a proposer is approved with the step-up of the approvers only; the
  approval that takes the place of the author does not need the step-up of the author of the approval table (for
  example `-step-up passkey`). Fix: with the gate, each approval of a proposer change set needs the stronger one of
  the two levels. Tests: fsm.
  Done: `settle` with the gate; plan 43 §6.4, `doc/admin/changes.md`. Tests: fsm TestS303ProposerAuthorStepUp
  (failed before: applied without a passkey).
- [x] S-304 (medium, P-C, A4): `GetChangeSet` reads `author_user_id` into a string; for a change set of a proposer
  it is NULL, the scan fails, and the refusal is skipped: a member without a reading role reads the change set and
  its review. Fix: fail closed (`coalesce`, each error refuses). Tests: admin (through the API).
  Done: `GetChangeSet` reads `coalesce(author_user_id, '')` and refuses on each result other than the own change
  set (no row: NotFound). Tests: admin TestProposerAPI (a member reads the proposal of the proposer: failed before).
- [x] S-305 (medium, P-DOC, A10): three public channels have no documented check against the offline release key:
  the APK (`doc/user/android.md`), the Homebrew tap (brew checks only the checksum of the formula) and the NixOS flake
  (`<repository URL>`, no comparison with the commit of the signature). Fix: the documentation. Tests: none (docs).
  Done: `doc/user/android.md` (minisign and the line of the APK), `doc/installation.md` (Homebrew: the checksum of
  the formula against the checked `SHA256SUMS`; NixOS: `github:scm2342/magrathea/v<version>` and the locked commit
  against the commit of the signature).
- [x] S-306 (low, P-A): the `Joined` function of a replaced join GUI of the tray takes the stop function of the new
  GUI: a click in the 2 s after a join stops the new GUI. Fix: the stop only when the GUI is still this one. Tests:
  cmd/magrathea.
  Done: `stopGUIOf`. Tests: cmd/magrathea TestTrayJoinedStopsOnlyItsGUI (failed before: no such check).
- [x] S-307 (low, P-AUTHZ, A1 with the base): the landing page `<base>/oidc/landing` needs no cookie and takes the
  target and the texts from the caller: who knows the base opens each GET page with the cookie and caller texts.
  Fix: a single-use ticket of the callback. Tests: gui.
  Done: a single-use ticket (`landingTicket`); the URL has only `t`. Tests: gui TestOidcLoginGUI (failed before:
  the URL had `to` and `notice`).
- [x] S-308 (low, P-OPS, A7b): `sudo magrathea install -bin-dir` checks the folders after `EvalSymlinks`, but the
  plists, the copy and the link get the path with the links (an incomplete fix of S-185). Fix: the resolved path, and
  an absolute `-bin-dir`. Tests: cmd/magrathea.
  Done: `installBinDir`; uninstall resolves the folder too. Tests: cmd/magrathea TestInstallBinDir (failed before:
  no such function).
- [x] S-309 (low, P-DOC): the LaunchAgent of all users and the entry of `-install-autostart` have the same label:
  `install` replaces the tray of the user (its flags go), and `launchctl disable` stops both. Fix: the entry of the
  user gets its own label, and the documentation says what `launchctl disable` does. Tests: cmd/magrathea.
  Done: `org.magrathea.tray.user`, `overrideSystemTray`, the hint and the docs. Tests: cmd/magrathea
  TestOverrideSystemTray, TestTrayAgentPlist (failed before: no such label).
- [x] S-310 (low, P-DOC): the IdP-only login page says "only with <IdP>" also with `oidc.local_credentials permitted`
  for a user without a password, and hides a passkey that the node accepts. Fix: the text and the passkey follow the
  setting. Tests: gui.
  Done: `loginPage.Refused`. Tests: gui TestLoginIdpOnly (failed before: "only with" for a permitted setting).
- [x] S-311 (low, P-DOC): the hint of `tray -remove-autostart` and `doc/installation.md` give `Hidden=true` without
  the group `[Desktop Entry]`. Fix: both lines. Tests: cmd/magrathea.
  Done: the hint and the docs. Tests: cmd/magrathea TestAutostartHint (failed before: no `[Desktop Entry]`).
- [x] S-312 (low, P-DOC): `README.md` says that the Nebula patch is not reported upstream; it was (question 130).
  Fix: the text. Tests: none (docs).
  Done: the text of `README.md`.
- [x] S-313 (low, P-DOC): `doc/user/android.md` says "Not tested on a phone yet". Fix: the text. Tests: none (docs).
  Done: the text (one phone, `adb install`).
- [x] S-314 (low, P-DOC): the table "Remove Magrathea" says that `apt purge magrathea` deletes `/etc/magrathea`;
  only the files of a declarative join go (`hooks.d` stays). Fix: the text. Tests: none (docs).
  Done: the row of the table.
- [x] S-315 (low, P-DOC): `doc/README.md` says "three ways" (the table has five); "Get the release" has no URL of the
  releases. Fix: the texts. Tests: none (docs).
  Done: "the ways"; the URL of the releases page.

## The security round of 2026-12-14 (SR-2026-12-14; question 459)

The seventeenth round with the skill `security-round`, the round of release 0.46 (auto mode). Baseline: `9737d9ea`
(v0.45.0); HEAD `6788e37d`. Five reviewers (areas A to E). Verdict: **home lab** (no change); the maturity table has
no change (release and supply chain and dependency hygiene are better inside level 3: the image on ghcr.io with a
signed digest, all Go modules current, the old spike modules deleted). Found: no critical, 1 high, 3 medium, 10 low
with an ID, info; none rejected (merged: the command `backup status` A-02, C-07, D-04; the post-quantum recipients
without the gate A-03, D-05, E-01; the IdP texts and links C-03, C-04). All findings go into 0.46: the release is not
tagged; S-316 changes a result of the state machine (the gate `check/fixes-0.46`), so 0.46 is a security release and
0.45 gets no patch release (§6: a fix that changes the state goes into the next minor release). Decision by the agent
(auto mode, SR-2026-12-14), question 459. The report stays in `.cache/security-round/SR-2026-12-14/`. Info: the TUI
color variable has no lock (C-09; Update and View run in one goroutine); the import host `charm.land`, two
pseudo-versions, the edge image only for x86_64, no test of the real push (D-06, E-05); the update of all modules was
one commit without a recorded review, no Renovate cycle yet (E-02); plan 39 has no row for ghcr.io and no text for
"store now, decrypt later" (E-03: fixed with the docs).

- [x] S-316 (high, P-A, A4): the fix of S-302 counts and prunes only open proposals. The author can reject the own
  proposal; the row (`rejected`) stays, and the server has no rate limit for `SubmitChangeSet` and `ApproveChangeSet`: a
  member who proposes and withdraws in a loop grows the state of all nodes without a bound (about 42 kB for each round).
  Fix: with the gate `check/fixes-0.46`, a new proposal of a user deletes the own proposals that only the author decided
  (withdrawn) and the limit counts them; a rate limit for each user on the two calls in the server. Tests: fsm (the
  reviewer's test: 50 rows after 50 rounds), server (the rate limit). Done: with the gate, a new proposal keeps the
  newest 10 withdrawn proposals of the user (a proposal that another user decided stays); the server limits the two
  calls to 120 for each user at once, then one each second (`TestS316WithdrawLoop`, `TestS316ChangeRateLimit`).
- [x] S-317 (medium, P-AUTHN, A8): `magrathea join <domain>` prints the network, the display name and the methods of the
  unsigned discovery document raw before the confirmation: the host of the document forges the fingerprint lines. Fix:
  `textsafe.Clean` on each field. Tests: cmd/magrathea. Done: `discoveryLine` and `ErrManyNetworks` clean each field
  (`TestS317DiscoveryLine`, `TestS317ManyNetworks`).
- [x] S-318 (medium, P-I, A3): `magrathea admin debug` writes the data of the device raw to a terminal and the refusal
  text of the device raw to stderr; the TUI puts the refusal text raw into the status line. Fix: clean each line when
  stdout is a terminal (raw into a file or a pipe), clean the refusal text. Tests: cmd/magrathea, tui. Done: the CLI
  cleans each line of the data on a terminal (a file or a pipe gets it unchanged); the CLI, the TUI and MCP clean the
  refusal (`TestS318DebugData`, `TestS318Refusal`, `TestCleanLines`).
- [x] S-319 (medium, P-OPS, A10): the Helm chart pulls `ghcr.io/scm2342/magrathea-edge:<version>` by its tag when
  `image.digest` is empty: a plain `helm install` trusts the registry account, not the release key (question 455 said
  that the chart pins the digest). Fix: the chart refuses an empty digest, unless the admin sets `image.unpinned: true`
  (for example an own registry). Tests: helm-lint. Done: the chart fails without `image.digest` unless `image.unpinned:
  true`; the VM test `edge-k3s` sets it (helm-lint).
- [x] S-320 (low, P-DOC, A4): without the gate `check/pq-backup` (an older node) the network accepts only X25519
  recipients, but the docs, the usage texts and the warning of `backup show` ask only for `age1pq1…`, and the refusal
  does not name the gate. Fix: the warning only with the gate; the refusal names the gate; the docs tell it. Tests: fsm,
  server. Done: the warning only when the gate is recorded; the refusal names the gate; `server-nodes.md` tells the
  order (`TestBackupRecipientsPostQuantum`, `TestBackupScheduler`).
- [x] S-321 (low, P-DOC): `doc/admin/server-nodes.md` and `CHANGELOG.md` name `magrathea admin backup status`; the
  command is `admin backup show`. Fix: the docs. Tests: none (docs). Done: `server-nodes.md` and `CHANGELOG.md` name
  `admin backup show`.
- [x] S-322 (low, P-A, A7a): the fix of S-164 skips a range of `/etc/subuid` whose user name is not in `/etc/passwd`
  (sssd, LDAP, systemd-homed: no cgo): its subordinate UIDs still count one by one. Fix: a range with an unknown user is
  one bucket. Tests: agent. Not fixed: ranges that are not in the file (`subid: sss`, systemd-nsresourced). Done: the
  range of an unknown name is one bucket, its start (`TestSubUIDOwners`).
- [x] S-323 (low, P-A, A7a, A7c; plausible): the DNS forwarder has no bound: each query in the mode `full` starts
  goroutines and sockets for up to 3 s (`zone.Forward`), and the Android core starts a goroutine for each query and has
  no limit of NAT entries. Fix: a limit of the forwards at the same time (SERVFAIL over it) and of the NAT entries and
  answers of the Android core. Tests: zone, mobile. Done: `zone.Forward` runs at most 256 queries at the same time; the
  Android core keeps at most 1024 NAT entries and 64 answers in progress (`TestS323ForwardLimit`, `TestS323Bounds`).
- [x] S-324 (low, P-I, A6, A9): the CLI prints the user code, the verification link and the link of the IdP raw (`login
  -idp`, `join -idp`), and opens the link without `onboard.SafeLink` (S-59 and S-136 fixed the engine and Android). Fix:
  clean the texts; `openBrowser` opens only a safe link. Tests: cmd/magrathea. Done: `showLoginLink` and
  `showDeviceCode` clean the texts; `openBrowser` refuses a link that is not `onboard.SafeLink` (`TestS324IdPTexts`).
- [x] S-325 (low, P-DOC): the TUI shows a debug answer and the text of a document as one cut line (`textsafe.Clean` runs
  before the split at new lines). Fix: split, then clean each line. Tests: tui. Done: `textsafe.CleanLines`
  (`TestS325Lines`).
- [x] S-326 (low, P-C, A7a; plausible): "add device" in the TUI writes the join file with `os.WriteFile` to a
  predictable name in the current directory: in a shared directory another user can make the file first and read the
  token. Fix: `O_CREATE|O_EXCL`, mode 0600. Tests: tui. Done: `O_CREATE|O_EXCL`, mode 0600 (`TestAddDevice` with a
  link).
- [x] S-327 (low, P-OPS): `release publish` pushes the image after the GitHub release: a token without `write:packages`
  stops the tool with a public release and no image. Fix: the checks of the image and the login before the release.
  Tests: release-tool-rules (the order). Done: `image_prepare` (the image, its rule, the login) runs before `gh release
  create` (release-tool-rules: the order).
- [x] S-328 (low, P-SUPPLY, A10): `image_push` takes each error of `skopeo inspect` as "the tag does not exist" and
  pushes: the control "a version tag does not change" fails open (the pattern of S-293). Fix: push only when the
  registry answers "manifest unknown"; else stop. Tests: release-tool-rules. Done: `absent_rule` accepts only `manifest
  unknown` or `name unknown` (release-tool-rules: `check-absent`).
- [x] S-329 (low, P-I): `agekey.Short` cuts by bytes: a refusal reason with a recipient that is not valid UTF-8 goes
  into the state and the error. Fix: cut by runes, clean. Tests: agekey. Done: `Short` cuts by runes and cleans
  (`TestS329Short`).
- [x] S-330 (info; a regression of the TUI on v2, question 458): the space key has the name `space` in Bubble Tea v2:
  three cases `" "` (page down in the review, the help and the output) no longer act. Fix: `space`. Tests: tui. Done:
  the key `space` in the help, the palette and the output screens (`TestS330Space`).

## The security round of 2026-12-15 (SR-2026-12-15; questions 477 and 478)

The eighteenth round with the skill `security-round`, the round of release 0.47 (auto mode; the owner asked for it
before the tag). Baseline: `92e401df` (v0.46.0); HEAD `80111627`. Five reviewers (areas A to E). Verdict: **home
lab** (no change); the maturity table has no change (tests lower inside level 3: the new principal has fewer negative
tests; the threat model better inside level 3: A11 in plan 39 with the code). Found: no critical, 4 high, 12 medium,
14 low with an ID, info; none rejected (merged: the session of the operator A-03, B-02; the device of a proxy A-04,
B-04; the unknown key ID A-08, E-05; the operator on a wrong namespace B-12, D-04; the key report C-05, E-04; the
stale text D-06, E-06). All findings are in the code of plan 56, which only 0.47 has (not tagged): all go into 0.47
(§6). Decision by the agent (auto mode, SR-2026-12-15), question 477. The report stays in
`.cache/security-round/SR-2026-12-15/`. Info: the proxy ignores `key_rotation_ms` (B-13); the standard has no A11
(C-06, E-07: question 478); the VM test `k8s-services` has only the positive path (D-07, E-03); gVisor is in the full
binary (D-08); the full check of `bf717f97` was not green (E-01: the status commit says too much; the check runs again
after the fixes); no runbook for a cluster (E-08); the backlog (E-09).

- [x] S-331 (high, P-AUTHZ, A6): `EnrollProxy` puts the ServiceAccount token of a proxy into the node command
  `ENROLL_K8S_PROXY`. Each node reads it in the Raft log while it is valid, and the signer of each node issues a
  certificate for each key with a valid token (its replay memory is local). One compromised server process takes each
  proxy that enrolls at any node. Fix: the signer of the node that gets the call checks the token and signs a statement
  of the enrollment (publication, keys, the canonical token hash, `iat`) with a purpose that only this check gives; the
  command has the statement, not the token; the state machine checks the statement. Tests: signer, server, fsm. Done:
  the signer call `AttestK8s` checks the token and signs the statement `K8sEnrollment` (purpose `k8s-enrollment`);
  `EnrollK8sProxy` has it in place of the token (field 6 reserved); the state machine checks the signature of an active
  node, the publication, its ServiceAccount and the keys; the signer binds each used token to one Nebula key, and issues
  only for it. Tests: `TestGuardAttestK8s`, `TestK8sEnrollProxy`, `TestK8sService`.
- [x] S-332 (high, P-AUTHN, A6): the replay checks of the node, the signer and the state machine hash the token text,
  and one signed token has many texts (base64url that is not strict, ECDSA with a high s); the state keeps only the last
  hash. With S-331 a node puts its own key into the state. Fix: the replay key is the hash of the signed part; strict
  base64url; ES256 only with a low s; the state refuses a token whose `iat` is not later than the `iat` of the last
  enrollment. Tests: k8stoken, fsm. Done: the token part in 77200ba3 (one hash of the signed part, strict base64url; a
  high s stays permitted: Go and Kubernetes do not make a low s, and the hash does not cover the signature); the state
  keeps `token_iat_ms` (migration 75) and refuses the same token and an older one. Tests: `TestS332OneTokenOneHash`,
  `TestK8sEnrollProxy`.
- [x] S-333 (high, P-AUTHZ, A6): a `K8sSession` is only the signature of one active node (a free purpose of the signer):
  one compromised server process acts as the operator of each cluster, unpublishes all Services, and changes the
  ServiceAccount of a publication to a ServiceAccount whose token it has (also the operator's); the login token of the
  operator passes the token check of a proxy. Fix: the login of the operator is a node command with the token; the state
  machine checks the token and keeps the session key; `K8S_REQUEST` needs a session in the state; `k8s-session` is no
  free purpose. The ServiceAccount of a publication is `mg-<publication>` and not the operator's, and it does not change
  while the publication has a device. Tests: fsm, signer, server. Done, with another design than the fix above: the
  session is not a node command; the signer signs it (`AttestK8s`) only with a valid token of the operator and the
  entitlement of the cluster (the new kind `k8s-cluster`, signed by the voters), and `k8s-session` is not in
  `NodePurposes`. The state machine accepts only the ServiceAccount `mg-<publication>` for a proxy (thus never the
  operator's); its UID can change (the operator makes a lost ServiceAccount again). Tests: `TestGuardAttestK8s`,
  `TestPurposes`, `TestK8sEnrollProxy`.
- [x] S-334 (high, P-AUTHZ, A6): the proxy applies the configuration of the first node that answers: no agreement of a
  second node (ADR-0043), no version check, and `CheckDevice` accepts `host: any`. Fix: the proxy uses the agreement of
  the agent (a second node with the same agreement hash, unless one node or the agreement is off) and refuses a lower
  version; `CheckDevice` refuses `host: any` and `group: any` inbound. Tests: k8sproxy, nebulacfg. Done: the proxy asks
  the other nodes of the manifest (`agreed`, the union of the blocklists) and refuses a lower version; `CheckDevice`
  refuses `host: any` and `group: any` inbound (the compiler makes them only outbound). Tests: `TestAgreement`
  (k8sproxy), `TestRefused`.
- [x] S-335 (medium, P-AUTHZ, A5): `SetDeviceGroups`, `SetGroupMembers` with devices and `RenameDevice` accept the
  device of a proxy: a group that is a source of the policy goes into its certificate. Fix: the state machine refuses
  these operations for the device of a proxy (the publication gives its groups and its name). Tests: fsm. Done:
  `notK8sProxy` in `SetDeviceGroups`, `RenameDevice` and `SetGroupMembers`; `SetGroupMembers` keeps the proxies of a
  group (a proxy in the list must be a member already). Tests: `TestK8sEnrollProxy`.
- [x] S-336 (medium, P-A, A4): `matchPattern` is exponential in the number of `*`: a pattern of the scope and one
  request of the operator stop the apply loop of all nodes. Fix: a linear matcher. Tests: fsm (a pattern with 30 stars
  in less than a millisecond). Done: the greedy match with the last star. Tests: `TestS336MatchPattern`.
- [x] S-337 (medium, P-A): a queued `ENROLL_K8S_PROXY` that applies after 10 minutes is rejected by the freshness rule.
  Fix: with S-331 and S-332 the order of `iat` protects the replay; the command is accepted while its statement is not
  older than the publication's last enrollment. Tests: fsm. Done with S-331: `ENROLL_K8S_PROXY` has no freshness rule.
  Tests: `TestK8sEnrollProxy` (a queued command 15 minutes later).
- [x] S-338 (medium, P-I, A6): the proxy and the operator take the manifest chain only at the enrollment: a removed node
  stays trusted, a new CA is not known. Fix: the proxy and the operator follow the manifest chain of the network as the
  agent does. Tests: k8sproxy, k8soperator. Done: the proxy asks for newer manifests each 10 minutes (`followManifests`,
  a new CA bundle reloads Nebula); `GetCluster` has the manifest chain, the operator verifies it from the fingerprint;
  both use only the TLS pins of the chain once they have it. Tests: `TestFollowManifests` (k8sproxy, k8soperator).
- [x] S-339 (medium, P-A, A3): the forwarder of the proxy has no limit of connections and no idle timeout. Fix: a limit
  of open connections for each proxy and an idle timeout. Tests: k8sproxy. Done: at most 1024 open connections for each
  proxy (a connection over it ends at once), and an idle time of 30 minutes over both directions (technical defaults,
  decided by the agent). Tests: `TestForwardLimits`.
- [x] S-340 (medium, P-A, A3): the limit for each source address counts before the token check: a pod behind the same
  address stops the operator and the enrollments. Fix: the source limit counts only refused calls; valid tokens have the
  limits of the cluster and the publication. Tests: server. Done: no limit before the token check; `k8sSourceLimit`
  counts only refused calls (also a bad session or a missing cluster or publication). Tests: `TestK8sLimits`.
- [x] S-341 (medium, P-ACC, A9): a refused token of a cluster makes no audit event and no metric (only an unknown key
  ID). Fix: an audit event (with a rate limit for each cluster) and a counter for each refused token. Tests: server.
  Done: the metric `magrathea_k8s_tokens_refused_total` (label `cluster`) for each refused token; the audit event
  `k8s.token_refused` with the limit `k8sAudit` (10 in an hour for each cluster and kind). Tests: `TestK8sLimits`.
- [x] S-342 (medium, P-A, A9): publish and unpublish cycles keep one address of the pool for each cycle (until the
  expiry of the certificates): `max_services` does not limit the pool. Fix: the publications of a cluster count with the
  addresses that wait for their release; the limit refuses a new publication over two times `max_services`. Tests: fsm.
  Done: `publishService` counts the addresses of the revoked devices of the cluster (no owner user, the profile of the
  cluster) that wait for their release; the publications and these addresses together stay below two times
  `max_services`; `TestS342ReleasingAddresses`.
- [x] S-343 (medium, P-AUTHZ, A9): the approval of a waiting publication is blind: no review line shows the request, the
  CLI does not show it, and the client submits the newest request without a comparison with the asked Service. Fix: a
  review line for `PublishService` (the cluster, the Service, the names, the groups, the ports); `K8sServiceOp` compares
  the request with the asked Service; the CLI shows the waiting request; the web GUI sends the hash of the shown
  request. Tests: fsm, admin, gui, cmd/magrathea. Done: the review of an approval has the line "the approval publishes
  the Service …" (the names, the ports, the groups, the ServiceAccount); `admin.K8sRequestHash` is the short hash of a
  waiting request; `K8sServiceOp` takes the waiting request of the asked Service only, and with a hash only that
  request; `admin k8s service show` prints the waiting request with its hash, and `approve` needs `-request <hash>`; the
  web GUI shows the hash and sends it. MCP does not approve. Tests: `TestK8sPublish`, `TestS343Approval`,
  `TestKubernetesPage`, `TestS343ApproveShowsRequest`.
- [x] S-344 (medium, P-I, A6): the values of the Helm chart take the network ID, the fingerprint, the endpoints and the
  pins from the node that answers; `proxyKeys` is not quoted. Fix: the values come from the identity of the agent (as
  the proposer token); the node values must be the same; all values quoted. Tests: admin. Done: `admin.K8sClusters`
  replaces the fingerprint, the underlay endpoints and the pins with the identity of the agent (`GetIdentity`); a node
  with another network ID or fingerprint is refused; without the agent socket (the web GUI of the Android app) the
  values have no network part and a comment; `proxyKeys` is quoted. `TestS344ChartNetwork`.
- [x] S-345 (medium, P-I, A6): `admin k8s cluster put` of a change sends back the whole cluster that one node returned
  (also the pinned keys). Fix: `PutK8sCluster` gets the field `keep` (the fields that the state keeps); the client sends
  only the given fields. Tests: fsm, admin. Done: `PutK8sCluster.keep` (field 15) names the fields 3 to 14 that the
  state keeps; the state machine takes them from the state (only for an existing cluster, each once, each empty in the
  operation); `PutK8sClusterOp` of a change sends the ID, the name, the given fields and `keep`. `TestS345Keep`,
  `TestK8sClusters`.
- [x] S-346 (medium, P-AUTHZ, A4): for a Service without a selector, the operator puts each address of its
  EndpointSlices into the egress of the proxy; the documented backend rule admits all proxies. Fix: the operator does
  not publish a Service without a selector (the condition `SelectorRequired`); the documented rule names the namespace
  of the Service. Tests: k8soperator. Done: the operator sets `Ready` `False` with the reason `SelectorRequired` and
  does not publish a Service without a selector (an existing publication is removed); the egress of a proxy has only the
  pods of the selector; the documented rule selects `magrathea.io/namespace`. `TestReconcile`.
- [x] S-347 (low, P-AUTHZ): an `enroll` identity rule can name the profile of a cluster: then each change set fails.
  Fix: the state machine refuses the profile of a cluster in an OIDC enrollment. Tests: fsm. Done: `EnrollOidcDevice`
  refuses the profile of a cluster. `TestS347OidcProfile`.
- [x] S-348 (low, P-A): a token with an unknown key ID writes an audit event and an alert before a signature check. Fix:
  the event and the alert have a rate limit for each cluster. Tests: server. Done with S-341: the alert of an unknown
  key ID has the same limit. Tests: `TestK8sLimits`.
- [x] S-349 (low, P-A): the key report of the operator and `k8s_pending` have no limits. Fix: at most 16 key IDs (the
  rule of `ParseJWKS`); at most `max_services` waiting requests for each cluster. Tests: server, fsm. Done: `GetCluster`
  refuses more than 16 key IDs or a key ID of more than 128 bytes; the operator sends no report for a cluster with more
  than 16 keys; `operatorPublish` refuses a new waiting request over `max_services`. `TestK8sService`,
  `TestS349PendingLimit`.
- [x] S-350 (low, P-A): a failed enrollment after the token check uses the token: the proxy waits for a new token. Fix:
  the token is used only when the enrollment applies. Tests: server. Done: the node and the signer bind a used token to
  the key of the call (`UseFor`): a retry with the same token and keys passes. Tests: `TestK8sLimits`, `TestK8sService`.
- [x] S-351 (low, P-C, A9): the reason of a waiting zone name tells a user of a namespace which names exist. Fix: one
  reason for each refused name. Tests: fsm. Done: a refused name has the reason "NameConflict: the name … is not free"
  (not what has it); a name directly in the zone that waits for an approval is checked only at the approval.
  `TestK8sPublish`.
- [x] S-352 (low, P-C): the configuration of the proxy and of the operator accepts `http://` endpoints. Fix: only
  `https://`. Tests: k8sproxy, k8soperator. Done: `ParseConfig` of both refuses an endpoint that is not
  `https://<host>…`. `TestParseConfig` (both).
- [x] S-353 (low, P-I, A9): the key IDs of the key report reach the terminal and MCP raw. Fix: the CLI and MCP clean
  each text of the node. Tests: cmd/magrathea, mcp. Done: `admin k8s cluster show` and `list_k8s_clusters` give the key
  IDs through `textsafe.Clean`; the node also refuses a key ID with a control character. `TestS353CleanKeyIDs`, the MCP
  `TestK8s`, `TestK8sService`.
- [x] S-354 (low, P-OPS): the chart makes the full Services Role in `default`. Fix: a Role in `default` only for the
  EndpointSlices and only with `proxyKeys: secret`. Tests: the check of the chart. Done: the Role of the Services is
  only in the namespaces of the values; the Role `-endpoints` in `default` has only `get` and `list` of the
  EndpointSlices, only with `proxyKeys: secret`; no EndpointSlices otherwise (S-346). The check `helm-lint`.
- [x] S-355 (low, P-OPS): the UDP egress of a proxy goes to each address; plan 56 §10 and plan 39 say that a proxy does
  not reach other pods. Fix: correct the plans (TCP only); a value for the CIDRs of the cluster goes into the backlog.
  Done: plan 56 §10 and plan 39 say that the NetworkPolicy limits the TCP egress, and that a proxy can send UDP to each
  address; the documentation says it too. Backlog: a value of the chart for the CIDRs of the cluster, to limit the UDP
  egress (a later release).
- [x] S-356 (low, P-A): the three rate limits of `K8sService` and the alert of an unknown key have no test. Fix: tests.
  Tests: server. Done: `TestK8sLimits` tests the limits of the source, the cluster and the publication, and the limit of
  the alert.
- [x] S-357 (low, P-DOC): `doc/admin/kubernetes.md` says that the operator stops on a wrong namespace; it stays not
  ready. Fix: correct the page. Done: the page says that the operator does nothing, logs the error at each comparison,
  and is not ready after 15 minutes.
- [x] S-358 (low, P-DOC): the documentation does not say that the key report is the memory of one node. Fix: correct the
  page; name the alerts. Done: the page says that the report is in the memory of the node that got it, and names the
  metric `magrathea_security_alerts_total` with `k8s_unpinned_key` and `k8s_unknown_key`.
- [x] S-359 (low, P-DOC): "Install the operator" has no `minisign` check of the digest, no source of the chart, and no
  note that the image is only for linux/amd64. Fix: correct the page. Done: the page has the git tag as the source of
  the chart, `minisign -Vm` of the digest, and the note on `linux/amd64`.
- [x] S-360 (low, P-DOC): `release/README.md` step 2 does not name the chart `magrathea-k8s`; the egress of a proxy with
  `secret`; the text of "stale". Fix: correct the texts. Done: step 2 names both charts; the page names the egress to
  the API server with `proxyKeys: secret`, and a device that was never connected is not stale.

### Later (a backlog)

- [ ] From S-355: a value of the chart `magrathea-k8s` for the CIDRs of the pods and Services of the cluster, so that
  the NetworkPolicy of a proxy limits the UDP egress to the addresses outside the cluster (Nebula and DNS). No release
  yet.

## The security round of 2026-12-15, second part (SR-2026-12-15b; question 484)

The nineteenth round with the skill `security-round`, the round of release 0.48 before the tag (question 483; auto
mode). Baseline: `53dc582d` (v0.47.0); HEAD `2faa26bf`. Five reviewers (areas A to E). Verdict: **home lab** (no
change); the maturity table has no change. Found: no critical, no high, 5 medium, 14 low, 2 info with an ID; none
rejected (merged: the pf rules of an exit node B-01, C-01; the hook that fails open B-02, C-02, D-02; the backup of the
wrapping key A-01, D-01; the procedures of a node A-02, E-03; `credential` without a TPM A-03, C-06, D-06; `chroot -G`
A-05, C-03; `uninstall` C-04, D-03; the hooks page D-04, E-04; the BSD tests D-08, E-01). All findings are in the code
of plan 57, which only 0.48 has (not tagged): all go into 0.48 (§6). Decision by the agent (auto mode,
SR-2026-12-15b), question 484, and the owner (S-366 completely in 0.48). The report stays in
`.cache/security-round/SR-2026-12-15b/`. Info without an ID: level B has only the positive path (E-05).

- [x] S-361 (medium, P-AUTHZ, A3): the pf rules of an exit node block only `self`, the private networks and the network
  of the NAT interface; the nft rules block each network of the routing table (F27), and `doc/admin/routing.md` says
  it for all systems. A public network on another interface of the host (a global IPv6 LAN, a DMZ) is open to the users
  of the exit node. On FreeBSD, `natInterface()` takes the group `egress` (which FreeBSD does not have) when `route`
  fails. Fix: `gateway rules -format pf` writes the networks of the interfaces of the host (not the Nebula device)
  into a table `<magrathea_local>` and blocks it; on FreeBSD without a default route it stops with an error. Tests:
  gateway, cmd Done: `gateway.HostNetworks` (without the overlay, the loopback and the
  link-local networks), the table and its block rule; `natInterfaceOf` stops without a default route on FreeBSD;
  `routing.md` names the limit (the static routes). Tests: `TestPFExitLocalNetworks`, `TestNatInterfaceOf`.
- [x] S-362 (medium, P-DOC, A1, A3): the documented pf hook fails open: an error of `gateway rules` gives `pfctl` an
  empty input (an empty anchor; the status of the pipe is the status of `pfctl`); the anchor is empty after each boot
  until the first hook event; the pf section has no base rules that fail closed; a failed `ifconfig … group magrathea`
  is only a log line. Fix: the example loads the rules only after `gateway rules` succeeded; base rules in `pf.conf`
  before the anchor (`block on magrathea`); `magrathea nebula` stops when it can not put its device into the group.
  Tests: a run of the example hook with a failing `magrathea`; level B (the block before the first hook). Done: the
  hook loads only after a success; the base rules `block on magrathea`, `pass in on magrathea to (magrathea)`, `pass out
  on magrathea from (magrathea)` (the own overlay traffic passes while the anchor is empty); `pfGroup` stops
  `magrathea nebula`. Tests: `TestPFHookFailsClosed`, `TestPFGroup`; level B of OpenBSD and FreeBSD with the base
  rules (the site is blocked while the anchor is empty, the overlay of the host operates).
- [x] S-363 (medium, P-DOC, A3): a BSD server node as a gateway or an exit node: `routing.md` says that its
  `magrathea nebula` sets the forwarding and the table "as on a device" (on the BSDs the mode is `off`); `install
  -server` has no hooks; `gateway rules` reads the file of a device and says "this host is not a gateway". Fix:
  `gateway rules` also finds the file of a server node; `routing.md` names the way of a BSD node (the rules by the host
  admin, loaded again after a change; not tested) and the log file. Tests: cmd. Done: `routingFile` falls back to
  `<server dir>/nebula/current/routing.json`; `routing.md` (Linux only for the table; the BSD way with cron, not
  tested). The owner chose this way (question 484). Tests: `TestRoutingFile`.
- [x] S-364 (medium, P-DOC, A6): `doc/installation.md` says to keep the wrapping key of a BSD node in the host backup;
  with `keys/` in the same folder a backup has all keys of the node. `server-nodes.md` says "do not back up the
  signer". Fix: one rule (no backup of the signer folder; a lost wrapping key is a lost node: remove it and join it
  again); the error text of `ensureWrappingKey`. Tests: cmd (the error text), userdocs. Done: `doc/installation.md`
  says not to back up the folder of the signer; the error says that the keys are lost and that the node joins again.
  Tests: `TestServerServicePlan`, `TestNoBackupOfSignerKeys`.
- [x] S-365 (medium, P-DOC, A6): the procedures and claims of `server-nodes.md` and the runbooks are only true on Linux
  (systemctl, the users `magrathea`, `/var/lib`, "the signer has no network", the group `magrathea-backup`); `signer
  -dir` has the Linux default on each system; after the status 78 the BSD service needs a restart. Fix: the default of
  `signer -dir` for each system; a section of the procedures of a BSD node in `doc/installation.md` (the users, the
  folders, the commands, the restart, the signer without a sandbox, the spool folder, FreeBSD 14 not tested). Tests: cmd.
  Done: `defaultSignerDir` and `defaultSignerSocket` for each system; the section "The procedures on a BSD node" with
  a table of the replacements; `server-nodes.md` refers to it. Tests: `TestSignerDefaults`, `TestBSDPaths` (level A).
- [x] S-366 (low, P-OPS): the signer reports `credential` also when systemd seals the wrapping key only with the host
  key (no TPM); the list warns only for `file` and `none`. Fix (0.48, the owner, question 484): a value `host` as on a
  device (ADR-0062) for a credential without a TPM, with a warning; the state machine accepts it behind a gate. Done:
  `signer -make-wrapping-key` seals explicitly and writes `key-protection` (`tpm` or `host`; for an older credential the
  seal of the host), the unit runs also without the file; the signer reports `host` without `tpm`; the state machine
  accepts `host` behind `check/key-protection` (new in 0.48); the warning of the node list; `server-nodes.md`. Tests:
  `TestSignerFilesProtection`, `TestMakeWrappingKeySeal`, `TestNodeKeyProtection` (fsm, server); the VM test
  `e2e-basic` (the seal `host`).
- [x] S-367 (low, P-AUTHZ, A6): `chownTree` (root, before each start of the signer) changes the owner of each entry; a
  hard link of the signer user to a system file (no `protected_hardlinks` on the BSDs) gives it the file. Fix: skip a
  regular file with more than one link, and each entry that is not a regular file or a folder. Tests: cmd. Done:
  `chownTreeWith` with `linkCount`. Tests: `TestChownTreeHardLink`.
- [x] S-368 (low, P-AUTHZ, A1): FreeBSD `chroot -u -g` without `-G` keeps the groups of root (`wheel`, `operator`) in
  `magrathea-server-init` and `-join`. Fix: `-G _magrathea_server`. Tests: cmd. Done: `asServerUser`. Tests: `TestRCServer`.
- [x] S-369 (low, P-A, A6): the import before each start of the signer has no timeout, and `Import` reads a FIFO of the
  server user for ever: the supervisor stops. Fix: `Import` opens only regular files (non-blocking); a timeout for the
  step before the start. Tests: signer, cmd. Done: `readRegular` (non-blocking, only a regular file); the import of the
  supervisor of the BSDs has a limit of 2 minutes. Tests: `TestImportFifo`.
- [x] S-370 (low, P-DOC): the status through the agent socket (web GUI, TUI, MCP) on OpenBSD always says that the
  names of the zone do not resolve: the agent can not run `unbound-control` (pledge, unveil). Fix: the keeper of
  `magrathea nebula` writes its result into a status file, and the agent of the BSDs reads it. Tests: hostdns, agent. Done:
  `hostdns.StatusFile` (`dns-status.json` in the runtime folder, at most 2 minutes old), `CheckStatus` in the status
  of the agent. The owner chose it (question 484). Tests: `TestUnboundStatus`.
- [x] S-371 (low, P-OPS): OpenBSD has no parent-death signal: after a `kill -9` of the supervisor its children (the
  agent, Nebula as root, the hooks) continue, and a restart starts them twice. Fix: a child of the service ends when its
  parent changes. Tests: cmd. Done: `MAGRATHEA_SERVICE_PID` for the children (the child removes it); on OpenBSD a child
  sends SIGTERM to itself when its parent changes (each 2 s). The owner chose it (question 484). Tests:
  `TestParentWatch`; level B of OpenBSD (the agent with pledge).
- [x] S-372 (low, P-I, A7a): when the S-181 check fails, the keeper removes only a zone that it added itself; a zone
  that a killed `magrathea nebula` left stays and goes to the socket of another user. Fix: also remove a forward zone of
  the name of the zone to the stub addresses. Tests: hostdns. Done: the keeper takes such a zone (`unboundHas`) before the removal. Tests:
  `TestUnboundKeeperRemovesStaleZone`.
- [x] S-373 (low, P-DOC): `doc/installation.md` says that the agent socket of the BSDs is also for "the user who
  joined"; only root and `wheel` have access. Fix: the text and the comment. Done: `doc/installation.md`, plan 57,
  `service_bsd.go`.
- [x] S-374 (low, P-OPS, A5): `uninstall -server -purge` on the BSDs does not ask for the network name; `uninstall`
  without `-server` on a node removes the binary of the node. Fix: the question of Linux (with `-yes`); `uninstall`
  refuses the role that is not installed. Tests: cmd. Done: `confirmNetworkRemoval` (shared with Linux) and `-yes` on the BSDs;
  `uninstallRole`. A node of `server join` has no network name in `node.json`: the question asks for the ID of the
  node (level B found it; on Linux too). Tests: `TestUninstallGuards`; level B of the server node (a wrong answer
  removes nothing).
- [x] S-375 (low, P-RES): `magrathea-server-init -root-key ""` (Linux and the BSDs) deletes the offline root key and
  exits 0. Fix: the script stops before `server init` when `-root-key` has an empty value. Tests: cmd (the script runs). Done:
  `contrib/bin/magrathea-server-init`, the script of the BSDs and the script of `nix/module.nix`. Tests:
  `TestServerInitEmptyRootKey` (Linux, OpenBSD, FreeBSD).
- [x] S-376 (low, P-DOC): the error of a full ID range names `_magrathea` for each user. Fix: the name of the user.
  Tests: cmd. Done: `freeSystemID(used, name)`. Tests: `TestDarwinUser`.
- [x] S-377 (low, P-DOC): `doc/admin/hooks.md` and the usage of `hooks` do not name OpenBSD and FreeBSD. Fix: the text.
  Done: the platforms, the item "OpenBSD and FreeBSD" of "Turn it on", the log; the usage of `service`.
- [x] S-378 (low, P-DOC, A2): on OpenBSD `resolvd` puts the name servers of DHCP before `nameserver 127.0.0.1`; the
  names of the zone go to the DNS of the local network. Fix: `dns.md` names `resolvd` (the DHCP option to ignore the
  DNS), not tested. Done: `dns.md` (stop `resolvd`, only `127.0.0.1`), marked as not tested.
- [x] S-379 (low, P-DOC): `CHANGELOG.md` and the status of `README.md` have no 0.48. Fix: the status commit of 0.48.
  Done: the section 0.48.0 of `CHANGELOG.md`, the status of `README.md` and `AGENTS.md`, the slides.
- [x] S-380 (info, P-SUPPLY): `check-bsd` is not in the release procedure. Fix: step 1 of `release/README.md`, and the
  record of the result in plan 14. Done: step 1 of `release/README.md` (`check-bsd` must pass, with a row in plan 14).
- [x] S-381 (info, P-AUTHZ, A6): plan 39 does not say that the server user writes the configuration of the root Nebula
  of a BSD node, and that the signer and the server have no sandbox there; texts of ADR-0087 and plan 05. Fix: the
  texts. Done: the row of plan 39 (the controls of this round and the residual risks); ADR-0087 (the command
  `check-bsd`); plan 05 (the steps of 0.48); the comment of `openbsd-image.nix`.

## The security round of 2026-12-17 (SR-2026-12-17; question 486)

The twentieth round with the skill `security-round`, the round of release 0.49 before the tag (plan 52 step l; auto
mode). Baseline: `aea525e3` (v0.48.0); HEAD `b1d28e3a`. Five reviewers (areas A to E), with the most attention on the
code of Windows. Verdict: **home lab** (no change); the maturity table has no change. Found: no critical, no high, 8
medium, 13 low with an ID, 4 info without an ID; none rejected (merged: the instances of the agent pipe B-01, C-01; the
update through Scoop C-02, D-01; the roles without a warning A-02, B-04; `wintun.dll` in the SBOM D-05, E-04; the status
texts A-04, B-07, C-06, D-04, E-05; the release procedure D-07, E-06). All findings except S-383 are in the code of plan
52, which only 0.49 has (not tagged): the fixes go into 0.49 (§6); four low findings that are not small go into the
backlog. Decision by the agent (auto mode, SR-2026-12-17), question 486; changed by the owner (2026-12-17): S-400 to
S-402 go into 0.49 too, only S-399 stays in the backlog. The report stays in
`.cache/security-round/SR-2026-12-17/`. Info without an ID: the Nebula of the service (LocalSystem) reads a
configuration that the account of the agent writes, as root reads the configuration of the agent on Linux (B-08); the
window of the tray takes the messages of each program of the desktop, but they can not select a command (C-07); no test
of a restart of Windows, a rollback or a renewal on Windows (E-07); the linter and the fuzz targets do not see the code
of Windows (E-08).

- [x] S-382 (medium, P-AUTHN, A7b): the DACL of the agent pipe gives the user who joined `GRGW`. On a named pipe
  `GENERIC_WRITE` includes `FILE_CREATE_PIPE_INSTANCE`: a program of that user can make more instances of the pipe.
  All instances have the security descriptor of the first one, so the owner check of the clients accepts them, and the
  frontend of an administrator can send a password or an invitation to a false agent (the patched Nebula avoids this
  with `pipeClientAccess`). Fix: the ACE of the user who joined has the access mask `0x120083` (read and write the data,
  read the attributes, `READ_CONTROL`, `SYNCHRONIZE`); `winpipe.Dial` asks for exactly this mask. Tests: winpipe (the
  SDDL), level A (a dial with the mask), the run `services`. Done: `winpipe.ClientAccess` in the SDDL and in `Dial`;
  plan 52 §4. Tests: `TestSDDL`; level A (`TestPipe` dials with the mask).
- [x] S-383 (medium, P-I, A3): `agent_version` and `key_protection` of the posture of a device reach the admin without a
  check (`recordPosture` cuts only the length): control characters in `admin device list`, `features` and the TUI, and
  free text in MCP; an unknown key protection shows no warning. Fix: the server takes a version only in the form of a
  version (else empty) and a key protection only from the known values (else `unknown`, with the warning of a weak
  key). Tests: server (a posture with escape sequences). Done: `validAgentVersion` and `knownKeyProtection` in the
  device list and in `ListFeatures` (also for the stored postures); `WeakKeyText` shows `unknown`;
  `doc/admin/devices.md`. Tests: `TestPostureTexts`, `TestWeakKeyText`.
- [x] S-384 (medium, P-A, A7a): when another program holds the name of the agent pipe at the start of the agent, the
  agent logs the error once and has no socket until a restart; ADR-0088 says that the agent stops. Fix: the agent tries
  the listen again every 2 s (also on Unix), and logs each failure at most each minute. Tests: agent.
  Done (the decision of ADR-0088, not a retry in the agent): on Windows a failure of the pipe of a joined device stops
  the agent with the error, and the recovery actions of the service start it again (the last one each 30 s); on Unix
  the agent logs it as before (a crash loop would also stop the management of Nebula). Plan 52 §4. Tests:
  `TestSocketFailure`.
- [x] S-385 (medium, P-OPS): the documented update through Scoop installs nothing. After the first installation
  `%ProgramFiles%\Magrathea` is in the `Path` of the computer, which comes before the shim of Scoop: `magrathea install`
  runs the installed binary, copies nothing and says "Installed". Fix: `install` from the installed binary says that it
  is the installed binary (no update) and names the command of the new binary; `doc/installation.md` and the notes of
  the manifest give the path of the binary of Scoop. Tests: cmd. Done: `install` from the installed binary prints a
  note with the command for the binary of Scoop; `doc/installation.md` and the notes of the manifest use
  `scoop prefix magrathea`. Tests: `TestSelfInstallNote`; the check `release-tool-rules`.
- [x] S-386 (medium, P-C, A7a): the mode 0600 is no protection on Windows: the link file of the web GUI, the join files
  of the TUI and of `admin`, the key of an unmanaged client and the files of `WriteFileAtomic` get only the rights of
  their folder. Fix: on Windows these files (and the folder of the link file) get a protected DACL: the user, SYSTEM and
  the Administrators. Tests: level A (the DACL of a file); `doc/frontends.md`. Done: `privfile.Restrict` (a protected
  DACL through `SetNamedSecurityInfo`; nothing on other systems) for `WriteFileAtomic` with a mode without group and
  other bits, the folder of the link file, the join files of the TUI and the file of `admin backup`;
  `doc/frontends.md`, `doc/installation.md`. Tests: `TestRestrictDACL` (level A), privfile, generation, tui, cmd.
- [x] S-387 (medium, P-OPS, A3, A7a): level C joins the real network of the owner from a VM with the public passwords of
  the test image, the password logon of sshd, and port 22 on each interface (the WFP bypass of Nebula also opens the
  overlay). A failure after the join skips "Forget network". Fix: before the join, level C sets `PasswordAuthentication
  no` and `ListenAddress` only on the address of the QEMU network; after a failure the host script runs `magrathea
  forget` through SSH; the comment of `autounattend.xml`. Tests: the check `windows-level-c-scripts`.Done: before the copy of the
  invitation, level C sets `ListenAddress 10.0.2.15`, `PasswordAuthentication no` and `KbdInteractiveAuthentication no`,
  and stops when sshd listens on another address; at the end it runs `magrathea forget -network <name>` when the
  device is still in the network, and else tells the owner to remove the device. Tests: the check
  `windows-level-c-scripts`.
- [x] S-388 (medium, P-DOC): `doc/installation.md` says that Magrathea does not change the Windows Firewall; Nebula
  installs WFP filters that let the traffic of its adapter and its UDP port pass (`tun.windows_bypass_wdf`, the
  default), so the policy of the network is the filter of the overlay. Fix: the text. Done: `doc/installation.md`
  (the filter of Nebula is on the adapter: `installInterfaceBypass` in `overlay/tun_bypass_windows.go`).
- [x] S-389 (medium, P-DOC, A10): the Scoop channel has no documented check against the key of the release (as
  Homebrew, S-305), and plan 39 says that Windows is not implemented and has no row for the bucket and `wintun.dll`.
  Fix: `doc/installation.md` (the hash of the manifest against the signed `SHA256SUMS`); plan 39. Done: the commands
  `scoop cat` and `Select-String` in `doc/installation.md`; plan 39 (the Windows item, the row of the download channels).
- [x] S-390 (low, P-OPS; B-04: medium, A-02: low – rule "hardening": the warning is information from a report of the
  device): the review warns about a platform without an exit node only for `SetSetting`, `SetExitOffer` and
  `SetPolicy`, not when a Windows or macOS device gets an exit mode through a group or a profile, or becomes an exit
  node or a route gateway. Fix: the warning also for these operations. Tests: fsm. Done: `settingWarnings` also for
  `SetDeviceGroups`, `SetGroupMembers`, `PutProfile`, `PutExitNode` and `PutRoute`, and a warning for a device of macOS
  or Windows as an exit node or a subnet gateway (`noServeSystems`); `doc/admin/routing.md`. Tests:
  `TestNoExitWarningsOtherOps`.
- [x] S-391 (low, P-OPS, A7a): `magrathea server`, `server init` and `signer` run on Windows and write the keys of a
  node with the mode 0600 (no protection there); Windows is not a server node. Fix: the commands stop on Windows.
  Tests: cmd. Done: `nodeOnly` stops each subcommand of `server` and `signer` on Windows (the flags stay for the
  completion); `doc/installation.md`. Tests: `TestNodeOnly` (also in level A).
- [x] S-392 (low, P-RES): a failure of `magrathea install` on Windows after the stop of the services leaves both
  stopped; a second update while a tray runs from `magrathea.exe.old` is such a failure (the rename). Fix: the old
  file gets a new name each time; on a failure `install` starts the services again. Tests: cmd. Done: `replaceFile`
  (the name `.old-<time>`; the old copies go when they no longer run) and `servicesStoppedFor`. Tests:
  `TestReplaceFileOldInUse`, `TestServicesStoppedFor`.
- [x] S-393 (low, P-I, A2): the NRPT rule stays after an unclean end (a power loss); until Nebula runs, the names of the
  zone go to the overlay address through the default route. Fix: the service removes the rule at its start, before it
  starts Nebula. Tests: the run `services`. Done: the service removes the rule before its loop (the function
  `stopped` of the child). Tests: level A and the run `services` (the next runs).
- [x] S-394 (low, P-RES): the change of `current` on Windows is two renames; between them the service can stop Nebula.
  Fix: the service stops Nebula for a missing configuration only after 5 s. Tests: cmd. Done: `nebulaWant` in the
  loop of the service of Windows. Tests: `TestNebulaWantGrace`.
- [x] S-395 (low, P-SUPPLY): `wintun.dll` is in the Windows zips, but not in the Windows SBOM. Fix: a component of the
  SBOM (the version, the hash of each architecture, the license). Tests: the build of the release.
  Done: the component `wintun` of `magrathea-<version>-windows.cdx.json` (the version from the name of the zip, the
  SHA-256 of the DLL of each architecture, the license, the supplier); `release.nix` checks it. Tests: the build of the
  release (the hash of amd64 agrees with the DLL of the zip).
- [x] S-396 (low, P-SUPPLY): `THIRD_PARTY_NOTICES` and `magrathea licenses` do not have the modules of the Windows
  binary (go-winio, wireguard/windows and others) and wintun. Fix: the generator reads the modules of the Windows build
  too; the license of wintun. Tests: the check `notices-up-to-date`. Done: the targets windows/amd64 and
  windows/arm64 of the generator; the embedded `wintun.LICENSE`. Tests: `TestNotices`; the check `notices-up-to-date`.
- [x] S-397 (low, P-DOC): the status of `README.md` says that there is no client for Windows; plan 39 and two
  sentences of ADR-0088 differ from the code; the user pages and some texts of the CLI do not name Windows;
  `CHANGELOG.md` has no 0.49. Fix: the texts; the status commit of 0.49. Done: the user pages, the tables of
  `doc/installation.md`, `doc/admin/dns.md` and plan 39; the five messages of the agent socket use `hint.AgentUsers`;
  macOS and the BSDs have their texts in `internal/hint` (no systemctl); the usage of `install`, `uninstall` and
  `service` names Windows; ADR-0088 agrees with the code after S-382 and S-384; README, CHANGELOG and the slides in
  the status commit of 0.49.
- [x] S-398 (low, P-OPS): the release procedure does not ask for the Windows tests (levels A and B), and plan 14 has no
  record of a run. Fix: step 1 of `release/README.md`; a row in plan 14. Done: step 1 names `check-windows` and
  `windows-level-b`; plan 14 has the rows of level A, the run `services` and level B of 2026-12-17.
- [x] S-399 (low, P-A, A7b; backlog): the connection limit of the agent pipe has one key for all users (`connKey`
  knows no user before the first request): a program of the user who joined can lock out an administrator. Fix: the
  SID of the client at the accept (the token of the process of `GetNamedPipeClientProcessId`). Not small (question
  486): the virtual account of the agent can not open the token of a process of another user, and the elevated
  administrator has the SID of the user who joined; the fix is a second pipe only for SYSTEM and the Administrators.
  Release 0.50 (question 493). Done: the agent also serves `<pipe>-admin` with the DACL of `SDDL("")` (SYSTEM, the
  Administrators of an elevated token, the owner) and its own connection limit; `winpipe.Dial` tries it first and
  takes the usual pipe after an error. A program that has the name first: the agent tries again every 10 s, and the
  administrators use the usual pipe (the case before the fix). Tests: `TestS399DialOrder`, `TestS399AdminPipe`
  (Windows level A).
- [x] S-400 (low, P-RES; 0.49, question 486): `magrathea uninstall` from the installed binary plans the removal of its file at the
  next start of Windows by the path: an installation before that start loses its binary at the start. Fix: the running
  binary gets a unique name first. Done: `removeFolderLater` (the name `.old-<time>`, then
  `MOVEFILE_DELAY_UNTIL_REBOOT`). Tests: `TestRemoveFolderLater`.
- [x] S-401 (low, P-AUTHZ, hardening; 0.49, question 486): an elevated frontend opens the link file through `ShellExecute`: the
  handler of `.html` of the user registry runs elevated. Fix: an elevated process opens no browser and prints the link.
  Done: `browserAllowed` in `openBrowser` (before the link file); the callers print the link; `doc/frontends.md`.
  Tests: `TestNoBrowserElevated` (level A).
- [x] S-402 (low, P-AUTHZ; 0.49, question 486): no test of Windows calls the agent with a token without elevation or as a second
  user after the join. Fix: the run `services` with the account `user` after a join. Done: level B (after the join,
  the account `user` gets no status; a batch logon or `runas /trustlevel` gives no token without elevation over SSH),
  and `TestClientWithoutElevation` of level A (a restricted token of the user with the Administrators "deny only"
  opens the pipe with the access of a client, and `Client` sees its SID and no administrator).

## The security round of 2026-12-18 (SR-2026-12-18; question 513)

The twenty-first round with the skill `security-round`, the round of release 0.50 before the tag (plan 58 step g; auto
mode). Baseline: `884eabc1` (v0.49.0); HEAD `d216d6bd`. Five reviewers (areas A to E), with the most attention on the
WireGuard bridge of plan 58. Verdict: **home lab** (no change); the maturity table has no change. Found: no critical,
4 high, 16 medium, 8 low with an ID, 6 info without an ID; none rejected (merged: the migration A-01, E-01; the
endpoint zone C-01, B-04; the host rule A-06, B-07; the documents B-05, E-02 and a part of A-09; the peer blocklist
B-06, E-03 and a part of A-09; the offer of a profile and the four-eyes rule A-08, D-03, E-04; the quota of the gate
C-02, D-08, E-05; the release records D-10, E-07). All findings are in the code or the documentation of plan 58, which
only 0.50 has (not tagged): the fixes go into 0.50 (§6), also the high ones (no released version has the code).
Decision by the agent (auto mode, SR-2026-12-18), question 513. The report stays in
`.cache/security-round/SR-2026-12-18/`. Info without an ID: the contacts of a bridge on a device have no signature of
the host (B-11, the accepted risk of ADR-0059); the bridge process parses the packets of the peers with
`CAP_NET_ADMIN` (B-12); the result page of the web GUI with a private key stays readable for the life of the review
(C-04, as the token of a proposer); the tests and the fuzz targets that the bridge does not have yet (E-08, E-09);
a long-lived certificate of an unmanaged gateway and a later WireGuard range (A-09, speculative).

- [x] S-403 (high, P-RES): the table `wireguard_peers` and its indexes are in the released migration 6, not in
  migration 77: a network that updates from 0.49 has no such table, and each enrollment, `device rename`,
  `unmanaged add`, `RemoveUser`, `SetPresence` off and each peer operation is rejected. Fix: the statements move into
  migration 77 (no release has it); a golden schema of v0.49.0 (`stateMigrations[:76]`) so that a change of a released
  migration fails a test. Tests: store (the upgrade from the golden schema has the table; the frozen migrations).
  Done: 3e164ca8: migration 77, `TestReleasedMigrationsFrozen`, `TestUpgradeFromLastRelease`.
- [x] S-404 (medium, P-I, A6; the reviewer of area C: high): `wgconf.Check` accepts an IPv6 zone in the host of the
  endpoint, and `netip` accepts a zone with line breaks: one node answers `GetWireGuardPeerConfig` with
  `[fe80::1%x\nAllowedIPs = 0.0.0.0/0 #]:51820`, and the file gets a new line in the section `[Peer]`. No command: a
  `]` in the zone breaks `net.SplitHostPort`, so the text can not open the section `[Interface]` (`PostUp`), and
  `wg setconf` refuses an unknown key of a peer; the effect is the one of S-410 (the rule "a gap in defense in depth
  of a documented control", plan 58 §4). Fix: `Check` refuses an address with a zone; `File` refuses its own output
  with a control character. Done. Tests: `TestInjection` (the zone cases), `FuzzFile` (the sections; a seed with a
  zone).
- [x] S-405 (high, P-AUTHZ, A3): `RenewWireGuardBridge` calls neither `checkIdle` nor `checkStaleness`, and the
  certificate of the bridge identity in the issue log of the host starts its idle time again: an idle host gets the
  certificate of the identity and then its own certificate without a login of the owner. Fix: the checks of `Renew`
  before `bridgeCert`; the certificate of a bridge identity is not a renewal of the host for `DeviceIdle`. Tests:
  server (`TestIdleOtherPaths` with a bridge).
  Done: 73c67d73: the checks of Renew; `lastRenewal` leaves out the certificates of a bridge identity;
  `TestIdleBridgeRenewal`.
- [x] S-406 (high, P-A, A4): no code sets a peer to `ended` at `end_ms`: it can not be revoked, its name stays taken, it
  stays in the model, and after the quarantine its address goes to a second peer; the host then refuses the bridge
  and all its peers stop. Fix: each change set ends the peers after their end (`ended_ms = end_ms`); a revocation of
  such a peer is accepted; `freePeerHost` never gives a host number of a peer that is not ended; the model and
  `validateBridges` refuse two peers with one address. Tests: fsm (the end, the name, the address), statemodel.
  Done: 139f28cb: `endExpiredPeers` in each change set; `TestPeerEnds`.
- [x] S-407 (high, P-A, A4): one user with an offer fills the pool of a bridge with pairs of add and revoke in one
  change set: no new peer on the bridge for 30 days, also for an admin. Fix: the host numbers in quarantine of a user
  on a bridge count against a limit (the quota plus 3); a peer that was never active needs no quarantine. Tests: fsm.
  Done: 30c07489: the quota plus 3 ended peers for a user without a role; `TestPeerQuarantineLimit`.
- [x] S-408 (medium, P-A, A6; plausible): the posture of a device (one node writes it) decides whether a bridge is in
  the bundle of its host, and the host deletes the keys of each bridge that is not in its bundle: one node makes the
  keys of a bridge go away, and each peer needs a new configuration; the same after `node routing off` and on. Fix: a
  host that recorded the keys of a bridge (a statement that it signed) keeps the bridge without the capability; the
  host deletes the keys of a bridge only after it was absent from the bundle for 30 days. Tests: wgbridge (`Step`
  keeps the keys), server (the bundle with recorded keys). Done: `bridgeConfigs`, `Keys.Prune` with `KeysGrace` (a file
  `<bridge>.absent`); `TestStepKeepsKeys`, `TestWireGuardBridgeIdentity`.
- [x] S-409 (medium, P-RES, A3): `AgreementHash` keeps the local blocklist inside `wireguard_bridges[].nebula_config`:
  after a local revocation on one node, a bridge host gets no agreement and keeps its old configuration, and the
  identity never gets the union of the blocklists. Fix: the hash clears the blocklist of each bridge configuration;
  `MergeBlocklists` writes the union into them. Tests: nebulacfg. Done: `withBlocklist`; `TestAgreementOfBridges`.
- [x] S-410 (medium, P-C, A6; plausible): the frontends write the configuration of a peer from the answer of one
  node: `AllowedIPs = 0.0.0.0/0`, a foreign key and endpoint, and a foreign DNS server go into the file. Fix:
  `wgconf.Check` refuses a prefix with 0 bits and each public range in `AllowedIPs`, and DNS servers outside
  `AllowedIPs`. The key and the endpoint of one node stay a residual risk (plan 39, A6; the user page). Tests: wgconf.
  Done: 5c5cbcbf: `wgconf.Check`; the key of each bridge in the list of the admin.
- [x] S-411 (medium, P-AUTHZ, A4): a required document past its deadline does not stop the peers of the user; plan 58
  §6 says that it does. Fix: the model leaves out the peers of a user whose devices the documents restrict. Tests:
  statemodel. Done: ab7f096e: `peerConsentGate`, `consent_restricted_ms`; `TestPeerDocuments`.
- [x] S-412 (medium, P-RES): a peer has no revocation without quorum; plans 58 and 39 name a blocklist of the keys.
  Fix: a local revocation of a peer (`RevokeDeviceLocal` with the ID of a peer); each node puts the keys of its locally
  revoked peers into the bridge configuration (outside the agreement hash, as the blocklist), the agent takes the
  union, and the bridge leaves these peers out. Tests: server, nebulacfg, wgbridge. Done: `revoked_keys` in
  `WireGuardBridgeConfig`; `wireguard revoke -local` and the web GUI; the revocation of a peer is not replayed (the
  FSM knows only devices): it stays on the node until the state ends the peer. `TestPeerRevokedLocal`,
  `TestRevokedKeys`, `TestAgreementOfBridges`, `TestWireGuardViews`, `TestWireGuardAdmin`.
- [x] S-413 (medium, P-AUTHZ, A4): the rule for the host of a bridge (a service device, a device of a user with an
  admin role, or a server node) is checked only at `bridge put`: a former admin keeps the bridge. Fix: the model
  leaves out a bridge whose host does not satisfy the rule now, with a warning in the review of the change that
  causes it. Tests: statemodel, fsm. Done: the rule in the model query and in the entitlement of the bridge; the
  warning `bridgeLoss` in the review; `TestBridgeHostRule`.
- [x] S-414 (medium, P-I, A5): the undo of a deleted bridge gives it its old pool and address without a check: two
  live bridges can share them. Fix: the undo takes the old pool and address only while they are held for the bridge,
  else it is refused; `validateBridges` refuses two bridges with one pool or one address. Tests: fsm, policy. Done:
  `bridgeHeld`; `TestBridgeUndoAfterHold`, `TestBridgesShare`.
- [x] S-415 (medium, P-CRYPTO, A3): a rekey of a bridge does not block the old certificate of the bridge identity.
  Fix: the blocklist has each certificate of the identity with another Nebula key than the recorded one, until its
  end. Tests: server. Done: the issue log has no key, so the time decides: `nebula_key_ms` (the record of the
  current Nebula key, whole seconds); `oldBridgeCerts` blocks each certificate of the identity with an earlier issue
  time; `bridgeCert` issues no certificate before it. `TestBridgeRekeyBlocks`.
- [x] S-416 (medium, P-A, A4; plausible): each change of a peer, a name or the blocklist restarts the bridge process:
  all peers lose their sessions. Fix: the DNS views and the Nebula configuration (firewall, blocklist) change
  without a restart; only the port, the pools, the keys and the addresses restart the process. Tests: runner. Done:
  `samePeerless` ignores the DNS and the Nebula configuration; the runner reloads the configuration of the identity
  and its certificate (`readIdentity`; before this, a renewed certificate reached a running bridge only with a
  restart); `listen.port` and `tun.dev` restart. `TestNoRestart`, `TestIdentityChanges`.
- [x] S-417 (medium, P-AUTHZ, A4): a peer that an admin added keeps the groups setting of the offer of that time:
  `offer -groups none` and `offer -clear` do not change it. Fix: the model reads the setting of the present offers
  for each peer of a user (and of the offer of the profile for a peer of a profile). Tests: statemodel.
  Done: 845e37c7: `userOffer`, `profileOffer`; `TestPeerGroupsFollowOffers`.
- [x] S-418 (medium, P-DOC): the pages say that an offer of a profile gives its users the right to add peers (only an
  offer of a group does), and that a user adds and renews a peer alone (with two or more owners and admins, the risk
  class high needs one of them). Fix: the pages, the flag help, the usage texts and the texts after `add` and `renew`.
  Done: 07727a27.
- [x] S-419 (medium, P-DOC): `doc/installation.md` does not have the units of the bridges, their capabilities
  (`CAP_SYS_ADMIN`) and their requirements (`nft`, the kernel module `wireguard`). Fix: the page. Done: 07727a27.
- [x] S-420 (medium, P-DOC): the update of a systemd installation does not restart the units of the bridges: the
  bridge keeps the old binary. Fix: the page names them. Done: 07727a27.
- [x] S-421 (medium, P-DOC; plausible): `doc/user/security.md` has nothing of the bridge (the host reads the traffic of
  a peer, the record of the handshakes, the names of a peer). Fix: the page. Done: 07727a27.
- [x] S-422 (medium, P-DOC): the pages and the usage say that the peers of a removed bridge "stop"; they end, and a
  rollback does not bring them back. Fix: the texts. Done: 07727a27, 5c5cbcbf.
- [x] S-423 (low, P-OPS): `admin wireguard gate` without `-peers-per-user` (and the MCP tool without the field) sets
  the quota back to 3. Fix: without the flag, the current quota. Tests: cmd, mcp. Done: `wireguardGateOp`;
  `TestWireGuardGateOp`, `TestWireGuard` (mcp).
- [x] S-424 (low, P-DOC): the user page says that the private key is lost when the offer needs an approver; it is lost
  only when the change set is a proposal. Fix: the page. Done: 07727a27.
- [x] S-425 (low, P-OPS): each Linux agent reports the capability `wireguard-bridge`, also without `nft` or the unit of
  the bridges. Fix: the capability only when the host has `nft` and the supervisor. Tests: devfeature. Done: the unit
  `magrathea-wgbridge` (the agent) or `magrathea-server-wgbridge` (a server node) in a unit directory and `nft`
  (`syscmd`); `TestBridgeCapability`.
- [x] S-426 (low, P-DOC): the usage of `wireguard revoke` says that the addresses are not used again (they are after
  30 days). Fix: the text. Done: 5c5cbcbf.
- [x] S-427 (low, P-DOC): `README.md`, `CHANGELOG.md` and plan 14 have nothing of 0.50; plan 58 §10 names cases that
  the VM test does not have. Fix: the release status; plan 58 §10 names the unit tests of these cases. Done: the
  status of 0.50 (README, CHANGELOG, plans 05 and 14); plan 58 §10.
- [x] S-428 (low, P-A): a rule with peers on both sides gives the other hosts of the rule no access to the peers, with a
  wrong warning. Fix: the compiler handles the hosts of such a rule. Tests: policy. Done: `wireGuardRule`;
  `TestPeersBothSides`.
- [x] S-429 (low, P-A): the DNS of the bridge has no limit of TCP connections for each peer. Fix: a limit of the
  connections for each source address. Tests: zone. Done: `LimitPerSource` (8 connections); `TestLimitPerSource`.
- [x] S-430 (low, P-OPS; backlog): nothing tells an admin that a bridge does not run (the list, the monitoring page,
  the runbooks). Fix: the host reports the state of each bridge with the contacts. Not small: the backlog. Done
  (release 0.52): the supervisors of the bridges and of the service proxies write `supervisor.json` (package
  `runstate`: runs, stopped, fails, starts, with the reason) in their runtime directories (new: `RuntimeDirectory`
  of `magrathea-services`); the agent reports the states and the last handshake of each bridge in its posture
  (`Posture.runs`; no change of the state schema, the content is informational) and reports soon after a change; the
  lists (`ListWireGuard`, `ListDeviceServices`) show the state, a report older than 2 hours is "unknown"; the CLI,
  the TUI and the web GUI (`admin.WireGuardBridgeState`, `admin.IdentityState`) and MCP (the same fields and a
  summary) show it; the metrics `magrathea_wireguard_bridge_up` and `magrathea_service_proxy_up` (a bridge of a
  server node only from that node), the alerts `MagratheaWireGuardBridgeDown` and `MagratheaServiceProxyDown` with
  their runbooks. Tests: `TestState`, `TestTrackerWrites` (runstate), `TestPostureRunStates` (agent),
  `TestS430RunStates` (server: the posture through `ReportStatus`, the lists, the texts, the metrics, an old
  report), the alert tests of `monitoring-rules`, the VM test `device-services` (the proxy reports "runs");
  `doc/admin/wireguard.md`, `doc/admin/services.md`, `doc/admin/monitoring.md`, `doc/admin/runbooks.md`,
  `doc/installation.md`. This also closes the state of each proxy of S-451.

## The security round of 2026-12-19 (SR-2026-12-19; question 521)

The twenty-second round with the skill `security-round`, the round of release 0.51 before the tag (auto mode).
Baseline: `73ba0afc` (v0.50.0); HEAD `ef0496d1`. Five reviewers (areas A to E) and one more reviewer for plan 59 in
the state machine (area A2), with the most attention on plans 59, 60 and 61. Verdict: **home lab** (no change); the
maturity table has no change. Found in the areas A to E: no critical, 1 high, 9 medium, 14 low with an ID; info
without an ID; none rejected (merged: the backend in the pre-approval B-02, C-01; the rate limit and the stop E-01,
B-05; the end of a service on the host B-04, E-02; the proxy without Landlock D-04, E-03; the default `max` of an
offer is a part of C-06). All findings are in the code or the documentation of plans 59 to 61, which only 0.51 has
(not tagged): the fixes go into 0.51 (§6), also the high one (no released version has the code). Decision by the
agent (auto mode, SR-2026-12-19), question 521. The report stays in `.cache/security-round/SR-2026-12-19/`. Info
without an ID: the set hash of an attachment statement has no length of each hash (A-07); the union of the group
offers takes the approval of the most permissive offer (A-08, documented); the host can change the ports of an
approved service, and the policy rule limits the ports (A-09); `ServiceByRef` takes the first match (C-06); plan 39 has
no row for plan 60 and for use 3 of plan 61 (E-04); `FuzzApply` does not reach the commands that a device signs
(E-05); `services supervise` and `services run` have no unit test (E-06); the untracked `magrathea.exe` (E-07).

- [x] S-431 (high, P-A, A3, A4): a host whose name is a login (an old collision, question 520) can have a service: the
  identity `<svc>.<host>` gets the certificate name of a device of the user. Then `policy.Compile` fails, so no
  device gets a new configuration, and each change set and `Preview` fail, also `RemoveService` and a revocation.
  Fix: `addServiceIdentity` refuses a host whose name is a login or a removed login; a new login is refused when a
  live identity has a host with that name; a signed request of a device compiles the state after it and is rejected
  when the compile fails. Tests: fsm (the request on such a host is rejected; the compile passes). Done: the refusal
  in `addServiceIdentity` and in `hostNameFree` for a login (also without the gate); the request compiles the state;
  `TestServiceOldCollision`; `doc/admin/services.md`.
- [x] S-432 (medium, P-AUTHZ, A5): a port of a service without a local setting goes to the same port on `127.0.0.1`, so
  one admin opens a local port of a host with a service of a profile. ADR-0093 and plan 39 say the opposite. Fix: a
  port of a service that an admin defined runs only with a local backend (`services backend`); the services that the
  host publishes have their backends from the request. The list shows "needs a backend". Tests: devservice, agent.
  Done: no default backend in `devservice.Backends` and in the run files (a port without a local backend is closed);
  a publish of the host writes the same port on `127.0.0.1` for a port without a given backend; `no_backend` in
  `services list`, the CLI and the web GUI; `TestServiceStep`, `TestServiceBackendCall`, `TestServicePublishCall`,
  `TestReadBackends`; the VM test `device-services` (passed); `doc/admin/services.md`.
- [x] S-433 (medium, P-AUTHZ, A7b): inside a pre-approval, `services publish` sets each loopback backend, and
  `PublishService` (action `use`) changes the backend of an existing service, without the password. Plan 61 §8: the
  ranges are local ports; `backend` always needs the action `service`. Fix: inside the pre-approval only the default
  backend (the same port) or a backend whose port is inside the ranges; a change of an existing backend needs the
  action `service`. Tests: agent. Done: `backendsInside`: inside the pre-approval, the port of each given backend is
  in a range, and a port with a backend keeps it; else the action `service`; `TestServiceUserCalls`;
  `doc/user/services.md`, `doc/admin/services.md`.
- [x] S-434 (medium, P-OPS): the limit of 10 requests of a host in one hour also refuses a stop and a removal (the safe
  direction), so after 10 publishes `services stop` and "Stop all services" fail. Fix: the limit counts only the
  requests that publish or start. Tests: fsm. Done: a stop and a removal neither count nor are refused by the limit
  (each needs an active or an existing service, so they stay bounded); `TestServiceStopAfterLimit`;
  `doc/admin/services.md`.
- [x] S-435 (medium, P-AUTHZ, A4): the gate `profiles` stops only new requests: the services of the devices of users
  stay in the model and get certificates until their end. Fix: `statemodel.Services` and the entitlement keep only
  the identities of hosts of profiles with `profiles`; the documentation says it. Tests: fsm, statemodel. Done: the
  offers of groups count in `serviceOfferRule` only with the gate `all` (the model and the entitlement);
  `TestServiceGateProfiles`; `doc/admin/services.md`.
- [x] S-436 (medium, P-I, A3): the address of an ended identity is held for the default outage budget, but its
  certificate has the lifetime of the profile of its host. Fix: the hold is the operational lifetime of the profile
  of the host (and of the issued certificates) plus the clock tolerance. Tests: fsm. Done: `endServiceIdentities`
  holds the address until the later of the operational lifetime of the profile of the host and the last issued
  certificate, plus the clock tolerance; `TestServiceAddressHold`; `doc/admin/services.md`.
- [x] S-437 (medium, P-A, A3 through a compromised proxy): the proxies run with the group `magrathea` and reach the
  control socket of the Nebula of the host (Landlock does not limit `connect` to a Unix socket with a path). Fix:
  the unit `magrathea-services` gets `InaccessiblePaths=` for the socket directories of the host (contrib and
  `nix/module.nix`), and the documentation of the limits is correct. Tests: the unit test of the units, the VM test
  `device-services`. Done: `InaccessiblePaths=` for the socket directories of the host in
  `contrib/systemd/magrathea-services.service` and `nix/module.nix`; `TestServicesUnitSockets` (contrib); the VM
  test `device-services` looks into the mount namespace of the unit (passed); `doc/admin/services.md`.
- [x] S-438 (medium, P-I, A6): MCP shows the attachments of a document as one server node gives them, without the check
  of the agent (the statement of the voters). Fix: MCP shows an attachment only through `CheckAttachment` of the
  agent, as the CLI, the TUI and the web GUI; else only the type and the label. Tests: mcp. Done: MCP calls
  `CheckAttachment` of the agent of this device (now in `mcp.Backend`) and shows only its answer; without the check
  only the type, the label and the reason. Test `TestAttachmentsOnlyAfterTheAgentCheck`; `doc/admin/consent.md`
  (3d477b7f).
- [x] S-439 (medium, P-I, A5): `list_k8s_clusters` of MCP leaves out the wildcards of a namespace entry, and
  `propose_k8s_cluster_put` replaces the list: a proposal from that output removes the wildcards. Fix: the field
  `wildcards` (and each other field of the entry) in the output. Tests: mcp (a round trip of each field). Done: each
  namespace entry gives `wildcards` and `entry` (the input syntax of the put). Test `TestK8sNamespaceRoundTrip`
  compares each field of the proto; `doc/admin/mcp.md` (36210d28).
- [x] S-440 (medium, P-DOC, A11): the intermediate CA of the HTTPS recipe (`doc/admin/https.md`, the VM test
  `k8s-https`) has only a DNS limit, so it signs certificates for each overlay address. Fix: the recipe excludes all
  IP addresses for the intermediate (`excluded;IP:0.0.0.0/0.0.0.0,excluded;IP:::/0`); the VM test shows that a leaf
  with an IP address fails. Tests: VM test `k8s-https`. Done: the recipe of `doc/admin/https.md` excludes all IP
  addresses for the intermediate (also for a web server outside Kubernetes), the section Security says why; the VM
  test `k8s-https` has the exclusion and refuses a leaf with an IP address; checked with OpenSSL 3.6 (a leaf for
  `IP:10.87.0.5` and `IP:fd00::5` fails, a name of the cluster passes). The VM test `k8s-https` passed
  (2026-12-19).
- [x] S-441 (low, P-AUTHZ, A3): the certificates of a service that left the model for another reason (the gate, the
  offer, a stop) are not in the blocklist. Fix: `oldServiceCerts` blocks each certificate of an identity that is not
  a host of the model. Tests: server. Done: a revocation of the host already blocks the certificates of its
  identities (they have the device ID of the host; `TestServiceIdentity` checks it now); for a state that can come
  back (a stop, the gate, the offer, a suspended host) a blocklist entry would break the service when it comes back,
  so `doc/admin/services.md` says the delay and that a removal or a revocation blocks at once (decided by the agent,
  auto mode).
- [x] S-442 (low, P-A, A3; backlog): a request that waits reserves its names directly in the zone. Fix: keep the names
  in the request until the approval. Not small: the backlog. Done (release 0.52, the gate `check/fixes-0.52`): the
  new names of a waiting service go into `services.pending_names` (state migration 83), not into `service_names`; the
  request checks that each name is free now, the approval checks it again and reserves it (`servicepending.go`); a
  name that the service had already (a stopped service) stays reserved; the list of the services shows the requested
  names, so the approval from the list names them. Tests: `TestS442PendingNames` (fsm, also the result of an older
  node), `TestS442PendingNamesAPI` (server: `RequestService`, `CreateUser`, the approval from
  `ListDeviceServices`); `doc/admin/services.md`.
- [x] S-443 (low, P-RES; backlog): the services of a revoked or replaced host keep their names and addresses. Fix: a
  revocation ends the identities of the host. Not small: the backlog. Done (release 0.52, the gate
  `check/fixes-0.52`): `endHostServices` after each revocation (`SetDeviceState`, the self-revocation, the local
  revocation, the removal of a user, the pending expiry) removes the services that the host published and ends the
  identities of the host in the services of an admin (the addresses are held until the end of the last
  certificates); `TestS443RevokedHost` (also a new device with the name of the old host publishes the same service,
  and the result of an older node), `TestS443RemovedUser`; `doc/admin/services.md`, `doc/admin/devices.md`. The rows
  of removed services stay (the recommendation to delete them after the hold is not part of the fix).
- [x] S-444 (low, P-AUTHZ, A3): the supervisor does not read `end_ms`: the proxy does not stop itself at the end of the
  service (plan 61 §9). Fix: the supervisor stops a proxy at its end. Tests: runner. Done: `serviceIDs` of the
  supervisor leaves out a run file at its end, so the proxy stops at the end without a new generation;
  `TestServiceIDsEnd`.
- [x] S-445 (low, P-I): `PublishService` writes the backends after the request and no new generation. Fix: write the
  backends before the request (back on an error) and a new generation after it. Tests: agent. Done: `PublishService`
  writes a new generation after the backends (as `SetServiceBackend`); `TestServicePublishCall`.
- [x] S-446 (low, P-A, A11): the operator keeps each Event key for ever (`o.events`). Fix: a limit and the removal of
  the keys of a route that is gone. Tests: k8soperator. Done: `writeEvents` removes the keys older than
  `eventInterval`; `TestEventKeysPruned`.
- [x] S-447 (low, P-AUTHZ, A5): the review of `ApproveService` and `RemoveService` shows only the ID `dsv_…`. Fix:
  `OpText` knows the IDs of services (name and host). Tests: admin. Done: `idRE` knows `dsv`/`dsi`; the review reads
  "<service> on <host>". Test `TestOpTextServices` (4f765d76).
- [x] S-448 (low, P-OPS): `consent save` of the CLI writes an empty file when the agent gives no certificate. Fix: the
  check of the TUI and the web GUI. Tests: cmd. Done: `admin.SaveAttachment` is shared by the CLI and the TUI and
  writes no file without a PEM. Test `TestConsentSaveWithoutPEM` (37f8f2eb).
- [x] S-449 (low, P-DOC): `doc/user/services.md` says "a program can not publish a port without you"; the members of the
  group of the agent socket and the pre-approval are exceptions. Fix: the sentence names them;
  `doc/admin/devices.md` names each call of the action `service`. Done: `doc/user/services.md` names the
  pre-approval and the members of the socket group; the row `service` of `doc/admin/devices.md` names each call.
- [x] S-450 (low, P-DOC): the documentation says a proxy reads only the files of the name resolution and the time zone;
  Landlock permits `/etc` and `/nix/store`, and the network rule limits ports, not addresses or UDP. Fix: the
  documentation says the real limits. Done: `doc/admin/services.md` names the four read paths, no write, the TCP
  ports on each address and no limit of UDP.
- [x] S-451 (low, P-OPS): the agent reports `device/service-proxy` also when the kernel has no Landlock; then each proxy
  ends at once, and no frontend shows it. Fix: the capability needs Landlock; the documentation says it. Tests:
  agent. Done: the capability `device/service-proxy` needs Landlock or `-without-landlock` in the unit or a drop-in;
  `TestServiceCapability`; `doc/admin/services.md`. The state of each proxy in the frontends stays with S-430 in the
  backlog.
- [x] S-452 (low, P-DOC): two parts of `doc/admin/https.md` (the web server outside Kubernetes, the advice for
  `approver-policy`) are not tested and not marked. Fix: mark them. Done: the section "A web server outside
  Kubernetes" and the advice of `approver-policy` in `doc/admin/https.md` are marked as not tested.
- [x] S-453 (low, P-DOC): `doc/user/security.md` says nothing about the services of a device and the CA certificate of
  an attachment. Fix: a section. Done: the section "Services of your device and certificates of the network" in
  `doc/user/security.md`.
- [x] S-454 (low, P-OPS, A5): `admin service offer` and `propose_service_offer` set each field that is not given to its
  default, so a change of only the groups sets the lifetime to "no end"; the default `max` of an offer of a profile
  is 3, question 518 says 5. Fix: a change keeps the current values; the default for a profile is 5. Tests: cmd, mcp.
  Done: `admin.ServiceOfferOp` keeps the fields that are not given; the defaults of a new offer are max 5 for a
  profile, and 3 and 8h for a group. In MCP `own`, `max` and `lifetime_hours` are optional, and `[]` clears the
  groups or the zone names. Tests `TestServiceOfferKeepsFields` (cmd, mcp), `TestServicesPage` (16624f07).

The review of plan 59 in the state machine and the server (area A2, a sixth reviewer after the note of area A):
no way for A11 out of its scope below the cluster label without an action of an admin; 5 medium, 2 low, 4 info
without an ID (the size of the results and the requests and `max_names`, A2-08; `source_object` is free text in the
review of an approval, A2-09; an approved zone name of plan 56 waits again with the new annotation, A2-10; a one-label
name can take a free label, A2-11). Question 521 applies (0.51).

- [x] S-455 (medium, P-AUTHZ, A11): `k8s_name_approvals` is cleaned only in `storeExtraNames`: after an admin
  `UnpublishService`, the next request gets the name `applied` again, also for another Service; no operation
  withdraws an approval. Fix: one cleanup of the approvals that no result asks for, after each removal of result
  rows; the unpublish of an admin removes the approvals of the publication. Tests: fsm. Done: a new function
  `cleanApprovals` runs in `storeExtraNames`, in `unpublish` and after `shrinkExtraNames`; a result refused with
  `NameNotPermitted` keeps no approval; the `UnpublishService` of a person removes the approvals of the names of the
  publication. Test `TestK8sNamesApprovalWithdrawn`; `doc/admin/kubernetes.md` (77927d26).
- [x] S-456 (medium, P-I, A11): `labelOwned`, `k8sNameTaken`, `k8sZoneNameFree` and `checkK8sLabel` do not read
  `wireguard_peers`: a name of a Service at or below the name of a peer of a profile is applied (with a pattern or
  an approval). Fix: the peers that are not ended in each of these checks. Tests: fsm. Done: a new query `qPeerName`
  (the peers that are not ended) is in `labelOwned`, `k8sNameTaken`, `k8sZoneNameFree` and `checkK8sLabel`. Test
  `TestK8sNamesPeerName` (extra names, the zone name of plan 56, the cluster label); `doc/admin/kubernetes.md`
  (4aca0368).
- [x] S-457 (medium, P-A, A11): an extra name may have 253 characters relative to the zone; after an approval the full
  record is longer than 253, `zone.Parse` refuses the whole `dns.json`, and each host that reaches the Service loses
  the overlay DNS. Fix: the state machine refuses a name whose full name is longer than 253 (`NameTooLong`); the
  agent leaves out one record that `zone.CheckRecord` refuses, not the whole view. Tests: fsm, agent or zone. Done:
  `k8sScope.tooLong` gives an extra name `NameTooLong` when its full name in the zone has more than 253 characters,
  and rejects such a name of plan 56 or of a proxy device; the agent (`dnsFile`, with a warning) and the server node
  (`nodeDNSFile`) leave out a record that `zone.CheckRecord` refuses. Agents of 0.50 and older are protected only by
  the state machine check of new names. Tests `TestK8sNamesLongName`, `TestDNSFileBadRecord`, `TestNodeDNSFile`;
  `doc/admin/kubernetes.md`, `doc/admin/dns.md` (322cca5e).
- [x] S-458 (medium, P-ACC, A11): the audit event `k8s.published` becomes `{"truncated":true}` over 4096 bytes (about 65
  names): no Service and no names. Fix: the namespace, the Service and the source namespace always; the count, a
  hash of the sorted names and the names that fit. Tests: server. Done: `publishedDetails` always keeps the
  namespace, the Service and the source namespace; when the names do not fit into 4096 bytes, the event has
  `names_total`, `names_sha256` (of the full list), `names_cut` and the first names that fit. Test
  `TestK8sPublishedAuditMany`; `doc/admin/kubernetes.md` (629bc46f).
- [x] S-459 (medium, P-A, the author of a route or an annotation): an extra name that is the template name of the same
  publication hits the UNIQUE constraint and refuses the whole request (R-14 says the other names stay). Fix: such a
  name gets `applied` without a second row (or `refused`), not an error of the request. Tests: fsm. Done:
  `evalExtraNames` gets the other names of the publication; an extra name that is one of them is `applied` without
  its own row and does not count against a limit. Test `TestK8sNamesOwnName`; `doc/admin/kubernetes.md` (1332afa6).
- [x] S-460 (low, P-C): `NameNotPermitted` against `NamePending` for a name directly in the zone tells whether a login,
  a device or a node has it (a regression of S-351, also through the Events of a route). Fix: one neutral result for
  a name outside the cluster label without a pattern or an approval. Tests: fsm (`TestK8sNamesScope`). Done: a name
  elsewhere in the zone without a pattern or an approval waits (`NamePending`) before the checks of the owners, also
  a wildcard; the checks run at the approval, and then the admin gets `NameNotPermitted`. Test
  `TestK8sNamesNeutralResult`; the expected results of `TestK8sNamesScope`, `TestK8sWildcards` and
  `TestK8sNamesPeerName` changed; `doc/admin/kubernetes.md` (5a53cf3d).
- [x] S-461 (low, P-I, A11 with an approval): an approved wildcard `*.x.corp` is applied below the one-label name `corp`
  of another publication or a device service. Fix: `wildcardScope` checks the first label as for a name with more
  labels. Tests: fsm. Done: `wildcardScope` outside the cluster label refuses with `NameConflict` when another
  publication has the first label as its name, or a name of a device service is at or above the parent
  (`serviceNameTaken`). Test `TestK8sWildcardBelowOneLabel` (a name of another publication; the branch of a device
  service has no test of its own); `doc/admin/kubernetes.md` (ed0a0426).

After the round, the full check of 2026-12-19 found one more point (the VM test `device-services` failed in one of
three runs; question 521 applies, 0.51):

- [x] S-462 (medium, P-A and P-AUTHZ, A3): `serviceCert` and `bridgeCert` read the time of the key record
  (`nebula_key_ms`) and the key (the entitlement) in two reads of the state. A key record that the Raft log applies
  between them gives a certificate of the new key with the old time: `oldServiceCerts` blocks it, and the proxy of
  the service can not reach any host until its renewal (a quarter of the lifetime). In the other order (the bridge),
  a certificate of the old key gets the time of the new record and is not blocked. Fix: `keyRecord` reads the time
  and the key in one statement after the entitlement; a key that is not the key of the entitlement gives
  `Unavailable`, and the agent asks again. Done: tests `TestServiceCertKeyRecordBetweenReads` and
  `TestBridgeCertKeyRecordBetweenReads` (a hook applies a new key record between the reads; both failed before the
  fix); the VM test `device-services` prints the fingerprints, the blocklists and the service identities of the
  state when it fails.

During the work on release 0.52 (2026-12-22), the VM test `device-services` failed in about one of six runs (the
service proxy lost its tunnels two seconds after a new certificate). Two more points:

- [x] S-463 (medium, P-A): a regression of S-415 and S-462. `serviceCert` and `bridgeCert` set the issue time to the
  record of the key (`max(now, keyMs)`), but the signer issues with its own clock (S-09, ADR-0057). When the agent
  asks in the same second as the record (the FSM records the next whole second), NotBefore plus `ClockTolerance` is
  one second before the record, and `oldServiceCerts` or `oldBridgeCerts` blocks the new certificate of the current
  key. The unit tests did not see it: their CA in the process uses the given time. Fix: `issueAfter` waits until the
  clock of the node is at the record (the signer runs on the same host; at most 3 s, else `Unavailable` and the agent
  asks again), and keeps the clamp for a CA in the process. Done: tests `TestServiceCertSignerClockKeyRecord` and
  `TestBridgeCertSignerClockKeyRecord` (a CA with the clock of the signer; both failed before the fix); the VM test
  `device-services` (80d3c056). The blocklist rule does not change.
- [x] S-464 (low, P-OPS; backlog): each new service identity gets two keys on the agent: `devservice.Files` (from
  `writeGeneration`) makes a key through `Keys.Public`, and `devservice.Step` replaces it ("a new key of a service
  (the state has no key)"). Fix: one key for each identity. No security effect; the backlog.
  Done (0.58): `devservice.Files` makes no key. Tests: `TestFilesMakesNoKey`.
- [x] S-465 (low, P-OPS): `RequestService` used the rate bucket of the renewals of the device. The automatic
  renewals after a change (the certificate of the host, the keys and the certificates of its service identities) used
  the budget, and `magrathea services start` failed for minutes ("too many attempts"; found by the VM test
  `device-services` with the identity tests of plan 64). Fix: an own bucket `requests` with the same values; the state
  machine still limits the requests (plan 61 §4.3). Done: test `TestS465RequestNotStarvedByRenewals` (failed before
  the fix); `doc/admin/services.md`.

## The security round of 2026-12-22 (SR-2026-12-22; question 545)

The twenty-third round with the skill `security-round`, the round of release 0.52 before the tag (auto mode).
Baseline: `2a05f158` (v0.51.0); HEAD `437bec94`. Five reviewers (areas A to E), with the most attention on plan 64,
the diagnosis data (question 535), S-430, S-442, S-443, S-463, S-465 and IDEA-0056. Verdict: **home lab** (no change);
the maturity table has no change. Found: no critical, 2 high, 7 medium, 10 low with an ID; info without an ID; none
rejected (merged: the seccomp bypass E-01 and B-01; the debug consent C-01, E-02 and D-07; the free text of the run
states A-01, C-02 and B-05; the socket recipe D-01, E-03 and B-06; the socket mode D-02 and E-04; the read deadline
B-07 and E-05). The agent checked the code of S-466, S-467, S-468 and S-472 itself. All findings except S-472 are in
code that only 0.52 has (not tagged); S-472 is in 0.51 and is medium. Thus all fixes go into 0.52 (§6); no patch
release. Decision by the agent (auto mode, SR-2026-12-22), question 545. The report stays in
`.cache/security-round/SR-2026-12-22/`. Info without an ID: a frontend of 0.51 can set the option `identity` of an
offer to off (A-04; the safe direction); `nebula-log.txt` stays in the runtime folder after "Forget network" (C-06);
the level A of the BSDs does not build `mobile/` (D-08; it has no code for the BSDs); no assertion stops a later
change from shipping the build without the documentation (D-09); `update_tap` pushes the stored files without a check
(D-10); plan 39 has no rows for questions 534 and 535 (E-06: added in the round).

- [x] S-466 (high, P-DOC and P-AUTHZ, A7b with a compromised proxy; E-01, B-01): the seccomp filter of a service proxy
  refuses only `socket` and `socketpair` with `AF_UNIX`. `IORING_OP_SOCKET` makes a unix socket past it, and the
  unit permits io_uring (`@system-service`). A compromised proxy of service B can connect to the backend of service
  A and write any identity; `doc/admin/services.md` and plan 39 claim the opposite (high by the P-DOC rule). Fix: the
  filter also refuses `io_uring_setup`, `io_uring_enter` and `io_uring_register`; the unit has
  `SystemCallFilter=~@io_uring` (if the version of systemd knows the group). Tests: a test of the filter with
  io_uring (fails today). Done: the filter refuses the three io_uring calls and also `ptrace`, `pidfd_getfd`,
  `process_vm_readv` and `process_vm_writev` (EPERM; the case without Landlock); systemd 262 has no group
  `@io_uring` (only `@aio` with the old calls), so the unit in `contrib` and `nix/module.nix` has
  `SystemCallFilter=~io_uring_setup io_uring_enter io_uring_register`; `doc/admin/services.md`,
  `doc/admin/service-identity.md`, plan 64 §4 and plan 39 corrected. Tests: `TestDenyUnixSockets` (each call gives
  EPERM after the filter), `TestServicesUnitIOUring`.
- [x] S-467 (high, P-PRIV, A5; C-01, E-02, D-07): a debug grant of generator version 1 says "the network data (the
  tunnels, the DNS, the exit node)" and "the logs of the agent", but the scopes now give the local networks and the
  DNS servers of the place (`host`) and the log lines of Nebula (the underlay addresses of the peers). A session under
  a grant from 0.51 reads them without a new consent (a bypass of the debug consent). Also the session question of
  the TUI, the scope labels of the Android app and the descriptions of the MCP tools. Fix: the new texts (generator
  version 2); under a grant of version 1 a session gives the old content (no `host`, no lines of Nebula). Tests: a
  session under a grant of version 1 and of version 2.
  Done: `consent.DebugGrantGenerator` = 2 (`DebugGrantTextVersion`, `LimitsText`, `ScopeWords`; the words of the
  version 1 stay unchanged, and `CheckGrantText` accepts both versions with their own text). The state machine writes
  the version 2 only with the gate `check/fixes-0.52` (TD: the gate of the release, not an own feature; a node of 0.51
  writes the version 1). The agent keeps the generator of the accepted grant (`agent.json`, `generator`; none: 1); in
  a session of an admin under the version 1 it leaves out `host`, the local network of `route_overlaps` (scope
  `state`) and the lines of Nebula (Android: `LogRing.NebulaHandler` marks them in the ring). A session of the user
  gives all. The question of the TUI, the scopes of the web GUI ("This device"), the Android labels, the usage of
  `magrathea debug on` and the MCP descriptions name the data. Docs: `doc/admin/debug.md`, `doc/user/documents.md`,
  `doc/user/security.md`; plan 11 §3. Open: an agent of 0.51 refuses the whole list of grants when the list has a
  debug grant of the version 2 (also its carrier and locked grants) until its update; `doc/admin/debug.md` says to
  update the agents first. Tests: `TestDebugGrantGenerator`, `TestDebugGrantGeneratorRing` (agent),
  `TestDebugGrantGenerator2` (consent), `TestDebugGrantMerge` (both versions), `TestDebugMode` (TUI).
- [x] S-468 (medium, P-I, A6 with one node or without the agreement; B-02): `IdentityTable.Lookup` checks the
  certificate name and the key, but gives the backend the name of the table (`c.Name`), and a row of a device without a
  login passes for a certificate with `u:<login>`; a row of the kind `node` is not checked against the certificate. One
  false node can make a caller another device, a device of a profile or a node (plan 64 §6 and plan 39 say it can not).
  Fix: the device name comes from the certificate; a row without a login only for a certificate without `u:`; the kind
  `node` only for a certificate of a node. Tests: each case. Done: `Lookup` takes the kind, the device name and the
  login from the certificate: a device row needs the certificate name `<device>.<login>.<zone>` with exactly one
  `u:<login>` (or `<device>.<zone>` without `u:`) and a device name without a dot; a node row needs a node ID (`nod_…`,
  the name of each node certificate) and no `u:`. The name of a node is not in its certificate: plan 64 §6 and
  `doc/admin/service-identity.md` say that it comes from the table. Tests: `TestIdentityLookupCertificate`.
- [x] S-469 (medium, P-I, A3; A-01, C-02, B-05): the run state and its reason of S-430 are free text of the host (up
  to 16 KiB) in `ListDeviceServices`, `ListWireGuard` and the device lists; only `admin wireguard list` cleans them
  (as S-383, S-318). Fix: the server keeps only the known states and a cleaned reason of at most 200 characters.
  Tests: server.
  Done: `hostRuns.state` gives only the states of `internal/runstate` (another state: `unknown` with a text of the
  server) and the reason through `textsafe.Clean`, at most 200 characters; all lists and the metrics read the
  states through it. `doc/admin/services.md` and `doc/admin/wireguard.md` say it. The frontends keep their own
  clean.
- [x] S-470 (medium, P-PRIV, A4; A-02): the option `identity` of a service of a user comes from the union of the
  offers of the groups of the user. An offer without `identity` (for example with `-approval none`) gives the table
  of the callers when another offer of the user has it. Fix: a service has the identity only when each of its groups
  comes from an offer with `identity`. Tests: fsm, server.
  Done: the compiler (`qServiceIdentityOn`, also the column of `ListDeviceServices`) and the warning of an approval
  (`serviceOffer.identityFor`) give the identity to a service of a device of a user only when each group of the
  service is a group of an offer of the user with `identity`; plan 64 §14 and `doc/admin/services.md` say it. No
  gate: the state machine changes only a warning of the review, not the state.
- [x] S-471 (medium, P-DOC; C-03): the review text of the option `identity` says "the members of these groups", but
  the table has the sources that the policy admits to the service. Fix: the text names the sources of the policy, and
  `doc/admin/services.md` explains that a later policy change widens them. Tests: the golden texts.
  Done: the review text (`identityWarning`), the flag `-identity` of `admin service offer`, the label of the web GUI,
  the comments of the network document and of the proto say "each source that the policy admits to these groups,
  also after a later change of the policy"; `doc/admin/services.md` explains which sources and that the review of a
  later policy change does not name the identity. Not done (the recommendation of C-03, not the fix of the round): a
  warning in the review of a `SetPolicy` that widens the callers of a service with the identity.
- [x] S-472 (medium, P-A; B-04): `AgreementHash` and `MergeBlocklists` do not handle the local blocklist in
  `services[].nebula_config` (S-409 did it only for the WireGuard bridges; in 0.51 too). After a local revocation on
  one node, a host of a service gets no agreement and no new configuration. Fix: as S-409 for the services. Tests:
  nebulacfg.
  Done: `AgreementHash` clears the blocklist of each `services[].nebula_config`; `MergeBlocklists` gives each service
  the union (paired by the ID of the identity). `TestNebulaConfigsOfTheBundle` walks the descriptor of the bundle and
  fails on a new field `nebula_config` that the two functions do not know.
- [x] S-473 (medium, P-I, A2; B-03): the Android rule of question 534 ignores `routes.forced`: the operator of a Wi-Fi
  can give a connected network inside a forced route (for example a DHCP `/9` inside `10.0.0.0/8`), and that part
  leaves the tunnel. Linux keeps a forced route in the tunnel. The rule itself is the decision of question 534.
  Fix: no exclusion inside a route of `routes.forced`. Tests: `mobile/vpn_test.go`.
  Done: the Android core reads the forced routes from `nebula.yml` of the generation (an installed unsafe route without
  the metric 30000 of `generation.Complete`, the same rule as `internal/hostnet`) and `excludeConnected` gives no
  exclusion for a connected network that overlaps one. Docs: `doc/admin/routing.md` (the risk of the local network and
  `routes.forced` as the secure option; the path `tunnel` on Android). Test: `TestS473ForcedRouteKeepsConnected`
  (through `Core.vpnSettings`, the configuration of the VpnService).
- [x] S-474 (medium, P-DOC; D-01, E-03, B-06): the recipe "a backend without code for the check" in
  `doc/admin/service-identity.md` uses the group `magrathea-services`, but the unit runs with `Group=magrathea` and
  without that supplementary group: the supervisor can not open the socket, and an admin opens it for all. Fix:
  `SupplementaryGroups=magrathea-services` in the unit and in `nix/module.nix` (or a recipe that works), and a test of
  the recipe in the VM test. Tests: the VM test `device-services`. Done: `SupplementaryGroups=magrathea-services` in the
  unit (contrib and `nix/module.nix`; the group owns no file of Magrathea, and the proxies can not open a unix socket,
  S-466). The VM test runs the recipe exactly as the page: the line of tmpfiles.d, the socket unit (`0660`, the group
  `magrathea-services`), a backend without the check of the uid as the user `myapp`; the caller gets its identity, and
  the user nobody can not open the socket. The run found one more trap: a new `listen(2)` of the application on the
  socket of systemd makes the application the listener (`SO_PEERCRED`), and the supervisor refuses it; the page says it.
  The wait of the subtest "two users" now waits for the groups (a race with the new certificate). Tests:
  `TestServicesUnitGroup`, the VM test `device-services`.
- [x] S-475 (low, P-A, A7b; A-03): the bucket `requests` of S-465 is checked before the kind of the request, so it
  also refuses a stop and a removal (S-434: the safe direction is never refused). Fix: a stop and a removal do not use
  the bucket. Tests: server.
  Done: a stop and a removal use their own bucket `requestsSafe` (the same values, the limit `request_stop` of
  `magrathea_rate_limited_total`): each request is an entry of the log, so they keep a limit, but other requests do
  not use it. `doc/admin/services.md` says it.
- [x] S-476 (low, P-A; D-02, E-04): `serviceid.Listen` sets no mode of the socket; with the umask 022 the supervisor
  can not connect. Fix: `Listen` sets the mode 0666 (the peer check protects) or documents the mode. Tests: pkg. Done:
  `Listen` sets the mode 0666 after the bind (the check of the uid in `Accept` is the control); the Go section of
  `doc/admin/service-identity.md` says it, and that the directory must let `magrathea-services` through. Tests:
  `TestListenMode` (umask 022).
- [x] S-477 (low, P-A; B-07, E-05): `serviceid.Conn` clears a read deadline that the application set before the first
  read. Fix: keep the deadline of the application. Tests: pkg. Done: `Conn` has its own `SetDeadline` and
  `SetReadDeadline`; the read of the header uses the earlier one of its time limit and the deadline of the application,
  and sets the deadline of the application again after the header. Tests: `TestDeadlineKept`.
- [x] S-478 (low, P-DOC; B-08): when root sets a backend on a device of a user, the owner is the joined user, not root.
  Fix: the documentation says it, or root can give the owner. Tests: agent. Done: the documentation
  (`doc/admin/services.md`, `doc/admin/service-identity.md`) says the rule of the code: the user who joined the host
  through the agent socket (not root), on each device and also when root sets the backend; else the caller. A socket of
  systemd works on a host that root joined. No new option for the owner (it would need all frontends). Tests:
  `TestServiceUnixBackend` (root on a host that the user 4242 joined records 4242).
- [x] S-479 (low, P-C; C-04): `PublishService` checks the path of a `unix:` backend before the consent: a caller with
  only the action `use` learns whether a path exists. Fix: the consent first. Tests: agent. Done: `PublishService`
  asks for the action `service` before `hostBackend` when a backend is `unix:` (the later consent then has the grant;
  one question). Tests: `TestServiceUnixBackend` (only `use`: permission denied, and the check of the path does not
  run).
- [x] S-480 (low, P-DOC; C-05): the local web GUI sets a `unix:` backend without the note on the check of the uid that
  the CLI prints. Fix: the same note. Tests: gui. Done: the notice after a `unix:` backend has the note of the CLI
  (the user `magrathea-services`, the recorded owner), and the text of the page says that the backend must admit only
  that user. Tests: `TestLocalServicesPage`.
- [x] S-481 (low, P-SUPPLY, A10; D-03): `release all` takes a remote tag with the same name as pushed without a
  comparison of the tag object, and then publishes the signed files on it. Fix: compare the object of the remote tag
  with the local one, stop on a difference. Tests: `release-tool-rules`. Done: `remote_tag_rule` (`release
  check-remote-tag <remote> <tag>`: absent, same, or a stop) before the push of `release all` and before `gh release
  create` of `release publish`; the check tests a tag of another commit, another tag object of the same commit and a
  remote that does not answer; release/README.md steps 3 and 5.
- [x] S-482 (low, P-OPS; D-04): after a failed signature of the GPG repositories, a second `release all` can not
  continue. Fix: the step can run again. Tests: `release-tool-rules`. Done: `signed_rule` (`release check-signed
  <tag>`) needs `SHA256SUMS.minisig` and the GPG signatures `InRelease`, `Release.gpg`, `repomd.xml.asc`;
  `release sign` signs the repositories in `dist/.repo-<tag>.tmp` and renames it at the end; release/README.md.
- [x] S-483 (low, P-C; D-05): `dotenv_if_exists .env` in `.envrc` loads each value of the file into the shell of the
  devshell (also into each tool that runs there). Fix: `.env` has only paths and names, no passphrases; the release
  tool reads it itself; `release/env.example` and `release/README.md` say it. Tests: `release-tool-rules`. Done: no
  passphrase variable existed. `load_env` takes only the five names of the configuration (a password variable is an
  error); `.envrc` keeps the wish of the owner (the names in the devshell) but exports only the same five names, not
  each line (no `dotenv_if_exists`: it exported also `PATH` or `LD_PRELOAD` without a new `direnv allow`);
  release/env.example and release/README.md say that the values reach each tool of the devshell.
- [x] S-484 (low, P-DOC; D-06): the CHANGELOG of 0.52 does not name S-463, S-465 and `release all`. Fix: the entries.
  Done: `CHANGELOG.md`.


## The security round of 2026-12-23 (SR-2026-12-23; question 568)

The twenty-fourth round with the skill `security-round`, the round of release 0.53 before the tag (auto mode).
Baseline: `c1b555b3` (v0.52.0); HEAD `81f72270`. Five reviewers (areas A to E), with the most attention on plan 65
(ADR-0096): the reporting grant, the read tickets, the transparency for the users and the required debug grant.
Verdict: **home lab** (no change); the maturity table has no change. Found: no critical, 2 high, 11 medium, 21 low
with an ID; info without an ID; none rejected (merged: the statistics of two versions A-01, E-01 and D-09; the sent
reports on the socket B-04, C-01 and E-02; the texts of the withdrawal B-05 and C-03; MCP and the statistics D-02 and
A-10; the notification of a read C-04 and B-08; "in memory" D-05 and B-09; the audit event of the statistics A-07,
C-09 and E-06; the store of a removed node A-05 and E-04; "3 hours" D-07 and B-11). The agent checked the code of
each high and medium finding itself. All findings except S-500 are in code that only 0.53 has (not tagged); S-500 is
low. Thus all fixes go into 0.53 (§6); no patch release. The larger low findings go into the backlog. Decision by the
agent (auto mode, SR-2026-12-23), question 568. The report stays in `.cache/security-round/SR-2026-12-23/`. Info
without an ID: plan 65 §5 says critical for a session without an end, the code has medium (A-11: plan corrected); the
name of the admin of a session comes from the node (B-10, inside the accepted risk of A6); the VM tests do not test
some claims of their headers (D-10, E-08); one metric and no alert rule for the new paths (E-09); a class without a
level is `identified` (E-10); small differences of the pages (D-11, C-11).

- [x] S-486 (high, P-A, A3 or A4; A-01, E-01, D-09): the leader keeps one open window of the statistics. Each report
  under another version of the reporting grant closes it, and the state keeps only the first window of each day and
  version. One device that stays on an older version (or each new version until all devices accepted it) loses the
  statistics of the day for all ("one device can stop a function for all"). Fix: one open window for each version
  hash, closed at the end of the UTC day. Tests: reports of two versions on one day give the full window of each.
  Done: the leader keeps one open window for each version hash (`openWindows`); a window closes only at the end of its
  UTC day; `doc/admin/reports.md` and plan 65 §3.2, §3.3 corrected. Tests: `TestWindowsOfTwoVersions` (failed before the
  fix), `TestDeviceReports`.
- [x] S-487 (high, P-DOC, A5; E-03): the text of the grant says "No AI tool (MCP session) can read the data". The
  control is the origin that the client of the reader sets: a reader whose AI tool runs the CLI gets the values. The
  text claims a protection that does not exist. Fix: the text names the control (the MCP server of Magrathea gives
  the data to no AI tool; a reader can copy the data into each tool); plan 39 names the remaining risk. Tests: the
  text of a grant without `-mcp`.
  Done: the text of a reporting grant and of a debug grant of the generator version 3 without MCP says "The MCP server
  of Magrathea does not give the data to an AI tool. A reader can still copy the data into other programs." (the texts
  of the versions 1 and 2 of the debug grant stay); `doc/admin/reports.md`, `doc/privacy.md` and plan 39 name the
  remaining risk. Tests: `TestDebugGrantGenerator3`, `TestReportingText` (failed before the fix).
- [x] S-488 (medium, P-PRIV, A5; A-02): the class `health` adds the histogram of a report to the cell of its version
  and to the cell of its platform. The difference of two shown cells is the histogram of the users of a hidden cell
  (a complement, against plan 65 §3.2). Fix: only the cells `version:` have the histogram; the other dimensions have
  only the count of users. Tests: `TestWindow` with 6 users, one platform hidden.
  Done: in `health` only the cell of the version has the histogram; the platform has only the count of users
  (`Window.Add`); `doc/admin/reports.md` corrected. Tests: `TestWindowNoComplement` (failed before the fix).
- [x] S-489 (medium, P-AUTHZ, A5; A-03): the owner rule does not cover `SetDocumentRequired` on of a reporting grant
  and `EnforceDocument` of a debug or reporting grant; `PutDocument` with `required` of a debug grant is high, not
  critical. Fix: the three cases in `ownerOperation` and the risk class. Tests: two owners and an admin; the approval
  of the admin is not enough.
  Done: `ownerOperation` covers `SetDocumentRequired` on of the reporting grant and `EnforceDocument` of the debug grant
  and the reporting grant (`ownersGrantDocument`); `PutDocument` with `required` of a debug grant that is not required
  is critical. Tests: `TestReportingGrant`, `TestDebugGrant` (failed before the fix).
- [x] S-490 (medium, P-A; B-01): a new accepted version starts the sequence number of the reports at 0; the nodes
  refuse the reports until the number passes the old one (and alert "missing"). Fix: the new copy keeps the number.
  Tests: `acceptReporting` after a copy.
  Done: the new copy keeps the sequence number of the old copy of the same document (TestAcceptReportingKeepsSeq).
- [x] S-491 (medium, P-AUTHZ, A4 with the device; B-02): under a grant without the end by the user, `magrathea debug
  on` replaces the session of the admin. Fix: the agent refuses `debug on` as `debug off` while such a session is
  open. Tests: the agent test of `debug off`, with `on`.
  Done: the agent refuses debug on as debug off while such a session is open (TestDebugOffNoUserEnd; doc/admin/debug.md,
  doc/user/documents.md).
- [x] S-492 (medium, P-AUTHZ; B-03): a withdrawal of a document that the device did not accept ends the session of an
  admin locally (also without the end by the user). Fix: the check of the document first. Tests: a withdrawal of an
  unknown document keeps the session.
  Done: withdrawGrant checks the document first, then ends the session of the admin under the same lock
  (TestWithdrawOtherDocumentKeepsAdmin).
- [x] S-493 (medium, P-PRIV, A7a; B-04, C-01, E-02): `ListSentReports` of the agent socket gives the sent reports
  (the peers and the services of 24 hours) to each user of the socket; `GetStatus` gives the same history only to
  root, the user of the agent and the user who joined. Fix: the same rule. Tests: another user gets an empty list.
  Done: ListSentReports gives the list only to root, the user of the agent and the user who joined
  (TestListSentReportsCaller; doc/user/documents.md).
- [x] S-494 (medium, P-DOC; B-05, C-03): the usage and the question of `magrathea consent withdraw` and the web GUI
  page of a document say that the withdrawal of a required document restricts "at the next step"; it restricts at
  once. Fix: the texts. Tests: the text of the question.
  Done: the usage, the question and the web GUI page say "at once" (TestConsentWithdrawText, TestDocumentWithdrawText).
- [x] S-495 (medium, P-OPS; C-02): the user path (`RECORD_CONSENT`: the web GUI page of a document, the Android
  screen "Documents") "accepts" a reporting grant or a debug grant, but the device did not accept it; the device is
  restricted at the deadline. Also the link `/device/grant` gives 404, and the Android list calls a reporting grant a
  debug grant. Fix: the state machine refuses `RECORD_CONSENT` of a grant; the frontends send the user to the grants
  of the device. Tests: the state machine refuses it.
  Done: the state machine refuses RECORD_CONSENT of a grant (TestRecordConsentOfGrant); the web GUI page of a grant
  sends the user to the grants of the device (in the app to the tab Settings) and its handler refuses
  (TestGrantNotOnUserPath); the in-app list links a grant to its page, not to /device/grant; Android: the screen
  Documents for each grant, the label of the reporting grant; doc/user/android.md, doc/user/documents.md.
- [x] S-496 (medium, P-PRIV; D-01): the state deletes a closed window after its retention only when a new window
  comes; after the end of the grant, the windows stay (also in the backups), against the text "Kept for …". Fix: a
  time-based deletion, and the reads skip an expired window. Tests: a window after its retention without a new one.
  Done: the consent step deletes the windows after their retention, and ReportWindows skips them at the time of the read
  (TestReportWindowRetention; doc/admin/reports.md).
- [x] S-497 (medium, P-DOC; D-02, A-10): `doc/admin/reports.md` says that MCP reads the statistics "with the current
  version"; the code uses the version of each window. Fix: the text (the users accepted MCP for these windows).
  Done: `doc/admin/reports.md` says that MCP (and the role `viewer`) reads the statistics of a day under the version of
  that day: the users accepted these settings for these windows; the code stays.
- [x] S-498 (medium, P-A, A3, plausible; A-04): the targets of `services` are not checked against the state: a device
  grows the memory of the leader with invented IDs. Fix: the node drops a cell whose host is not in the state.
  Tests: a report with an unknown target.
  Done: the receiving node drops each services cell whose host is not in the state, before it stores or forwards the
  report (TestReportUnknownServices; doc/admin/reports.md).
- [x] S-499 (low, P-DOC; C-04, B-08): each later read of the same reader gives a new notification (the text has the
  time); the docs say it does not. Fix: the key of the notification is the number of readers and the classes.
  Done: the line of the reads has no time, so the key of the notification is the number of readers and the classes
  (TestReportReadsEvent).
- [x] S-500 (low, P-DOC; C-05): the command palette of the TUI shows the reports as one line with `\x0a`. Fix: keep
  the new lines (`textsafe.CleanLines`).
  Done: the palette keeps the lines of the output with textsafe.CleanLines (TestReadDoneLines).
- [x] S-501 (low; C-06): an MCP read without the permission of the version makes a ticket, an audit event and a
  notification. Fix: `StartReportRead` with an origin refuses when no device permits MCP.
  Done: StartReportRead with an origin refuses (FailedPrecondition, an audit event with refused) when no version permits
  MCP (TestReportReaders; doc/admin/reports.md, doc/user/documents.md).
- [x] S-502 (low; C-07): strings of a server node in the answers of the reports are not cleaned. Fix: clean them.
  Done: the admin client keeps only the known classes and the valid node IDs of an answer, and cleans the ticket and the
  document ID; the CLI, the web GUI and MCP use it (TestReportAnswerClean).
- [x] S-503 (low; A-06): a read of identified values does not apply the retention until the next deletion step.
  Fix: the query skips the expired values.
  Done: GetDeviceReports skips a value after its retention (TestReportReaders).
- [x] S-504 (low; A-07, C-09, E-06): `ListReportWindows` has no rate limit, and the origin of the client makes a new
  audit event for each value. Fix: the key is the user and a flag "MCP"; the bucket `reportRead`.
  Done: ListReportWindows has its own bucket (reportStats) for each reader; the key of the first read of a day is the
  reader and "MCP or not" (TestStatisticsReadLimit; doc/admin/reports.md).
- [x] S-505 (low, P-DOC; D-03): the alert `alert.reports_missing` needs the view of the connected devices; the docs
  do not say it. Fix: the docs.
  Done: doc/admin/reports.md and doc/admin/webhooks.md say that the check needs the view of the connected devices.
- [x] S-506 (low, P-DOC; D-04): the error message of the class `peers` names `magrathea admin paths on -history`.
  Fix: `magrathea admin paths reports -history <duration> on`.
  Done: the refusal names magrathea admin paths reports -history <duration> on (TestReportingGrant).
- [x] S-507 (low, P-DOC; D-05, B-09): "the values stay on the device, in memory": the new tunnels are also in a file
  of the runtime folder of Nebula. Fix: the docs.
  Done: doc/user/daily-use.md names connects.json of the runtime folder for each platform; CHANGELOG.md too.
- [x] S-508 (low, P-OPS; D-06): `magrathea reports service off` on a device of a user withdraws the reporting grant
  without a question. Fix: the command refuses on a device of a user.
  Done: the command refuses on a device of a user and names magrathea reports grant withdraw
  (TestReportsServiceOffUserDevice; doc/admin/reports.md).
- [x] S-509 (low, P-DOC; D-07, B-11): "a session stops at most 3 hours after its end" is about 3 hours and 10
  minutes. Fix: the docs.
  Done: doc/admin/debug.md and CHANGELOG.md say about 3 hours (at most 3 hours and 10 minutes).
- [x] S-510 (low, P-DOC; D-08): "the persons who can read now" names persons whose role does not act. Fix: the roles
  that act.
  Done: ReportReadersNow reads acting_roles, as the check of a read (TestReportReadersActing).
- [x] S-511 (low, P-DOC; C-10): `doc/admin/mcp.md` does not name the tools of the reports. Fix: the docs.
  Done: doc/admin/mcp.md names the four tools and the privacy of reports_device; TestToolsInDocs checks each tool name
  against the page.
- [x] S-512 (low; E-07): a read of identified values is cut at 5000 values for each node without a mark. Fix: a field
  `truncated`, shown as "incomplete".
  Done: GetDeviceReportsResponse.truncated; the client names the nodes (ReportsResult.Truncated), the CLI, the web GUI
  and MCP show "incomplete" (TestReportReaders; doc/admin/reports.md).

The backlog of SR-2026-12-23 (low; not in 0.53):

- [x] S-513 (low; A-05, E-04): a removed server node keeps its store of identified values; the runbook does not name
  it. Fix: the node deletes `local_reports` when it sees its removal; the runbook.
  Done (0.58): the prune step deletes the store after the removal; `doc/admin/server-nodes.md`. Tests:
  `TestRemovedNodeReports`.
- [x] S-514 (low, plausible; A-08): the keeper of the statements of the sessions of an admin asks the voters in
  sequence; one voter that does not answer can delay all statements. Fix: parallel requests.
  Done (0.58): the keeper asks the voters in parallel. Tests: `TestKeeperAsksInParallel`.
- [x] S-515 (low; A-09): `lastReport` scans all devices for each device of a presence report. Fix: a map.
  Done (0.58): `lastReports` reads the map one time. Tests: `TestDeviceReports`, `TestPresence` (no change of the
  result).
- [x] S-516 (low; B-06): each device gets all hosts that are not user devices (`report_hosts`). Fix: only the hosts
  that its policy permits.
  Done (0.58): `policy.Output.Related`, after the gate `check/fixes-0.58`. Tests: `TestReportHostsOfThePolicy`.
- [x] S-517 (low; B-07): a copy of the agent and the state that differ can leave the reporting grant stuck. Fix: the
  agent takes a narrower accepted version of the list.
  Done (0.58): the agent takes the narrower version without a new record. Tests: `TestReportingNarrowerAccepted`.
- [x] S-518 (low; C-08): `ListOwnReports` gives each user the logins of the role holders, also without a reporting
  grant. Fix: only with a grant that applies to a device of the user.
  Done (0.58): `fsm.ReportingApplies`. Tests: `TestOwnReportsReaders`.
- [x] S-519 (low; E-05): a node names each peer of `peers` without the policy check of plan 65 §3.1. Fix: drop a
  peer that the policy does not give.
  Done (0.58): `storeReport` drops the peer. Tests: `TestReportHostsOfThePolicy`.

## A field finding of 2026-12-23 (the patch release 0.52.1; question 546)

The owner's phone (GrapheneOS, release 0.52) showed four false overlap warnings (plan 28, "Field findings"). The
cause is in the code of question 534 and of 0.51 (the underlay DNS servers). Decision of the owner: a patch release
0.52.1 on the branch `release-0.52` (question 546).

- [x] S-485 (medium, P-I, A2): the Android app took its own VPN as the underlay. The default network callback gives
  the owner of a VPN its own VPN (`addDisallowedApplication` does not hide it), so the core got the overlay addresses,
  the routes, the excluded routes and the DNS servers of the VPN as those of the Wi-Fi. Effects: false overlap
  warnings (also in the posture report and the device lists of the admins); the DNS servers of the VPN as the upstream
  servers; without an exit node, an unsafe route inside another unsafe route left the tunnel (question 534 took the
  route as a connected network), so the operator of the local network could get its traffic. Fix: the app requests
  the best network with internet that is not a VPN (`registerBestMatchingNetworkCallback` on an own thread); the core
  ignores a list with an own overlay address or a DNS server of the VPN. The exclusion of question 534 and S-473 does
  not change. Tests: `mobile/underlay_test.go` (failed first), the VM test `android-emulator` (the underlay is not the
  VPN). Done: `mobile/core.go`, `mobile/vpn.go`, `MagratheaVpnService.kt`.

## The security round of 2026-12-25 (SR-2026-12-25; question 589)

The twenty-fifth round with the skill `security-round`, the round of release 0.54 before the tag (auto mode).
Baseline: `81f72270` (the round of 0.53); HEAD `8359d788`. Five reviewers (areas A to E), with the most attention on
plan 66 (ADR-0097, ADR-0098: the signed identity of the caller for a backend in Kubernetes, the sidecar, the C
library) and plan 67 (the usability round 2). Verdict: **home lab** (no change); the maturity table has no change.
Found: no critical, 1 high, 8 medium, 17 low with an ID; info without an ID; none rejected (merged: the time after a
rotation of the node keys A-01, B-02 and E-04; the right `delete` of the operator D-01 and B-03). The agent checked
the code of the high finding and of each medium finding itself. All findings are in code that only 0.54 has (not
tagged), except S-527 (the entitlements after a rotation of the vote keys, since 0.18, fixed in a45bc774 before the
round), S-525 (the privacy notice, since 0.52 for the services of a device) and S-536 (the reviews after a logout).
None of them is critical or high, so all fixes go into 0.54 (§6); no patch release. All low findings go into 0.54
too (the owner: a fix that is worth its cost goes into the current release). Decision by the agent (auto mode,
SR-2026-12-25), question 589. The report stays in
`.cache/security-round/SR-2026-12-25/`. Info without an ID: `CountWaiting` checks the gate before the session, a
failed line of the issue log gives a false gap, the audit event `k8s.identity` is compared outside the state machine
(A-06); the limit of 1 MiB of a chain, the probe text, the mode UNIX of the library leaves `check_peer` to the caller
(B-08); four remarks of the frontends (C-05); `SetChain` accepts an older chain (D-09, documented); `create` on all
ConfigMaps (D-10, accepted in plan 39); ASan and UBSan only for the test program (E-05); plan 39 A10 does not name
the C toolchain (E-06); no alert rule for the refusals of the sidecar, no runbook for a key of a cluster (E-07); plans
14 and README behind the code (E-08).

- [x] S-520 (high, P-DOC, A11; B-01): the Deployment of `doc/admin/kubernetes.md` and the block of `admin k8s service
  show` give the sidecar `-network` and `-service` from the ConfigMap `magrathea-identity` (`configMapKeyRef`). The
  pin comes from the object that it must verify: a person who can write the ConfigMap in the namespace of the
  backend (also the operator, which can create ConfigMaps) sets an own network and chain, and the sidecar accepts
  each identity of that person after the next start of the pod. The page and plan 39 say that a change of the
  ConfigMap can only cause a refusal. Fix: the values `-network` and `-service` are literal in the pod template
  (`admin k8s service show` prints them filled in); only the chain comes from the ConfigMap. Tests: the block of
  `admin k8s service show` has no `configMapKeyRef` for the pin; the VM test applies the new Deployment.
  Done: the pod template has `-network=<fingerprint>` and `-service=<svc>.<ns>.<cluster>` literally (`admin k8s
  service show` prints them; a note when the fingerprint is not known); the operator writes only `chain` into the
  ConfigMap. Tests: TestK8sSidecarBlock, the operator tests (only the chain), `k8s-services` (d9682db2).
- [x] S-521 (medium, P-A, A1; A-01, B-02, E-04): after `admin node rotate-keys` or the removal of a node, each backend
  with the identity refuses all connections (fail closed) until the proxy, the operator and the sidecar follow the
  new manifest: 6 minutes in the VM test, up to about 11 by the constants (the proxy asks for manifests each 10
  minutes and ignores `latest_manifest_version`, the operator writes the chain each 5 minutes, the sidecar reads it
  each 10 seconds). Fix: the proxy follows the manifest at once when `latest_manifest_version` is newer and renews the
  statement at once; the operator writes the chain at a change of the manifest version; the sidecar reads the chain
  again after `bad-chain`; `doc/` (the runbook of the rotation and the page of Kubernetes) names the time. A window
  of zero needs a decision of the owner (backlog). Tests: unit tests of the three parts; the VM test measures the
  time after a rotation.
  Done: the operator checks the manifest each 2 minutes while a namespace has the identity on; the sidecar reads the
  chain again after `bad-chain` (at most once in 2 s); the proxy follows a new manifest version and renews at once
  when its statement does not verify, or when the identity is on and it has no statement. The doc gives the bound
  (about 4 minutes). Tests: TestSidecarChainAfterBadChain, TestIdentityFollowEarly, `k8s-services` times the rotation
  (126 s, assert < 300 s) (45119f63).
- [x] S-522 (medium, P-DOC, A6; A-02): `doc/admin/kubernetes.md` and plan 39 say that the signer signs the statement
  only for a signing key that the voters signed. At an enrollment of the kind `k8s-proxy`, the keys come with the
  token of the ServiceAccount: a server process that gets the token of a proxy gets the certificate and the
  statement for its own keys (the accepted limit of plan 56 §5.5). Fix: the page and plan 39 name the limit. Tests:
  none (documentation).
  Done: `doc/admin/kubernetes.md` states the accepted limit of plan 56 §5.5 (2f3a4e38).
- [x] S-523 (medium, P-OPS, A1; D-01, B-03): the operator deletes the ConfigMap `magrathea-identity`, but the chart
  gives no right `delete`. After `identity=` goes off, each reconcile gets 403, `/readyz` fails after 15 minutes, and
  the ConfigMap stays. Fix: `delete` with `resourceNames: [magrathea-identity]`; the check `helm-lint` asserts it.
  Tests: the check `helm-lint`; the VM test turns the identity off.
  Done: the rule of the ConfigMap `magrathea-identity` in rbac.yaml has `delete`. Tests: `helm-lint` asserts the rule
  (failed before); `k8s-services` turns the identity off without "forbidden" (5cfac71f).
- [x] S-524 (medium, P-DOC, A11; D-02): ADR-0097, plan 66 §5 and plan 39 say that the documentation requires a CNI
  with a check of the source address, no `NET_RAW` in the pods of the namespace, and a NetworkPolicy. `doc/` has none
  of it: a pod with `NET_RAW` on a bridge CNI can come on the path and change the stream after a valid header. Fix:
  the page names the requirements and gives the NetworkPolicy. Tests: none (documentation).
  Done: `doc/admin/kubernetes.md` has the section "The pod network" with a NetworkPolicy example. Test: `k8s-services`
  applies it (a pod that is not a proxy can not connect) (a180bc31).
- [x] S-525 (medium, P-PRIV, A5; D-03): the generated privacy notice (generator 1) does not name the identity of the
  caller that a backend gets (the services of a device since 0.52, the Kubernetes Services in 0.54). When the admin
  turns the identity on, no new version comes and nobody accepts again. Fix: generator 2 with the facts of the
  identity (a gate feature of the server nodes), a new version when a change set sets `identity=` or the identity of
  a service of a device. Tests: the text of generator 2; a change of the identity gives a new version.
  Done: the privacy notice of generator 2 names the identity of the caller and counts the services, offers and
  namespace entries; the gate `consent/privacy-2`; at the gate the notice gets the new text at once; a change set that
  turns the identity on makes a new version and its review warns. Tests: TestPrivacyIdentity,
  TestPrivacyIdentityVersion, TestPrivacyIdentityK8s (71320ac9).
- [x] S-526 (medium, P-DOC, A5; D-04): `doc/user/security.md` says that the identity goes to a backend "at each
  connection"; the host or the cluster keeps the table of all admitted users before a connection. Fix: the page says
  what the host and the cluster keep. Tests: none (documentation).
  Done: `doc/user/security.md` and `doc/privacy.md` say what the host or the cluster keeps, also before a connection.
  Test: TestIdentityTableBeforeConnection (1aa205da).
- [x] S-527 (medium, P-RES, A1; E-01): after `admin node rotate-keys`, `SignEntitlements` did not sign again with the
  new vote key; the signer refused all certificates and operator sessions for up to a quarter of the outage budget
  (releases 0.18 to 0.53.1). Fixed before the round in a45bc774 (`fsm.OwnEntitlementSigned`). Missing: the record,
  the versions in the CHANGELOG. Tests: `TestSignEntitlementsAfterNewVoteKey`; the VM test k8s-services rotates.
  Done: fixed in a45bc774 before the round (`fsm.OwnEntitlementSigned`); `k8s-services` rotates the node keys with one
  voter. Test: TestSignEntitlementsAfterNewVoteKey.
- [x] S-528 (low, P-RES, A1; A-03, plausible): after a rotation of a vote key, `proof` counts the stored signatures of
  the old key and gives `PermissionDenied` instead of waiting, and one round can send batches signed with the old
  key. Fix: count only signatures that verify with the current vote key; the round signs with the current key.
  Tests: unit tests in `internal/server`.
  Done: `proof` counts only the signatures that verify with a vote key of the current manifest; `SignEntitlements`
  stops when its first signature does not verify with the vote key of the manifest. Tests:
  TestProofCountsOnlyCurrentVoteKeys, TestSignEntitlementsOldVoteSigner (52dab25f).
- [x] S-529 (low, P-AUTHZ, A11; A-05): after the gate `k8s/identity`, each proxy gets a statement, also when no
  namespace entry permits the identity (only the table obeys the permission). Fix: the statement only for a proxy
  whose Service has the identity on. Tests: unit test in `internal/server`.
  Done: the server node asks for the statement only when the publication is in `fsm.K8sIdentityPublications`
  (`identityPermitted`, at the enrollment and the renewal); the doc says it. Test: TestK8sServiceIDKey (f611a053,
  2afc445a).
- [x] S-530 (low, P-A, A1; A-04, plausible): the review of each change set and each configuration build make
  publications × callers SQL queries. Fix: one query. Tests: the tests of the review and of the build.
  Done: `statemodel.LoadCallerKeys` reads the keys with one query for each review or build. Test:
  TestK8sIdentityCallersQueries (82755812).
- [x] S-531 (low, P-OPS, A1; B-04): each connection of a Service with only the annotation of the PROXY protocol logs a
  wrong warning "no statement", without a rate limit. Fix: no warning in that mode; a rate limit. Tests: unit test.
  Done: `Forwarder.IdentityOn`: the warning only when the identity is on, at most once a minute with a count. Tests:
  TestForwardSignedWarning, TestIdentityOffNoWarning (ba810a51).
- [x] S-532 (low, P-A, A1; B-05, plausible): a renewal without a statement drops the old statement that is still
  valid. Fix: keep the old statement until its end. Tests: unit test.
  Done: `renewed()` keeps the old statement while it is valid and renews again soon. Test:
  TestIdentityRenewalKeepsStatement (2afc445a).
- [x] S-533 (low, P-DOC, A11; B-06): with a permitted source prefix, a fresh header is valid at each other replica for
  30 seconds (the replay cache is in the sidecar of one pod); plan 66 §12 says otherwise. Fix: the page and the plan
  name it. Tests: none (documentation).
  Done: `doc/admin/service-identity.md` and the library page say it. Test: TestPrefixOtherReplica documents the
  behavior (a4ebc68c).
- [x] S-534 (low, P-A, A1; B-07): the pending limit of the sidecar (256) is global: one source takes all places.
  Fix: a limit for each source address. Tests: unit test.
  Done: a limit for each source address, `max(1, MaxPending/4)`, in addition to the global limit. Test:
  TestSidecarPendingPerSource (8a5ea84e).
- [x] S-535 (low, P-C, A1; C-01): with `-json`, each line of the text goes to stderr, also secrets (the recovery
  codes and the TOTP secret of `credential setup`, the WireGuard peer file, join texts). A script that logs stderr
  logs the secret. Fix: a secret goes only to the JSON result (stdout), not to stderr. Tests: unit test of a command
  with a secret and `-json`.
  Done: the writer `secretWriter`: with `-json` a secret goes only into the JSON object; stderr gets one note. Tests:
  TestJSONSecretNotOnStderr, TestCLIFlow with `cliJSONSecret` (5c520dcf).
- [x] S-536 (low, P-C, A3; C-02, plausible): "Log out" of the web GUI keeps the reviews: for 15 minutes
  `/review/<id>` gives join tokens, proposer tokens, WireGuard keys and the SCIM token of a waiting review without a
  session. Fix: the logout and the user switch delete the reviews of the session. Tests: unit test.
  Done: `endSession` at the logout (also when no node answers) and at a login of another user deletes the reviews, the
  waiting TOTP secrets, the passkey ceremonies and the identity; each review keeps its session generation. Tests:
  TestLogoutDropsReviews, TestUserSwitchDropsReviews (53674ad0).
- [x] S-537 (low, P-DOC, A1; C-03, plausible): `doc/frontends.md` says that the exit code 4 is also for "the policy";
  the refusals of the FSM come as `FailedPrecondition` and give 1. Fix: the page or the mapping. Tests: unit test of
  `exitCode`.
  Done: the pages and the table of the code are correct; the mapping stays (a refusal of the state machine and a
  conflict have the same code). Tests: TestExitCodeOfErrors, TestExitCodeDoc (4d7daa17).
- [x] S-538 (low, P-DOC, A4; C-04): `change rollback` asks only `y` for a critical change; `doc/admin/changes.md`
  promises the typed name. Fix: the typed name as in the other commands. Tests: unit test.
  Done: `change rollback <rev>` asks for the revision number of a critical change. Test: TestConfirmRollbackCritical
  (fadc85aa).
- [x] S-539 (low, P-DOC, A1; D-05, plausible): the Python example of the mode UNIX does not work behind the sidecar
  (the mode of the socket, the folder) and makes `--sender-uid` optional. Fix: the example. Tests: the check
  `serviceid-lib-abi` runs it.
  Done: the example needs `--sender-uid` in the mode UNIX, has `--socket-group`, and sets the permissions of the
  folder and the socket. Test: `serviceid-lib-abi` (examples_test.py) (2861c820).
- [x] S-540 (low, P-SUPPLY, A10; D-06): `cgo-only-in-the-library` has no negative test; `go version -m <dir>` skips
  files that are not executable, and `|| true` hides errors. Fix: no `|| true`; a negative case with a cgo binary.
  Tests: the negative case.
  Done: `nix/cgo-only-check.sh` reads each regular file with the magic of an executable, without `|| true`, and runs
  three negative cases and one positive case first. Test: the check `cgo-only-in-the-library` (cbd55d03).
- [x] S-541 (low, P-DOC, A1; D-07): `magrathea-serviceid` is only in the amd64 image; the pages do not say it. Fix: the
  page (or the arm64 image). Tests: none.
  Done: `doc/admin/kubernetes.md` and the library page say it and give a docker command, marked as not tested
  (5918ed6b).
- [x] S-542 (low, P-SUPPLY, A10; D-08): the SBOM of the library omits glibc, libgcc and binutils. Fix: the SBOM names
  them. Tests: the check of the SBOM.
  Done: the SBOM names gcc, glibc and binutils and the components libgcc and glibc; the release build stops when arm64
  has other versions. Test: the check `cgo-only-in-the-library` builds the release (f444fdca).
- [x] S-543 (low, P-SUPPLY, A10; E-02): `govulncheck` runs with `CGO_ENABLED=0` and leaves out
  `cmd/libmagrathea-serviceid`. Fix: a line with `CGO_ENABLED=1` for the library. Tests: the check `govulncheck`.
  Done: `CGO_ENABLED=1 govulncheck … ./cmd/libmagrathea-serviceid`. Test: the check `govulncheck` (9c4bc0ed).
- [x] S-544 (low, P-DOC, A1; E-03): the arm64 library is built and compared but never loaded;
  `doc/admin/service-identity-library.md` gives arm64 without "not tested". Fix: the page says it (or a test in an
  arm64 VM). Tests: none.
  Done: the platform list says "arm64: built, but not tested" (ae2a1233). A test under qemu waits for an arm64 test
  runner.

## The security round of 2026-12-26 (SR-2026-12-26; question 606)

The twenty-sixth round with the skill `security-round`, the round of release 0.55 before the tag (auto mode).
Baseline: `f01e4099` (the tag v0.54.0); HEAD `838fdf4d`. Five reviewers (areas A to E), with the most attention on
plan 68 (ADR-0099: the network access limit) and the fix of the stale relays. Verdict: **home lab** (no change); the
maturity table has no change (operability stays at level 3, lower in the level until S-552 and S-567 are done).
Found: no critical, 1 high, 7 medium, 18 low with an ID; info without an ID; none rejected (merged: the step-up of
an IdP login A-01 and C-02; the confirmation time of an IdP login A-02 and C-01; the runbook of `admin idp list` C-03
and D-05; the text "no server node answers" B-05 and C-04). The agent checked the code of the high finding and of each
medium finding itself. The reviewers confirm that each certificate of a device goes through `issueCert` (no path
gives a certificate after the due time), that the gate, the migration and the new code of the state machine are
deterministic, and that the end of the network access does not depend on the client (ADR-0014). S-545 is in code
since 0.21 (plan 68 makes it worse); all other findings are in code that only 0.55 has (not tagged). No finding is
critical, so all fixes go into 0.55 (§6); no patch release. Decision by the agent (auto mode, SR-2026-12-26), question
606. The report stays in `.cache/security-round/SR-2026-12-26/`. Info without an ID: the stale relay filter trusts
the report of one device of the pair (A-06; documented in plan 36: the live paths are only information); a marked
device after a new join, the order of the mark and the generation (B-08); five remarks of the frontends (C-06: the
refusal text "8h0m0s", the times of MCP without UTC, `magrathea join` has no retry with `prompt=login`, the CLI drops
the session after a second failed IdP try); CHANGELOG and README without 0.55 (D-09, the status commit of step g);
the gaps of the VM tests of plan 68 §7 (D-10, E-07: the upgrade test asserts nothing of plan 68, no real end of a
network access in a VM test); ADR-0099 and the code differ in three points (E-06: they are recorded in plan 68
§8.3 to §8.5; ADR-0099 is Accepted, so the differences stay in the plan).

- [x] S-545 (high, P-AUTHZ, A7b; A-01, C-02): a new login through an IdP gives a step-up of 10 minutes without a
  check of `auth_time` (`internal/server/oidc.go`, the session of a new login); only the explicit step-up checks it.
  A thief at an unlocked device with a live IdP session gets a step-up without credentials: a join token for an own
  device (SEC-01), the renewal of WireGuard peers, each medium change set. Fix: a new IdP login gives the step-up only
  when `auth_time` is not older than the begin of the login (as the step-up branch); else the session has no
  step-up. Tests: an API test: an IdP login with an old `auth_time` gives a session without a step-up; a join token
  with that session needs a step-up.
  Done: the session of a new IdP login has the step-up only when `auth_time` is at or after the begin of the flow
  (`authInFlow`, the same check as the step-up); `doc/user/account.md`, `doc/admin/changes.md`, `doc/admin/devices.md`.
  Test: `TestOidcLoginStepUpAuthTime` (5151dc13).
- [x] S-546 (medium, P-A; A-02, C-01): an IdP login sends `auth_ms` for each limit, and the state machine takes
  min(login, `auth_time`) as the confirmation time also for a limit of more than 24 hours. With an old IdP session
  the confirmation changes nothing (an idle device stays idle), but the answer is `confirmed`. Plan 68 §4.3: for
  limits of more than 24 hours the IdP login stays as before. Fix: `auth_ms` only for a short limit; a long limit
  confirms at the time of the login. Tests: an API test with a long limit and an old `auth_time`: the device is
  confirmed at the time of the login.
  Done: `confirmLogin` sends `auth_ms` only for a short limit after the gate; the state machine has no change;
  `doc/admin/devices.md`, `doc/admin/users.md`. Test: `TestAccessIdpLongLimit` (a25e8a5f).
- [x] S-547 (medium, P-AUTHZ, A5; A-03): `SetIdleLimit` with `inherit` on a user or a device has the risk low, also
  when the effective limit gets longer (a user from 8 hours to the network default of 180 days); the comparison of
  the change set counts only changes through a group. Fix: a change set that makes the effective limit of a user
  device longer is high, for each layer. Tests: `internal/fsm`: `inherit` on a user with a short value under a long
  network default is high.
  Done: `limitTransition` takes the effect for each layer: a longer effective limit of a user device is high, only a
  change of the network default alone keeps its class; `doc/admin/devices.md`. Test: `TestSessionLimitLongerEffect`
  (9ff1572f).
- [x] S-548 (medium, P-A, A7a; B-01): `RenewNow` has the action `use`: each local user of an active session can call
  it in a loop. Each call stops the running step and asks the node, past the retry of 10 minutes after a refusal; it
  starves the configuration and blocklist updates and uses the rate limit of the device on the node. Fix: the agent
  takes at most one `RenewNow` in a time window and does not stop a running step for it. Tests: `internal/agent`:
  many calls give one renewal. Done: the agent takes at most one `RenewNow` of the socket in 30 seconds
  (`renewNowWindow`); a call that cleared the mark always counts; the Android core has no window; `TestRenewNowWindow`
  (e185ba64).
- [x] S-549 (medium, P-RES; B-02): a `RenewNow` during the dead-man check of a new configuration stops the step;
  `applyConfig` returns before the rollback, and the check does not run again (the next long-poll reports the hash as
  known). A login at that time keeps a configuration that the check did not accept. Fix: `RenewNow` does not cancel
  the dead-man check. Tests: `internal/agent`: a `RenewNow` during the check; a failing check still rolls back. Done:
  `RenewNow` ends only the long-poll of the configuration (`pollCancel`), not the step; `TestDeadManRenewNow`
  (95afc4fd).
- [x] S-550 (medium, P-A; B-03): the mark of `connection.end_session` has no exit when the login answer has no
  confirmation (the confirmation limit is off, or the limits did not start): the frontends clear it only after
  `confirmed` or `not-necessary`. After an admin removes a short limit, each marked device stays on the bootstrap
  certificate until root removes the file. Fix: a successful login on the device clears the mark also without a
  confirmation result, and the agent ignores the mark when the device has no short limit. Tests: `internal/agent`
  and `internal/devclient`: a login with the limit off clears the mark. Done: `devclient.LoginClearsMark` (also a login
  without a confirmation) in the CLI, the web GUI (also for the tray), the TUI and the Android core; the agent applies
  the mark only with the setting and a short limit, else removes it, and asks the node for the limit once an hour with
  the mark; `doc/admin/client-settings.md` (90bc9c53).
- [x] S-551 (medium, P-OPS; D-01): a short limit with `exit.mode required` (the kill switch) locks an IdP user out of
  the login on the device after the end of the network access: the kill switch drops all traffic outside the tunnel,
  and the bootstrap certificate reaches only the API of the nodes, so the browser can not reach the IdP. Fix in 0.55:
  the review of a short limit warns when a device of the change has `exit.mode required`, and the docs say it (the
  login with `-device` on another device, or a password). A change of the kill switch for the IdP is a new function:
  IDEA-0065. Tests: `internal/fsm`: the warning in the review.
  Done: the review names the devices of IdP users with `exit.mode required` or the kill switch (`killSwitchWarnings`);
  `doc/admin/devices.md`, `doc/admin/routing.md`, `doc/user/problems.md`. Test: `TestSessionLimitReviewKillSwitch`
  (7fe62486).
- [x] S-552 (medium, P-OPS; E-01): two alert rules fire falsely with a short limit: `MagratheaFleetValidityLow`
  (the capped certificate is under half of the outage budget) and `MagratheaRenewalFailures` (a refusal by the
  limits counts as `failed_precondition`). An admin who silences them loses the alerts for real failures. Fix: the
  fleet metric leaves out the devices whose certificate ends at the end of the network access or whose renewal the
  limits refuse; a refusal by the limits gets its own result label, and the rule excludes it; `doc/admin/monitoring.md`.
  Tests: `internal/server` (the ratio with a short limit), `alerts_test.yml` (no alert for a refusal by the limits).
  Done: the fleet metric leaves out a device refused by the limits or with a certificate capped at the end of its
  network access; the result label `limit`, excluded by `MagratheaRenewalFailures`; `doc/admin/monitoring.md`. Tests:
  `TestAccessMetrics`, `alerts_test.yml` (9992ed31).
- [x] S-553 (low, P-RES, A5; A-04): two rejection texts of `SetIdleLimit` and `SetNetworkIdle` differ between 0.54 and
  0.55 before the gate (`limitText` in place of `statemodel.Days`); the texts go into the replicated table
  `command_rejections`. Fix: the old format before the gate. Tests: `internal/fsm`: the text of 0.54 without the gate.
  Done: `confirmNotShorter` uses the format of 0.54 before the gate. Test: `TestSessionLimitGateTexts` (bdede87c).
- [x] S-554 (low, P-A, A7a; A-05): a renewal that the limits refuse gives its rate token back, so the refusal itself
  has no rate limit. Fix: a refusal gives the token back only once in a time window (or a separate small limit).
  Tests: `internal/server`: many refused renewals reach the rate limit.
  Done: a refusal gives the token back only from a separate bucket of each device (20, then one each 30 s);
  `doc/admin/monitoring.md`. Test: `TestAccessRefusalRateLimit` (021e37ee).
- [x] S-555 (low, P-A, A7a; B-04): a key rotation ignores the mark of `connection.end_session` and installs an
  operational certificate without a login. Fix: the rotation obeys the mark. Tests: `internal/agent`. Done:
  `commitRotation` installs no operational certificate while the mark applies; `TestRotationObeysMark` (9abeaa9e).
- [x] S-556 (low, P-DOC; B-05, C-04): "Network access ended, and no server node answers. You can not log in now."
  shows before the agent asked a node (after a sleep over the end, or on Android while the VPN is off), and it hides
  "Log in". Fix: the text only after a failed try of the agent after the end. Tests: `internal/devclient`. Done: the
  status field `renew_failed_ms` (the first try without an answer since the last answer, also in MCP); the text only
  when it is after the due time and the tries fail for 2 minutes; `doc/user/daily-use.md` (15b34ce1).
- [x] S-557 (low, P-RES; B-06): a refusal time in the future (after a correction of the clock) stops all renewals
  until the clock passes it. Fix: a refusal time in the future counts as now. Tests: `internal/agent`. Done:
  `retryLater` sets a refusal time after now to now; `TestRefusalInTheFuture` (40713c6f).
- [x] S-558 (low, P-AUTHZ, A7c; B-07): each app on the phone can open each screen of the Android app with the extra
  `OPEN` of the exported activity. Fix: the activity accepts only the screens of the notifications and of the
  launcher. Tests: none (the app has no unit tests; the build). Done: `openTarget` accepts only "account"; tested by the
  build of the APK (715558cb).
- [x] S-559 (low, P-A, A9; C-05): each SCIM write and each IdP refresh computes the limits of all devices of the
  network two times. Fix: compute only the devices of the user (as the login). Tests: `internal/server`.
  Done: SCIM computes the limits of the user, or of the members of the group before the request and the named members;
  the refresh of its users; above 100 users one query of the network. Test: `TestScimLimitScope` (05269a4c).
- [x] S-560 (low, P-OPS; D-02): a WireGuard bridge on a user device stops for all its peers when the network access
  of its host ends; the review of a short limit does not warn. Fix: the review warns about a bridge (and a gateway or
  an exit node) on a user device with a short limit; `doc/admin/wireguard.md`. Tests: `internal/fsm`.
  Done: the review names each WireGuard bridge, exit node and subnet gateway on a user device with a short limit
  (`roleWarnings`); `doc/admin/wireguard.md`, `doc/admin/devices.md`. Test: `TestSessionLimitReviewRoles` (63208358).
- [x] S-561 (low, P-DOC; D-03): three pages give a warning time of 14 days for each long limit; the code warns
  min(14 days, limit/4) before the due time. Fix: the pages. Tests: none.
  Done: "in the last quarter of the limit, at most 14 days before" in `doc/admin/devices.md` (also: `device list`
  marks a long limit from 14 days before), `doc/user/daily-use.md`, `doc/frontends.md` and the comment of
  `mobile.NetworkAccess` (b5bd026e).
- [x] S-562 (low, P-DOC; D-04): "An enrollment through an IdP has the same rules" is wrong about the result: the
  enrollment is refused without a fresh `auth_time`. Fix: the page. Tests: none.
  Done: `doc/admin/devices.md` (the refusal; the join does not try again, `-device` and `-web` send `prompt=login`),
  `doc/user/join.md` and a row of `doc/user/problems.md` with the message and the next step (d6c80671).
- [x] S-563 (low, P-DOC; C-03, D-05): the runbook says that `admin idp list` counts the users of an IdP with an old
  `auth_time`; it counts only a missing one. Fix: the runbook. Tests: none.
  Done: the runbook "The IdP does not answer" names the signs of both cases (the alert, the webhook event, the audit
  event, the counter) and the refused join; `idp list` counts only a missing `auth_time` (fc23cd8b).
- [x] S-564 (low, P-DOC; D-06): `doc/admin/config.md` does not name the keys `idle` and `confirm` of a group; a
  document without them removes a short limit (the risk is high, so it is reviewed). Fix: the page. Tests: none.
  Done: `doc/admin/config.md` names `idle` and `confirm` of a group and a profile and the network option `idle` (an
  example, a missing key, `0s`, the gate), and the removal by a document without the keys (705852ff).
- [x] S-565 (low, P-DOC; D-07): `doc/admin/monitoring.md` says that `device.idle` comes at most once a day for each
  device; with a short limit it also comes for `access-ending`, and each confirmation clears the daily mark. Fix: the
  code writes it once for each network access, and the page says so. Tests: `internal/server`.
  Done: `device.idle` once for each network access of a short limit (other devices: once a day);
  `doc/admin/monitoring.md`. Test: `TestAccessIdleEventOnce` (4afd17a5).
- [x] S-566 (low, P-DOC; D-08): four small wrong statements of the changed pages (the `-state` filter list, "Keycloak
  uses `max_age`" as tested, the platforms that are not tested, the retry only in the CLI). Fix: the pages. Tests:
  none.
  Done: the `-state` list (`current`, `short-limit`, the idle devices in `waiting`, the filters of the TUI),
  Keycloak and `max_age` not tested, the retry only in the CLI (16013a0e); the parts that are not tested with S-569
  (d3eaaed9).
- [x] S-567 (low, P-ACC, A9; E-02): `device.limit_longer`, `idp.auth_time` and the failed confirmations have a metric
  and an audit event, but no alert rule, no webhook and no count in `magrathea_security_alerts_total`. Fix: an alert
  rule for `magrathea_device_limit_longer_total`, the webhook events, `doc/admin/monitoring.md`. Tests:
  `alerts_test.yml`, the webhook test.
  Done: the alert rules `MagratheaLimitLonger` and `MagratheaIdpAuthTime`, the webhook events `alert.limit_longer` and
  `alert.idp_auth_time` (gate `check/session-limit`), the runbook section; `doc/admin/monitoring.md`, `webhooks.md`,
  `runbooks.md`. Tests: `TestAccessAlerts`, `alerts_test.yml` (2421fd89).
- [x] S-568 (low, P-RES; E-03): `admin.ParseDuration` overflows: "106752d" gives a negative duration without an error.
  Fix: an error above the maximum; a fuzz target. Tests: `internal/admin`.
  Done: an error above the maximum of a duration; `FuzzParseDuration` in the check `fuzz` and in `fuzz-long`. Tests:
  `TestParseDurationOverflow`, `FuzzParseDuration` (5ac0b881).
- [x] S-569 (low, P-DOC; E-04): the Android UI of the network access never ran (no unit tests, no emulator, no phone),
  and `check-darwin`, `check-bsd` and `check-windows` did not run for 0.55; the docs do not say it. Fix: the docs
  mark the parts that are not tested; the platform checks run before the tag. Tests: the platform checks.
  Done: `doc/user/android.md` (the network access in the app: not tested at all), `doc/user/daily-use.md`,
  `doc/admin/devices.md` and `doc/admin/client-settings.md` (the TUI, the web GUI, the tray, the app, and macOS,
  Windows, OpenBSD and FreeBSD: not tested) (d3eaaed9). Open for step (g) of plan 68: `check-darwin`, `check-bsd`
  and `check-windows` before the tag.
- [x] S-570 (low, P-RES; E-05): the runbook parts for "all users lose their access" (no quorum, IdP down) have steps
  without a test, no step that removes the longer values after the outage, and no warning that the devices of the
  admins stop too. Fix: the runbook. Tests: none.
  Done: "The loss of the quorum": the devices of the admins (a path outside the overlay, a long device value before
  an outage), the longer values where the short limit is, a step that sets the old values again (`inherit`; the
  layer `(user)` in `admin user list`), the steps without a test marked; "The IdP does not answer" links to them;
  `doc/admin/devices.md` (43f601ae). The plans 32, 39 and 68 (§8.7) for the fixes of the round (4c8a81fc).

## The reports of 2026-12-26 (the inbox of the owner)

Three reports from the inbox of the owner, after the tag v0.55.0 (`43444abe`). The agent checked each one against
the code. The release of each one is open (the owner decides; refer to the questions of plan 06 after the discussion).

- [x] S-571 (medium, P-C; confirmed from the code, not reproduced on a node; partly known: plan 62 §PQ-02 records the
  plain files, plan 63 encrypts them only with the post-quantum change): the credential key of a credential node is a
  plain PEM file (`keys/credential.key`, `internal/servernode/servernode.go:243`) next to the state whose secrets it
  opens (the TOTP seeds, the password hashes, the data of the recovery codes, the client secrets and refresh tokens of
  the IdPs, the webhook secret, the secrets of the backup targets). `keys/credential-share.key` (`servernode.go:395`,
  `join.go:133`) opens the credential key from the share of the node. The signer does not take them (`keyFiles`,
  `internal/signer/import.go:11`). Thus one copy of `/var/lib/magrathea-server` of one voter (a disk, a VM snapshot, a
  file backup) gives all these secrets. `doc/admin/server-nodes.md` ("The state of a node is not encrypted at rest")
  does not say that the key is a plain file on the same disk. Fix (proposed): a wrapping key of the server process in
  a systemd credential `server-key` (the method of ADR-0049; not the wrapping key of the signer); both files in
  AES-256-GCM with the file name as additional data; all writers (the first start, the join, the share, the rotation)
  write only the encrypted form; the migration at the first start (remove a plain file only after a test decryption);
  `nebula.key` of the node with the encrypted key of ADR-0062; the NixOS module and `contrib/systemd/` equal; a
  downgrade can not read the files (the release notes). The documentation first: which keys are plain, and that a
  credential node needs disk encryption. Limits: without a TPM the host key is on the same disk (a copy of the full
  disk still opens it); root on the running node; OpenBSD and FreeBSD keep the wrapping key in a file; old copies
  keep the plain key. Tests: after the first start `keys/` has no plain credential key (fails first); the migration
  and an interruption in it; a share and a rotation write no plain file; a copy without the credential opens no
  record; a VM test with a software TPM and one without.
  Done (release 0.56, plan 69 part A, ADR-0100): `internal/servernode/keyfiles.go` (the encrypted files, the
  migration with the test decryption, the stop without a wrapping key), the unit `magrathea-server-key`, the BSD
  folder `/var/db/magrathea-server-keys/`, the report of the weaker value; the docs (`server-nodes.md`,
  `runbooks.md`, `installation.md`); the VM tests `server-keys` and `upgrade-v0_55_0`. A command that renews the keys
  in old copies is IDEA-0068.
- [x] S-572 (low, P-DOC): `doc/admin/server-nodes.md`, "Relays", says "a Nebula relay for two devices behind NAT": a
  reader understood two devices behind one other device, and "two" as a limit of the relay. Fix: each of the two
  devices is behind its own NAT, the relay forwards the traffic of one pair, and one relay serves many pairs; a link to
  `routing.md` for a network behind a device. Tests: none (docs).
  Done: `doc/admin/server-nodes.md`, "Relays" (release 0.56, question 608).
- [x] S-573 (low, P-A; confirmed from the code): `magrathea up` appends the output of Nebula to
  `~/.local/state/magrathea/nebula.log` (`cmd/magrathea/up.go:437`) without a size limit. Nebula logs packets of
  senders without authentication, so other hosts can fill the disk of the user (S-98 was the same problem for the
  OpenRC service of Alpine; the other platforms have a limit). Fix: IDEA-0066 (a copy above 5 MB, the truncation, one
  old file in gzip, all files through `userDir`). Tests: as in IDEA-0066.
  Done: `cmd/magrathea/uplog_linux.go` and `userDir.openOwned` (release 0.56, plan 69 §5, question 612): the hardened
  open, the truncation first, one compression goroutine, the new lines after a failed start; `doc/user/join.md`.

## The security round of 2026-12-26b (SR-2026-12-26b; question 615)

The twenty-seventh round with the skill `security-round`, the round of release 0.56 before the tag (auto mode).
Baseline: `43444abe` (the tag v0.55.0); HEAD `bc7675b2`. Five reviewers (areas A to E), with the most attention on
plan 69: ADR-0100 (the encrypted keys of the server process), the limit of `nebula.log` of `up`, the long-poll
fallback and `addrErrors`, `serviceid.FileListener`, the diagrams of `doc/`, `release all -ask-passwords` and `-yes`.
Verdict: **home lab** (no change); the maturity table has no change. Found: no critical, 1 high, 5 medium, 9 low with
an ID (S-588 is a find of the check `fuzz` during the full check of the round); info without an ID; none rejected (merged: the rotation of the credential key A-01, D-01 and E-01; the BSD
key folder A-02, B-01 and D-09; the runbook of the lost wrapping keys D-03 and E-03; the log names of `up` B-03 and
C-04; the keystore password C-02 and D-06; the plain files that wait A-03 and E-04 item 4). The agent checked the
code of each finding itself and reproduced S-576 with a test. Only the BSD part of S-575 (`ensureWrappingKey` of
the signer, since 0.48) and S-586 are in code of an older release; all other findings are in code or text that only
0.56 has. No finding is critical, and the high finding is a statement that only 0.56 has, so all fixes go into 0.56
(§6); no patch release. Decision by the agent (auto mode, SR-2026-12-26b), question 615. The report stays in
`.cache/security-round/SR-2026-12-26b/`. Info without an ID: the TUI shows no warnings of the server nodes (C-05, not
new); the diagram checks test the format, not the statements, and no test compares the server units of `contrib/`
and the module (D-08); three points of D-09 without a defect (the one-time record of the OIDC state is in the
memory of one node: the IdP code is also one-time; the bootstrap certificate at a limit has its end of 90 days; the
check of the automatic backups after a change of the leader); the test gaps of part A (E-04: no reboot of a node with
a TPM seal, no package update from 0.55, no bridge in the upgrade test, no VM test of `admin node credentials`);
the flaky tests (E-05: `TestRender2000Devices` keeps the relative rule, because the load of `check` makes an
absolute limit of 16 ms flaky; the two lines of plan 14 with 6 builds are corrected); no metric or alert for the key
protection, and no command to renew the keys of a node (E-06, IDEA-0068).

- [x] S-574 (high, P-DOC; A-01, D-01, E-01): the upgrade notes of 0.56 (`doc/admin/server-nodes.md`, `CHANGELOG.md`)
  say that a new credential key (`admin node credentials n2 off`, then `on`) makes an old plain copy useless ("the
  key of an old copy does not open them"). It does not: `RotateCredentialKey` (`internal/server/nodes.go`) seals the
  new key to the share keys of the credential nodes, and these share keys do not change; the old copy has the plain
  `credential-share.key`, which opens the new key from the shares of each later copy of the state. And the secrets of
  the old copy of the state stay the same secrets. Fix: the text says what the rotation does and what it does not
  do; the complete remedy is a new credential node for each old one (each new node makes a new share key), then the
  rotation, and new secrets where an old copy is a risk (the passwords, TOTP, the client secrets). Tests: none (text);
  the review of the text against `RotateCredentialKey` and `removeNode`.
  Done: the upgrade notes of `doc/admin/server-nodes.md` and `CHANGELOG.md` say that a new credential key alone does not
  protect against an old copy, and give the replacement of each credential node (each removal makes a new credential
  key, sealed only to the share keys that stay), and that the secrets of an old copy of the state stay readable; a note
  in ADR-0100; the order in IDEA-0068.
- [x] S-575 (medium, P-AUTHZ, A6; A-02, B-01, D-09; plausible: the race was not run on a BSD): on OpenBSD and
  FreeBSD the root supervisor writes a wrapping key with `WriteFileAtomic` into a folder of the server user (and of
  the signer user) and then calls `os.Lchown` on the name (`cmd/magrathea/serverservice.go`, `ensureWrappingKey` and
  `ensureServerWrappingKeys`). A compromised server process can put a hard link to a file of root at the name
  between the two calls and get that file. Root also reads `nebula-key` with `os.ReadFile` in its only goroutine (a
  FIFO stops the supervisor). Fix: the owner changes on the descriptor before the rename (`fchown`), and root reads a
  key with `O_NOFOLLOW|O_NONBLOCK`, `fstat` (a regular file of 32 bytes). Tests: the key file has the owner after a
  write through a recorded `fchown` and no change by name; a FIFO and a link at the name of `nebula-key` give an
  error, not a block.
  Done: the supervisor writes each wrapping key through `writeOwnedKey` (the mode and the owner on the descriptor of a
  new temporary file, then the rename; no `Lchown` by name), for the signer and the server; it reads `nebula-key`
  through `readWrappingKey` (`O_NOFOLLOW|O_NONBLOCK`, a regular file of 32 bytes). Tests:
  `TestWriteOwnedKeyOwnerBeforeName`, `TestReadWrappingKeyHostile`.
- [x] S-576 (medium, P-OPS; C-01; confirmed with a test): the new flag `-dir` of `magrathea server` (for
  `-make-wrapping-keys`) is parsed before a subcommand and then ignored: `magrathea server -dir /srv/lab recover
  -yes` works on `/var/lib/magrathea-server`. Before 0.56 this was a flag error. Fix: `-dir` without
  `-make-wrapping-keys` is a usage error that says where `-dir` goes. Test: `TestServerDirBeforeSubcommand`.
  Done: `magrathea server` refuses `-dir` without `-make-wrapping-keys` with a usage error that says where `-dir` goes.
  Test: `TestServerDirBeforeSubcommand`.
- [x] S-577 (medium, P-DOC; D-02): two diagrams show a check at the wrong place: `doc/user/join.md` draws the
  confirmation of the fingerprint after the IdP login and the access request (the code asks first), and
  `doc/admin/edge.md` draws the one-time check of the state after the code exchange (the code checks before). Fix:
  the order of the code. Tests: none (text); the review against `internal/agent/join.go` and `internal/server/oidc.go`.
  Done: the diagram of `doc/user/join.md` has the confirmation before the token join, the login and the access request;
  the diagram of the web flow in `doc/admin/edge.md` has the one-time check of the state before the code exchange.
- [x] S-578 (medium, P-DOC; D-03, E-03): the runbook "The wrapping keys of a server node are lost" misses the sign
  of the main case (systemd stops the unit before the binary starts: `243/CREDENTIALS`), step 2 does not work without
  the quorum (two voters) or for the only credential node, and the BSD text is missing. Fix: the signs of systemd and
  of the BSD supervisor; step 2 only with the quorum, else "The loss of the quorum"; the only credential node: the
  restore of a backup; the steps marked as not tested. Tests: none (text).
  Done: the runbook "The wrapping keys of a server node are lost" in `doc/admin/runbooks.md` names the sign of systemd
  (`243/CREDENTIALS`) and the text of OpenBSD and FreeBSD; step 2 only with the quorum and another credential node; a
  step for the loss of the quorum; the only credential node: the restore of a backup; the steps marked as not tested.
- [x] S-579 (medium, P-DOC; D-04): `doc/installation.md` says that the three root units of the wrapping keys have a
  sandbox; `magrathea-signer-key` has none (`contrib/` and `nix/module.nix`). Fix: the unit gets the five sandbox
  lines of `magrathea-server-key`. Test: a test in `contrib/` that each `magrathea-*-key.service` has them; the VM
  tests of the server nodes.
  Done: `magrathea-signer-key` has the five sandbox lines of `magrathea-server-key` (`contrib/` and `nix/module.nix`).
  Test: `TestKeyUnitsSandbox` (each key unit, in both places); the VM tests of the server nodes.
- [x] S-580 (low, P-RES; E-02; plausible): `makeCredential` gives no `--tpm2-pcrs=` to `systemd-creds encrypt`.
  The current systemd binds to no PCR by default; an older systemd (the docs permit 250) can bind to PCR 7, so a
  Secure Boot update makes the credentials unreadable, and from 0.56 that also loses the credential key of the node.
  Fix: `--tpm2-pcrs=` (empty: no PCR) with each TPM seal, so that the documented behavior does not depend on the
  version. Test: `TestMakeServerKeys` and the tests of the other credentials check the argument.
  Done: `credentialArgs` gives `--tpm2-pcrs=` with each seal with the TPM (the agent, the signer, the server);
  `doc/admin/server-nodes.md` names the older credentials. Test: `TestCredentialArgsNoPCR`; the VM tests `server-keys`
  and `device-keys` (the systemd of nixpkgs accepts the argument).
- [x] S-581 (low, P-OPS; A-03, E-04): the node reports `credential` or `host` while the plain `nebula.key` and the
  bridge keys wait because the Nebula of the node refuses the reload with the encrypted key. Fix: the report says
  `none` while plain key files wait. Test: `internal/servernode`, a refused reload.
  Done: the server process reports `none` while plain key files wait for the Nebula of the node (`ownProtection`, an
  atomic flag next to `pendingPlain`); `doc/admin/server-nodes.md`. Test: `TestKeyProtectionPlainWaiting`.
- [x] S-582 (low, P-A, A2; B-02; plausible): `nodeEndedPoll` takes a local connect timeout in the last second of a
  long-poll as the end of the node, and puts the address that did not answer first for one minute. Fix:
  `connect.IsWireError`. Test: `TestNodeEndedPollLocalTimeout`.
  Done: `nodeEndedPoll` also needs `connect.IsWireError`: a local timeout goes to the next address. Test:
  `TestNodeEndedPollLocalTimeout`.
- [x] S-583 (low, P-C; C-03): two handlers of the local service (`credkey.go`, `grant.go`) wrap the error with
  the list of `addrErrors` in a new Connect error, so the GUI, the TUI and MCP show up to 1 KB of addresses, not the
  text of plan 69 §6. Fix: the local service gives the error of the last address; the agent logs the list. Test:
  `internal/agent`, the text of the frontends has no "each address failed".
  Done: `localUnavailable` gives the error of the last address to `GetCredentialKey` and `ListGrants` of the local
  service. Test: `TestLocalUnavailable`.
- [x] S-584 (low, P-DOC, A7b; C-02, D-06): `release all -ask-passwords` gives the keystore password to `keytool` in
  its environment, and the usage text says "no environment variable"; the gpg-agent of `RELEASE_GPG_HOME` keeps the
  GPG password after the tool. Fix: `keytool -storepass:file` on a pipe; `gpgconf --kill gpg-agent` at the end; the
  texts. Test: `release-tool-rules`, a fake `keytool` fails with the variable in its environment.
  Done: `apk_pass` gives the password to `keytool -storepass:file` on a pipe (descriptor 3); `forget_gpg_pass` stops the
  gpg-agent of `RELEASE_GPG_HOME` at the end of `release all` and at an error; the usage text and `release/README.md`.
  Test: `release-tool-rules`, a fake `keytool` that fails with the password in its environment.
- [x] S-585 (low, P-DOC; B-03, C-04): `doc/user/join.md` says that `up` does not limit the log for another kind of
  file with one of the log names; that is true only for `nebula.log`. Fix: the exact text. Tests: none (text).
  Done: `doc/user/join.md` says which name stops what: another kind of file at `nebula.log` (no limit until the next
  start of Nebula, then a new file), at `nebula.log.1` (only the copy stops; the truncation at 10 MB), and the three
  names that `up` replaces.
- [x] S-586 (low, P-DOC, A6; D-05): "the agent refuses a configuration with another relay": the agent only checks
  that each relay is a lighthouse of the same configuration; the configuration agreement protects the list. Fix:
  the exact text. Tests: none (text).
  Done: `doc/admin/server-nodes.md` says that the agent accepts a relay only when it is a lighthouse of the same
  configuration, and that the configuration agreement protects the list.
- [x] S-587 (low, P-DOC; D-07): five diagram labels leave out a condition or name the wrong object (the uid of the
  process that listens, NAT not in the mode `protect`, the default of 30 seconds, the audience `own`, a short name of
  a Kubernetes Service). Fix: the exact labels. Tests: none (text).
  Done: the labels in `doc/admin/services.md` (the uid of the process that listens), `routing.md` (the IP forwarding and
  the NAT not in the mode `protect`), `edge.md` (the default of 30 seconds), `service-identity.md` (the table: the
  option or the audience `own`), `kubernetes.md` (the operator sends the Service again without the name).
- [x] S-588 (low, P-I; a find of the check `fuzz` of the round, `FuzzParse`): the reader of CA certificates
  (`internal/cacert`, plan 60) took the bytes of a `dNSName` name constraint without a check, so it accepted a
  certificate that `crypto/x509` refuses (a control character, an empty label, a dot at the end). The rule of the reader
  is "stricter than `crypto/x509`". The check of the zone refuses most of these names later; a refused name in an
  excluded subtree was accepted. Fix: the reader refuses such a name. Test: `TestParseDNSConstraintStrict`.
  Done: `dnsConstraint` (one optional dot at the start, labels that are not empty, printable ASCII without a space).
  Test: `TestParseDNSConstraintStrict`; `FuzzParse` for 60 s.

## The external assessment of 2026-12-27 (EA-2026-12-27; questions 616 to 618)

An external static assessment of the commit `4b063d6e` (the tag v0.56.0 and one fix of the release tool), made with
another model (eight area reviewers and a refutation pass; the report and its JSON are untracked files of the owner,
`security-assessment-magrathea-2026-12-27-4b063d6.*`). It gives 29 findings (SEC-1 to SEC-29: 3 high, 7 medium, 19
low) and the verdict "go with conditions". The agent checked SEC-1 to SEC-10 against the code itself; a Fable agent
checked SEC-11 to SEC-29, and the agent checked two of its statements again (S-332 in `internal/fsm/k8sproxy.go`,
Landlock in `internal/devservice/runner/run_linux.go`). The ratings below are those of the classification of the
skill `security-round` (§3), not those of the assessment. Result: 18 findings with an ID (1 high, 5 medium, 12 low),
11 rejected or merged. All findings go into release 0.57, plan 70 (question 616, the owner, 2026-12-27; no 0.56.1).

Rejected (the reason; the owner can disagree):
- SEC-8 (the edge keeps the waiting requests without a limit): wrong. `e.place` (`internal/edge/edge.go:421`) refuses
  a request above `limits.waiting` with HTTP 503.
- SEC-16 (the code of the backup key: 40 bits, SHA-256 without a key): only the holder of the key can attest
  (`internal/fsm/backupkey.go:75`), so a forger must be the holder; plan 39 says that the check proves a lost key, not
  a compromised node. An HMAC key would be in the same state. The 8 characters are a decision (plan 47).
- SEC-18 (Windows: the joined user forgets and grants without a password): a decision (plan 52); the joined user is an
  administrator.
- SEC-19 (the services unit reads a plain `nebula.key`): only in the fallback without credentials, and each proxy
  closes its file access with Landlock before Nebula starts; only the supervisor can read the key.
- SEC-23, the part "the features are what the device says": a decision (plan 23, ADR-0014: a device that lies breaks
  only itself). The comments are in S-605.
- SEC-24 (`android-sdk` of the signed release from the working tree): the signing step itself runs from the working
  tree with the keys, so the working tree is trusted already.
- SEC-26 (`.envrc` exports the paths of the release keys): accepted (S-483); each devshell process can read `.env`.
- SEC-27 (the netlink fork in a grouped Renovate update): `go.sum` pins a tag as well as a pseudo-version; each update
  gets a review.
- SEC-28 (the SBOM): the Nebula part is there (`go:replace`, M-05); a component for the SQLite
  of `modernc.org/sqlite` needs a version that the build can not derive.
- SEC-29 (no `Valid-Until` in the apt and dnf data): accepted (S-271, question 446).
- SEC-10 (the passkey origin is any port of `localhost`): accepted (plan 13, "Passkeys with the RP ID `localhost`");
  the comment that claims more is in S-605.

- [x] S-589 (high, P-A, A1; SEC-1; confirmed from the code): the API listener of a server node (TCP 4242, open on the
  internet by default) has no limit on the read of a request body and no limit of all connections. `http.Server` has
  only `ReadHeaderTimeout` and `IdleTimeout` (`internal/servernode/servernode.go:976`); `authenticate` reads up to
  1 MiB with `io.ReadAll` before the signature check (`internal/server/server.go:365`); the limit of 256 connections
  is for each exact address (`sourceOf`, `internal/cluster/limits.go:40`), not for an IPv6 /64 as
  `ratelimit.SourceKey`; HTTP/2 permits 250 streams on each connection. Thus one client without credentials holds
  many slow requests, each with a goroutine and up to 1 MiB, until the memory or the file descriptors of the node are
  used; the same on two of three voters stops the quorum while it continues. The comment of `limits.go` says that
  open connections can not do this. Fix: a deadline for the read of the body; a budget of all body bytes before the
  authentication (a request waits a short time for its part, else HTTP 503); a limit of all connections that the
  peers of the cluster do not share with the clients (or that is high enough for them); the source key of an IPv6
  address is its /64; fewer HTTP/2 streams on each connection; the comment says what the limits do. Tests: a slow
  body ends at the deadline (fails first); the budget refuses above its limit; 257 connections from two addresses of
  one /64 fail; the long-poll of the agent still works (its answer, not its request, is long).
- [x] S-590 (medium, P-ACC, A1; SEC-9; confirmed from the code): the log line of a refused signed request contains
  `r.URL.Path` without a limit (`internal/server/server.go:372`), and `MaxHeaderBytes` is the default of Go (1 MiB). A
  client without credentials writes about 1 MiB into the journal of the node with each request, without a rate
  limit; journald then removes the older entries, also the records of the agent and of the local hooks. Fix: the log
  line has the procedure name, or the path cut to 256 bytes; a small `MaxHeaderBytes`; a rate limit of the log
  lines of refused requests for each source and a counter of the refused requests. Tests: a path of 64 KiB gives a
  log line of at most 256 bytes of path (fails first); the rate limit of the log line.
- [x] S-591 (medium, P-A; SEC-6; confirmed from the code, the trigger is the environment): `staleness()` is
  `max(now - freshAt, 0)` with the wall clock (`internal/server/agent.go:262`; `freshAt` is a Unix time,
  `internal/servernode/servernode.go:1584`). When the clock of a stale node goes back, the node is "fresh" and renews
  certificates from a state without the later revocations until the clock is at `freshAt` again. Fix: `now <
  freshAt` counts as stale (above each limit), with a warning in the log. Test: a clock before `freshAt` refuses the
  renewal (fails first).
- [x] S-592 (medium, P-RES; SEC-3; confirmed from the code): nothing removes rows from `issued_certs` (only inserts,
  `internal/fsm/issued.go:76`): approximately three rows for each device and day, in each voter, with its groups in
  `issued_cert_groups`. The state, the two checkpoints, the snapshots and the backups grow without a limit. A full
  disk stops the state machine (`SQLITE_FULL` in `halts`, `internal/fsm/fsm.go:294`), on all voters in the same time
  window. The stop itself is correct: a voter must not skip an entry. No metric shows the free disk space or the size
  of the state, and the runbooks have no "the disk is full". Fix: the state machine removes the rows of certificates
  whose end is longer ago than a margin (the time of the entry, not of the node), and keeps the newest row of each
  device and each node (the idle limit and the observation check read them); with the feature gate
  `check/fixes-0.57`; a metric of the free space of the state folder and of the size of the state; an alert rule; a
  runbook "The disk of a server node is full". Tests: the removal is the same on each node (fails first); the newest
  row of a device stays; the blocklist of a revoked device that has a certificate that did not end stays the same; the
  gate.
- [x] S-593 (medium, P-RES; SEC-2; plausible: the duration at a large state is not measured): the checkpoint
  (ADR-0042) calculates the state hash of all tables and copies the full database with `VACUUM INTO` in the goroutine
  of the state machine (`internal/raftnode/adapter.go:66`), each 1024 entries. No entry applies in that time; a
  follower that forwards a write stops its wait after 10 s, although the entry can commit later. At the scale of a home
  lab this is short; the limit of the scale is not in the docs, and no metric shows the duration. (The statement of the
  assessment that each Raft snapshot makes a second full copy of the database is partly wrong: a snapshot is the last
  checkpoint and the entries after it.) Fix: refer to question 618. Tests: a benchmark of the checkpoint at a stated
  size; the metric of the duration.
- [x] S-594 (medium, P-DOC; SEC-5; confirmed from the code): a restore from a backup (`server recover
  -from-backup`) gives the state of the backup; the revocations, the removals of users, the suspensions and the ends
  of unmanaged devices after the time of the backup are not in it. `doc/admin/server-nodes.md` lists what a restore
  loses (the keys, the credentials, the secrets of the IdPs), but not this. Fix: the docs and the runbook say it, and
  tell the admin to do these actions again (the audit export of a sink has them); the restore shows the time of the
  backup with this warning. Tests: none for the text; the output of `recover` has the warning.
- [x] S-595 (low, P-I; SEC-4; confirmed from the code): `guard.kept` (`internal/signer/guard.go:112`) reads the kept
  manifest of the signer and does not verify it, although its comment says that a manifest that does not verify from
  the pin is an error. The signer keeps only the newest signed manifest, not the chain. Only root or the signer user
  can write the file, and both can use the CA key, so this is defense in depth (a corrupt copy, a restore of the wrong
  folder). Fix: the signer keeps the chain and verifies it from the pin at each read; a kept file of the old format
  gives only a lower limit of the version, until the next verified chain. Tests: a kept manifest with a good format
  and a wrong signature is refused (fails first); the old format.
- [x] S-596 (low, P-DOC; SEC-7): the docs explain the signer and its guard, but not the time that the network has when
  the signer of a node stops (the certificate of the node, approximately 30 days with renewal after a quarter; the
  operational certificates of the devices, the outage budget; then only the bootstrap certificate). The design (no
  local key, ADR-0057) stays. Fix: the deadlines in `doc/admin/server-nodes.md`; a runbook "The signer of a node does
  not run"; a metric of the time to the end of the certificate of the node. Tests: the metric.
- [x] S-597 (low, P-C; SEC-11): `/readyz` on the API port (without authentication) gives the text of the error, also
  the version of the binary (`internal/telemetry/telemetry.go:61`, `internal/server/server.go:298`). Fix: a fixed
  text on the API port; the cause in the log. Test: the answer of a node that is not ready has no error text (fails
  first).
- [x] S-598 (low, P-I; SEC-13): MCP (`internal/mcp/mcp.go:832,885`) and the TUI (`internal/tui/views.go`) show the
  display names of users and the descriptions of groups without `textsafe.Clean`; the CLI cleans them. The statement
  of plan 30 that the outputs of the CLI, the TUI and MCP are clean is thus wrong. Fix: `textsafe.Clean` in both; the
  test of the MCP texts. Tests: a description with control characters (fails first).
- [x] S-599 (low, P-C, A5; SEC-14): the Nebula of a server node runs with `Group=magrathea` (for its control socket)
  and can read the state database (folder 0750, file 0640). Fix: `InaccessiblePaths=` of the state files in the unit
  of the Nebula of the node (`contrib/systemd/` and `nix/module.nix`), if Nebula needs none of them; else its own
  group for the socket. Tests: `TestKeyUnitsSandbox` style test of the unit text; the VM tests of the server nodes.
- [x] S-600 (low, P-ACC; SEC-15): the agent socket does not log a refused call (`internal/agent/authz.go:149`). Fix: a
  log line with the call, the user and the action, with a rate limit for each user. Test: a refused call gives one
  log line, many give few.
- [x] S-601 (low, P-OPS; SEC-21): a failed checkpoint is only a log line (`internal/raftnode/adapter.go:70`); no
  metric shows the newest checkpoint, so a node that can not send a snapshot looks healthy until a backup is missing.
  Fix: a metric of the index and the time of the newest checkpoint and a counter of failures; an alert rule;
  `doc/admin/monitoring.md`. Test: a failed checkpoint changes the metric.
- [x] S-602 (low, P-OPS; SEC-20): an older node that receives a snapshot of a newer schema refuses it with a log line
  at Error, but no metric or clear text says "upgrade this node". Fix: the log line says it; a metric of refused
  snapshots. Test: the text of the refusal.
- [x] S-603 (low, P-DOC; SEC-12): outside Kubernetes the peer port of the edge listens on all interfaces by default
  (`internal/edge/peer.go:466`), and `doc/admin/edge.md` does not say to close it with a firewall or to set its
  address. The shared key and the pinned TLS are the design (ADR-0064). Fix: the text. Tests: none (text).
- [x] S-604 (low, P-SUPPLY; SEC-25): the devshell makes the link `third_party/nebula` with `ln -sfn`
  (`nix/devshells.nix:90`); when a real folder is there (a copy of `android/build-core.sh` outside Nix), the link goes
  into that folder, and the local builds use the old copy. `third_party/README.md` says that the devshell makes the
  link at each start. Fix: the devshell replaces a copy that `build-core.sh` made (with its mark), and warns about
  another folder. Test: a shell test of the startup with a folder.
- [x] S-605 (low, P-DOC; SEC-10, SEC-17, SEC-23 and the inventory of the assessment): code comments claim more than
  the code: `internal/server/webauthn.go:3` ("the origin is bound to the device": the local caller selects it);
  `internal/signer/guard.go:416` ("one time": in memory, until a restart; the state machine refuses a used token,
  S-332); `internal/server/features.go:30` and `proto/.../agent.proto` (a refusal for a device without a feature:
  `GetEnrollmentStatus` does not check, and the device reports its features itself); `internal/server/server.go:249`
  ("all calls except Enroll and GetNetworkManifests are signed": twelve procedures are open, each with its own
  credential). Fix: the comments. Tests: none.
- [x] S-606 (low, P-A, A4; SEC-22; confirmed): no limit of the number of devices of a user. A user who can enroll
  alone (for example through an IdP) can enroll devices until the IP pool is full. The pending devices end, the audit
  log has each enrollment, and an admin can revoke. A limit is a new setting (in all frontends). In release 0.57
  (question 617; 70 §10a). Fixed: `internal/fsm/devicelimit.go` (operation 118, the gate `check/device-limit`). Tests:
  `internal/fsm/devicelimit_test.go`.
- [x] S-607 (low, resilience; found by the VM test of plan 71 step f): after a rotation of the node keys, the first
  renewal of a Kubernetes proxy for a statement can come while the server node starts again. The proxy counted the call
  without an answer as a try and waited 10 minutes; the backends with the identity refused all callers in this time
  (fail closed). Now the proxy tries again at the next check, each minute (`renewalFailed`; `TestStatementUnavailable`).
  The new code of plan 71 had the same defect (`TestServiceEarlyUnavailable`).

## The security round of 2026-12-28 (SR-2026-12-28; question 622)

The twenty-eighth round with the skill `security-round`, the round of release 0.57 before the tag (auto mode).
Baseline: `bc7675b2` (the end of the last round); HEAD `7d765052`. Five reviewers (areas A to E), with the most
attention on plan 70 (the fixes of the assessment of 2026-12-27) and plan 71 (the signed identity for a TCP backend).
Verdict: **home lab** (no change); the maturity table has no change. Found: no critical, 2 high, 4 medium, 6 low; none
rejected (merged: the body budget E-01 into A-01, the values without the start C-03 into B-03, the name of the
upgrade test E-02 into D-04). The agent checked the code of each finding itself and reproduced S-611 with a test. Both
high findings are in fixes of plan 70 that have no release yet: S-608 is new code, and S-609 is the part of S-606 that
its fix leaves. All fixes go into 0.57 (§6 of the standard); no patch release. Decision by the agent (auto mode,
SR-2026-12-28), question 622. The report stays in `.cache/security-round/SR-2026-12-28/`. Info without an ID: the mode
of the folder of the chain file at the start of the agent (C-02, fixed with S-615); test gaps (E-03: `Prune` of a
signing key, the fuzz target of the verifier without the checks of a host, no VM test of the device limit); runbooks
without a test or a mark (E-04); the remarks of the last round that stay (E-05).

- [x] S-608 (high, P-A, A1; A-01, E-01): the reserve of 256 connections for the server nodes (S-589) takes each
  connection above the limit of 4096 before its TLS handshake (`internal/cluster/limits.go`). 17 sources without
  credentials fill it with idle connections; then a node gets no new connection to another node (forward, freshness,
  attestation, Raft), and a device gets none through the overlay. The budget of the bodies has the same form: 8 sources
  hold all of it. Fix: the overlay has its own limit; a full reserve closes a connection without a finished handshake
  of the source that has the most of them; a connection of the reserve has a short handshake time and needs no
  handshake slot of the clients; a source has 2 MiB of the body budget. The docs say what many sources can still do.
  Tests: a node connects while clients hold the reserve; an overlay address connects while the internet limit is full;
  8 sources do not fill the body budget (all fail first).
  Done: the overlay has its own 4096 connections (`Mux.SetOverlay`); the reserve is a queue of handshakes
  (`sourceLimits.victim`), with 5 s for a handshake and without a slot of the clients; 2 MiB of the body budget for
  one source. The docs and plan 39 say that 16 sources can still use all connections of the internet. Tests:
  `TestReserveWithoutHandshake`, `TestReserveNoSlot`, `TestReserveVictim`, `TestOverlayConnLimit`,
  `TestBudgetManySources`, `TestInOverlay`.
- [x] S-609 (high, P-A, A4; A-02; the rest of S-606): the device limit does not count a revoked device, but the address
  of a revoked device stays held until the end of its last certificate (90 days for the bootstrap certificate). A user
  who enrolls and uses "Forget network" in a loop fills the pool. Fix: the state machine also refuses a new device when
  the user has too many revoked devices with a certificate that did not end (40, or two times the limit when that is
  more). Tests: the loop is refused; the end of the certificates frees the places; the gate.
  Done: the state machine counts the revoked devices of the user that have a certificate that did not end
  (`checkDeviceLimit`): at most 40, or two times the limit; no limit when the admin sets 0. The same gate
  `check/device-limit` (no release has it yet). Test: `TestDeviceLimitHeldAddresses`.
- [x] S-610 (medium, P-PRIV, A4; A-03; only 0.57): the condition of the identity of the callers reads the stored flag
  `own` of a service, not the rule of the audience own (`qServiceIdentityPermitted`). When the offer loses `own`, the
  host gets the table of all callers without the option `identity`. Fix: one condition with the rule; no table without
  a filter when the option is off. Tests: an offer that loses `own` gives no table, no statement and the state
  `identity-off` (fails first).
  Done: the condition has the rule of the audience own (`statemodel.ServiceOwnRule`), and the server node makes no
  table without the option when no user of the audience own is there. Test: `TestServiceIdentityOwnRule`.
- [x] S-611 (medium, P-CRYPTO, A3; B-01; the Nebula key since 0.51): after a new device key of the host, a running agent
  can record the old keys of its services again (`serviceKeysSent` keeps its entries). A stolen copy of the keys stays
  useful. Fix: the entry ends with the rotation and when the configuration has the key. Tests: a rotation in one run of
  the agent gives a new Nebula key and a new signing key (fails first).
  Done: the entry of a recorded key ends when the configuration has the key (`devservice.Step`) and with the key
  rotation of the host (`commitRotation`). `TestServiceStep` and `TestServiceSignedStep` had the wrong behavior or
  removed the entry by hand. Tests: both, and `TestRotationObeysMark`.
- [x] S-612 (medium, P-DOC, A4; C-01; only 0.57): all frontends say that a new device above the limit is refused, also
  when the gate `check/device-limit` is closed and no node refuses. Fix: the API says that the limit waits, and the
  frontends show it. Tests: no notice of a refusal before the gate (fails first).
  Done: the field `device_limit_waits` of `WhoAmI`, `ListUsers` and `ListNodes`; no notice of a refusal before the
  gate, and "(waits)" in the lists, the page Advanced, `admin device limit` and MCP. Tests: `TestDeviceLimitTexts`,
  the test of the limits in the lists (`internal/server`).
- [x] S-613 (medium, P-AUTHN, A7a; D-01): the sidecar `magrathea-serviceid` checks no destination and no start, but the
  docs send a prefork backend on a host to it. A local user can send a copied header after a restart. Fix: the start is
  the time of its listener on a loopback address; the flag `-destination`, necessary there; the docs. Tests: both
  attacks at the sidecar (fail first).
  Done: the sidecar on a loopback address takes its own address as the destination and the time after its `net.Listen`
  as the start (`onHost`); no flag is necessary, and a sidecar in a pod does not change. The counters have both
  reasons. The docs say how to use it on a host, and that this use has only unit tests. Test: `TestSidecarOnHost`.
- [x] S-614 (low, P-ACC, A7a; B-02; the rest of S-600): five refusals in the handlers of the agent socket have no log
  line (the `-other` actions and `service`). Fix: one helper for all. Test: a refused `Forget` of another user.
  Done: each handler of the agent socket refuses through `authorizeCall`, which writes the refusal into the log with
  the call and the user of the caller. Test: `TestS614RefusedInHandlerLogged`.
- [x] S-615 (low, P-OPS, A7a; B-03, C-03): the verifier accepts a header with a loopback source when its policy has no
  destination or no start, and `magrathea services identity` does not name the start. Fix: such a header is refused; the
  output and the web GUI name the start; the example of the docs has both. Tests: a policy without them (fails first).
  Done: the verifier refuses a signed loopback source without a start (`before-start`) or without a destination
  (`wrong-destination`); `services identity` and the web GUI name the start, and the web GUI shows the state of each
  port; the Go example of the docs has both. Also: the agent sets the mode of the folder of the chain file before it
  reads the manifests (C-02), and `Prune` with a signing key has a test (E-03). Tests: `TestHostPolicyNecessary`,
  `FuzzVerifyHost`, `TestServicesIdentity`, `TestKeys`.
- [x] S-616 (low, P-SUPPLY, A10; D-02; plausible: the cache of gpg-agent was not shown): the release tool keeps the
  GPG password in the gpg-agent when it stops through `errexit` or Ctrl-C. Fix: one trap for the end. Test: a false
  `gpgconf` in `release-tool-rules`.
  Done: one trap for each end of the tool stops the gpg-agent and removes the temporary files. The check
  `release-tool-rules` tests an error and Ctrl-C with a real gpg-agent.
- [x] S-617 (low, P-DOC; B-04): the note of `services backend` for `signed:` does not say that a local program can take
  the port of a stopped backend. Fix: the sentence in the CLI and the web GUI. Test: the text.
  Done: the sentence in the note of the CLI and on the page Services of the web GUI. Test: the text of the note.
- [x] S-618 (low, P-DOC; D-03): the overview "How a service runs" (`doc/admin/services.md`) and the keys of a device
  (`doc/admin/devices.md`) do not have the form `signed:` and its key. Fix: the text and the diagram.
  Done: the overview names the types of backend, the header with the signature and the signing key; the list of the
  keys of a device names both keys of a service.
- [x] S-619 (low, P-DOC; D-04, E-02): `doc/installation.md` names the VM test `upgrade-v0_55_0`, which is not there
  since the rotation. Fix: the text; a check of the names of the VM tests in `doc/`. Test: this check (fails first).
  Done: the page names the present VM test and says that the encryption of the key files of 0.55 has only unit tests.
  `TestVMTestsOfTheDocsExist` compares the VM tests that `doc/` names with the checks.
- [x] S-620 (low, P-OPS; a field report of 2026-12-28, after the round; Android only): when Nebula does not start with
  the new TUN after a change of the VPN configuration, the app shows "connected" without a tunnel. When the error comes
  before Nebula takes the TUN (the configuration, the PKI), the descriptor also stays open: Android sends the DNS and
  the routes into a TUN without a reader. `Start` had the same leak after its preparation (the rest of S-36).
  Done: `startNebula` closes a TUN that Nebula did not take; the app stops the VPN and shows the error on the tab Home.
  When Android refuses the new TUN, the old one continues, with a message. Test: `TestStartClosesTheTUN` (failed
  first). The part of the app has no test: the emulator test does not have a generation that Nebula refuses.

## A report of 2026-12-28 (the inbox of the owner; question 624)

A handoff document from the inbox of the owner ("identity header and TLS", based on `36ff557`). The agent checked it
against the code, plan 66 and the docs. The attack (a relay on the path keeps the signed header of a caller and sends
its own bytes after it) is the limit of plan 66 and S-524: the signature covers the header, not the data, and the
controls are the pod network (a source check, no `NET_RAW`) and the NetworkPolicy. With these controls the remaining
attacker is root on a node; root on the node of the proxy has its signing key, root on the node of the backend has the
backend. New, and correct: the docs advise TLS from the client to the backend for the data, and a reader can take it as
a protection of the identity. The options A (the header bound to a TLS session) and B (mTLS with keys in the statement)
of the document are not selected (question 624): IDEA-0070. The part of the document about macOS keys is IDEA-0071;
its part about iOS (the steps of Mobile Nebula) needs an iPhone of the owner.

- [x] S-621 (low, P-DOC; reproduced at the unit level, as a test of the known limit): `doc/admin/kubernetes.md` ("The
  pod network") advises TLS from the client to the backend, and does not say that TLS with only a server certificate
  does not protect the identity: a relay sends the signed header of a caller and then its own TLS session; the backend
  gives the requests of that session to the caller. `doc/admin/service-identity.md` ("Limits") has the same gap. Fix:
  both texts say it, and name the protection (the controls of the pod network; a client certificate or a login of the
  application). Test: `TestHeaderDoesNotBindTheData` (`pkg/serviceid/signed`): the verifier accepts the relayed header,
  and the bytes after it are the bytes of the relay.
  Done: the two texts (release 0.58, plan 72 part D).

## The security round of 2026-12-29 (SR-2026-12-29; questions 638 and 639)

The twenty-ninth round with the skill `security-round`, the round of release 0.58 before the tag (auto mode).
Baseline: `v0.57.0` (`36ff5575`); HEAD `e7d6ae03`. Five reviewers (areas A to E), with the most attention on plan 73
(dark services: the workload classes, `internal/embed`, `libmagrathea-embed`, Nebula patch 0003) and plan 74 (the
device identity). Verdict: **home lab** (no change); the maturity table has no change of a level. Found: no critical,
1 high, 12 medium, 17 low; none rejected (merged: B-03 and D-01; C-03, A-07 and C-06; A-09, D-08, E-04.1 and E-04.4;
B-08 and D-06; B-09 and D-05; D-02 and E-04.2). The agent ran the four failing tests of area A. All fixes go into 0.58:
S-622 is high, but its part in released code (the agent, the Kubernetes proxy) is plausible only, so that part is
medium (rule 1 against drift) and needs no patch release of 0.57. Decision by the agent (auto mode, SR-2026-12-29),
question 638. The report stays in `.cache/security-round/SR-2026-12-29/`. Info without an ID: A-10 (one node can
enroll instances of a ServiceAccount class, plan 73 DR-2: a sentence in plan 39 and in the docs), C-05 (the TUI has no
join text after the approval of a class token), D-09 (the status commit), E-05 (A12 is not in the list of the
standard: question 639), E-07 (test and fuzz gaps), E-08 (no runbook for a compromised application). Done in the
round: A-10 (plan 39 A6 and `doc/admin/workloads.md`), E-05 items 2 to 4 (plan 39: §1, A1, A6, A7, A10, A12, §4, §6).
C-05 stays a remark of the parity (plan 55): after the approval in the TUI, the CLI shows the join text
(`magrathea admin token show <token ID>`).

- [x] S-622 (high, P-RES, A6; B-01): a renewal answer is taken without a check (`internal/embed/run.go`, and the same
  pattern in `internal/agent/loop.go` and `internal/k8sproxy/proxy.go`): one node answers with a certificate for
  another key and a long lifetime, the renewal is never due again, and the instance (the device, the proxy) stops
  when its real certificate ends; a restart does not repair it. Fix: one check for each new certificate (it parses,
  it is for the key, it has the name of the current certificate, a CA of the verified chain signed it, its times are
  near the clock and inside the longest lifetime); a false answer is an error of that node, and the next node is asked.
  Tests: a fake node that answers with a false certificate, in `internal/embed`, `internal/agent` and
  `internal/k8sproxy`.
  Done: `pki.CheckIssued` (it parses, the key, a CA of the chain, valid now) in the renewal of the agent (bootstrap and
  operational; the error is Unavailable, so the agent asks the next node), of the Kubernetes proxy and of
  `internal/embed`. No check of the name (a rename changes the name at the renewal) and no fixed upper limit of the
  lifetime (the outage budget of a profile has none; a node with a CA of the chain can sign each lifetime up to the
  end of its CA). The enrollment answers were already checked for the key; they stay as they are. Tests:
  `TestCheckIssued`, `TestRenewalChecked` (agent, k8sproxy, embed).
- [x] S-623 (medium, P-AUTHZ, A3 after A5; A-01): `SetDeviceGroups`, `SetGroupMembers` and `RenameDevice` refuse a
  Kubernetes proxy (S-335) but not an instance: an instance gets a source group or a name of one label. Fix: the guard
  refuses each device of a service (also an instance); `checkWorkload` refuses a device group of an instance; the host
  of a service or of a WireGuard bridge is not an instance. Tests: the test of the reviewer.
  Done: `notProxyOrInstance` (was `notK8sProxy`) in `SetDeviceGroups`, `SetGroupMembers` and `RenameDevice`;
  `serviceHost` and the host of a bridge refuse an instance; `checkWorkload` refuses a device group of an instance.
  No gate: an instance exists only through the operations of 0.58. `doc/admin/workloads.md`. Test:
  `TestWorkloadInstanceGuards`.
- [x] S-624 (medium, P-AUTHZ, A3; A-03): the check of a suspended class is only in `Renew`; `GetEnrollmentStatus` and
  `RotateKeys` issue. Fix: the check in `Server.issue` for each operational certificate, and the entitlement of an
  instance of a suspended class is not operational. Tests: the test of the reviewer, with `RotateKeys`.
  Done: `statemodel.WorkloadSuspended` in `Server.issue` (no operational certificate on each path) and in the
  entitlement of a device (not operational); `Renew` keeps its refusal. No gate: an instance exists only in 0.58.
  `doc/admin/workloads.md`. Test: `TestWorkloadSuspendedNoIssue` (`GetEnrollmentStatus` and the entitlement; the
  path of `RotateKeys` is the same `issue`, not in the test: an instance has no key rotation).
- [x] S-625 (medium, P-OPS, A3, A11; A-04): a revoked instance of a ServiceAccount class enrolls again as a new device
  (the pod keeps its token), and a token with a fixed name and uses left enrolls again into a revoked name. Fix: the
  revocation by an admin records the pod (its UID) of the instance, and the enrollment refuses that pod; it revokes the
  open tokens with the fixed name of the instance; the review and the docs say it. Tests: the test of the reviewer.
  Done: migration 93 (not released) has `workload_instances.pod_uid` and the table `workload_revoked_pods`;
  `SetDeviceState` revoked records the pod and revokes the open tokens with the fixed name (`revokedInstance`), with
  a warning in the review; `EnrollWorkload` refuses a recorded pod. A revocation by the instance itself (leave) or by
  the end of a class records nothing. `doc/admin/workloads.md`. Tests: `TestWorkloadRevokeDurable`,
  `TestWorkloadRevokeFixedName`.
- [x] S-626 (medium, P-I, A11; A-06): `labelOwned`, `k8sNameTaken` and `k8sZoneNameFree` do not read the labels of the
  classes, and a new class does not check the names of the Services. Fix: the label of a class in these checks, and
  the names of the Services in the check of a class. Tests: the test of the reviewer.
  Done: `qWorkloadLabel` in `labelOwned` (also for the wildcards of admin records), `k8sNameTaken` and
  `k8sZoneNameFree`; `checkZoneLabel` of a class refuses a label of `k8s_names` (only for a class: the check of a
  cluster stays as in 0.57). A wildcard in the zone still waits for an approval first (S-460); the approval refuses
  it. `doc/admin/kubernetes.md`, `doc/admin/workloads.md`. Test: `TestK8sNamesWorkloadLabel`.
- [x] S-627 (medium, P-PRIV, A5; A-02): the generated privacy notice counts no class with `identity`, and the review of
  the option has no identity warning. Fix: the classes in the facts of the notice, and the warning of the identity in
  the review (as S-525). Tests: an FSM test.
  Done: `PrivacyFacts.IdentityClasses` with a line of its own in the notice (the text of the other parts stays, so
  that the notice of a network without a class does not change); the warning of `identityReview` when a class turns
  the option on. `doc/admin/consent.md`. Test: `TestPrivacyIdentityWorkload`.
- [x] S-628 (medium, P-A, A3; B-03, D-01): `close(fd)` of the application is an end of the data only: the library keeps
  the overlay connection and its place in `max_conns`; an admitted caller that stays silent holds all places. Fix: the
  library sees the full close (`POLLHUP` on its end of the socket pair) and closes the connection; the header and the
  page say what `close` and `shutdown` do. Tests: `pair()` with a silent peer and a closed fd.
  Done: after the end of the data of the application, `watchHangup` looks each 500 ms for `POLLHUP` on the end of
  the library and then closes both. The header and `doc/admin/workload-library.md`. Test: `TestPairFullClose`.
- [x] S-629 (medium, P-A, A3; B-04; plausible): connections that the application did not accept yet have no limit (the
  stack keeps each one in a goroutine). Fix: the accept loop starts at `listen`, keeps a small queue for the
  application, and counts it in `max_conns`; over the limit it closes. Tests: a listener with a small limit whose
  `Accept` is not called.
  Done: in `internal/embed` (for the Go and the C users): the accept loop of a listener starts when it opens, takes a
  place in `max_conns` for each connection, and keeps at most 64 for `Accept`; `Close` ends the waiting ones.
  `doc/admin/workload-library.md`. Test: `TestAcceptLimit`.
- [x] S-630 (medium, P-RES, A6 or no attacker; B-02): the join text of a class has the endpoints and the pin of one
  node, and the library enrolls only through them. Fix: the library asks the nodes of the verified chain after the
  endpoints of the join text (their API endpoints and pins), and the join text of a class has the endpoints and pins
  of all nodes. Tests: two nodes, the join text of node 1, node 1 stopped.
  Done: `enrollTargets` in `internal/embed` (the join text, then the API endpoints and pins of the other nodes of the
  verified chain) for the manifests and the enrollment; `joinNodes` gives the join text of a class and of a class
  token all nodes (the join text of a device stays as it is: it can be a QR code).
  `doc/admin/workloads.md`. Tests: `TestEnrollTargets`, `TestClassJoinNodes`. Not tested: the whole path with two
  nodes and one stopped (no test environment with two nodes has the library; the VM test `embed` has one node).
- [x] S-631 (medium, P-DOC; C-01): after the approval of a class token, the web GUI says "valid for 24 hours and for one
  device" and `magrathea up`. Fix: the result names the class, the uses, the end and "secret", without the lines of a
  device. Tests: `internal/gui`.
  Done: the mode `workload` and the note (`workloadTokenTitle`, `workloadJoinNote`) also on the approval path of
  the page Changes; the page of the result has a part of its own for a class token (no QR code, no `magrathea up`).
  `doc/frontends.md`. Test: `TestWorkloadTokenResult`.
- [x] S-632 (medium, P-AUTHZ, A7b, A5; C-02): the review shows only `wlc_…` and `wlt_…` (and `k8c_…`). Fix: the names of
  the classes, their tokens and the clusters in the names of the review. Tests: `internal/admin` `OpText`, the GUI.
  Done: `idRE` with `k8c`, `wlc` and `wlt`; `Names.AddK8sClusters` and `Names.AddWorkloads` ("a token of <class>") in
  `Client.Names` (the CLI, MCP) and in the names of the review of the web GUI. The TUI names only the IDs of its data
  (users, groups, devices): it has no list of the classes, as before for the profiles and the routes. Tests:
  `TestOpTextWorkload`, `TestWorkloadReviewNames`.
- [x] S-633 (medium, P-AUTHZ, A5; C-03, A-07, C-06): a token with the name of an instance that exists replaces the keys
  of that instance, at the risk medium and without a warning; the docs say "new instances". Fix: such a token is high
  with a warning (as `replaces_device_id`); the docs and the usage texts say what the name and the uses do. Tests: an
  FSM test of the review.
  Done: `createWorkloadToken` sets the risk high with a warning when the instance exists; the usage texts of the CLI
  and MCP and `doc/admin/workloads.md`. No gate: a class exists only in 0.58. Test: `TestWorkloadTokenExistingInstance`.
- [x] S-634 (medium, P-DOC; E-01): the docs do not say that each instance gets the certificate (login, device name,
  all groups) and the underlay address of each caller, also without the option `identity`. Fix: the privacy page, the
  admin page and the library page. Tests: a `userdocs` test of the sentence.
  Done: `doc/privacy.md`, `doc/admin/workloads.md`, `doc/admin/workload-library.md`. Test: `TestWorkloadCallerData`.
- [x] S-635 (low, P-I, A6; A-05; plausible): the refusal of a statement with a class in `verifyK8sEnrollment` has no
  gate. Fix: behind `check/fixes-0.58`. Tests: an FSM test with and without the gate. Done: the refusal only with the
  gate; `TestK8sEnrollClassGate`.
- [x] S-636 (low, P-OPS; A-08): a class that stays suspended loses its instances (the expiry step), and the suspension
  has no warning. Fix: the review of a suspension says when the first instance goes, and the docs say it. Tests: an
  FSM test of the review. Done: the review gives the number of the instances and the times of the first and the last
  removal (`workloadRemovalSQL`, shared with the expiry step); `TestWorkloadSuspendReview`.
- [x] S-637 (low, P-AUTHZ, A4; B-05; plausible): a new caller table between the identity and the record of a
  connection. Fix: the identity again after the record, as the forwarder of the proxies. Tests: `internal/embed`. Done:
  the listener closes the connection when the identity after the record differs; `TestCallerAfterRecord`.
- [x] S-638 (low, P-C, A7a; B-06; plausible): the state file and the lock of the key directory are opened by path,
  with links. Fix: `O_NOFOLLOW` for the lock and the state file; the state file must be a regular file of the user with
  no bits for others; the page says that the parent directories must not be writable for other users. Tests:
  `TestKeyDir` cases. Done: `O_NOFOLLOW` at both files, `readState` checks the open file,
  `keystore.Store.Open` decrypts what the caller read; `TestKeyDirLinks`.
- [x] S-639 (low, P-RES, A2; B-07): a lost answer or a failed write uses up the token, and the comment says the
  opposite. Fix: a failed write of the state is an error of the status until a write passes; the comment and the page
  say that a lost answer uses a use. The reuse of the keys of a lost try needs a change of the state machine: deferred
  (the fix has more risk than the defect: a new token repairs it). Tests: a read-only key directory. Done: the error of
  the write has priority in the status until a write passes; the comment and the page; `TestPersistError`.
- [x] S-640 (low, P-DOC; B-08, D-06): `leave` deletes only the state file, and `Leave` releases the lock before the
  removal. Fix: the removal before the lock is released; the texts say "the keys (the file `instance`)". Tests:
  `TestKeyDir`. Done: `stop(true)` deletes the state before the lock is released; the page and the header;
  `TestLeaveRemovesBeforeUnlock`.
- [x] S-641 (low, P-DOC; B-09, D-05): the library does not verify the join text of a class, so its validity has no
  function; an expired token text gives "no class token". Fix: the library verifies the join text in both modes and
  refuses an expired one with its end in the error. Tests: `internal/embed`. Done: `credential` verifies the text
  first in both modes; the pages, the header; `TestJoinTextChecked`.
- [x] S-642 (low, P-C, A7b; C-04): the value of a class token stays in the token directory when the proposal or the
  submit fails. Fix: the checks of the uses, the validity and the name before the write, and the frontends remove the
  value after an error. Tests: `internal/mcp`. Done: `NewWorkloadToken` checks before the write;
  `admin.ForgetTokens` after a refusal (not when the result is not known) in MCP, the CLI, the web GUI and
  `ProposeJoinToken`; `TestWorkloadTokenForgotten`, `TestForgetTokens`, `TestWorkloadClasses`.
- [x] S-643 (low, P-DOC; D-02, E-04.2): the pages do not say that one process must not load both C libraries. Fix: both
  pages and both headers. Done: the rule in both pages and both headers; `TestOneLibraryInAProcess`.
- [x] S-644 (low, P-DOC; D-03): the installation command of the library page writes four other files into
  `/usr/local` and has no step for Fedora. Fix: the command of the other library page. Done: the command, the
  verification of the tarball; the installation page names the library.
- [x] S-645 (low, P-DOC; D-04): the examples give a NULL text to `%s` and to `ctypes.string_at`; the note "before the
  load" is wrong for a linked program. Fix: the examples and the text. Tests: `embed-lib-abi` compiles them. Done: both
  examples handle a NULL text and stop the instance after a failed `listen`; the rule of the signals for a linked
  program.
- [x] S-646 (low, P-DOC; D-07): "two features of the gate" with three in the table. Fix: the text. Done.
- [x] S-647 (low, P-DOC; A-09, D-08, E-04.1, E-04.4): the runbook says that a stopped instance stays until an admin
  revokes it; the step of a stolen token does not name the instances; the restore runbook has no line for the tokens
  and the classes. Fix: the runbooks. Done: the full class (the removal by the server nodes, the revocation of
  an instance with a key directory), a stolen token (the instances that it enrolled), the restore (the class tokens
  and the classes).
- [x] S-648 (low, P-RES; E-02; plausible): the expiry step revokes an instance with keys in memory one hour after the
  end of its last recorded certificate, but a renewal on a node without quorum is recorded late. Fix: the grace is the
  outage budget of the profile of the class plus one hour. Tests: an FSM test with a late record. Done:
  `workloadRemovalSQL` adds the outage budget of the profile; `TestWorkloadMemoryGrace`, the docs and plan 73.
- [x] S-649 (low, P-RES; E-03; plausible): the bundle field `identity_name` has no gate, so a node of 0.57 and a node
  of 0.58 give different agreement hashes during the update. Fix: the field only after `check/fixes-0.58`. Tests:
  `internal/server` with the gate closed. Done: `identity_name` only with the gate (the frontends and
  `devservice.IdentityName` take the signed name or the label without it); `TestServiceSignedIdentity`.
- [x] S-650 (low, P-DOC; E-04.3, E-04.5, E-04.6): the pages do not mark the parts without a test (the ServiceAccount
  mode in a VM, the Python example); `doc/admin/workloads.md` has no diagram of the enrollment; `CHANGELOG.md` has no
  order of the breaking changes of plan 74. Fix: the marks, a sequence diagram, the order. Done: the marks in both
  pages, the section "The enrollment" with the sequence diagram, the order in `CHANGELOG.md`.
- [x] S-651 (low, P-A; E-06): the connection limit of the library and the rate limit of the enrollment into the name
  of an instance have no test. Fix: the tests (with S-628 and S-629). Done: the limit of the connections in
  `TestAcceptLimit` (S-629); `TestWorkloadSlotLimit`, which found that a token that is not open (used up, revoked,
  expired) took from the budget of an instance name: the server node now refuses it before the budgets.

## The security round of 2026-12-29b (SR-2026-12-29b; question 646)

The thirtieth round with the skill `security-round`, the round of release 0.59 before the tag (auto mode). Baseline:
`v0.58.0` (`9969aee3`); HEAD `a84828da`. Five reviewers (areas A to E), with the most attention on plan 75 (the local
diagnostic capture, ADR-0103) and the two removals of plan 74. Verdict: **home lab** (no change); the maturity table
has no change of a level (the ratio of the test lines to the code lines fell to 0.51). Found: no critical, no high,
4 medium, 9 low (some merge the findings of several areas: D-01 and B-01; D-02, B-03 and E-02; C-01, B-06 and E-03;
E-01, D-05 and B-07; the P-DOC group S-664); none rejected. All go into 0.59 (§6: medium and low, the next minor
release); S-654 is in the code of 0.58 too, but medium needs no patch release. Decision by the agent (auto mode,
SR-2026-12-29b), question 646. The report stays in `.cache/security-round/SR-2026-12-29b/`. Info without an ID: A-03
(the comment of `SignedName`: done with S-664), C-06 (plan 75 §5 says the tray has a stop; it has only the notice:
done with S-664), E-04 (plan 39: the stream file, the Android copy, a hostile capture file; ADR-0103 names no
attackers: done with S-664), E-06 (the VM subtest runs only as root; the Android screen has no test), E-07 (the idea,
the plan, the ADR and the code are from one day without a design review), B-08 (a DNS record has no source address).

- [x] S-652 (medium, P-PRIV, A5; D-01, B-01): during a capture, Nebula logs at the level `debug`, and these lines also
  go into the ring of the debug mode (`nebula-log.txt` through `Tee.add`; on Android the ring through the level floor
  of Nebula). A debugger with the scope `logs` gets them through the server nodes, although `log.level` is `info`:
  against ADR-0103 point 2, `doc/admin/debug.md` and `doc/privacy.md`. Fix: the lines under the level of the setting
  go only into the capture, not into the ring (Linux: the level of the setting in the configuration of the capture,
  the tee filters the ring; Android: the ring part of the Nebula handler keeps its floor info). Tests: a tee with a
  stream and the setting info keeps the debug lines out of `nebula-log.txt`; the Android core during a capture.
  Done: the key `magrathea.capture_log_level` and the ring level of the tee (Linux and the other platforms); on Android
  a line of Nebula under info goes only to the sink of the capture; `doc/admin/debug.md`. Tests: `TestStreamRingLevel`,
  `TestNebulaDebugOnlyInCapture`, `TestCaptureLogLevel`.
- [x] S-653 (medium, P-PRIV, A7; D-02, B-03, E-02): the Android app keeps the shared copy
  `cacheDir/capture/magrathea-capture.jsonl.gz` after "Delete the capture", a new capture and "Forget network"; the
  docs say that these delete it. "Share the logs" has the same copy. Fix: the delete, the start of a capture and
  "Forget network" delete the copies of the cache (`capture/`, `logs/`); the docs say it. Tests: the Kotlin is not
  tested (no unit test of the app); the APK build.
  Done: "Delete the capture" and a new start delete the copy in `cacheDir/capture/`; "Forget network" deletes the copies
  of `capture/` and `logs/` (`deleteShareCopies`); `doc/user/android.md`. Tests: the APK build; the Kotlin has no unit
  test, and it is not tested on a phone.
- [x] S-654 (medium, P-OPS, A12; A-01): the revocation of an instance does not last when a class token without a
  fixed name has uses left: `revokedInstance` (`internal/fsm/workload.go`) revokes only the tokens with the name of
  the instance; the same token enrolls again into the same name. `doc/admin/workloads.md` says "The revocation
  lasts". Fix: the revocation also revokes the token that enrolled the instance (`token_id`), with a warning that
  names the other instances of that token; a feature gate (`check/fixes-0.59`), because the state machine changes.
  Tests: `TestSRRevokeFreeNameToken` of the reviewer through the API.
  Done: `revokedToken` revokes the open class token of the instance (`token_id`), behind the gate `check/fixes-0.59`,
  with a warning that counts the other instances of the token; `doc/admin/workloads.md`. Tests:
  `TestRevokeFreeNameToken` (the test of the reviewer, through the API).
- [x] S-655 (medium, P-A; B-02; plausible): `capture.Open` repairs the last part of a running capture with
  `io.ReadAll`: up to 32 MiB of compressed data, more than 300 MiB in memory; on Android this can stop the app at each
  start. Fix: the repair reads and writes the lines as a stream, with the line limit of S-656. Tests: a large damaged
  part, with a limit of the allocations.
  Done: the repair reads and writes the complete lines as a stream into a new part (a temporary file, a sync, a rename);
  `readLine` gives a short line without a copy. Tests: `TestRepairStream` (274 MiB before the fix, a limit of 32 MiB).
- [x] S-656 (low, P-A, A4; C-01, B-06, E-03): `capture.Read` (`magrathea debug capture show`) has no limit of a line:
  a small crafted file of another person uses all memory of the CLI or the TUI (a gzip of 260 KB allocated 519 MiB).
  Fix: a limit of a record (8 MiB); a longer line is an error. Tests: a file with a long line.
  Done: `MaxRecord` (8 MiB): `Read` and the repair refuse a longer line, and the writer replaces a longer record with an
  error record. Tests: `TestReadLongLine` (a line of 256 MiB, a limit of 64 MiB).
- [x] S-657 (low, P-A; C-02): the export of the web GUI has the timeout of 20 s of `Server.local`, not its own 10
  minutes, and holds the lock of the local calls. Fix: the export uses its own context with 10 minutes and does not
  take the lock of the local calls. Tests: the fake backend with a slow export.
  Done: the export has its own context of 10 minutes and does not take the lock of the local calls. Tests:
  `TestLocalCaptureExportTime`.
- [x] S-658 (low, P-A; C-03): in the TUI palette, `debug capture show -` reads `os.Stdin` (the keys of the TUI), and
  `debug capture export -` writes gzip data into the TUI (the terminal check knows only `*os.File`). Fix: `x.stdin`;
  `export -` only when the standard output is a file or a pipe that is not the TUI. Tests: `cmdIO` with a buffer.
  Done: show reads the input of the command; export "-" writes only to a file or a pipe (TestCaptureDash).
- [x] S-659 (low, P-OPS; C-05): `-for` under 1 s (also `-for 0`) starts a capture of 30 minutes. Fix: the CLI refuses
  a time under 1 s. Tests: the CLI.
  Done: the CLI refuses a time under 1 s before it opens the socket (TestCaptureForShort).
- [x] S-660 (low, P-C; E-01, D-05, B-07): the control "never keys, tokens or passwords in the capture file" has no
  test (plan 75 §9). The header has the whole status and the local settings. Fix: a test that runs a capture with
  known secrets (a password of a setting override, the key files, a session token) and searches the export. Tests:
  the test itself.
  Done: TestCaptureNoSecrets: a joined device, a renewal at the level debug; no line of the key files and no part of the
  join token in the export. A debug line with a key makes it fail. No password is a client setting.
- [x] S-661 (low, P-A; B-04): a damaged `meta.json` stops all capture calls, also the delete. Fix: `Open` takes a
  damaged meta as no capture (the delete removes the files), and `meta.json` is written with a sync. Tests: a damaged
  meta.
  Done: Open takes a damaged meta.json as no capture with the error in the status; the delete and a start remove the
  files; meta.json is written with a sync (TestCaptureDamagedMeta).
- [x] S-662 (low, P-PRIV; B-05): `nebula-capture.log` stays in the runtime folder when `magrathea nebula` stops
  during a capture. Fix: the stop of `magrathea nebula` removes the stream file. Tests: nebularun.
  Done: the stop of magrathea nebula (also after an error) removes the stream file (stopTee, TestStopTee).
- [x] S-663 (low, P-DOC; C-04): the hint "-kind metrics with the JSON for all of it" is wrong: `show -kind metrics`
  prints the same hint. Fix: `-kind metrics` prints the Prometheus text. Tests: `TestCaptureShow`.
  Done: -kind metrics prints the whole Prometheus text; the summary names it (TestCaptureShow); the usage and
  doc/admin/debug.md say it.
- [x] S-664 (low, P-DOC; D-03, D-04, D-06, A-02, A-04, E-05, and the info A-03, C-06, E-04): the texts. The line
  "Tested in the VM test `switch`" is under `debug.capture` (`doc/admin/client-settings.md`); "the server nodes (the
  proxies)" in `doc/admin/service-identity.md`; `<file>` in a Mermaid block; the CHANGELOG promises the hint of
  `"v":2` also for the C library; the CHANGELOG does not say that an agent of 0.59 needs the gate
  `check/fixes-0.58` for a signed identity; `doc/user/problems.md` and `doc/user/security.md` do not name the capture;
  plans README "(draft)"; plan 75 §3, §5, §9; plan 39 (the stream file, the Android copy, a hostile file); ADR-0103
  without attackers; the comment of `SignedName`. Fix: the texts. Tests: `TestMermaidRules`, `doc-diagrams`.

  Done: the texts of the list; a state diagram of the capture in debug.md; the Mermaid rule against a word in angle
  brackets; TestCaptureForUsers; the reader rule and Windows in debug.md; plan 39 (the places of the data, A7a, the
  reader, the title, §6); a note in ADR-0103. Not done: C-06 (4), a test of the routes with InApp (info, no defect).

## The security round of 2027-01-02 (SR-2027-01-02; questions 676 to 678)

The thirty-first round with the skill `security-round`, the round of release 0.60 before the tag (auto mode).
Baseline: `v0.59.0`; HEAD `82f693ee`. Six reviewers: area A in two parts (A1: the identity of the caller, A2: the
external gatekeeper), and the areas B to E. Verdict: **home lab** (no change); the maturity table has no change of a
level. Found: no critical, 3 high, 13 medium, 14 low; none rejected. The three high findings are in the new functions
of 0.60 (plans 77 and 79), which no release has. In the released versions: S-694 and the cause of S-672 (medium: no
patch release, question 675), and a small part of S-691. All go into 0.60 (question 676). The report files stay in
`.cache/security-round/SR-2027-01-02/`. Info without an ID: A1-04 (`store.OpenAt` is a test helper), A1-05 (the cost
of the gate before it opens), B-05 (the cost of patch 0004), C-08 (the consent depends on polkit), E-06 and E-08 (fuzz
targets, plans 14, 39 and 78: done in the round), E-09 (controls with only unit tests), E-10 (the process), and the
remark of the fixes: `raftnode.CheckFresh` can report a current replica during a catch-up after a time off (an
accepted risk: the signatures of the voters expire, so the signer refuses).

- [x] S-665 (high, P-AUTHZ; A5; A2-02): one admin alone ends all restrictions of a gatekeeper: an earlier expiry
  (`SetGatekeeper`) has the class medium, and the next step ends the gatekeeper as a revocation, which is high. Fix:
  an earlier expiry has the class of the revocation; the same check for the other fields. Tests: the change set of one
  admin stays proposed.
  Done: a change that ends or can end restrictions has the class high, as the revocation and the pause: an earlier
  expiry, the mode `required` off, a lower limit of the brake, a longer fresh time or grace period. Tests:
  `gatekeeper_test.go`.
- [x] S-666 (high, P-I; A6; A2-01, C-02): one server node with a false time: the client signs a batch with the time
  after the `last_time_ms` that one node gives, and the state machine takes the seal time of one node for the window.
  The node keeps a signed old verdict for later, or blocks the gatekeeper until that time. Fix: the client refuses a
  time after its own clock; a bound in the state machine; the key rotation sets the last time again. Tests: a batch 30
  days ahead, in the client and in the state machine.
  Done: the client takes the lower time of two server nodes and signs nothing more than 10 minutes after its own clock;
  the state machine counts the seal of one node at most 3 hours after a time of a majority (`boundedSealTime`); the key
  rotation sets the last time again. Tests: `gatekeeper_verdicts_test.go`, `internal/admin/gatekeeper_test.go`.
- [x] S-691 (high, P-A; A6; A1-01): the time of an entitlement signature has no upper bound: one signature years ahead
  makes the warm-up and the ends of the reductions years long, also after the removal of the node. In 0.59 the same
  signature only blocks the later signatures of this voter. Fix: the bound behind a gate, and the new code does not
  use a signature that is ahead. Tests: the two tests of the reviewer.
  Done: `notAhead` behind the gate `check/fixes-0.60`; the gate deletes the stored signatures that are ahead; the new
  code limits a stored end to 30 days and the warm-up does not read them. Tests: `entitlementtime_test.go`.
- [x] S-667 (medium, P-AUTHZ; A5; A2-03): the computed cause of a new device in a required scope ends without the
  rules of the other causes: a change of the scope, the own device, the change from `required` to `verdict`. Fix: the
  review compares the restricted devices before and after. Tests: three change sets of one admin stay proposed.
  Done: the view `gatekeeper_causes` has the rows and the computed causes; the review, the class and the rule of the own
  device read it. Tests: `gatekeeper_test.go`.
- [x] S-668 (medium, P-AUTHZ; A3; A2-04): the mode `required` does not restrict a device whose last verdict is a
  `restrict` without a cause (ended, outside the scope, dropped). Fix: such a row counts as no fresh `ok`. Tests: the
  test of the reviewer.
  Done: a `restrict` without a cause gives the computed cause; an ended or dropped verdict starts the deadline of a
  fresh `ok`. The switch to `required` and the step give the waiting causes through the brake. Tests:
  `gatekeeper_waiting_test.go`.
- [x] S-669 (medium, P-A; A2-05): a resume after a long pause restricts devices at the next step; `required_from_ms`
  is never read. Fix: the deadline starts at the resume. Tests: no cause one step after the resume.
  Done: the view `gatekeeper_deadlines` starts each deadline not before the creation, the switch or the resume. Tests:
  `gatekeeper_waiting_test.go`.
- [x] S-670 (medium, P-I; A6; C-01, A2-06): the check of a batch on another server node does not run when the first
  node gives no result, an unknown result or another device ID. Fix: no answer of the first node can skip the check,
  and the results are compared. Tests: a false first node.
  Done: the client refuses an answer that does not fit the batch and compares each result with another node. Tests: a
  false first node in `internal/admin/gatekeeper_test.go`.
- [x] S-671 (medium, P-AUTHN; A2; D-02): `gatekeeper verify-proof -nonce-file` has no lock: two calls at the same time
  accept the same proof. Fix: a lock. Tests: parallel calls.
  Done: a lock file around the read, the check and the write. Tests: parallel calls.
- [x] S-672 (medium, P-AUTHZ; A3; B-01): a denied flow operates again after its conntrack entry expired (12 minutes
  without packets), when the server side sends the next packet. Fix: a denied TCP entry stays for at least 24 hours
  (the Nebula patches); the limit is in the docs. Tests: in the patch.
  Done: the Nebula patch 0005 (at most 65,536 entries with the long lifetime). A connection without a packet between
  the change and the end of its usual timeout can still start again: strict outbound prevents it, and IDEA-0082 has
  the change of the default (a decision of the owner, and a risk for each host).
- [x] S-673 (medium, P-DOC; D-01): the docs do not say that an open connection stops only on a host with release 0.60.
  Fix: the texts.
  Done: the section "The open connections" of `gatekeepers.md`, with links from the other pages.
- [x] S-685 (medium, P-A; A9; E-01): a group change from SCIM or an identity rule restricts the devices that enter a
  required scope, without a review and outside the brake. Fix (the owner, question 677): these causes count in the
  brake. Tests: SCIM adds many users.
  Done: the devices that SCIM or an identity rule brings into a scope count in the brake; too many stop the mode
  `required`. Each change has an audit line and an event. A device that joins in the same entry does not count. Tests:
  `gatekeeper_auto_test.go`.
- [x] S-686 (medium, P-ACC; A6; E-02): the start of an identity epoch has no audit line and no metric. Fix: both, and
  the runbook. Tests: the audit line.
  Done: the audit event `identity.epoch`, the metric `magrathea_identity_epochs_total`, the runbook.
- [x] S-687 (medium, P-DOC; E-03): after a restore, a rotated key or a revoked gatekeeper (or proposer) of the time
  after the backup operates again; the runbook does not say so. Fix: the runbook and `recovery.md`.
  Done: the runbook of the restore and `recovery.md`. A restore does not pause the gatekeepers: a pause ends the
  restrictions of new devices.
- [x] S-692 (medium, P-AUTHZ; A6 with A3; A1-02): a voter with an old replica signs the old content of a device after
  the end that the reduction assumes. Fix: a voter signs only with a current replica; the rest is a limit in ADR-0104
  and plan 39, or a later end. Tests: a voter with an old replica gives no signature.
  Done: a voter signs only with an own entry of the last 5 minutes in its replica. A false leader that keeps a voter
  behind stays as a limit (a note in ADR-0104, plan 39). Tests: `TestSignEntitlementsBehind`.
  The ends of the reductions also start at the seal of the entry (`boundedSealTime`), not at the older time of a quiet
  network.
  A follow-up (the level B test of OpenBSD for 0.60): the report that confirms the replica could replace a newer version
  report of the same node with older values (the key protection, for up to 5 minutes). Now a node sends one report at a
  time. Tests: `TestReportVersionOrder`.
- [x] S-693 (medium, P-AUTHZ; A3; A1-03): the warm-up after a restore does not cover the lifetime of unmanaged devices
  that the backup does not know. Fix: the larger lifetime. Tests: a restore with unmanaged devices.
  Done: after a restore, the warm-up includes the longest lifetime of an unmanaged device. Tests:
  `TestIdentityRestoreWarmUp`.
- [x] S-694 (medium, P-AUTHZ; A3; plan 79 step i): an open connection continued after the certificate of the peer lost
  the group of the rule (Nebula; also in release 0.59 and older; questions 674 and 675). Fix: the Nebula patch 0004.
  Tests: `conntrack_peercert_test.go`, the VM test `gatekeeper`.
  Done: with plan 79 step i.
- [x] S-674 (low, P-A; A2-07): the rule of the last owner counts unmanaged devices. Fix: count only devices that can
  call the API.
  Done: unmanaged devices, Kubernetes Services and workloads do not count. Tests: `gatekeeper_waiting_test.go`.
- [x] S-675 (low, P-AUTHN; A7a; A2-08): after the consent, each user of the socket gets a proof of the device;
  `Verify` has no expected nonce. Fix: `prove-other` at each proof of another user; a verification with the nonce.
  Done: `prove-other` at each proof of a user who did not join; `VerifyNonce` and `verify-proof -nonce`. Tests:
  `prove_test.go`, the VM test `polkit`.
- [x] S-676 (low, P-DOC; D-03): `verify-proof -chain` needs a server node, although the docs say offline. Fix: it
  operates without one.
  Done: `-chain` needs no server node; the client and `chain -out` refuse a shorter chain. The command can not know that
  a chain file is old (the docs say so).
- [x] S-677 (low, P-PRIV; D-04): `ListScope` shows a gatekeeper the restrictions of other causes. Fix: only its own
  cause.
  Done: only the cause of this gatekeeper. Tests: `internal/server/gatekeeper_test.go`.
- [x] S-678 (low, P-OPS; C-03): `admin gatekeeper create|rotate -out` writes the token after the change: a wrong path
  loses it. Fix: open the file first.
  Done: the token is in the file before the submit, also for `admin proposer create`. Tests: `tokenfile_test.go`.
- [x] S-679 (low, P-A; A3; B-02): the stop path of `workload run` can wait for a child of a handler for ever. Fix:
  close the input.
  Done: the stop path closes the input of the handler. Tests: a child outside the process group.
- [x] S-680 (low, P-A; A12; B-03): the late SIGKILL of `workload run` can go to another process group. Fix: no signal
  to an empty group.
  Done: an empty group gets no late signal; the signals go through the pidfd (Linux 6.9 or newer). Tests:
  `terminate_linux_test.go`.
- [x] S-681 (low, P-I; A6; B-04, C-07): strings of a server node go to the terminal without the filter. Fix:
  `textsafe`.
  Done: the tables of the CLI, the errors and the proof go through `textsafe`; the agent makes the list of the missing
  voters from the manifest.
- [x] S-682 (low, P-DOC; C-04, C-05, C-06): a wrong label in the web GUI, flags that the usage texts do not have,
  commands of the host in the palette of the TUI. Fix: the texts and the list.
  Done: the texts and the list of the palette.
- [x] S-683 (low, P-DOC; D-05, D-06, D-08): the unit name of the page `workload-run.md`, the polkit actions `prove`
  and `prove-other`, two inexact sentences. Fix: the texts.
  Done: the texts; the VM test `embed` uses the unit name of the page; a test compares `hosts.md` with the polkit
  policy.
- [x] S-684 (low, P-SUPPLY; D-07, B-06): two files of a Go build cache are in git. Fix: remove them; a check.
  Done: the files are gone; the check `no-tracked-cache`.
- [x] S-688 (low, P-AUTHZ; A12; E-04): no test fails when a handler keeps the capabilities of the unit. Fix: the test.
  Done: the VM test `embed` reads the capabilities of a handler with `-handler-user`.
- [x] S-689 (low, P-OPS; E-05): the end of a gatekeeper has no metric, a refused batch has no counter. Fix: metrics,
  alerts, the runbook.
  Done: three gauges, a counter of the refused batches, three alerts and a runbook section. Tests: `alerts_test.yml`,
  `TestGatekeeperAPI`.
- [x] S-690 (low, P-DOC; E-07): the pages of `device prove` do not say who can consent and what is not tested. Fix:
  the texts and a subtest of the VM test `polkit`.
  Done: both pages, and the VM test `polkit` with the real polkit (the text agent). The graphical dialog is not tested.
