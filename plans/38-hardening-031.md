# 38 – The hardening release 0.31 (before Phase 8)

The owner decided the scope of this plan on 2026-12-02 (questions 262 to 266). Release 0.31 is a hardening release: the
backlog of the security round SR-2026-12-02 (plan 30), the info items of that round, and three ideas: IDEA-0026 (the
device keys in a systemd credential, ADR-0062), IDEA-0011 (a guard against old voters after a recovery, ADR-0063) and
IDEA-0005 (the rest of the Kubernetes hosting of the edge), and more replicas of the edge (ADR-0064, question 267).
IDEA-0010 (`run-cluster`) is not in the release (the owner, 2026-12-02). Release 0.31 also has the guided onboarding on
Linux (plan 40 steps a to c); release 0.32 has the rest of plan 40; Phase 8 starts after it.

## 1. Goals

- The lowest maturity levels of the round (threat model 2, external review 2, incident response 2) go up, and no
  other level goes down.
- A Linux device that has a TPM2 keeps its keys sealed, not in plain files.
- A mistake of the admin after a recovery does not make a second cluster with an old state, when the node can see
  the recovered cluster.

## 2. The parts

### 2.1 The backlog of SR-2026-12-02 (plan 30, question 261)

- **S-35** (low, P-A): `ReportPaths` checks a device path before the batch with the rules of the state machine (the
  relay is an active server node; one path for each pair of hosts) and drops the other paths. A device report has at
  most 100 paths. The fallback "each path alone" stays only for the paths of the nodes. Test (`paths_test.go`): a
  device report with a device as the relay and 500 equal paths gives at most one submission; the batch of the other
  hosts is one entry.
- **S-37, the code part** (low, P-AUTHZ): `magrathea debug service on [-scope a,b|all] [-for <duration>]` (`-scope` as
  in `magrathea debug on`). Without `-scope`, the consent is for the scope `state` only (a change of the default: refer
  to §5); `-scope all` gives all scopes. With `-for`, the consent stops at that time (the local clock, as for the
  sessions, S-27). The agent refuses `service on` on a device with a user owner (the status has `user_device`): such a
  device uses the session consent. Tests: a consent with the scope `state` refuses a query of the scope `logs`; an
  expired consent refuses; `service on` on a user device fails. Documentation: `doc/admin/debug.md`.

### 2.2 The device keys in systemd credentials (IDEA-0026, ADR-0062, questions 263 and 268)

- **The method of the signer (ADR-0049).** Root makes two wrapping keys one time, each in a systemd credential
  (`LoadCredentialEncrypted=`): `agent-key` and `nebula-key`, in `<dir>/*.cred` (the data directory; root must not make
  `keys/`, which the agent writes), with the file `<dir>/key-protection` (tpm or host). `magrathea install`, the NixOS
  module, or an `ExecStartPre=+` of the unit makes them when they are missing. The seal: the TPM2 and the host key when
  the device has a TPM2 (`systemd-creds has-tpm2`); else the host key only.
- The unit `magrathea-agent` loads both credentials; `magrathea-nebula` loads only `nebula-key`.
- **The agent encrypts the keys itself** (AES-256-GCM, the file name in the additional data; the code of
  `internal/signer` moves into a shared package): `signing.key.enc` with `agent-key`, `nebula.key.enc` with
  `nebula-key`. The join and the key rotation (`internal/agent/rotate.go`) write only encrypted files. No root is
  necessary after the install.
- **Nebula.** `magrathea nebula` reads `nebula.key.enc`, decrypts it in memory, and puts the PEM into the
  configuration in memory (`pki.key` inline) after each load and reload of the configuration. The configuration file
  names no key. A rotation needs a reload, not a restart.
- **Without systemd, in the mode `magrathea up`, or with `keyProtection = "off"`:** plain files (mode 0600 and 0640,
  as today).
- **Migration.** An existing device encrypts its plain keys at the first start of the new agent, and removes the
  plain files only after a successful test decryption. An install of 0.31 on an existing device makes the two
  credentials before the start of the agent.
- **The posture report** gets the field `key_protection` (`tpm`, `host`, `none`). The web GUI, the TUI and the CLI
  show it on the device page. It is not a condition of a posture check in this release (question 263).
- **Limits.** With the TPM, a copy of the disk to other hardware can not use the keys: the device must join again. With
  the host key only, a copy of the whole disk gives the keys. A downgrade to a release before 0.31 can not read the
  keys: the device must join again. `doc/admin/devices.md` and the release notes say this.
- **Tests:** unit tests of the encryption (the shared package), of the migration (the failure of the test decryption
  keeps the plain files), and of the reload of `magrathea nebula` with an encrypted key; a VM test with a software TPM
  (`virtualisation.tpm.enable`): the join, a renewal, a key rotation (a reload, no restart of Nebula), and no plain key
  in `<dir>/keys/` or in the generations; a VM test without a TPM: the seal with the host key, `key_protection: host`.

- Done (2026-12-02): as above. The seal is explicit (`--with-key=host+tpm2` when `systemd-creds has-tpm2` shows the
  driver and the subsystem; a VM without the firmware part is "partial" and still seals). Nebula reads an inline PEM;
  its error text of a malformed inline key would contain the key, but the decrypted key is always valid PEM. VM test
  `device-keys`.

### 2.3 The guard against old voters after a recovery (IDEA-0011, ADR-0063)

- Before its Raft starts, a server node asks the other nodes of its manifest for their newest manifest (their API,
  with the pins of its manifest; a short timeout, 10 seconds). When a newer manifest that the offline root signed
  makes this node a non-voter or removes it, the node does not start Raft. It logs the reason and tells the admin to
  run `magrathea server rejoin`; the node writes the marker `stale-voter` (the reason) into its data directory and
  stops with the exit code 78 (`RestartPreventExitStatus`; there is no command `server status`).
- **Also while the node runs:** each 5 minutes, the node asks again; when a newer manifest demotes it, the node stops
  its Raft, logs the reason, writes the marker, and stops with 78 (question 269).
- **An old cluster that meets the recovered one** (found by the VM test `cluster` on 2026-12-02): two old voters that
  started without the recovered cluster elect a leader and apply entries. When the recovered cluster sends them its
  log, Raft can not see the difference when both clusters used the same term at the same index (the log matching
  property), and the old voter skips entries of the leader: its state differs without an error. Thus the recovery
  increases the Raft term by 2^32, and a node that must delete entries that it applied from the end of its log
  refuses it (`raftnode.ErrDiverged`), keeps its state, and runs the guard at once (at most each 30 seconds); only a
  newer manifest of the root makes it stop as an old voter (the marker, 78; S-45: a compromised voter can send such a
  log, so the refusal alone does not stop the node). The unit does not start while the marker
  exists (`ConditionPathExists`; the path unit would start it again). Test: `raftnode` TestOldClusterAfterRecovery.
- The node checks each manifest against its chain to the offline root; it does not trust the node that sends it.
- The node asks the nodes of its own (old) manifest: the guard works only when at least one of them is in the
  recovered cluster (usually the node where the recovery ran). `doc/admin/server-nodes.md` says this.
- When the node can reach no other node, it starts as today. Reason: after a power failure of all nodes, each node
  waits for the others; a node that refuses to start without the others never starts the cluster (resilience,
  ADR-0002). The guard reduces the risk; it does not remove it. The plan writes this conflict down here.
- The agents: an agent refuses the configuration of a node that is a non-voter or removed in the newest manifest
  that the agent has, and that serves an older manifest. The agent uses another node.
- Without an offline root, the recovery does not change the manifest, and the guard does nothing (ADR-0027).
  `doc/admin/server-nodes.md` says this.
- Tests: unit tests of the decision (newer manifest, equal, older, no answer, a manifest with a wrong signature); a VM
  test that extends the test `restore` or `cluster`: a recovery, then an old voter starts with its old data and
  stays out of Raft; a second old voter starts while the network to the recovered cluster is blocked, starts its
  Raft, and stops it when the network is open again; an agent refuses the configuration of an old voter.

### 2.4 The edge on Kubernetes (IDEA-0005, the rest)

- The chart `contrib/helm/magrathea-edge`: an option `certManager.issuer` (and `certManager.kind`, `ClusterIssuer`
  or `Issuer`) that adds the annotation of cert-manager to the Ingress. With the Gateway API, TLS is on the Gateway
  of the cluster; `doc/admin/edge.md` says this. The edge already sends a strict Content Security Policy
  (`internal/edge/edge.go`); a test of the chart makes sure that the pages keep it through the Ingress.
- A VM test `edge-k3s`: a k3s node installs the chart with the OCI image of the release (the image from Nix, imported
  into k3s; no registry), with an Ingress; a server node attaches to the edge, and a device does the discovery by
  domain and an access request through the Ingress.
- Server nodes in Kubernetes and an operator for many organizations stay in IDEA-0005 (question 262).

- Done (2026-12-02, §2.4 and §2.6): the chart with cert-manager and the peers; internal/edge/peer.go; the bundle of
  the peers by its signature, at once and each 10 s (a replica that started later gets it); the VM test `edge-k3s`
  (two replicas, SCIM through the Ingress, a deleted pod).

### 2.5 The info items of SR-2026-12-02 (question 264)

- **The build hygiene:** a check `go-mod-tidy` (`go mod tidy -diff` gives no change); `release sign` runs `git
  verify-tag` before it signs; the VM test `tray` starts the unit of the tray; `plans/14-testing.md` gets a table of
  the runs of `fuzz-long` and `vm-test chaos` (date, version, commit, result) that the owner fills in, and `release
  sign` refuses a tag without a run for its release or one of the two minor releases before it (not a check of
  `check`: an empty table would stop `check` on `main` before the first run).
- **The threat model:** a new plan document (39) from the attackers A1 to A10 and the properties of the
  classification of the security round: for each attacker, the assets, the entry points, the controls (with the
  ADRs) and the accepted risks of plan 30. The security rounds use it as their base.
- **The fuzz targets of the join texts:** the join token, the invitation link and the text of `magrathea join`
  (each parser that takes text from another person).
- **The tests of the Kotlin code:** JUnit tests of the Kotlin classes without Android (the parsers, the state of the
  screens) in the Nix build of the APK (`testReleaseUnitTest`). If the offline Gradle build can not run them, the plan
  records the reason, and the tests run with a small JVM harness.

### 2.6 More replicas of the edge (ADR-0064, question 267)

- **The default stays one replica.** With one replica, nothing changes: no peers, no headless Service, no shared key,
  and the NetworkPolicy is as today. The chart makes these parts only when `replicas` is 2 or more.
- **The peers.** The section `peers` of the configuration of the edge (the chart writes it): `addresses` (a DNS name
  with the addresses of all replicas, or a list of host:port), `port` (default 8444), `listen`, `key_file`. A replica
  resolves the addresses at its start and every 10 seconds, and ignores its own addresses. (The draft named the flags
  `-peers`; the edge reads its settings from its configuration file.)
- **The replica of the request.** The request ID has the ID of the replica where the client waits (a random ID at
  the start). The request, its lease and its time limit stay in that replica.
- **The flow.** When a replica gets a request and no poll of a node waits in it, it sends a notice (the request ID,
  the network) to its peers. A peer with a waiting poll for that network asks the replica of the request for a lease;
  the first peer gets it, the others get "taken". The peer gives the request to its node. The node answers to the
  peer (the answer call as today); the peer sends the answer to the replica of the request, which gives it to the
  client. A lease that ends without an answer makes the request open again (as today).
- **Other requests of a replica.** The public bundle (published by a node to one replica) goes to all peers. The
  quotas and the rate limits stay in each replica (ADR-0064 says the effect).
- **Security.** TLS between the peers with a certificate from the shared key, and each peer call has the key
  (constant-time compare). The chart makes the Secret with the key one time and keeps it at an upgrade (`lookup`).
  The NetworkPolicy permits the peer port only from the pods of the same release. Outside Kubernetes: a key file
  (`-peer-key`), mode 0600.
- **The chart.** With 2 or more replicas: the headless Service, the Secret, the peer rule of the NetworkPolicy, a
  PodDisruptionBudget (`minAvailable: 1`) and a preferred anti-affinity across the nodes.
- **Tests.** Go tests with two and three edges in one process: a request to replica A while only B has a poll; two
  peers that want the same lease; a lost peer (the request becomes open again); a wrong key is refused. The VM test
  `edge-k3s` runs with two replicas, deletes one pod during a login, and the login of a second device works. The
  existing VM test `edge` (one replica) stays without changes.
- **Documentation:** `doc/admin/edge.md` (more replicas, the peer settings, the limits in each replica).

- Done (2026-12-02, §2.5): the build hygiene, the fuzz targets, the threat model (plan 39). The Kotlin tests wait: the
  update of the Gradle lock (`nix build .#android-apk.mitmCache.updateScript`, then the script) needs `bwrap`, which
  the sandbox of the agent refuses; the owner runs it (the patch is ready).
- **A note (SR-2026-12-02b, C-07):** ADR-0064 names a list `magrathea edge -peers`; the list is the field
  `peers.addresses` of the configuration (a DNS name or addresses), not a flag.

## 3. Order

1. S-35, S-37 (small, in the server and the agent).
2. The build hygiene and the fuzz targets.
3. ADR-0063, the guard.
4. ADR-0062, the device keys (the largest part; a feature gate is not necessary: the state machine does not change;
   the posture field is a new optional field).
5. The edge chart, more replicas of the edge, and the test `edge-k3s`.
6. The Kotlin tests.
7. The threat model (plan 39), at the end, so that it describes the controls of 0.31.
8. A security round on the release (the skill `security-round`), then the release.

## 4. Feature gate

- S-37 changes the consent of the agent only (the client). The guard of ADR-0063 is in the node process before Raft.
  The posture field is optional. No change of the state machine is planned; if one becomes necessary, it gets the
  gate `check/fixes-0.31`.

## 5. Changes of earlier decisions

- S-37: the default of `debug service on` changes from all scopes to the scope `state`. An existing consent (all
  scopes, no end) stays as it is after the upgrade; `magrathea debug status` shows "all scopes, no end" and the hint
  to set it again.
- ADR-0062 changes the storage of the keys of a Linux device (plan 07 and the file list in `internal/agent/agent.go`),
  and a downgrade to a release before 0.31 needs a new join.
