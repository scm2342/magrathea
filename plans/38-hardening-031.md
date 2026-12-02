# 38 – The hardening release 0.31 (before Phase 8)

The owner decided the scope of this plan on 2026-12-02 (questions 262 to 266). Release 0.31 is a hardening release:
the backlog of the security round SR-2026-12-02 (plan 30), the info items of that round, and three ideas: IDEA-0026
(the device keys in a systemd credential, ADR-0062), IDEA-0011 (a guard against old voters after a recovery,
ADR-0063) and IDEA-0005 (the rest of the Kubernetes hosting of the edge), and more replicas of the edge (ADR-0064,
question 267). IDEA-0010 (`run-cluster`) is not in the
release (the owner, 2026-12-02). Phase 8 starts after this release.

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
- **S-37, the code part** (low, P-AUTHZ): `magrathea debug service on [-scopes a,b] [-for <duration>]`. Without
  `-scopes`, the consent is for the scope `state` only (a change of the default: refer to §5); `-scopes all` gives all
  scopes. With `-for`, the consent stops at that time (the local clock, as for the sessions, S-27). The agent refuses
  `service on` on a device with a user owner (the status has `user_device`): such a device uses the session consent.
  Tests: a consent with the scope `state` refuses a query of the scope `logs`; an expired consent refuses; `service
  on` on a user device fails. Documentation: `doc/admin/debug.md`.

### 2.2 The device keys in a systemd credential (IDEA-0026, ADR-0062)

- The default on Linux: when `systemd-creds has-tpm2` is true, the agent keeps `signing.key` and `nebula.key` as
  credentials that are encrypted with the TPM2 and the host key (`systemd-creds encrypt --with-key=auto`), in
  `<dir>/keys/*.cred`. There are no plain key files.
- The units read them with `LoadCredentialEncrypted=`: `magrathea-agent` gets the signing key, `magrathea-nebula`
  gets the Nebula key. systemd decrypts them into the credential directory of the unit (a ramfs that only the unit
  can read; it does not go to the swap). The configuration of Nebula names the key in the credential directory.
- The join and the key rotation (`internal/agent/rotate.go`) encrypt the new keys with `systemd-creds encrypt` and
  never write them in plain text. After a rotation of the Nebula key, the agent restarts `magrathea-nebula` (systemd
  loads a credential only at the start; a short interruption of the tunnels, as today at a rotation).
- A device without a TPM2, without systemd, or in the mode `magrathea up`, keeps the plain files (mode 0600 and
  0640, as today).
- An existing device moves its plain keys into credentials at the first start of the new agent, when it has a TPM2,
  and removes the plain files only after a successful test decryption. Option of the NixOS module and of
  `magrathea install`: `keyProtection = "auto" | "off"` (default `auto`).
- The posture report gets the field `keys_protected` (true, false). The web GUI, the TUI and the CLI show it on the
  device page. The admin can see the devices with unprotected keys; it is not a condition of a posture check in this
  release (question 263).
- A credential is bound to the TPM of the device: a copy of the disk to other hardware can not decrypt it. The device
  must join again. `doc/admin/devices.md` says this.
- Tests: unit tests with a fake `systemd-creds` (the encrypt, the decrypt, the move of plain keys, the failure of the
  test decryption keeps the plain files); a VM test with a software TPM (`virtualisation.tpm.enable`): the join, a
  renewal, a key rotation, a restart of Nebula, and no plain key in `<dir>/keys/` or in the generations.

### 2.3 The guard against old voters after a recovery (IDEA-0011, ADR-0063)

- Before its Raft starts, a server node asks the other nodes of its manifest for their newest manifest (their API,
  with the pins of its manifest; a short timeout, 10 seconds). When a newer manifest that the offline root signed
  makes this node a non-voter or removes it, the node does not start Raft. It logs the reason and tells the admin to
  run `magrathea server rejoin`; `magrathea server status` shows it.
- When the node can reach no other node, it starts as today. Reason: after a power failure of all nodes, each node
  waits for the others; a node that refuses to start without the others never starts the cluster (resilience,
  ADR-0002). The guard reduces the risk; it does not remove it. The plan writes this conflict down here.
- The agents: an agent refuses the configuration of a node that is a non-voter or removed in the newest manifest
  that the agent has, and that serves an older manifest. The agent uses another node.
- Without an offline root, the recovery does not change the manifest, and the guard does nothing (ADR-0027).
  `doc/admin/server-nodes.md` says this.
- Tests: unit tests of the decision (newer manifest, equal, older, no answer, a manifest with a wrong signature); a VM
  test that extends the test `restore` or `cluster`: a recovery, then an old voter starts with its old data and
  stays out of Raft; an agent refuses its configuration.

### 2.4 The edge on Kubernetes (IDEA-0005, the rest)

- The chart `contrib/helm/magrathea-edge`: an option `certManager.issuer` (and `certManager.kind`, `ClusterIssuer`
  or `Issuer`) that adds the annotation of cert-manager to the Ingress. With the Gateway API, TLS is on the Gateway
  of the cluster; `doc/admin/edge.md` says this. The edge already sends a strict Content Security Policy
  (`internal/edge/edge.go`); a test of the chart makes sure that the pages keep it through the Ingress.
- A VM test `edge-k3s`: a k3s node installs the chart with the OCI image of the release (the image from Nix, imported
  into k3s; no registry), with an Ingress; a server node attaches to the edge, and a device does the discovery by
  domain and an access request through the Ingress.
- Server nodes in Kubernetes and an operator for many organizations stay in IDEA-0005 (question 262).

### 2.5 The info items of SR-2026-12-02 (question 264)

- **The build hygiene:** a check `go-mod-tidy` (`go mod tidy -diff` gives no change); `release sign` runs `git
  verify-tag` before it signs; the VM test `tray` starts the unit of the tray; `plans/14-testing.md` gets a table of
  the runs of `fuzz-long` and `vm-test chaos` (date, commit, result) that the owner fills in, and a check makes sure
  that the last entry is for one of the last three releases.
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
- **The peers.** `magrathea edge -peers <name>` (a DNS name with the addresses of all replicas, or a list) and
  `-peer-listen` (the peer port, default 8444); in the configuration file: `peers`. A replica refreshes the addresses
  every 10 seconds and ignores its own address.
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
- ADR-0062 changes the storage of the keys of a Linux device (plan 07 and the file list in `internal/agent/agent.go`).
