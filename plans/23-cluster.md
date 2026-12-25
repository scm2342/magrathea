# 23 – More than one server node (release 0.6, Phase 3)

The design of Phase 3 as one release, 0.6 (question 94). The rules come from 02 (a CA for each node, the cluster
manifest, write forwarding), 07 (storage), 08 (operation without quorum, recovery, upgrades, the test matrix) and
16 (wire formats). This document gives the scope, the decisions of questions 94 to 97, and the technical
defaults.

## Scope

- A second and further server nodes join with a signed invitation. Raft between the nodes; voters and
  non-voters; a CA for each node; each node is a lighthouse.
- Write forwarding: a follower forwards change sets and node commands to the leader with the original
  signatures; each node verifies them in the FSM (02).
- Operation without quorum (08 G3): renewals and configurations from the local replica, enrollment with profile
  tokens from an IP pool lease and local token counters, `max_replica_staleness`.
- Issue logs and audit logs replicate asynchronously; each node compares the issue logs of the other nodes with
  the state and alerts on a difference (02).
- Node versions and the feature gate (question 97); voter management (question 96); promote, demote and remove a
  node.
- `magrathea server recover --from-local` (08 G8).
- Staged rollout (canary) of policy changes (08 G7).
- `magrathea monitor`, OTLP export, Grafana dashboards, Prometheus alert rules (12).
- The resilience test matrix of 08 as NixOS VM tests in `check` (exit of Phase 3).

## Node join (question 95)

The new node makes its keys first, so that the new manifest can contain them and the offline root can sign it
(step 0.6c: the direction of the first design, an invitation from the admin to the new host, does not work with an
offline root, because the admin does not know the keys of the new node at the invitation).

1. On the new host, `sudo magrathea server prepare-join -name n2 -endpoint <host> -out n2.mgnode` makes the node
   key (also the TLS key), the Nebula CA and the Nebula key of the node, and writes a signed request
   (`MGN1:` text): the node ID, the name, the public keys, the TLS pin, the CA certificate and the endpoints. It
   has no secret.
2. An owner or admin runs `magrathea admin node add [-nonvoter] [-root-key <file>] n2.mgnode`. The client
   makes the next manifest with the new node; with an offline root, the root signs it. The change set with the
   operation `AddNode` (the node and the signed manifest) has the risk class **critical** (step-up; four-eyes when
   the network has two or more owners or admins; break-glass as in 19). The FSM checks the manifest with the rules
   of the agents (16): the next version, the previous hash, the current nodes and the new node, and the signature
   of the root, or of the majority of the voters.
3. Without an offline root, a majority of the voters of the current manifest must sign it. The client sends the
   manifest without a signature. After the approvals, the change set waits in the state "approved"; each voter
   node signs the manifest automatically (`SignManifest`), and the FSM applies the change set when a majority
   signed (step 0.6d2).
4. When the change set is applied, the leader adds the node to Raft (`AddVoter` or `AddNonvoter`).
5. On the new host, `sudo magrathea server join -fingerprint <hex> https://<node>:<API port>` gets the manifest
   chain from that node, checks it against the network fingerprint (`magrathea admin node list` shows it), and
   checks that the newest manifest has this node with its keys. Then `magrathea server run` starts Raft without
   state; the leader sends the snapshot and the log.

## Voters (question 96)

- The network setting `voter_management`: `manual` (default) or `automatic`. The setting `voter_target`: 3
  (default) or 5.
- `manual`: the admin chooses with `node add` (`-nonvoter`, `-voter` from 0.6d); without a choice, the new node is a
  voter until the cluster has `voter_target` voters, then a non-voter. No automatic change.
  `magrathea admin node promote|demote <name>` is a critical change set.
- `automatic`: when a voter is removed or unreachable for longer than a limit (default 24 hours), the leader
  writes a **recommendation** into the replicated state: promote a reachable non-voter (question 98). `node
  list`, the TUI and the MCP server show it, and an alert fires (0.6h). An owner or admin applies it with one
  command, as a normal critical change set (a node can not be the author of a change set).
- A cluster with 2 voters gets a warning (no fault tolerance); an even number of voters gets a warning.

## Node versions (question 97)

- Each node reports its binary version and the command versions that it supports (a node command
  `ReportNodeVersion`). The replicated state has the versions of all nodes.
- The cluster uses a new command version or a new operation only when all active nodes support it (step 0.6d1:
  all nodes, not only the voters); until then, each node rejects a change that needs it, with the message which
  nodes are old.
- An old node that gets an enabled command version that it does not know stops its state machine at that index
  and continues to renew until `max_replica_staleness` (08 *Upgrades*).
- README: upgrade one node after the other; the upgrade VM test covers a cluster with mixed versions.
- **Ratchet** (release 0.14, F23 of plan 30, question 152): a feature that was enabled stays enabled, also when a node
  reports fewer features later (for example after a downgrade of its binary). That node stops at the next entry that
  needs the feature, until it is upgraded. One node can not turn a check off for the cluster. Technical defaults: the
  ratchet is a feature itself (`gate/ratchet`; a base feature from release 0.15.0: always on); state migration 16 has
  the table `enabled_features`; after each report, the features of all active nodes go into it, and a feature also
  when an entry finds it enabled. Before each entry, a feature in the table that the binary does not know stops the node
  (`ErrUnknownCommand`). A binary before 0.14 can not open the newer schema of the state.

## Device features (release 0.16, question 174)

The node gate above counts only the server nodes. A format that the servers make for the agents (for example a
field of the configuration or a signature of the manifest) can only go when the devices have the new agent. The
device features do this, with a quota, a notice and a grace period. Technical defaults (decided by the agent,
2026-11-28):

- **The report.** The agent sends the device features of its binary (sorted names, for example `device/<name>`) in
  its posture report (`Posture.features`, plans/24), and in each renewal, key rotation and enrollment. The posture
  goes through the replication of the postures into the state; the state machine keeps the features of each
  device (migration 29: `device_postures.features`). An agent before 0.16 sends none: it lacks all device
  features. The report comes from the client (ADR-0014): a device that lies breaks only itself.
- **The list.** The binary has the list of the device features (`internal/devfeature`, also for the Android core),
  with the release that added each. The server nodes report them in the node gate, and use a device feature only
  when the node gate has it (all active nodes know it).
- **The active devices.** The quota counts the active devices that reported in the window (30 days, a technical
  default): not suspended, not revoked, not unmanaged (an unmanaged device has no agent). The server nodes as
  participants (`node:`) count in the node gate, not here.
- **The phases of a feature:** `waiting` → `notice` → `enabled`. The leader proposes a node command
  (`DEVICE_FEATURE_STEP`, command 32) with each new freshness statement of the voters (ADR-0043, about each hour).
  The time of the step is the time of the statement, as for the retention of the audit log (F22): one node can not
  end a grace period early with a wrong clock. The state machine decides with the state only, thus all nodes get
  the same result.
  - `waiting` → `notice`: the share of the active devices with the feature reaches the quota (with no active
    device, at once). The deadline is the time of the step plus the grace period. The notice stays when the share
    falls later (a fixed date for the users).
  - `notice` → `enabled`: the first step after the deadline. Enabled is a ratchet: it stays (as the node gate).
  - An admin can hold a feature (`waiting` or `notice` stays; high) or enable it at once (without the quota and the
    grace period; critical, with a review that lists the devices that drop out).
- **The settings of the network:** `device_feature_quota` (percent, 50 to 100, default 90) and
  `device_feature_grace` (default 240h, 24h to 8760h). A change is high (operation 50); hold is operation 51
  (high), enable at once operation 52 (critical).
- **The notice.** The configuration response has the device features in `notice` and `enabled`, with the deadline.
  An agent that lacks one shows it: `magrathea status` ("Update: necessary before <date>"), the TUI, the web GUI and
  the Android app (a notification). For the admins: `magrathea admin features`, the web GUI, the metric
  `magrathea_device_feature_lacking{feature}` (the active devices without the feature, in `notice`) and the alert
  `MagratheaDeviceFeatureDeadline` (fewer than 3 days to the deadline and devices that lack the feature).
- **After `enabled`:** the servers stop the old format. A device without the feature gets `FailedPrecondition`
  ("update necessary: <feature>") at its next renewal, key rotation or enrollment; it keeps its last certificate
  until it expires (the outage budget), then it drops out until it updates (question 18). An agent from 0.16 shows
  the message (`agent.json`: `update_refused`).
- **Commands:** `magrathea admin features list` (the node features and the device features: the phase, the share,
  the deadline, the lacking devices), `admin features settings [-quota N] [-grace D]`, `admin features hold <name>
  on|off`, `admin features enable <name>`. The web GUI has the same in "Advanced".
- **Tests:** Go tests with a test feature (the list is a variable that the tests extend): the phases, the quota, the
  hold, the ratchet, the refusal after `enabled`, the notice in the agent. The first real device feature gets a VM
  test with an old and a new agent.

## Technical defaults

- **Raft transport**: TLS on the API port with the ALPN protocol `magrathea-raft/1` (one port per node). Both
  sides use the node TLS keys of the current manifest (mutual TLS with pins). A node dials the overlay address of
  the other node first (Nebula between nodes, 02), and the public endpoint as a fallback. The replication does not
  use the pipeline of hashicorp/raft: each `AppendEntries` waits for its answer (question 409, a deadlock of v1.8.0,
  `third_party/raft-pipeline-deadlock.md`).
- **Write forwarding**: a follower sends the Raft entry (with the original signatures) to the leader through the
  same mTLS connection (RPC `ClusterService.Forward`); the leader applies it and returns the result. The API of
  each node accepts writes.
- **Agents**: the configuration has all nodes as lighthouses (`static_host_map`) and as API endpoints; the agent
  tries them in order of the last success.
- **Snapshots**: the Raft snapshot is the SQLite state database (07); a new node restores it before it applies
  the log. Since release 0.13 (ADR-0042, F16): the snapshot is the last checkpoint and the entries after it; a
  node restores it only with the attestations of more than half of the voters (ALPN `magrathea-attest/1`), and
  it accepts Raft connections only from voters.
- **Freshness** (release 0.14, ADR-0043): each minute, each node checks whether its newest freshness statement is
  for its newest manifest and the current hour; else it signs the statement and asks the other voters for their
  signatures (ALPN `magrathea-fresh/1`, 16). A new manifest thus gets its statement within some minutes. A
  non-voter collects them too; its own signature does not count.
- **Sessions of an admin** (release 0.53, plan 65 §5, ADR-0096): each hour, the node that has the long-poll of a
  device in a session of an admin under a debug grant of the generator version 3 asks the voters for an
  `AdminSessionStatement` (ALPN `magrathea-adminsess/1`, 16). A voter signs it only for the session in its own state.
  The agent answers only while it has a statement of more than half of the voters, at most 3 hours old. The gates:
  `check/admin-session`, `check/grant-required`, `check/reporting`, the node commands `REPORT_WINDOW` (`cmd/67/1`) and
  `REPORT_READ` (`cmd/68/1`), the device features `device/reporting` and `device/debug-grant` (the new generator).
- **The identity of the caller in Kubernetes** (release 0.54, plan 66 §4, §5): the gate `k8s/identity` (the field
  `identity` of a namespace entry; the new fields of the entitlements of a proxy and a publication, which the voters
  sign again after the gate). The capability `device/service-identity-signed` of a proxy comes in its status report;
  a node records the report of a proxy only after the gate. The signer and the server process of one node have the
  same release (the binding of the token of a proxy to its signing key). The upgrade test from v0.53.1 has a k3s
  cluster with the chart and the image of v0.53.1: the old proxies renew with the new node after the gate, the
  identity waits for the capability, and after `helm upgrade` the new proxy signs the header.
- The steps of the release are below; each step has its plan details in this document when it starts.

## Steps of 0.6

- 0.6a (done, `plans/spikes/raftcluster.md`): spike: nodes with hashicorp/raft over the mTLS transport (one
  process, loopback; real networks in the VM tests of 0.6i); election, partition 2/1, the loss of 2 of 3 voters
  with `RecoverCluster`, a snapshot to a new node.
- 0.6b (done): the Raft network transport and the forwarding in `magrathea server`. Technical defaults: package
  `internal/cluster`: the TLS listener of the API splits the connections by ALPN (`magrathea-raft/1`,
  `magrathea-forward/1`, else HTTP/1.1 and HTTP/2); the cluster protocols need a client certificate whose pin is
  a node of the replicated state, and the dialer checks the pin of the other node. Forwarding: one length-prefixed
  entry and a JSON result on its own connection; the leader applies it with `ApplyLocal` (no second forwarding).
  `raftnode.Apply` on a follower forwards to the known leader, and then waits until its own state machine has the
  entry (read your write; it waits for the index of the state machine, not for the applied index of raft: raft
  counts an entry as applied before the state machine has it). `server init` keeps the transport in memory. The
  addresses of a node: its overlay address, then the hosts of its Nebula endpoints, with the API port of this
  node, until the join (0.6c) stores the API port of each node. `net/http` serves HTTP/2 on connections of the
  mux only when its TLS configuration lists `h2` (`Mux.ServeHTTP`).
- 0.6c (done): the node join (above); the manifest with the new node; lighthouses and endpoints of all nodes in
  the configuration. Technical defaults:
  - The manifest node has its API endpoints (`api_endpoints`, `https://host:port`); the dialer of the cluster
    uses them after the overlay address. A network from 0.5 has none in manifest version 1: then the dialer uses
    the hosts of the Nebula endpoints with the API port of the dialing node (the same port on all nodes).
  - `AddNode` gives the new node the smallest free host number from 1 to 15 (devices start at 16). (0.6c: the
    credential bit was 0; 0.6d5 makes voters credential nodes.)
  - Without `-nonvoter`, the new node is a voter (the `voter_target` rule comes in 0.6d).
  - The leader adds a new node to Raft as a non-voter first. When the node is reachable for 10 s, the leader
    promotes a voter of the state to a Raft voter. Thus a new node that is not ready does not stop the quorum.
  - `server join` gets the manifests over TLS without a pin: the fingerprint and the signatures are the trust.
    It writes the chain into `trust/` (the peers before the state exists) and `node.json` with `join: true`.
  - The configuration of a server node has the other nodes in `static_host_map` and as lighthouses.
- 0.6d: node versions and the feature gate; voter management; promote, demote, remove a node (the CA goes to
  `removed_ca_fingerprints`). The parts:
  - 0.6d1 (done): node versions and the feature gate (question 97). Technical defaults:
    - A feature is a command version (`cmd/<type>/<version>`) or an operation of a change set
      (`op/<field number>`). Each node sends `ReportNodeVersion` (node-signed: the binary version and its
      features) after each start, when the state has another report. `admin node list` shows the versions.
    - The gate is in the FSM, not only in the API, and it uses only the replicated state: thus old and new nodes
      get the same result. A feature is enabled when it is in the base features, or when **each active node**
      reported it (also the non-voters, because they apply the log too; this is stricter than
      "all voters" in question 97, and an old non-voter thus does not stop).
    - A feature that is not enabled: each node rejects the entry, with the names and versions of the old nodes.
      Before 0.6d1, a node stopped at each unknown command version, and rejected an unknown operation; in a
      cluster with two versions, the second rule makes different states.
    - An enabled feature that a node does not know (a node older than the reports, or a downgrade): the node stops
      at the entry (08) and continues after the upgrade.
    - The base features: until release 0.15.0, all features of that release (no network was in use before it;
      the code for older nodes and states went with it: the branches of the gates, the old output for a group any,
      the restore of a snapshot without a checkpoint). From 0.15.0, the list does not change: each new feature has
      its gate and a test of it (question 174 for the devices). Kept: the self-signed TLS certificate of the node
      key (clients without the ALPN of ADR-0048, for example curl and monitoring, and the client certificate
      between the nodes), the signature of a manifest with the node key (the state machine checks it in
      SignManifest; it can go with question 174), and agent paths that also serve the server nodes.
    - An operation with an unknown field next to a known operation is rejected: two versions could read it
      differently. Rule for the development: a new field that changes the result of the FSM needs a new
      operation or a new command version, not only a new field.
  - 0.6d2 (done): the signature round of the voters without an offline root. Technical defaults:
    - A change set can change the cluster manifest only once (one manifest operation).
    - Without an offline root, the manifest in the operation can be without signatures. When the approvals are
      sufficient, but the signatures of the voters are not, the change set goes to the state "approved" (API:
      `CHANGE_SET_STATE_SIGNING`), and the FSM rolls its operations back.
    - Each node that is a voter of the current manifest looks for approved change sets (each 10 s and after each
      Raft change). It signs the manifest body (purpose `manifest`) and sends the node-signed command
      `SignManifest` with its signature and its time. The FSM checks the signer (a voter of the current manifest),
      the signature, and the change set again (expiry, base revision, effects of the approvals), stores the
      signature, and applies the change set when the signatures are a majority of the voters.
    - Thus a node signs a manifest only after the approvals (four-eyes; break-glass is with the root, which signs
      the manifest itself). The 0.6c function `SignNodeManifest`, which signed before the approvals, is removed.
    - A change set that waits for signatures can get a conflict (another change set came first) or can expire;
      then the author makes it again. `admin node add` waits for the signatures for one minute.
  - 0.6d3 (done): promote, demote and remove a node. Technical defaults:
    - `magrathea admin node promote|demote|remove <name>`: critical change sets with the operations
      `SetNodeRole` and `RemoveNode` and the next manifest (signed by the root, or by the voters as in 0.6d2).
    - The manifest must keep at least one voter: the last voter can not be demoted or removed.
    - `RemoveNode`: the manifest is without the node, and has the fingerprints of its CAs in
      `removed_ca_fingerprints`. The node and its CAs get the state `removed`. Its addresses stay allocated
      (certificates with them can still be valid), and its name stays used.
    - The leader follows the state in Raft: it demotes a voter that is a non-voter in the state, and removes
      the nodes that are not active (itself last; Raft then elects a new leader). It never changes the
      membership from an empty list of nodes.
    - A removed node does not sign certificates any more (`Unavailable`: the agent tries the next node). The
      admin stops it and removes its data directory.
    - An agent renews a certificate at once when its CA is not in the current manifest (plans/02: the devices
      get new certificates from the other nodes).
    - Voter management (`voter_management`, `voter_target`, the warnings of question 96) comes later in 0.6.
  - 0.6d4 (done): agents and clients use all nodes of the manifest. Before, an agent used only the node of its
    join descriptor (its pins and its node ID). Technical defaults:
    - A target is one address of the API of a node, with the TLS pin and the node ID of that node (a signed
      request names its node, 16). The order: the overlay address of each node, then the API endpoints of each
      node (manifest), then the endpoints of the join descriptor; the node of the last successful call first.
      Release 0.40.1 (the owner, 2026-12-10: each call of a disconnected device waited 5 s for an overlay address):
      when the overlay can not work (the device is disconnected, or Nebula does not answer on its control socket),
      the overlay addresses come last; the address of the last successful call comes first for one minute. A
      report that waits (S-226) stays on each transport error, also on a timeout. The frontends (the client of
      the agent socket) also try the address that answered last first for one minute.
    - The configuration bundle has the overlay addresses of the server nodes (`server_nodes`); the pins and
      the endpoints come from the verified manifest.
    - The local socket gives the targets to the CLI, the TUI and the MCP server (`GetIdentity.targets`), and
      signs a request for any node of the manifest (`SignRequestHeaderRequest.node_id`).
    - The dead-man probe uses the overlay targets.
    - Fix: `server prepare-join` wrote the own key of the new node to `keys/credential.key`, the file of the
      credential key of the network. The node thus offered a wrong credential key, and a client could encrypt
      its records to it. The key is now in `keys/credential-share.key` (for the share of 0.6d5). A node without
      the credential key answers the login calls with `Unavailable`, and the client tries the next node.
  - 0.6d5 (done): credential nodes (07). Technical defaults:
    - `server prepare-join` makes a share key of the node (X25519, `keys/credential-share.key`); the request has
      its public key. `AddNode` makes a voter a credential node (07: default `yes` for voters, `no` for
      non-voters).
    - A credential node that has the credential key seals it to the share key of each credential node without
      a share (NaCl anonymous box), and sends the node-signed command `ShareCredentialKey`. The FSM accepts it
      only from an active credential node, for an active credential node with a share key. The receiver opens
      its share, checks the public key, keeps the key, and stores it in `keys/credential.key`.
    - Login "forwarding" (07) is a retry of the client: a node without the credential key answers the login
      calls with `Unavailable`, and the client calls the next node (0.6d4). Thus a login needs one reachable
      credential node, not quorum. A forward by the server is not possible: the device signs each request for
      one node (16).
  - 0.6d6 (done): the setting `credentials` and a new credential key (07). Technical defaults:
    - `magrathea admin node credentials <name> on|off`: a critical change set with `SetNodeCredentials`. A node
      needs a share key for `on`. The last credential node can not lose the setting, and can not be removed.
    - When a credential node loses the setting or is removed, the FSM sets `credential_rotation_due`. A
      credential node that has the key makes a new key, opens and encrypts each credential record again, seals
      the new key to each credential node with a share key, and sends all in the node-signed command
      `RotateCredentialKey`. The FSM accepts it only when it is due, from a credential node, with exactly the
      records of the state and exactly the shares of the credential nodes. Thus one command replaces the key.
    - Each node has a share key. A node without one (the first node, a node before 0.6) makes it at the start
      and sends its public key with `ReportNodeVersion`. A new share key deletes the old share of the node.
    - A credential node takes a new key from its share. A node forgets its key (and deletes
      `keys/credential.key`) when it is not a credential node in the state any more, or when the state has a
      share of a newer key. Then it answers the login calls with `Unavailable`.
    - A record that a client encrypted to the old key during a rotation can not be opened; the user sets it
      again.
  - 0.6d7 (done): voter management (questions 96 and 98). Technical defaults:
    - The network settings `voter_management` and `voter_target` (operation `SetVoterSettings`, risk high):
      `magrathea admin node settings [-management manual|automatic] [-target 3|5]`.
    - `node add` without `-voter` or `-nonvoter`: the client chooses voter while the manifest has fewer voters
      than the target.
    - `node list` (`ListNodes`) has the settings, the warnings (2 voters; an even number; fewer voters than the
      target while a non-voter exists) and the recommendation.
    - The leader checks the voters (interval: 30 s, shorter for a short limit; the limit is
      `voter_unreachable_limit` of the node configuration, default 24h). The unreachable times are in the memory
      of the leader: a new leader starts again. When a voter is unreachable for longer than the limit, or the
      cluster has fewer voters than the target, it recommends the first reachable non-voter (by name) with the
      node-signed command `RecommendVoter`, and clears the recommendation when it is not necessary any more. The
      FSM accepts a recommendation only in the mode `automatic`, from a voter, for an active non-voter; a role
      change or a removal clears it.
    - `magrathea admin node recommendation apply` promotes the recommended node (a normal `SetNodeRole`). The
      TUI shows it in the badge; the MCP server has the read tool `list_server_nodes`.
    - The failure domain of question 96 is not modeled yet: the recommendation does not use it.
- 0.6e: operation without quorum: IP pool leases, local token counters, `max_replica_staleness`, the replication
  of the issue logs and audit logs, the comparison and the alert. The parts:
  - 0.6e1 (done): `max_replica_staleness` (08 G3). Technical defaults:
    - Fresh (`raftnode.CheckFresh`, each 2 s): a leader confirms its leadership with a quorum (`VerifyLeader`);
      a follower had contact with the leader in the last 5 s and applied each entry that was committed at its
      previous check. The last contact alone is not enough (ADR-0027). The node stores the time in `fresh-at`
      once a minute; after a restart, the staleness continues from it. A new node is stale until its first
      fresh check.
    - The network setting `max_replica_staleness_ms` (operation `SetReplicaStaleness`, risk high): 0 (default)
      the outage budget of the profile of the device (24 h without a profile), -1 off, else at least one hour.
      `magrathea admin node settings -max-staleness budget|off|<duration>`.
    - A stale node checks again at once (`CheckFresh`) before it refuses: after a start, the periodic check has
      not run yet. If the node is still stale, it refuses the renewals of device certificates (`Unavailable`:
      the agent calls the next node).
      It continues to renew its own certificate and to supply configurations, DNS and reads. `node list` shows
      the setting and the staleness of the node; the metric `magrathea_replica_staleness_seconds` is for the
      alert (0.6h).
    - A node that stops at an unknown command (08 *Upgrades*) stops its process in this version; the renewals
      on it until `max_replica_staleness` come later.
  - 0.6e2 (done): the comparison of the issue logs (02, question 99). Technical defaults:
    - Content: when the FSM records a logged device certificate (`RecordIssuedCerts`), it compares the groups
      with the groups of the device in the state (bootstrap: the bootstrap group), and the lifetime with the
      limit of the profile (or the defaults) plus `pki.ClockTolerance` and one minute. A difference is a row in
      `issue_anomalies` (source `content`). A group change between the issue and the log can make a false
      anomaly; the reason says it.
    - Observation: each node reads the certificates of its tunnels from its Nebula (a lighthouse) each minute.
      A certificate of an active cluster CA that is not in the replicated or the local issue log after 10
      minutes goes to the cluster with the node-signed command `ReportUnloggedCert` (source `observed`). The
      own certificate of a node (its CA, its overlay address) is not checked. When an issue log has the
      certificate later, the anomaly is resolved.
    - The alert: `node list` shows a warning and the unresolved anomalies (at most 20); the metric
      `magrathea_issue_anomalies` is for the alert rule (0.6h).
  - 0.6e3a (done): IP pool leases (07). Technical defaults:
    - Each node keeps a lease of `ip_lease_size` addresses (node configuration, default 64, at most 256): when
      less than half is left, it sends the node-signed command `LeaseIPPool`. The FSM gives the highest free
      device addresses that are not leased (from the top of the network, so that the normal allocation keeps its
      numbers from the bottom).
    - The normal allocation (`NextDeviceAddrs`) does not use leased addresses. `EnrollDevice` with a leased
      address is accepted only from the node of the lease; the use ends the lease of the address.
    - A removed node loses its lease.
  - 0.6e3b (done): the enrollment with profile tokens without quorum (question 100). Technical defaults:
    - When Raft can not accept an `EnrollDevice` (`Unavailable`) and the token is a profile token that is valid,
      the node makes the command again with an address of its lease that its queue does not use, and puts it
      into the local queue (`local_queue`). A user token needs quorum (single use).
    - The local token counter is the number of queued enrollments with the token. The part of the node is the
      uses that are left, divided by the active nodes (a token without a limit has no part).
    - The overlay: while the queue has enrollments, the node keeps a copy of its state (`VACUUM INTO`, a temporary
      file) with the queued commands applied by an FSM. The authentication (when the state does not have the
      key), the renewals, the enrollment status and the configurations use it. A write transaction on the live
      state would block the Raft apply. Without quorum, the state does not change: the node makes the copy again
      only for a new queued enrollment or a new applied index.
    - The bootstrap certificate of a queued device has only the operational lifetime: if the replay fails (for
      example, the name was taken on the other side of a partition), the cluster does not know the device and can
      not revoke it.
    - The replay: `ReplicateLogs` sends the queue first (in order); the issue logs wait until the queue is empty,
      because their devices must be in the state. A rejected entry gets its reason in `local_queue.error`, a log
      line and the alert counter `queued_enrollment_rejected`; metric `magrathea_enrollments_queued_total`.
  - 0.6e4 (done): local revocation (07). Technical defaults:
    - `magrathea admin device revoke -local <name>`: an owner or admin with a step-up. The device of the user signs
      the statement `LocalRevocation` (purpose `revoke-local`). The node that answers blocks the device at once
      (its blocklist in the configurations, no certificates) and stores the statement in `local_revocations`.
    - The replay is the node-signed command `RevokeDeviceLocal` with the statement: the FSM checks the signature
      of an active device of the user and the roles of the user, and revokes the device (also as the last
      change: no base revision, thus no conflict). A replay as a change set would get a conflict after each other
      change.
    - `magrathea server revoke-local <device>` (root on the node, without a session; run as the user `magrathea`,
      so that the database files keep their owner): only local; without a
      signed statement, the cluster does not get it. The metric `magrathea_local_revocations_open` counts the
      local revocations that the state does not have, for the alert (0.6h).
    - The agents get the new blocklist with their next configuration (at most the long-poll time).
- 0.6f (done): recovery after the permanent loss of the quorum (08 G8). Technical defaults:
  - `magrathea server recover [-root-detached]` (the node stopped, root access; release 0.14: the root signs
    through a request file before the recovery changes anything, ADR-0044; `-root-on-node -root-key <file>` only
    for a lab): it shows the last applied
    index and the age of the replica (`fresh-at`), and asks for confirmation. Raft `RecoverCluster` makes this
    node the only voter; the state stays. The command name has no `--from-local`: the replica is always local.
  - With an offline root, the root signs the next manifest with this node as the only voter, and the node sends
    it after its start (node-signed command `RecoverCluster`); the roles in the state follow it. Without an
    offline root, the manifest can not change (its old voters must sign it): the roles stay, and nodes can not
    be added until the old voters are back. This is one more reason for the offline root.
  - `magrathea server rejoin https://<recovered node>:<port>` on each other node (stopped): it deletes the Raft
    data and the state, checks the manifest chain of the recovered node against the fingerprint, and starts the
    next run without state. The keys and the local database stay: the local queues, revocations and issue logs
    go to the new cluster (08 G8).
  - An old voter that starts with its old data can elect a leader with another old voter (a second cluster).
    The rule: run `rejoin` on each old node, or keep it stopped. A guard is IDEA-0011.
  - Fix: a snapshot restore over a state with references failed (the deferred foreign key counter of SQLite).
    The restore now turns the foreign keys off for the copy and checks the result with `foreign_key_check`.
- 0.6g (done): staged rollout (08 G7). Technical defaults:
  - The FSM starts a rollout when it applies a change set (version 2) whose review changes the configuration of
    more than 20 hosts (`RolloutThreshold`; a constant in this version): the canaries are 5 % of the affected
    devices, at least one, the service devices (of a profile) first, then by ID. The server nodes are never
    canaries. The operation `RolloutNow` (`policy set -now`) skips it. One rollout at a time: a new one replaces
    the old one.
  - Each node keeps the configurations from before the rollout in memory and gives them to the held hosts in the
    canary phase and while the rollout is halted. A node that does not have them (a restart) gives the new
    configuration. A new blocklist is never held: then the host gets the new configuration.
  - The node that gets the status report of a canary sends the node-signed command `CanaryReport` (healthy: the
    configuration of the rollout is applied; failed: a dead-man rollback). A failure stays.
  - The leader ends the canary phase (node-signed `EndRollout`): halted at the first failure; done after 2 minutes
    when all canaries are healthy, or after 10 minutes without a failure (a canary that is offline does not stop
    the fleet). A halted rollout waits for `magrathea admin rollout continue` (operation `ContinueRollout`) or
    for a rollback change set.
  - `magrathea admin rollout status` shows it (`GetRollout`); a halted rollout increments the alert counter
    `rollout_halted`.
- 0.6h: `magrathea monitor`, OTLP, dashboards, alert rules, `nix run .#monitoring-stack`. The parts:
  - 0.6h1 (done): the monitoring API and `magrathea monitor logs|top|serve` (12). Technical defaults:
    - Each node keeps its recent logs in a ring buffer (5000 records; `telemetry.Ring`, a `slog` handler in front
      of the normal one). `MonitorService` on the API port: `GetMetrics` (the Prometheus text of the node) and
      `StreamLogs` (the ring; with follow at most 10 minutes, then the client continues with `since_seq`).
    - The monitor permission: the roles `owner`, `admin`, `viewer`, and the new role `monitor` (telemetry only,
      not the state). Each node writes the first call of each session to the audit log (`monitor.session`).
    - The client calls each node on its own (`agent.WithNode`: only the targets of that node).
    - `monitor serve`: default `127.0.0.1:9466` (9464 and 9465 are the node and the agent), only a loopback
      address; `/metrics` (all nodes, label `node`, and `magrathea_monitor_node_up`), `/metrics/<node>`, `/sd`
      (Prometheus HTTP service discovery to the local paths); each request needs the bearer token of
      `~/.config/magrathea/monitor.token` (made with mode 0600). The Unix socket of 12 comes later.
    - `monitor top` reads the metrics of each node: leader, quorum, applied index, staleness, renewals,
      anomalies, open local revocations.
  - 0.6h2 (done): alert rules, the dashboard, `nix run .#monitoring-stack` (12). Technical defaults:
    - `contrib/monitoring/prometheus/alerts.yml`: the alerts of 12 (no quorum, a node down, the state machine
      stopped, replica staleness over 1 h, a CA expires in 30 days, the shortest validity under 50 % of B,
      renewal failures, an IP pool lease under 8 addresses, a proposal older than 24 h), and the signals of 0.6
      (certificate anomalies, open local revocations, a halted rollout, security alerts). `alerts_test.yml` has
      unit tests (`promtool test rules`).
    - New metrics of the node for them: `magrathea_fleet_min_validity_budget_ratio`, `magrathea_ip_lease_free`,
      `magrathea_change_set_oldest_proposal_seconds`.
    - `contrib/monitoring/grafana/magrathea-cluster.json`: one dashboard (cluster health, PKI and renewals,
      enrollment, change sets, devices, anomalies). Separate dashboards for each area come later.
    - The check `monitoring-rules`: `promtool check rules`, `promtool test rules`, the syntax of the generated
      Prometheus configuration, and the dashboard JSON.
    - `nix run .#monitoring-stack`: Prometheus (127.0.0.1:9090) and Grafana (127.0.0.1:3000, anonymous viewer) in
      `$XDG_STATE_HOME/magrathea-monitoring`; the targets come from `magrathea monitor serve` (`/sd`, with its
      token file). Loki and Tempo come with the logs and traces of 0.6h3. The NixOS option
      `services.magrathea.monitoring` of 12 comes later.
  - 0.6h3 (done): traces, the OTLP export, the MCP tools (12). Technical defaults:
    - Each node has an OpenTelemetry tracer provider: 10 % of the new traces (a sampled parent decides first),
      into a ring buffer of 2000 spans. Spans: each API call (`otelconnect`; the context of the caller is not
      trusted: a new trace), `raft.apply`, `config.compile`. `MonitorService.StreamSpans` and
      `magrathea monitor traces` read the ring.
    - The OTLP export: the network setting `otlp_endpoint` (operation `SetTelemetryExport`, risk high: logs and
      traces go out of the cluster; `magrathea admin node settings -otlp <url>|off`). https, or http only for a
      loopback address. Each node follows the setting without a restart and sends its spans and logs with
      OTLP/HTTP (`/v1/traces`, `/v1/logs`) in batches with bounded queues (data is dropped when the collector is
      slow). The metrics stay with Prometheus (pull); metrics with OTLP come later.
    - The trace context from the agent (the agents have no tracing, 12: debug mode) and from a follower to the
      leader (the forward protocol of 0.6b has no field for it) come later.
    - MCP read tools `get_metrics`, `tail_logs`, `get_traces` (for one node; the session of the user).
- 0.6i: the resilience matrix of 08 as VM tests in `check`; documentation; release 0.6.0. The parts:
  - 0.6i1 (done): the VM test `cluster` (14): the join of `n2` and `n3` with the commands of the README, a device
    that uses the other nodes, a partition 2/1, the loss of 2 of 3 voters and `server recover`. It found that a
    follower did not have its forwarded write when the API read it (the read of the new change set failed):
    `raftnode.Apply` now waits until this node applied the entry of a forward.
  - 0.6i2 (done): the documentation and the slides; `VERSION` 0.6.0 for the tag `v0.6.0`.
