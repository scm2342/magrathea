# 08 – Resilience: the guarantees of Nebula

Nebula is resilient because it has **no shared runtime state**:
- Lighthouses do not coordinate. They keep only temporary state.
- Each host verifies certificates offline.
- Each host starts from local files.
- The CA can stay offline for many months.

Magrathea adds a control plane. This control plane **must never become a runtime dependency of the data plane**.
The only exception is a known time limit that the admin sets (the outage budget). This document lists the
guarantees of Nebula. It tells how Magrathea keeps each guarantee. It also lists the new failure modes of
Magrathea and the countermeasures.

## Guarantees

| # | Guarantee of Nebula | Requirement for Magrathea | Mechanism |
|---|---------------------|---------------------------|-----------|
| G1 | The tunnels continue to operate when all lighthouses are lost. | The same. The tunnels also continue when all Magrathea nodes are lost. | Magrathea is never in the packet path. A failure of the agent does not stop Nebula (refer to *Process model*). |
| G2 | One lighthouse is sufficient for discovery. No quorum is necessary. | **One Magrathea node is sufficient** for renewal and configuration. | One CA for each node, and a local SQLite replica. Renewal only reads data (refer to 02 and 07). |
| G3 | There is no consensus between lighthouses. Thus, split brain cannot occur. | Each partition continues to operate alone. | Renewals use the local replica (AP). Only admin writes use Raft (CP). |
| G4 | The CA can be offline. Each host verifies certificates offline. Certificates have a long life. | The fleet operates during a **total** Magrathea outage, for a known **outage budget**. | Lifetime = outage budget + renewal interval. Lighthouses and server nodes renew themselves. |
| G5 | A host starts from its local configuration. It does not need the network for this. | The same. No Magrathea node is necessary to start a host. | The agent keeps the last-known-good certificate, configuration, CA bundle and endpoint list. It starts Nebula from them **before** it connects to Magrathea. |
| G5a | (new) Names in the overlay resolve. | Names resolve when no Magrathea node is reachable. | The agent stub resolver answers from a local cache of the overlay zone (refer to 10). |
| G6 | Hosts with entries in `static_host_map` connect without lighthouses. | The agent connects to Magrathea without lighthouses and without DNS. | Each host has the underlay addresses of all server nodes in its `static_host_map` and in the endpoint list of the agent. |
| G7 | A bad configuration on one host has an effect only on that host. | **A central error must not stop the fleet.** | Validation, invariants, rollback in the agent, staged rollout (refer to G7 below). |
| G8 | You can replace a lighthouse without coordination. | You can lose a node permanently. You can also lose the quorum permanently. | Non-voters, `recover --from-local` on each node, rules for the placement of voters (refer to G8 below). |

## G4: the outage budget

The admin does not set the certificate lifetime directly. The admin sets the **outage budget B**. B is the time
that the fleet must operate when **no** Magrathea node is reachable. Magrathea calculates the other values:

```
renewal interval  R = 1/4 of lifetime (up to 5 % of the lifetime earlier, at random; never later, 18)
fallback margin   M = 2 minutes (the agent installs the bootstrap certificate M before the expiry, 18)
lifetime          L = B + M + R = 4/3 × (B + M)
worst case:       the outage starts immediately before a renewal → the host operates with its
                  operational certificate for ≥ L - R - M = B
```

The values of L in the table below do not show M (2 min 40 s more). Phase 1 step 9h added M: before, the
fallback started 2 minutes before the end of B.

| Profile | B (default) | L | Reason |
|---------|-------------|---|--------|
| laptop, phone | 1 day | 32 hours | Expiry revokes access in less than 2 days. For urgent cases, use the blocklist. |
| server | 3 days | 4 days | Servers must operate during a weekend with control-plane problems. |
| Magrathea node (also its lighthouse and relay) | 22 days | 30 days | A server node signs its own certificate with its own CA. It renews it after 1/4 of the lifetime. Thus, the Nebula process of the node operates for more than 3 weeks when `magrathea server` does not run. |
| lighthouse, relay without Magrathea | 3 days | 4 days | the same as servers |

The admin can change B for each profile (ADR-0007). The values above are the defaults.

**An exception (plan 68, ADR-0099):** no certificate of a device with a confirmation limit is valid after the due
time of its confirmation. In the last operational lifetime before the due time, a renewed certificate is valid for
less than B (until the due time), and from 10 minutes before the due time the server nodes refuse the operational
certificate. With a confirmation limit of 24 hours or shorter (a user device), this applies to each renewal. The
bootstrap certificate does not get the cap.

Notes:
- Magrathea sets `notBefore` to 1 hour before the time of issue. This prevents problems from small clock errors.
- At each renewal, the agent compares its clock with the server clock. If the difference is large, the agent
  shows a warning.
- **Clock of the nodes**: Each node compares its clock with the other nodes (Raft messages). If the difference
  is more than 5 minutes, the node stops issuing certificates and shows an alert. A node with one voter checks
  the synchronization state of the operating system (for example, `timedatectl`). If the clock is not
  synchronized, it shows a warning but continues.
- Devices without an RTC (for example, Raspberry Pi) are a known risk. On these devices, start NTP before
  Nebula.
- After an outage, the agents renew with a random delay and with exponential backoff. This prevents a large
  load on the nodes that recover.
- A host can be offline for longer than L (for example, a laptop that the user does not use). This host
  recovers with the bootstrap certificate. If that certificate is also expired, the host uses the public HTTPS
  fallback (refer to 02). The host also receives a new CA bundle.

## G3: operations with and without quorum

| Operation | Quorum necessary? | Behavior without quorum |
|-----------|-------------------|-------------------------|
| Renew a certificate, download the configuration and the CA bundle | **no** | The node uses its local replica. The data can be old. |
| Renewal of server and lighthouse certificates | **no** | The node uses its local CA. |
| Enrollment with a **profile token** or an OIDC rule | **no** (degraded) | The node uses its **IP pool lease** and its local token counters. The cluster adds the results together when quorum is available again (refer to 07). An OIDC rule: a new device of a known user that is not lapsed waits as pending until the quorum is back (refer to 32, question 210). |
| Renewal of a device of an OIDC user | **no** | The node reads only the lapse of the owner in its replica (ADR-0053). Without quorum, no lapse can be written: a user that the IdP disables keeps the access until the quorum is back (a written conflict, question 196). `oidc.max_verdict_age` (default off) makes the renewal depend on a refresher that operates. |
| Enrollment with a **single-use user token** | yes | The enrollment fails with a clear error message. Without consensus, Magrathea cannot make sure that the token is used only one time. |
| Admin changes (policy, groups, approval, revocation) | yes | The admin UI is read-only. It shows a "cluster degraded" banner. |
| Immediate revocation (blocklist) | yes, to commit | Emergency procedure: on a node without quorum, use `magrathea admin revoke --local`. The node immediately adds the certificate to the blocklist that it supplies. The cluster commits the revocation when quorum is available again. |

**Revocation during a partition**: The admin revokes a device on the majority side. The device can continue to
renew on a node of the minority side. This is the AP tradeoff. Nebula has the same behavior: a blocklist change
has an effect only on the hosts that receive it.

The setting `max_replica_staleness` changes this behavior. Assume that the data of a node is older than this
time. The node cannot know which devices were revoked after that time. Thus, it stops all renewals of device
certificates and shows an alert. The agents then use other nodes from their endpoint list. The node continues
to renew its own certificate and to supply configurations, DNS and the API for reads. This is a conflict between
security and resilience (refer to 01, *Design priorities*). Default: on, with a value equal to the outage budget
B of each profile. The admin can change it. Normal outages thus have no effect. A device in a partition with only
stale nodes operates for B + B (staleness, then the outage budget) after the last synchronization.

The node measures the staleness from the time of its **last applied** log entry that the leader confirmed. It
does not measure it from the last contact (ADR-0027). Example: an old node that cannot apply a new command type
(refer to *Upgrades*) has contact with the leader. But its data is old. It must not ignore revocations that came
after that log index.

## G7: a central error must not stop the fleet

Central management adds a new failure mode: one bad change goes to all hosts. Nebula does not have this failure
mode. Magrathea uses these countermeasures:

1. **The compiler adds invariants.** The admin cannot remove them. Each configuration from Magrathea:
   - accepts traffic from all Magrathea certificates (also `mg:bootstrap`) at the Magrathea API port of the
     server nodes;
   - contains one or more lighthouses, and all server nodes in `static_host_map`;
   - contains a CA bundle that includes the CA of the current certificate of the host;
   - sets `pki.disconnect_invalid: true` (ADR-0027);
   - accepts `mg:bootstrap` at no port other than the Magrathea API port.
2. **Safe CA bundle changes.** Magrathea removes a CA from the bundle only when no valid certificate from that CA
   is in use. The exception is a "compromised" removal. In this case, Magrathea first issues new certificates
   from the other CAs to all affected hosts. For a CA rotation, Magrathea adds the new CA one lifetime L before
   it removes the old CA. L is the largest lifetime of all profiles.
   - **Node CAs** have a lifetime of 2 years. 6 months before the expiry, the node makes a new CA and proposes a
     new cluster manifest. Without an offline root, the voters sign it automatically. With an offline root, the
     admin must sign it. Magrathea shows an alert and repeats it each week until the admin signs.
   - The node starts to sign with the new CA only after all hosts have the new manifest, or after the time L.
     Release 0.14 (ADR-0047) uses only the time L, counted from the acceptance of the manifest in the state; the
     manifest node has `next_ca_certificate`; the next rotation removes the old CA when it has expired (one manifest
     change for each rotation). A node proposes its new CA itself (a node command); `node rotate-ca` signs it with
     the root.
3. **Validation and dead-man rollback in the agent.** The agent validates a new configuration and applies it.
   Then it must connect to one or more Magrathea nodes and one or more lighthouses in 60 seconds
   (configurable). If this fails,
   the agent goes back to the last-known-good configuration. It then reports the failure.
4. **Review and revisions.** Each change is a change set with a review of its effects. A rollback to an older
   revision is one change set (refer to 11).
5. **Staged rollout.** Some policy changes have an effect on more than 20 hosts (configurable). Magrathea sends
   these changes first to a canary set (default: 5 % of the affected hosts, minimum 1, service devices first)
   and waits 2 minutes. It waits for the health reports of the canaries. Then it sends the change to all
   hosts. The admin can skip this with `--now` (`policy set -now`; details in 23, step 0.6g).
6. **Atomic local state.** The agent writes to a temporary file, does fsync, and then renames the file. It keeps
   the last 3 known-good generations.

## G1: process model

On desktops and servers, Magrathea and Nebula are **two processes from one binary**:

```
systemd:   magrathea-agent.service    (control loop: enrollment, renewal, configuration)
           magrathea-nebula.service   (slackhq/nebula; reads only local files; Restart=always)
           agent ──control socket──► nebula   (find, reload, state)

other:     magrathea agent
             └─ magrathea nebula      (child process in a new session; re-adopted after an agent restart)
```

- A crash, a deadlock or a panic in the control plane does not stop the tunnels. With systemd, Nebula is a
  separate unit. Without systemd, the child process continues to run, and the new agent re-adopts it through
  the control socket (spike re-adopt: 0 packets lost).
- The output of Nebula goes to journald or to a file, never through a pipe of the agent (ADR-0009).
- In Go, a goroutine cannot recover a panic of a different goroutine. Thus, isolation in one process is not
  sufficient.
- Server nodes use the same model. `magrathea server` and the `magrathea nebula` of the lighthouse are separate
  processes. Thus, an error in Raft, in SQLite or in the API cannot stop the lighthouse.
- External mode (Nebula from a distribution package) has this property automatically.
- Android is an exception. VpnService requires one process. On Android, the control loop is small, and
  `recover()` boundaries isolate it.

## G8: loss of nodes and loss of quorum

- **Placement of voters**: Use 3 or 5 voters in different failure domains. All other nodes are **non-voters**.
  Non-voters renew certificates, but they do not change the quorum.
- **Permanent loss of quorum** (for example, 2 of 3 voters are destroyed): Run
  `magrathea server recover --from-local` on a node that continues to operate. This node can be a voter or a
  non-voter. It becomes a new cluster with one voter. The other nodes then join this cluster.
- This recovery is a normal, tested procedure. It is not an emergency hack.
- Security of the recovery (ADR-0027): `recover --from-local` needs root access on the node. With an offline
  root, it also needs the root key. The new cluster publishes a new cluster manifest with a higher version.
  Other nodes and agents accept the new cluster only through this manifest. The local replica can be old. Thus,
  the other nodes send their local revocation queues and issue logs to the new cluster when they join. The
  command shows the index of the last applied entry and the age of the replica. The admin should select the
  node with the newest replica.
- You can replace server nodes freely. The agents receive the node list in the configuration and keep it.
  One entry in this list is sufficient.
- **Loss of all nodes** (release 0.14, ADR-0046): `magrathea server recover -from-backup` makes a new cluster from
  an encrypted backup of the replicated state (`magrathea admin backup`) and the offline root: new nodes with new
  CAs; the devices renew with their signing keys. The backup has no keys of the nodes.

## Upgrades

- Do rolling upgrades without downtime. Servers and agents are compatible with version N-1.
- Raft commands have a version. A node does not apply commands that it does not know. It stops at that log index
  until you upgrade it. But it **continues to renew certificates** from its replica. `max_replica_staleness`
  also applies to this node (refer to G3). Thus, the node renews for the time `max_replica_staleness` after its
  last applied entry. Then it stops all device renewals and shows an alert until you upgrade it. A rolling
  upgrade must thus finish within B.
- The feature gate (23, question 97) enables a new command version only when all nodes reported it. Before, all
  nodes reject the command; thus a node stops only after a downgrade, or when it is older than its report.

## Test matrix (in CI from Phase 3)

| Scenario | Expected result |
|----------|-----------------|
| Stop all Magrathea nodes for the time B. | No tunnel stops. No certificate expires. |
| Stop all lighthouses and all Magrathea nodes. | The tunnels continue to operate. New tunnels need `static_host_map`. |
| Partition the cluster 2/1. | Both sides renew certificates. Only the majority accepts admin writes. |
| Destroy 2 of 3 voters permanently. | `recover` makes writes possible again. The fleet renews during all of the test. |
| Send a policy that blocks the Magrathea API. | The compiler rejects the policy. |
| Send a configuration that stops reachability on a host. | The agent of that host does a rollback in 60 seconds. |
| Use `kill -9` on the agent. | The Nebula child process continues to run. The agent re-adopts it. |
| Restart a host that cannot connect to Magrathea. | Nebula starts from the last-known-good state. |
| Keep a laptop offline for longer than L. | It joins again through the bootstrap certificate or the HTTPS fallback. The user does nothing. |
| Set a clock error of ±30 minutes. | Operation continues. The agent shows a warning. |
