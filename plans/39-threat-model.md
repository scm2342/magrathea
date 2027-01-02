# 39 – The threat model (release 0.31; updated for 0.35, 0.41, 0.42, 0.46, 0.47, 0.54, 0.55, 0.58, 0.59 and 0.60)

This document is the threat model of Magrathea (E-05 of the security round SR-2026-12-02; plan 38 §2.5). It uses the
attackers A1 to A12 and the properties of the classification of the security rounds
(`.claude/skills/security-round/classification.md`). Each security round uses it as its base, and changes it when a
release changes a control. It describes release 0.32, and §4 adds functions that it did not cover (releases 0.33 to
0.35, and plan 54 of release 0.41).

## 1. The system and its trust boundaries

| Part | Runs where | Trusts | Holds |
|------|------------|--------|-------|
| Server node (`magrathea server`) | hosts of the admin, the lighthouses | the manifest chain from the network fingerprint; a majority of the voters (Raft, ADR-0042) | the replicated state, the API, Nebula of the node |
| Signer (`magrathea signer`) | the same host, its own user | only the entitlements that the voters signed (ADR-0052) | the CA keys, the node key, the vote key, encrypted with a wrapping key in a systemd credential (ADR-0049) |
| Offline root | the machine of the admin (optional) | – | the root key; it confirms the manifests and the break-glass (ADR-0035, ADR-0044) |
| Agent (`magrathea agent`) and Nebula | each device | the manifest chain and the agreement of a second node (ADR-0043) | the keys of the device (ADR-0062: encrypted with the TPM or the host key), the configuration |
| Frontends (CLI, TUI, web GUI, tray, MCP) | the device of a user | the agent socket (`magrathea-users`) | the session of the user (short-lived, bound to the device key) |
| Android app | a phone | the same as the agent | the keys in the Android Keystore (ADR-0039) |
| Edge (`magrathea edge`) | an optional public host, one or more replicas (ADR-0054, ADR-0064) | the bundle signed by the network | no secret of a network; it sees the SCIM bearer tokens and data in transit |
| IdP, SCIM client | the organization | – | the identities of the users (ADR-0053, ADR-0055) |
| WireGuard bridge (release 0.50, plan 58, ADR-0090) | a device or a server node with a public WireGuard port; a second Nebula instance for the bridge identity | the configuration bundle of its agent (the peers, the rules; under the agreement of two nodes) | the WireGuard key of the bridge and the key of the bridge identity; the traffic of its peers in plain text between WireGuard and Nebula |
| WireGuard peer | a device with a standard WireGuard client | the bridge (its public key in the configuration); an approver with `-approval admin` | its WireGuard key, without a protection of Magrathea; its configuration file (a private key when the frontend made it) |
| Service of a device (release 0.51, plan 61, ADR-0093) | a Linux device (the host); the unit `magrathea-services` with its own user, one proxy process (Nebula in user space) for each service | the configuration bundle of its agent (the ports, the recorded key); the offer of the profile of the host in the state | the key of each service identity (encrypted with `services-key`; each process only its own key); the traffic of the service in plain text between Nebula and the local backend |
| Instance of a workload class (release 0.58, plan 73, ADR-0102) | the process of an application with `libmagrathea-embed` (Nebula in user space, no root, no agent), or `magrathea workload run` with a handler for each connection (release 0.60, plan 78, ADR-0106) | the manifest chain from the fingerprint of the join text; the signature and the end of the join text; the agreement of a second node for each configuration | its keys in the memory of the application, or in a key directory of its user (mode 0700, a lock, optionally encrypted with a wrapping key); with `workload run` the keys in the memory of the command, not of the handler; the traffic of its callers in plain text in the application |

The boundaries:

1. **The network and the cluster.** A device and a server node trust each other only through the certificates of the
   network and the manifest chain. Security does not depend on the client (ADR-0014): each control is on a server
   node, and each change is checked by the state machine on each node.
2. **One server node and the others.** One compromised node is contained (ADR-0042): checkpoints that a majority
   attests, entitlements of the voters for the signer, the agreement of a second node for the agents.
3. **The process of the API and the keys.** The keys are in the signer (ADR-0045, ADR-0049); the process of the API
   can ask for a signature only with an entitlement of the voters.
4. **The device and its users.** The agent socket is the boundary: the group `magrathea-users` can use it (the
   sessions, the guided onboarding, ADR-0065); the settings of the host need root or `magrathea-settings`.
5. **The edge and the cluster.** The nodes poll the edge (the pull relay); each message from the edge is untrusted
   input (ADR-0054).

## 2. The assets

| Asset | Property | Where |
|-------|----------|-------|
| The CA keys, the node key, the vote key | P-C, P-I | the signer of each node |
| The root key | P-C | the machine of the admin |
| The keys of a device | P-C | the device (encrypted from 0.31 on Linux with systemd; the Keystore on Android) |
| The state (policy, users, devices, groups, roles, the audit log) | P-I, P-ACC | the replica of each node |
| The sessions, the join tokens, the TOTP secrets, the passkeys | P-C, P-AUTHN | the state (hashes), the devices |
| The traffic of the overlay | P-C, P-I | Nebula (end to end between the hosts) |
| The availability of the overlay | P-A, P-RES | Nebula runs without Magrathea for the outage budget (ADR-0007) |
| The personal data (names, e-mail addresses, presence, paths) | P-PRIV | the state; the edge in transit |
| The token of a gatekeeper (`MGK1:` with the Ed25519 seed; release 0.60, plan 79) | P-C | the store of secrets of the other system; the state has only the public key |
| The consents to a proof of the device ID (`proof_audiences`; release 0.60, plan 79) | P-I, P-PRIV | `agent.json` of the device |
| The used nonces of `magrathea gatekeeper verify-proof` (only their SHA-256; release 0.60, plan 79) | P-I | the file of `-nonce-file` at the other system; without the file, a proof can be used again until its end |
| The data of the scope of a gatekeeper: the device IDs, the names, the states and the key IDs, with the right also the presence; the reasons and the texts of its verdicts (release 0.60, plan 79) | P-PRIV | the state; the scope and the presence leave the network to the other system, the texts come from it |
| The file of a local diagnostic capture (release 0.59, plan 75, ADR-0103): the names of the DNS queries, the local networks, the addresses and the names of the peers, the log at the level `debug` | P-PRIV | the folder `capture` of the state folder of the agent (mode 0700, the files 0600), the private folder of the Android app; while a capture runs, the stream file `nebula-capture.log` of `magrathea nebula` (the lines of Nebula at the level `debug`; mode 0640, the group `magrathea` in the runtime folder; the end of the capture and the stop of `magrathea nebula` remove it, S-662); on Android, the copy for the share in the cache of the app (the next start, the delete and "Forget network" remove it, S-653); an exported copy is outside Magrathea |

## 3. The attackers

For each attacker: what it can do, the entry points, the main controls, and the risks that stay (the accepted risks
of plan 30, or the limits of the documentation).

### A1 – Internet, unauthenticated

- **Entry points:** the API of the nodes (enroll, the discovery, the login), Nebula UDP, the edge; with a stolen
  proposer token (plan 43): the five procedures of a proposer (§4); with a stolen gatekeeper token (plan 79): the six
  procedures of a gatekeeper (§4); `EnrollWorkload` without a login (release 0.58:
  a class token with its proof or a ServiceAccount token; the limits of the source, of the token and of the instance
  name come before the Raft log, and an unknown or closed token does not go into it).
- **Controls:** each API call is signed by a device key or a session bound to it; a join needs a token (its hash
  only, the proof with its key, F21), an IdP login or an approved access request; rate limits and handshake limits
  (S-04); the edge keeps no secret and makes no decision; fuzz targets of the parsers of untrusted text (the join
  text, the node request, the root request, the policy, the manifests, the signatures; E-04).
- **The verifier of another system (release 0.60, plan 79 §4.11):** `pkg/deviceproof` and `magrathea gatekeeper
  verify-proof` run at the other system and read a proof from each person who can send one. Controls: a proof needs the
  signature of the device key and the statements of a majority of the voters of the chain from the pin; the audience,
  the data, the time and the nonce are checked; a shorter chain is refused; the fuzz target `FuzzVerifyProof`.
- **Stays:** the availability of a public endpoint under a flood: the limits stop one source, but 16 sources use all
  connections of the internet; the nodes and the sources in the overlay keep their own part (S-608); the web PKI is the
  only proof of a domain without a fingerprint from the admin (question 63; the confirmation says "not verified").

### A2 – Underlay network attacker

- **Entry points:** the packets between the hosts.
- **Controls:** Nebula (Noise, the certificates); TLS with pins between the agents and the nodes and between the
  nodes (ADR-0048, short-lived TLS keys); TLS 1.3 with a pinned key between the replicas of the edge (ADR-0064).
- **Stays:** the metadata of the underlay (which hosts talk); a block of the traffic.

### A3 – A malicious device of the network

- **Entry points:** the API with a valid device key, its own Nebula, its reports (posture, paths, debug answers).
- **Controls:** the policy of the network is enforced by Nebula on the peers (the certificate groups), not by the
  device; the reports are bounded and checked (S-35: the path reports before the batch; the posture size); the idle
  and confirmation limits (ADR-0059; release 0.55: the network access limit, ADR-0099, §4); revocation and the
  blocklist.
- **Stays:** a device can lie in its own reports (posture, paths) about itself; the admin sees them as reports.
- **Services of a device (release 0.51, plan 61 §12):** root on a host (or a person with its device key) publishes
  services inside the offer of its profile, up to the quota and the rate of the state (10 applied requests in one hour),
  and opens each local port of the host as a backend. It can not get a name outside the patterns of the offer without an
  approver, a group outside the offer, or a name outside its subtree; a service identity is not in `any` and has no
  signing key, so it can not reach a host or a server node that the policy does not admit or sign for a user.
- **The identity of the caller (release 0.52, plan 64 §10):** a device can not take another identity for a backend:
  the source address is in the certificate of the tunnel, and the certificate must confirm the entry of the table
  (the name, the key, `u:<login>`); an old certificate does not give back a removed group.
- **`magrathea workload run` (release 0.60, plan 78):** a permitted caller of a class with the command can start
  handlers up to `-max-handlers-per-caller` (default 8), and each process start costs the host more than a connection
  to the library.
- **An external gatekeeper (release 0.60, plan 79, ADR-0105):** a device can not make or end a verdict, and its proof of
  the device ID binds only its own ID, with its device key.

### A4 – A user without a role

- **Entry points:** the API with a session; the agent socket of its own device.
- **Controls:** the roles are checked by the state machine; a user sees only its own devices (question 223); the
  guided onboarding: one join at a time, only the user who started it controls it (ADR-0065).
- **Polkit (release 0.33, ADR-0069, ADR-0070):** the user of the active local session gets the actions `use` and
  `join` without a group; another session needs the password of an admin; the settings (also the debug consent) need
  the password of an admin or `magrathea-settings`; a call without an action is refused; the process of a call is
  the process of the accept (its start time).
- **Stays:** a member of `magrathea-users` can join the host to a network without root, also to a network of its own,
  whose policy then sets the DNS, the routes and an exit node of the host (ADR-0065, S-57: the admin of the host gives
  the group only to users who may do this).

### A5 – A user with a role (insider)

- **Entry points:** the change sets of the API.
- **Controls:** the risk classes, the step-up, four-eyes for high and critical changes, the human approval of MCP
  proposals (F31), the audit log with a hash chain (F22), the break-glass only with the offline root (ADR-0035); the
  approval requirements of each risk class as a ratchet (ADR-0079): stronger at once, weaker only after 72 hours with
  a notice to all owners and admins, and each one of them can cancel it alone.
- **Stays:** the holder of the offline root key makes the approval requirements weaker at once with break-glass (the
  security alert; IDEA-0041). One owner on a network without a second owner can do high changes alone after a step-up
  (the documentation recommends two owners). The automatic backup (plan 44): two owners together can send the state,
  encrypted to their recipient, to their target after the waiting time; the notice and the audit make it visible.
  Services of a device (plan 61 §12): an admin defines a service (high) and an offer (critical), but can not make a
  host send a local port: the backend is a setting on the host.
  The identity of the caller (plan 64 §10): an admin can not set a `unix:` backend from an admin frontend or the
  network document; an offer with the option `identity` needs its approval.

### A6 – One compromised server node

- **Entry points:** its keys, its replica, its process, its answers to the agents and to the edge.
- **Controls:** ADR-0042 (attested checkpoints), ADR-0043 (an agent applies a configuration only with the agreement of a
  second node; not at the join: the first configuration comes from the node of the join, B-05 of SR-2026-12-12, a
  recorded risk), ADR-0052 (the signer issues only with the entitlements of the voters), ADR-0057; the debug mode
  answers only with a local consent on the device (S-01; S-37: scopes and an end for the consent of a service device);
  the guard against old voters after a recovery and the agent rule (ADR-0063); the frontends encrypt secrets only to the
  credential key in a statement of the voters (ADR-0078, S-157).
- **Node commands (SR-2026-12-08):** each time and counter of a command of a node needs a bound that one node can not
  set: the time of the state from a majority of the nodes (S-177), the TOTP steps only from a credential node
  (S-178), the time of a posture report (S-179), the end of a rollout after the canaries (S-180), the freshness
  statements at most 10 minutes ahead (S-184). A node still sets the seal time of its own entries: a time inside a
  command can be up to the tolerance after it.
- **Stays:** one node can delay or refuse its own answers, and halt a rollout; a network with one voter has no
  containment (the documentation says it). A workload class with a ServiceAccount (release 0.58, plan 73 DR-2, A-10 of
  SR-2026-12-29): the state machine takes the statement of the signer of one node for the token, so one node can
  enroll an instance of each such class with a key of its own and receive the traffic to the shared name of the
  class; with a class token it can not (the state has only the hash, and the state machine checks the proof). The
  documentation of the classes says it. The automatic backup (plan 44): the node has the state in clear and can send
  it anywhere (as before); it can not delete the history on S3 with object lock and put-only credentials; a false record
  gives `alert.backup_missing` (the check of a second node); a stop of the backups gives the stale alert of the other
  nodes.
- **Release 0.40 (SR-2026-12-09):** the debug grant (plan 47 §6.1): the agent checks each session of an admin against
  its own copy of the grant; the agent has no proof that an admin started a session. One node can open sessions on
  each device with a grant in its limits (the scopes, MCP, the longest session), without an admin and without a change
  set: the residual risk, as for a service device with `debug service on`. The agent answers a new session only after
  the longest session plus the pause from the last one (S-192); the device shows each session, and the user ends it or
  withdraws the grant without a node (S-190). The network document (plan 43): the client signs only the plan of its
  own file (S-189), and the state machine compares the state after the change with the document. The public call
  `ListJoinDocuments` gives the required documents of the network while access requests are on (their texts are
  public then).
- **Release 0.51 (plan 61 §12):** the key of a service identity and each request of a host to publish, change or
  remove a service need a statement that the device key of the host signs; the state machine checks the signature,
  the time (later than the last request, inside the clock window) and the offer. One node can refuse or delay
  requests, but it can not set the key of a service, make a request of a device, or keep a request and submit it
  later.
- **Release 0.52 (plan 64 §10):** the table of the callers of a service can only remove rights: one node can not add
  a group or change the login or the device of a caller (the certificate of the tunnel confirms each entry). It can
  delay the close after a change, as a change of the firewall.
- **Release 0.60 (ADR-0104, plan 77 §9):** without a row, the identity comes from the certificate of the tunnel. The
  rows are only for the callers whose entitlement became smaller, the server nodes, the unmanaged devices, the
  gateways and the host numbers of a lease; the configuration agreement compares them.
  - One node without a CA key has the same result as with the table: a certificate from an old entitlement (also from a
    signature that only the Raft log has, A3) meets the row of its subject until the old entitlement and its
    certificates can not exist any more. The tests `TestIdentityOracle` and `FuzzIdentityOracle` compare the two
    models for each certificate. One node can not leave out a row.
  - **Stays (S-692):** a false leader that keeps another voter behind (no new entries, a false answer for the entry with
    which the voter confirms its replica) gets new signatures of this voter on an old entitlement. With its own vote
    that is a majority of three voters, so its honest signer issues a certificate with the old right, also after the
    end of the row (refer to the note in ADR-0104). A voter that only was off does not sign: its replica must have an
    own entry of the last 5 minutes. `identity: strict` keeps the table.
  - The time of a signature on an entitlement is at most 10 minutes after the seal of its entry, and a stored signature
    counts at most for 30 days from the time of the state (S-691): one voter with a false clock can not make a row or
    the warm-up endless. Before, one signature with a time years ahead did.
  - The ends of the rows and of the warm-up start at the seal of the entry, at most 3 hours after a time that a majority
    gave (the time of the state, or the hourly statement of the voters; S-692): one node with a false seal makes an end
    later only by this limit. **Stays:** a false leader can seal its entry with a time up to 10 minutes before the time
    of the state and hold back the hourly step; then an end is too early by the time that the state is behind.
  - **Stays (S-691):** an honest voter with a clock far ahead (it is the leader, so no node compares its seal) signs an
    entitlement with an end far ahead. The state machine limits its effect on the rows, but the signature stays in the
    Raft log, and the guard of the signer compares only the end of the signature. A false node that keeps it can add
    its own vote later: that is a majority of three voters for an old content, also after the end of the row
    (approximately 31 days). It needs two faults at the same time. A limit for the time of the signature in the guard
    would stop the certificates at a node whose clock is behind. `identity: strict` keeps the table.
  - A certificate of the local queue of a node gets no identity (`no_cert_hosts`); after the commit it meets the row
    with the key (question 660).
  - A mass change uses an identity epoch in the certificate, not a time. A false leader can start an epoch only under
    the condition of the state machine (enough recorded reductions of the group since its last epoch, and no epoch of
    the group in the last hour, in the time of the state). The effect is a renewal of the devices and the gap below,
    never a group.
  - **Changed (question 647):** a node with the key of its signer (or a thief of a backup with a CA key) can make a
    certificate for each login and each audience group, and a caller without a row gets that identity: the key of the
    certificate is not compared with a recorded key. The firewall of each host has the same trust in that
    certificate. A service with `identity: strict` keeps the table with the key: the control for a service with a
    high damage.
  - **Stays (availability):** from the start of an epoch until its renewal (at most 10 minutes for an agent), a device
    that keeps the group is a caller without this group, and a connection that it opens in that time stays without the
    group until it closes.
- **Release 0.54 (plan 66 §5, §12):** the same for the table of a Kubernetes proxy. At a renewal, one node can issue
  the statement `serviceid-key` of a proxy only with the entitlement of the proxy that the voters signed (the signer
  checks the Nebula key, the signing key and the field `service`); a backend accepts a statement only of a node of
  the newest manifest of the chain from its pin. Stays (S-522 of SR-2026-12-25, the accepted limit of plan 56 §5.5):
  at an enrollment (the kind `k8s-proxy`) the entitlement of the publication has no key; the signer binds the
  ServiceAccount token to the keys of its first use at this signer. A server process that gets the token of a proxy
  that enrolls at its node can get the certificate and the statement for its own keys, and with them sign each
  identity for the backend of that publication (when it reaches the backend with the signed source address).
- **Release 0.57 (plan 71 §7):** the same for a signed TCP backend of a service of a device, without the limit S-522:
  the host signs the record of its signing key, and each statement needs the entitlement that the voters signed. With
  the holder of an old signing key, one node gets new statements only as long as it can keep the old signatures of the
  voters (the bound of ADR-0052).
- **Release 0.60 (plan 79, ADR-0105):** one node can not make, change or replay a verdict of a gatekeeper (the state
  machine of each node checks the signature and the time of the batch) or make a statement of a device key (a proof
  needs a majority of the voters); it can refuse a batch, or answer "applied" and not submit it: the client reads the
  verdicts from another server node of the token and reports the difference (not with one server node).

### A7 – A local attacker on a device

- **A7a (another OS user):** the socket has mode 0660 and the group (with polkit, release 0.33: mode 0666, and polkit
  decides each call of a user outside the groups: an inactive or remote session needs the password of an admin); the
  files of the agent are 0640/0600; the web GUI needs a cookie from a one-time link (S-39); the tray notifications have
  no names of peers (S-38). The user of the active local session gets `use` and `join` without a password: the status,
  the login, the admin calls with the own session. It can not sign the calls of the device (the node refuses an
  `AgentService` call with an OS user, S-70), and the first credentials of the user of the device need the user who
  joined the host, the group or the password of an admin (S-71, SR-2026-12-03).
- **The key directory of an instance (release 0.58, plan 73 §4):** A7a can not read the keys of an instance: the
  library refuses a directory of another owner or with bits for others, opens the lock and the state file without
  links, and refuses a state file that is not a regular file of the user with the mode 0600 (S-638); the wrapping key
  encrypts the file at rest. Stays: the user of the application and root get the keys; a parent directory that other
  users can write is the responsibility of the admin (the page says it).
- **A7b (malware in the account of the user):** it can use the agent socket as the user, but a change of a role needs
  the step-up of the user (password and TOTP, a passkey, or an IdP login) and, for high changes, four-eyes. An IdP
  login gives the step-up only when the IdP asked for the credentials in this flow (`auth_time` at or after its begin;
  S-545 of SR-2026-12-26): a live IdP session in the browser of the user gives a session without a step-up.
- **A7a and the agent (SR-2026-12-26):** a local user of an active session can call `RenewNow`; the agent takes at
  most one call of the socket in 30 seconds and does not stop a running step for it (S-548, S-549).
- **The identity of the caller (release 0.52, plan 64 §10):** A7a can not write a false identity to a backend (only a
  unix socket gets it, and the backend checks the uid of `magrathea-services`) and can not put a false backend (the
  recorded owner uid at each connect, the path check). A7b as root forges each identity to the backends of the host:
  the backend trusts its host. A compromised proxy can not reach the backend of another service: the supervisor
  connects, and seccomp refuses `AF_UNIX`, io_uring and the access to a sibling process in the proxy (S-466).
- **The signed identity on a TCP port (release 0.57, plan 71 §6a, §7):** A7a can connect to the port, but it can not
  write a valid header; the destination, the start and the replay cache of the verifier refuse a header that it got
  before. Stays: A7a can take the port of a backend that does not run (nobody checks the owner of a TCP port), and
  behind a published port of a container it can relay a live header with its own data. The unix socket is the default.
- **A7c (another app on the same phone, release 0.35, plan 46, ADR-0076):** an app with the permission `INTERNET`
  connects to each port of `127.0.0.1` with any `Host` and `Origin`, and can bind a free port; it can not read the
  memory, the files or the WebView data of the app. Controls of the web GUI in the app: the link with the single-use
  secret stays in the process; each path outside the random base gets HTTP 404 without text; without the cookie no
  page; the gate of the WebView sends requests only to the base of this start and not after the stop; `FLAG_SECURE` on
  the web GUI and on the native screens with secrets (question 337). Stays: a denial of service with many
  connections, and the fact that a local web server runs.
- **Controls of the keys at rest:** ADR-0062: the keys of a Linux device are encrypted with wrapping keys in systemd
  credentials (the TPM when there is one); Nebula has only its own wrapping key. ADR-0100 (S-571): the key files of
  the server process of a server node (the credential key, the share key, `nebula.key`, the keys of the WireGuard
  bridges) are encrypted with the wrapping keys `server-key` and `nebula-key` in systemd credentials (a file on
  OpenBSD and FreeBSD); the node reports the weaker value of the signer and of the server process. Stays: without a
  TPM a copy of the full disk opens them; old copies from before the migration keep the plain keys (IDEA-0068).
- **Windows (release 0.49, plan 52, ADR-0083, ADR-0088; SR-2026-12-17):** the agent socket is a named pipe with a DACL
  (SYSTEM, Administrators, the user who joined), and the agent checks the SID in the token of the client
  (impersonation); an administrator without elevation is a normal user (UAC). A false agent (a pipe of another user with
  the name, made before the agent starts) gets no request: the agent makes the first instance, and the clients check
  that the owner of the pipe is the service SID of the agent. The agent runs as a virtual service account; Nebula and
  the DNS keeper run as LocalSystem. The keys at rest: DPAPI with the scope of the machine (not against an administrator
  or a copy of the whole disk). The files with secrets of the frontends get a protected DACL (S-386). Nebula lets the
  traffic of its adapter pass the Windows Firewall (a WFP filter): the policy of the network is the only filter of the
  overlay. The user who joined has only the rights of a client on the pipe (`winpipe.ClientAccess`, no
  `FILE_CREATE_PIPE_INSTANCE`; S-382), so it can not add a false instance to the pipe of the agent; a pipe of another
  program with the name stops the agent, and the service manager starts it again (S-384). The NRPT rule of the zone
  exists only while the agent holds port 53 of the overlay address (as S-181), and the service removes an old rule at
  its start (S-393). The store of the generations uses a folder `current` with the file `.target` (no symbolic links;
  two renames, S-394). The tray window takes the messages of each program of the user (the same user: no new right). The
  service `Magrathea` (LocalSystem) runs the binary in `%ProgramFiles%\Magrathea` (only the administrators can write
  it). **Stays:** an elevated administrator is root; a program of the user who joined can fill the connection limit of
  the pipe (S-399, backlog).
- **The local diagnostic capture (release 0.59, plan 75, ADR-0103):** A7a with only the right to use the agent can
  read the status, stop and delete a capture, but not start or export one (the rights of the settings). Stays: A7a
  can stop and delete a capture that root started (the safe direction: less data); the processes with the group
  `magrathea` (`magrathea-nebula`, `magrathea-services`) can read the stream file of Nebula while a capture runs.
- **The proof of the device ID (release 0.60, plan 79 §4.11):** the first proof for an audience needs the consent of the
  user, and polkit (or the group) decides the call. Stays: root on a device can sign a proof for each audience.
- **Stays:** root on the device gets the keys (the protection is for the keys at rest); A7b with the session of the
  user can do what the user can do without a step-up.

### A8 – The operator of the edge or of a proxy

- **Entry points:** what passes the edge.
- **Controls:** the edge has no secret of a network and makes no decision; the token of a join link stays in the
  fragment (ADR-0019); the SCIM authority and the mass brake (question 164); the cluster checks each request.
- **Stays:** the operator sees the SCIM bearer tokens and the data in transit, and is the origin of the Android
  passkeys (ADR-0054, three stated limits); with more replicas, the rate limits apply in each replica (ADR-0064).
  The operator of a backup target (plan 44) sees the encrypted files and their header, and can withhold or delete them
  (the check of a second node finds a deletion); at a restore it can give an old file (the restore shows the time and
  the revision).

### A9 – An IdP, a SCIM client, or another system with a machine identity (a gatekeeper, a proposer)

- **Entry points:** ID tokens, claims, SCIM requests; with a machine identity, the verdicts of a gatekeeper and the
  proposals of a proposer.
- **Controls:** the identity rules in CEL decide the groups at the issue of a certificate (ADR-0055); the soft lapse
  and the IdP proof (ADR-0053); the mass brake of SCIM; for a machine identity, the allow-list of the procedures of
  its kind, the scope and the brake of a gatekeeper, and the approval of each proposal by a person (§4).
- **Stays:** the IdP decides who a user is; a compromised IdP can enroll devices within the identity rules (the
  rules can require an approval). The IdP is also trusted for the group memberships: a membership of the identity
  rules or of SCIM can make the confirmation limit of a device longer (release 0.55, plan 68 §4.1); the node writes the
  audit event `device.limit_longer` and counts it, and the fail-closed pattern (the short limit on the network, a
  longer value on a group) limits the effect. An IdP that does not ask for the login again can not start a network
  access with a short limit (the node checks `auth_time`).
- **A device management system (release 0.60, plan 79, ADR-0105):** a false or broken gatekeeper is a signal as an IdP,
  but it can only remove access, and only for the devices of its scope, up to the brake (§4).
- **The IdP and the scope of a gatekeeper (release 0.60, S-685):** SCIM and the identity rules change the members of a
  group without a change set, so no person sees a review. When the group is the scope of a gatekeeper in the mode
  `required`, a device that enters it is restricted until the first `ok`, and it counts in the brake: a false IdP that
  adds many users stops at the limit. **Stays:** the IdP can take a user out of the scope; the restrictions of this
  gatekeeper then end for the devices of the user without a review (the IdP is trusted for the memberships); the event
  `gatekeeper.released` shows it.
- **A proposer (plan 43):** a false CI can only propose changes of its object types; a person approves each one (§4).

### A10 – The supply chain

- **Entry points:** the Go modules, Nebula, the Nix inputs, the Gradle dependencies, the release artifacts.
- **Controls:** pinned hashes at each level (`go.sum`, `vendorHash`, `flake.lock`, the Gradle lock); `govulncheck` with
  a pinned database (`update-vulndb` before a release, S-43); the check `go-mod-tidy`; the Nebula patches with a
  check that they are still necessary (F46); signed releases (minisign), `release sign` verifies the signature of the
  tag (D-08) and, from release 1.0, requires a recent run of the long tests (E-04; before 1.0 only a warning,
  question 297); an SBOM for each build (the full build and `magrathea-agent`, P-14). The two C libraries
  (`libmagrathea-serviceid`, `libmagrathea-embed`, release 0.58) contain the Go runtime, Nebula with its
  patches, and parts of glibc and libgcc of the C toolchain: their SBOMs name the toolchain, the check
  `cgo-only-in-the-library` keeps cgo out of the other binaries, and the ABI checks compare the exported symbols.
- **Stays:** one maintainer; no independent rebuild; the review of a new dependency is a manual step.

### A11 – A compromised Kubernetes cluster (release 0.47, plan 56 §11)

- **Who:** a person with the API server of a cluster that has a cluster object, its signing keys of the ServiceAccount
  tokens, or the rights to make pods or tokens in the proxy namespace (`magrathea-system`).
- **Entry points:** `K8sService` (Login, GetCluster, Submit, EnrollProxy) at the API port of the server nodes; the
  traffic to the proxies that the policy permits.
- **Can:** publish Services of the listed namespaces and answer for their names; give them the groups of their
  namespaces; get the keys of its proxies (enroll as a proxy, read a Secret with `proxy_keys: secret`, the memory of a
  pod); receive the traffic that the policy permits to its proxies; make changes up to the rate limits (30 refused calls
  in a minute for each source; 120 calls of the operator in an hour on each node; 6 enrollments in an hour for each
  publication); publish up to `max_services`.
- **Controls:** the pinned JWKS in the state (no fetch of keys), RS256 or ES256 only, the audience starts with
  `magrathea:`, bound tokens with at most 1 hour of lifetime, each token once; the operator only by its ServiceAccount,
  a proxy only by the ServiceAccount (name and UID) of its publication in the proxy namespace; the state machine checks
  the scope (namespaces, groups, short names, zone names, the limit) and the statement of the signer on the token of an
  enrollment (the token is not in the log; a token not older than the last one); the signer signs a session of the
  operator and the statement of an enrollment only with a valid token and the cluster or publication entitlement that
  the voters signed, and issues for a proxy only for the key of that statement (ADR-0057; S-331, S-333); the
  ServiceAccount of a proxy is `mg-<publication>`; the groups of a cluster are only destinations, and the certificate of
  a proxy has `mg:service`, not `mg:member` (`from any` does not admit it); a proxy reaches only the API port of the
  server nodes over TCP (UDP: each address, S-355); a name outside the cluster label waits for an admin unless
  `zone_names` lists it; `PutK8sCluster` is critical; `RemoveK8sCluster` and `UnpublishService` revoke the devices.
- **Can not:** get a name outside its cluster label (except `zone_names`) without an approval; give other groups or
  roles; reach a host of the overlay other than the API port of the server nodes; change the policy, other devices,
  users or other clusters.
- **Stays:** the backends of the Services trust the cluster; a person who can make pods in the proxy namespace holds
  the devices of the Services; the traffic of clients to a Service goes through the cluster; a hosted cluster can
  change its signing keys (the key report warns, plan 56 §5.1).
- **HTTPS with a private CA (plan 59 §6.2, release 0.51):** the intermediate CA of a cluster is a Secret in the
  cluster. A11, and each person who can read that Secret or make a Gateway, a Certificate or a CertificateRequest in
  the namespace of the `Issuer`, gets certificates for each name that the intermediate permits, also for names that
  Magrathea refused (cert-manager does not know the scope). The browsers of the devices with the root accept them for
  the part of the zone of the cluster. Controls: the root is offline with the limits of the zone (plan 60); the
  intermediate has the limits of the cluster label; the devices refuse other names (the VM test `k8s-https`); the
  documentation recommends a namespaced `Issuer` and `approver-policy`. Stays: the web sites of the part of the zone of
  a compromised cluster.
- **The authors of Gateways and routes (plan 59 §3.4):** a person who can write a route gets the names of its route
  in the scope of the namespace of the route (not more); the operator trusts the labels of a gateway Service only in a
  namespace of the kind `controller`. Stays: each person who can write a Service in that namespace gets the scope of
  each namespace with an entry of the kind `services` (the documentation: give this right only to the controller).
- **The identity of the caller (release 0.54, plan 66 §5, §12, ADR-0097):** A11 can not turn the identity on: only an
  admin sets the field `identity` of a namespace entry (critical), and the annotation alone does nothing. A pod without
  the signing key of the proxy can not sign a header; a pod that is not on the path can not use a header again (the
  signed source address and port, the time of 30 seconds). At a renewal, the signer issues the statement `serviceid-key`
  of a signing key only for the keys of the entitlement that the voters signed; at the enrollment, the ServiceAccount
  token is bound to the Nebula key and the signing key (the statement of the token and the certificate have the same
  binding), so a token that the signer already used does not give a statement for another signing key (only at that
  signer, and until its restart: the record of the used tokens is in memory; refer to A6). The operator writes the
  ConfigMap `magrathea-identity`, and for this it has the right `create` on all ConfigMaps of its namespaces (Kubernetes
  can not limit `create` to a name); its other rights (`get`, `patch`, `update`, `delete`) are only on that name. A
  person with the rights of the operator can write a false chain into it: the ConfigMap has only the chain, and the pin
  and the field `service` are literal in the pod template (S-520), so the result is a refusal or an older chain. A pod
  template that takes the pin from an object that another person can write gives the identity to that person. Stays: a
  person who can make a pod of the proxy (its ServiceAccount) signs each identity for its publication; a node or a pod
  on the path between the proxy and the backend can change the stream after the header (the documentation requires a CNI
  with a check of the source address, `NET_RAW` dropped, and a NetworkPolicy); a statement stays valid until the end of
  its certificate (1 day by default) after an unpublish or a key rotation; the cluster learns the logins and devices of
  the audience.
- **Workload classes (release 0.58, plan 73 §11 DR-9, ADR-0102):** a class that names a cluster, a namespace and a
  ServiceAccount (with its UID) admits the ServiceAccount tokens of that cluster. A11 can enroll instances of each such
  class, with its groups, up to its maximum. Controls: the state machine refuses a class with the namespace of the
  proxies or the ServiceAccount of the operator, and refuses `RemoveK8sCluster` while a class names the cluster.

### A12 – A compromised application with the dark-service library, or a compromised handler of `magrathea workload run` (release 0.58, plan 73, ADR-0102; release 0.60, plan 78, ADR-0106)

- **Who:** a person who controls an application that contains `libmagrathea-embed`, its host, or its key directory;
  or a person who has a token of a workload class; or a person who controls a handler of `magrathea workload run`.
- **Entry points:** the enrollment of an instance (a class token or a ServiceAccount token) and its renewal at the API
  port of the server nodes; the traffic that the policy permits to the instances of the class; with `workload run`,
  the start of a handler for each permitted connection.
- **`workload run` (plan 78 §7):** a handler with the user of the command reads the key directory, the join file and
  the wrapping key file; a handler with its own user (`-handler-user`) can not, but it sees the data and the identity
  of its connection. Controls: the limits (`-max-handlers`, `-max-handlers-per-caller` before the queue, `-timeout`);
  a handler gets no secret in its environment, its arguments or its descriptors; the command is not dumpable; the
  handlers have no capabilities and `no_new_privs`; the stop of a handler at a change of the identity of its caller.
  Stays: a child that leaves the process group lives until the control group of the unit ends it; a permitted caller
  can use the CPU and the memory of the host up to the limits of the unit.
- **Can:** receive the permitted traffic to its instances and answer it; get the keys of its instances (the memory of
  the application, the key directory, the wrapping key when the application has it); enroll instances up to the
  maximum number of the class while a token of the class is valid and has uses, and enroll again into the slot of a
  token (6 in an hour); learn the certificate (name, login, all groups) and the underlay address of each caller, and
  ask the lighthouses for each host, also without the option `identity` (the option only selects what the library
  gives); remove its own instances.
- **Controls:** the class is critical and signed by the voters; the signer issues for an instance only with an
  entitlement that binds its key (with a class token, an entitlement of the voters for each instance; with a
  ServiceAccount token, the class entitlement and the token, as for a proxy); the first enrollment and each enrollment
  into a slot need the quorum (the uses and the maximum are serialized); the state keeps only the hash of a class token,
  in its own table that the device enrollment refuses, with a proof key, a number of uses (default one) and an end; the
  state machine removes an instance whose certificate ended without a renewal; the groups of a class are only
  destinations, and the certificate of an instance has `mg:service`, not `mg:member` (`from any` does not admit it); the
  instance has no outbound rules (defense in depth only, ADR-0014: the control is the policy of the callers); the
  maximum number of instances.
- **Can not:** be a source of traffic to another host of the overlay (only the API port of the server nodes); get other
  groups or names than its class; change the policy, the class or other devices.
- **Stays:** the callers trust the application with the data that they send; a token with many uses gives instances
  until its end or its removal; the callers of a class with `identity` are known to the application; a stopped instance
  stays in the shared name until its removal (the end of its certificate plus the outage budget of the profile and one
  hour, or one more lifetime with a key directory; S-648) or `magrathea_embed_leave`.

## 4. Functions with their own risks (E-04 of SR-2026-12-02b)

| Function | Attackers | Controls | Stays |
|----------|-----------|----------|-------|
| The backup and the restore (ADR-0046, ADR-0050) | A5 (an owner), a thief of a backup file or of a recipient key | The backup is encrypted with age to 1 to 8 recipients (the setting has the risk class critical); only an owner with a step-up makes it; it has no keys of the nodes; the restore needs the offline root, gives the new node new keys, and the root signs the new manifest; release 0.60 (ADR-0104, plan 77 §4.5): a restore starts a new warm-up of the mode certificate, because the restored state does not know the entitlements and the reductions after the backup: the hosts use the table of the callers until its end | A holder of a recipient key and of a backup file reads the whole state, also the credentials; the recipient keys are outside Magrathea; the changes after the backup are lost: a device that was revoked after it is active again, and the old token of a gatekeeper or a proposer that was rotated away or revoked after it is valid again, until an admin does the change again (the runbook of the restore, S-687); the devices that a gatekeeper restricted after it are free until the other system sends its verdicts again |
| The automatic backup (release 0.37, plan 44, ADR-0074) | A5 (one or two owners), A6 (one node), A8 (the operator of a target), A2 | The targets and the recipients are in the state, each user with a role sees them; with two or more owners a second owner approves a change (the owner rule, `check/owner-approval`); a new remote target and new recipients wait 72 hours with a notice to all owners, each owner cancels alone; the secrets are sealed to the credential key; the URL rule of the webhooks at each connection; the file has a header signed by the node (the manifest chain, the attestations): `backup verify` without the age key; the S3 default is object lock with put-only credentials; the stale alert of each node and the check of a second node (`alert.backup_missing`) | Two owners together send the state (encrypted to their recipient) to their target after the waiting time; on a network with one owner, that owner alone; a compromised credential node reads the secrets of the targets; on WebDAV the credentials of the nodes can delete the backups; the operator of a target sees the header (the network, the node names, the times) and can withhold the files |
| The overlay DNS (plans/21, plan 26) | A3, A6 | The zone and the views come in the configuration bundle (the agreement of a second node, ADR-0043); a device sees only the names of its view; the stub resolver answers only on the overlay addresses and only a source on loopback or in the overlay networks (S-265); the files of the device are checked strictly (`zone.Parse`, a fuzz target) | A device learns the names of its view; a compromised node and a second one can give false names in the agreement |
| Subnet gateways and exit nodes (ADR-0038, plan 24) | A3 (the gateway or exit device), A2 | The policy decides which devices use a gateway or an exit node; Nebula enforces it on the peers; `routing.json` is checked strictly before the nft script (`gateway.Parse`, a fuzz target); the kill switch blocks the traffic outside the tunnel | The gateway or the exit node sees the traffic after the tunnel in the clear (as each router); `exit.mode` `required` is a compliance setting, not a security control (root on the device can turn it off) |
| The firewall mode of a host (plan 54, release 0.41) | A7b (root of the host selects it), A1 (a host of the site when the protections are gone) | Only a flag of `magrathea nebula` (root); the network can not change it; the device reports the mode and warnings as codes only (`gateway.Known` on the node, no names of the host ruleset, question 440); `off` is a warning of the device in all frontends; the device itself says "kill switch not enforced" (S-248) | `off` removes the site block, the input limit and the kill switch: the host admin is responsible (ADR-0002, a choice of the admin); `protect` needs the NAT and the forwarding of the admin |
| Local hooks (plan 54, release 0.41; on Alpine and macOS a child of `magrathea service -hooks`, release 0.44) | A7a (a user who can write a hook or a directory above it), A6/A3 through the agent account | A separate root service (on Alpine and macOS a root child of the service that ends with it, S-297), off by default; only regular files of root with run-parts names, root owns each directory of the real path (S-245); a clean environment, a timeout, a process group; the values of the agent are checked before a hook runs (S-247); the network can not start, name, change or send a hook | A hook runs as root with the trust of the host admin; a hook that uses a value of the event in `eval` is a bug of the hook (`doc/admin/hooks.md`); the rules of a hook come after the event (up to 30 s): the ruleset of the admin must fail closed |
| Relays (server nodes, plan 23; ADR-0056) | A6 (the relay node), A2 | Only the server nodes that an admin selects relay; Nebula encrypts end to end, the relay forwards only encrypted packets; the path reports are bounded and checked (S-35) | The relay sees which devices talk, when and how much |
| The migration of a plain Nebula network (plan 31) | A10 (the old CA and its holders), A5 | The import has the risk classes of the changes; the hosts of the old network join with tokens; the old CA has no part in Magrathea after the migration | Until the admin destroys the old CA key, its holder can make certificates for the old network (the documentation says: keep it offline, then destroy it) |

| The user switch "connected / disconnected" (release 0.33, ADR-0066, ADR-0070) | A7a (another OS user), A4 | The socket call `SetConnected`: the user who joined the device, root, the user of the agent and the members of the socket group; another user needs the polkit action `switch-other` (the password of an admin); the setting `connection.user_disconnect` (default deny with a required exit node or the kill switch); the systemd installation: a polkit rule permits the user `magrathea` only the start and the stop of the two units of Nebula; `magrathea up`: the agent signals only processes of its own user, root (`up`) reads the state below the directory of the user without links; the NetworkManager plugin (release 0.36, ADR-0072): the plugin runs as root, the polkit action `network-control` of NetworkManager decides the menu, the profile has `connection.permissions` of one user, the plugin switches only for that user and the agent applies the rule of the joiner to it (S-132), the setting still applies | The switch is not a security control (ADR-0014): root on the device, or the settings of Android, can always stop Nebula; a disconnected device does not renew, so it can become idle (ADR-0059) |
| Polkit for the agent socket (release 0.33, ADR-0069) | A7a, A4 | With polkit the socket has the mode 0666, so polkit decides each call of a user outside the groups: the groups are checked first without D-Bus; a call without an action in the table is refused; the subject is the process (pid, start time, uid), not only the uid; the actions of `org.magrathea.agent.policy` have the owner `magrathea`; a probe at the start falls back to the groups when polkit is not there | The rules of polkit on the host decide (an admin of the host can give the actions to all users); the user of the active local session gets `use` without a password |

| "Forget network" (release 0.33, plan 41 §2.2, ADR-0070 P-01, P-02, P-07, P-12) | A7a, A4, A6, a thief of the device | The self-revocation is signed by the key of the device (its own purpose; the agent signs it only in the call `Forget`, and `SignRequestHeader` refuses its path); the state machine checks the signature, so a node alone can not revoke a device with it, and the body of one device does not revoke another; the user who joined the host types the name of the network and gives the own password (polkit `forget`); another user needs the password of an admin; on Android the lock of the phone | A thief of a device can revoke it (no risk: the device is lost); a "forget" without a node leaves the device in the network until an admin revokes it (the text `MGL1:` helps); the OS user in the audit log is not verified |
| The web GUI in the Android app (release 0.35, plan 46, ADR-0076) | A7c, A1 (a web page in a browser on the phone) | 127.0.0.1 only; the link goes from the core to the WebView in the same process (no intent, file, clipboard or log); the random base (HTTP 404 without text outside it); the single-use secret (60 s) and the theft stop (F41); the cookie; the `Host` and `Origin` checks against web pages; the gate in `shouldInterceptRequest` (only the base of this start, closed by `Stopping` before the listener closes); the activity is not exported; `FLAG_SECURE`; no passkeys and no OIDC login in the WebView | A7c can slow the GUI with connections and sees that a web server runs; malware with the accessibility service reads the screen; the autofill service sees the password field |
| Documents and the gate (release 0.35, plan 47 steps a and b, ADR-0077) | A5 (an admin who publishes or enforces), A6 (one node), A4 (a user who does not accept), A3 | An acceptance is signed by the device key (purpose `consent`) and has the session of the user; the state machine checks the signature, the session, the hash of the version, the network and the time; a node can not make one (A6 can delay or drop it); the text is plain text (no control characters, no link) and the frontends check it against its hash; a required document needs the device feature `device/consent`; the restriction comes only from the step at the time of the voters, or from "enforce now" (critical); the restricted certificate has only `mg:restricted` (the policy can not select it) and the old operational certificates go on the blocklist | An admin can restrict the devices of all users with a required document and "enforce now" (critical, four-eyes when the network has it); without quorum a restricted device stays restricted; the legal value of an acceptance is not a question of Magrathea |
| A proposer of a CI job (release 0.40, plan 43 §6 and §10.1, ADR-0073) | A1 with a stolen proposer token (a leak from the CI or the repository), A10 (the repository and the CI), A5 (an insider), A6, A7b, A2 | The token has only the key of the proposer; the server accepts only the five procedures of a proposer (an allow-list) and only its object types; no approval, no secret; each change set of a proposer needs the approval of an owner or admin with a step-up for this change set at each risk class; four-eyes counts humans only; `CreateProposer` is critical; the rate limits (60 calls an hour, 12 proposals) and 3 open proposals on a revision; the expiry (at most 365 days); revoke (low) ends its open proposals; the state machine checks the signature of the proposer, the document and its effects on each node; TLS with the pins of the token and the manifest chain from its fingerprint | The export of its object types (the policy, the group names, the logins of the members, the DNS names); proposals as noise; a human who approves without a review |
| Managed scopes (release 0.40, plan 43 §7 and §10.2, ADR-0073) | A5, A4, A7b, A6, A10 (the CI with `-only`) | The state machine of each node keeps a change set of a managed object type without a document of the type (or of another author with `-only`) as a proposal with a guard; only break-glass with the offline root applies it, with an alert; `config manage` and `unmanage` are critical (four-eyes); a frontend that ignores the scope gets no more permissions | An owner with the offline root; a majority of compromised voters; slower changes in an incident (an outage of the CI with `-only`: break-glass, `unmanage` or a new proposer) |
| The device grants: carrier and locked settings (release 0.40, plan 47 §6.2, §6.3, question 423) | A5 (an admin who changes the routes or the locks), A6 (one node), A3, A4 | The content of each grant is a version for each device (its routes with their networks, its exit node, its locks; S-224); the agent signs the acceptance with the device key and keeps its own copy; with a required grant the agent starts only the roles and applies only the locks of its copy (ADR-0014): a node can not make a grant larger; the server filters the routes and the locks of the bundle too; the withdrawal acts locally first (S-225) and its report is sent again (S-226) | An admin with four-eyes can publish a new version; the device keeps the old copy until the user accepts it; one node can delay a report |
| The attestations (release 0.40, plan 47 §7: roles, access review, break-glass reason, device approval, backup keys) | A5 (an approver or admin), A6, A1 (a requester of access) | A role without the attestation of its current version does not act (`acting_roles`; S-216, S-222); the access review lapses roles that nobody confirmed, and a confirmation does not replace an attestation (S-221); a required break-glass reason is signed by the root key; a required device approval needs the code of the device, also after an access request (S-220); the backup key holder proves the key with a code that the leader encrypts to the recipient | The attestation is a statement of a person: Magrathea can not prove that the person read the text or compared the code; a node knows the code of a backup key challenge (it proves a lost key, not a compromised node); the promotion of an auto-restricted device and the confirmation of an OIDC device have no code |
| The parity of the frontends: the proposals of MCP (release 0.43, plan 55 §3, question 447) | A7b (the AI tool, also after a prompt injection through text of the state), A4 | A proposal only; a human approves each one with a step-up for this change set; the guard rail of MCP refuses the operations of §3 in each proposal, also in a rebase or a rollback (S-285, S-287: each operation type is classified in a test); no secret in an answer; the limit of open proposals of a user and of the expiry (S-280) | A human who approves without a review; the operations that MCP proposes by decision (question 447: also `user idp`, `idp put` without secrets) |
| The command palette of the TUI (release 0.43, plan 55 §4) | A7a, A4 | A read runs in the process with the session of the user; a change runs the CLI in the terminal: the review, the confirmation and the step-up of the CLI; the arguments go to the wrapper as positional parameters, never into its script | The same as the CLI of the user |
| The role `monitor` (plans/12; release 0.43) | A4 (a monitoring account), A6 (a node that streams) | Only the telemetry and the IDs and names of the server nodes (`ListNodes`, plan 55); the first call of a session is in the audit log; the frontends limit the records of each node (S-288) | The logs of the nodes can name objects of the state |

| Webhooks (release 0.33, plan 41 §2.3, ADR-0068, ADR-0070 P-05, P-06, P-10) | A8 (the operator of the receiver), A6, A1 (a requester with a hostile name), A2 | Only an owner sets it (high); the secret is sealed to the credential key, so only the credential nodes read it; one credential node sends (a lease in the state); the receiver address is checked at each connection (no loopback, link-local, unspecified, multicast or own address; no redirect, no proxy, the web PKI); the text has fixed words, and the names of requesters are only in the objects, cleaned and marked as not verified | The receiver sees the metadata of the events; a compromised credential node can send false events or read the secret; after a new credential key the owner must set the webhook again |

| The minimal build magrathea-agent (release 0.33, plan 41 §2.5, ADR-0067, ADR-0070 P-14) | A10 (the supply chain), A7 | A smaller binary on a device (no server, admin client, TUI, GUI or MCP: less code that an attacker on the device can use); build tags only in `cmd/magrathea` (a test refuses them below `internal/`); vet, the unit tests, the linter and `govulncheck` also run with the tag; each tarball has its minisign signature and the build its SBOM, and `release sign` stops without them; the version names the build | Two builds of one source: a fix must reach both (the same release builds both); the device features of the gate are the same (one list) |
| The Linux packages (release 0.34, plan 42, ADR-0071; in the signed release from 0.35) | A10 (the supply chain, a changed package file), A7a, an admin of the host | The packages have no signature of their own (question 307): `SHA256SUMS` and its minisign signature cover them (`release sign` stops when a package is missing or has no checksum, `dist_rule`); the scripts run as root only the steps of `magrathea install` for a device (`systemd-sysusers`, `daemon-reload`, the path units; S-105); the units go to `/usr/lib/systemd/system`, and a host with an installation of `magrathea install` refuses the package and the reverse (S-106); `apt purge` deletes only the state and the files of a declarative join (S-102); polkit is a dependency (without it the agent can not stop Nebula); the XDG autostart starts the tray for each desktop user, and a user that polkit refuses sees only a grey icon (release 0.35) | A user who installs an apk on Alpine with `--allow-untrusted` without the check of `SHA256SUMS` trusts the file; the package scripts run as root (as each package); the software center and the autostart on a real desktop are not tested |
| The root supervisor on Alpine (`magrathea service`, release 0.34, question 310, plan 42 §2.4) | A7a, A3 (a changed Nebula configuration), the supply chain | It refuses a link as its state directory and runs only without the systemd units (S-108); it starts the agent as `magrathea` (only `CAP_NET_BIND_SERVICE`) and Nebula as `magrathea-nebula` (only `CAP_NET_ADMIN`) with `no_new_privs`, a reduced bounding set and the umask 0027 (S-100); "Forget network" stops Nebula through the supervisor (S-96); the join runs only through the agent socket, not as root (S-97); syslog with rotation (S-98); the restart backoff resets (S-104) | A root process runs for the whole time (ADR-0071); no read-only system, no system call filter and no private devices as in the systemd units: accepted for Alpine |
| Plain device keys on Alpine and macOS (release 0.34, ADR-0071, IDEA-0032; macOS: ADR-0081) | A thief of the disk or of a copy of it, root on the device | The key files have the modes 0600 and 0640 (the users of the processes); the device reports `key_protection: none`, and the device lists show `keys: plain files` (S-66) | A copy of the disk can use the keys until an admin revokes the device; a seal to the TPM without systemd is an idea (IDEA-0032) |
| The root parts of a macOS device (release 0.39, plan 51, ADR-0080, ADR-0081; SR-2026-12-08; release 0.44) | A7a (another user of the Mac), A7b, the user `_magrathea` of the agent, a thief of a backup | Nebula runs as root (macOS has no capability as `CAP_NET_ADMIN`); the agent socket is for root and the group `admin`, without polkit; root writes `/etc/resolver/<zone>` only while the agent holds the stub port 15353 (S-181); the service writes its log with the mode 0640 (S-182); `install` checks each folder above the binary of root (S-185); `install` excludes `/var/db/magrathea` (the plain keys) from Time Machine | The agent user can give the root Nebula a changed configuration (B-05 of SR-2026-12-08: no path to code as root found); an administrator of the Mac is root in practice; Time Machine backups from before the exclusion, and other backup programs, keep a copy of the keys |
| The join methods through the agent socket (release 0.44: an IdP, the device grant, the edge, an access request; `StartOnboard` on macOS, Alpine and each `magrathea-join`) | A7a (a user of the socket), A1 (a hostile edge or IdP text), A4 | The socket permits the start only to its users (root, the group, polkit); the agent makes the keys and checks the chain and the fingerprint as in each join (an empty `-fingerprint` is refused, S-298); the texts of the network are cleaned before a frontend shows them (S-54); the agent signs only hashes of the document texts that it shows (S-204), and with `-accept-documents` the command shows each text (S-295) | A user of the socket selects the method and the claims of the request (as at the join of before); the claims are not verified (the approver compares the code) |
| The landing page of the OIDC login in the web GUI (release 0.45, plan 51 step m) | A7a (a program or a page of another user of the device), A1 (a web page in the browser of the user) | The callback on 127.0.0.1 completes only the pending login with its state (S-103, S-268); the landing page `<base>/oidc/landing` needs no cookie, because the browser does not send the SameSite=Strict cookie after the redirect of the IdP; it takes only a single-use ticket of the callback, keeps the target and the text on the server, and goes only to a page below the base (S-307); its refresh sends the cookie | Who knows the base can open the landing page; without a valid ticket it only goes to the start page, which needs the cookie |
| The tray of all users on macOS (release 0.45, plan 51 step m) | A7a (another user of the Mac), the user at the screen | `sudo magrathea install` writes `/Library/LaunchAgents/org.magrathea.tray.plist` (root, 0644) with the binary of root (the folder checks of S-185, the resolved folder, S-308) and starts it with `launchctl bootstrap gui/<uid>` for the user at the screen; the tray runs as each user and uses the agent socket with the rights of that user; the entry of a user has its own label (`org.magrathea.tray.user`, S-309) | Each user of the Mac gets the tray; a user stops it with `launchctl disable` for the own session; `install` starts it at once only for the user at the screen |
| The download channels (the releases on GitHub, the Homebrew tap; from the soft release; the Scoop bucket and the Windows zips with `wintun.dll` from release 0.49) | A10 (GitHub, the tap, the bucket, a changed file) | minisign signatures of each file and of `SHA256SUMS`; the formula and the manifest name the SHA-256 of each archive (the documentation compares them with the signed `SHA256SUMS`); `wintun.dll` is the signed DLL of WireGuard LLC from a pinned hash; the key comes from the repository or the documentation, not only from the release | A user who does not check the signature trusts GitHub; the tap is a git repository of the owner; `brew upgrade` does not restart the daemon (`sudo magrathea install`); the bucket is a git repository of the owner, and `scoop update` installs no service (`magrathea install` of the binary of Scoop) |
| The package repositories (release 0.42, question 444; SR-2026-12-12) | A10 (GitHub, a person with a write right on `gh-pages`), A7a | The metadata of apt and dnf has a GPG signature of the offline key (`release/repo-key.asc`); apt and dnf check it, and the metadata has the checksums of the packages; the user takes the key from a file and compares its fingerprint with `release/README.md` and `doc/installation.md` (`release sign` stops when the fingerprint is not in both, S-270); `release publish` verifies the signatures before the push and does not replace newer repositories with older ones (S-277); the `Date` of apt is the time of the commit (S-271); a host removes the rules of Magrathea before the removal of a package (S-264) | No end of validity: who can write `gh-pages` can serve an older signed state (question 446, an accepted risk; no own package); GitHub sees each host that has the repositories configured (the privacy page, S-276); `apt upgrade` can hold a server package back (S-272) |
| Kubernetes Services (release 0.47, plan 56, ADR-0085) | A11, A1 (the API port of `K8sService` without a session), A6 | Refer to A11; the open procedures count the refused calls of each source (30 in a minute); each refused token increases a metric and writes an audit event; the operator has no long-lived secret (a session key in memory, 1 hour); the chart requires an image digest and runs the operator and the proxies with the Pod Security Standard `restricted`; the NetworkPolicy of each proxy limits its egress | Not tested in a real cluster before the VM test `k8s-services`; the NetworkPolicies need a cluster that enforces them |
| The image of the edge on ghcr.io (release 0.46, question 455; SR-2026-12-14) | A10 (GitHub, the account of the owner, a token with `write:packages`), A8 | The image is reproducible (Nix, a fixed digest); `release sign` signs the file `magrathea-edge-image-<version>.digest` with the offline key; `release publish` checks the image against it, logs in before the GitHub release (S-327), and pushes only when the registry says that the tag does not exist (S-328); a version tag never changes; the chart refuses an image without `image.digest`, unless the admin sets `image.unpinned` (S-319) | An admin with `image.unpinned` or without the check of the digest file trusts the registry account; the image is only for x86_64 |
| Post-quantum backup keys (release 0.46, question 457; SR-2026-12-14) | A "store now, decrypt later" attacker: a copy of an encrypted backup now (A8, a thief of a file), a quantum computer later | With the gate `check/pq-backup` the network refuses X25519 recipients for a new setting; `backup show` warns about X25519 recipients from before; the backups use only the hybrid age recipients (ML-KEM-768 with X25519) | The backups from before the change of the recipients stay encrypted to X25519: the admin deletes the old copies; until all server nodes have the gate, the network accepts only X25519 recipients |
| OpenBSD and FreeBSD (release 0.48, plan 57, ADR-0087) | A7a (another user of the host), a thief of the disk or of a copy of it, root, the user `_magrathea` of the agent | `magrathea service` runs the agent as `_magrathea` and Nebula as root (no capabilities on the BSDs), the agent socket only for root and the group `wheel` (also for the user who joined); the agent on OpenBSD runs with `pledge` and `unveil` (no `exec`, only its folders); Magrathea does not change pf (the mode `off`, question 442) and gives the zone to unbound only while the agent holds the stub port (S-181); the device keys are plain files (0600, `key_protection: none`); the signer of a server node has its wrapping key in a file of `_magrathea_signer`, the node reports `key_protection: file`, and the list of the nodes warns; no backup of the folder of the signer (S-364); the documented pf rules fail closed (base rules before the anchor; `magrathea nebula` stops without the interface group; S-362), and an exit node blocks the networks of the interfaces of the host (S-361); the children of the service end with it (S-371) | Root and a copy of the disk have the device keys and the keys of a server node (the wrapping keys of the signer and of the server process are files on the same disk; the documentation says to encrypt the disk); no `pledge` for the server and the signer, and no sandbox of the systemd units: only the users separate them, and the signer has access to the network (a weaker containment of A6 than on Linux); the user `_magrathea_server` writes the configuration of the root Nebula of a node (as `_magrathea` on a device; no path to code as root known; A-07 of SR-2026-12-15b); the pf rules of the host admin decide what the overlay can reach, and a server node has no hooks to load them again (not tested as a gateway, S-363); a violation of `pledge` ends the agent with SIGABRT, and only the log line of the service shows it |
| The WireGuard bridge (release 0.50, plan 58, ADR-0090) | A3 (root on the bridge host, also its owner), A3 (root on an exit node), A1 (the WireGuard port), a thief of the key of a peer, A4 and A5 (peers, users with an offer), A6 (a server node: the peer table) | WireGuard accepts a packet of a peer only from its addresses; the agent drops each packet from `wg0` that does not go to the Nebula device of the bridge identity or to the DNS of the pools (no peer to the host, its local network or another peer); the bridge identity has its own certificate with only the pools and a group that the policy can not select, and only rules with `local_cidr` for each peer; the destination permits a peer only with `cidr` (Nebula checks the source against the certificate); the exit nodes have only the public ranges, and the WireGuard ranges are not public and do not overlap a route; the peer table is in the configuration bundle under the agreement of two nodes; unique keys, a blocklist of the keys, a quarantine of the addresses; the gate, the maximum lifetime, the quota, the approval of the offer and the risk classes; the host of a bridge is a service device, a device of an admin or a server node (behind the gate of ADR-0038); the `wg-quick` file only from parsed values (a fuzz target); the server nodes never make or see a private key of a peer, MCP never makes one, and the CLI writes the file with the mode 0600; new keys of a bridge on the request of an admin (high; the host makes them only while the bundle has its current keys) | Root on the bridge host reads the traffic of its peers and sends as them inside its pools; a stolen key of a peer works until the revocation or the end of the peer; the bridge is a single entry point; certificates of exit nodes from before the gate have `0.0.0.0/0` until their end; a private key that the CLI or the web GUI made is on the screen (the QR code) and in the file of the frontend host |
| Services of a device (release 0.51, plan 61, ADR-0093) | A3 (root on the host), A5 (an admin: the offers), A6 (a server node: the requests and the keys), a compromised proxy process, a client that the policy admits | The gate `device_services` (critical to turn on); the offer of the profile limits the groups, the names in the zone, the number and the lifetime; a name outside the patterns of the offer waits for an approver (high, with the content that the approver saw); the requests and the keys need a statement of the device key, later than the last one, and at most 10 applied requests in one hour in the state; the quota counts the held addresses; a service identity has its own group `mg:device-service`, not in `any`, and no signing key; it follows its host and its offer; the backend only on `127.0.0.0/8` or `::1`; each proxy process gets only its own key and closes its file access with Landlock | The backend sees each connection from a loopback address: a program that trusts local connections trusts each admitted client (the warning of `publish` and `backend`, the documentation); a compromised proxy reads the traffic of its service and connects to the loopback addresses of the host; root on the host answers for its services |
| Services of the devices of users (release 0.51, plan 61 use 3; SR-2026-12-19) | A4 (a user in a group with an offer), A7a and A7b (a program or another user of the device), a client of the audience | The gate `all` (with `profiles` the services of users are not in the overlay, S-435); the offer of a group: the groups, `own`, the number and the lifetime; the name only `<svc>.<device>.<login>`; the consent of the user (polkit `service`) for each publish, start, backend and pre-approval; the pre-approval limits the ports (also the local ports of the backends, S-433), the audience and the time (30 days at most); a stop and "Stop all services" are always possible (S-434); a disconnect and "Forget network" stop the services; the supervisor stops a proxy at the end (S-444); a port without a local backend is closed (S-432); the proxies do not see the sockets of the host (S-437) | Root and the members of the socket group publish without a password; inside a pre-approval each program of the user publishes; a stopped service keeps its last certificate until its end (S-441, documented) |
| The identity of the caller for a backend (release 0.52, plan 64 §10, ADR-0095) | A3 (a user with a device: take another identity), A5 (a user with a role: a `unix:` backend from an admin frontend, an offer with the identity), A6 (one server node: the table of the callers), A7a (a local user on the host: a false identity or a false backend), A7b (root on the host), a compromised proxy | Only a unix socket backend gets the TLV `0xE0`, always (also `unknown`); the identity is the entry of the table only when the certificate of the tunnel confirms it (the name, the Nebula public key, `u:<login>`), and the groups are the table ∩ the certificate: one server node can only remove rights, and an old certificate does not give back a removed group; the identity is an option of a service or an offer (the review says that the host learns the logins and devices), `own` by default on a device of a user; the host gets only rows of its services with the option, each proxy only the rows of its own service; the gate `services/identity` and the host capability `device/service-identity`; only the frontends of the host set `unix:`, always with the polkit action `service`; the recorded owner uid, checked with `SO_PEERCRED` at each connect; the path check (no symbolic link, directories of root or the owner without group or other write, no `/home`, `/root`, `/run/user`, `/tmp`, `/var/tmp`); the supervisor connects and passes the descriptor, and a seccomp filter refuses `socket(AF_UNIX)` in the proxy; the backend checks the uid of `magrathea-services` (`pkg/serviceid`, fail closed); a changed identity closes the open connection | Root on the host forges each identity to the backends of the host (the backend trusts its host); the host learns the device names and logins of its callers; the close is as late as the generation (one server node can delay it, as a firewall change); a backend without the uid check needs the second control of the socket directory |
| The identity of the caller for the backend of a Kubernetes Service (release 0.54, plan 66 §12, ADR-0097, ADR-0098) | A3 (a user with a device), A6 (one server node: the table, the statement), A11 (a compromised cluster, a pod, a node), a compromised container in the backend pod, a compromised backend replica, a person who writes the configuration of the verifier | As plan 64 §10 for the table and the confirmation by the certificate (A3, A6); the permission only in the namespace entry of an admin (critical) and the request by annotation; the proxy signs each header (`0xE1`: Ed25519 over the time, the source and destination of the TCP connection and the hashes of `0xE0`, of the overlay addresses and of the statement); the statement `serviceid-key` of the node key with each certificate of the proxy, under the guard of the voter-signed entitlement at a renewal (the token of the enrollment bound to the signing key at the signer of its first use; S-522); the backend pins only the network fingerprint and verifies the manifest chain; the reader fails closed (`"v":2` is refused by a reader of the version 1; each reason code), checks the source address and port and the time (30 seconds), and keeps a replay cache only for the permitted prefixes behind a NAT; the sidecar is the supervisor in the pod (a fixed uid, the check of the uid of the listener, a socket folder that only the backend writes, two mounts); the C library checks each byte in the Go code and refuses a call in a forked child | A person who can make a pod of the proxy signs each identity for its publication; a node or a pod on the path can change the stream after the header; a compromised container that mounts the socket volume can take the connections of the sidecar (the example has only two mounts); a compromised backend replica gets headers, but can not use them at another backend (the source address), except with a permitted source prefix behind a NAT: then once at each other replica within 30 seconds (S-533; the documentation names it); a person who writes the configuration of the verifier can change the pin (the configuration is part of the backend); no online revocation: a statement stays valid until the end of its certificate; the cluster learns the audience; the signed header proves to a third party that a login used a Service at a time; the library puts the Go runtime into the process of the backend |
| The signed identity of the caller for a TCP backend of a service of a device (release 0.57, plan 71 §7, ADR-0101) | A7a (a local user on the host: a false header, a copied header, the port of the backend), A3 and A7b (root on another host: sign for the backend of this host), A5 (an admin: the form of a backend), A6 (one server node: the signing key, the statement), a compromised proxy | An own Ed25519 key for each service identity, only for the purpose `serviceid`; the host signs its record, and the state machine gives it no right; the statement only with the option `identity` (or the audience `own`) and the entitlement that the voters signed; the field `service` has the device name; the agent checks each statement against its manifest; the form `signed:` only from the frontends of the host, always with the polkit action `service` (a pre-approval is not sufficient), only a loopback address; the verifier checks the pin, the signature, the service, the time, the source, the destination and the start, and keeps a replay cache for a loopback source; the gate `services/identity-signed` and the capability `device/service-identity-tcp`; no statement: only the addresses, which the verifier refuses | Nobody checks the owner of a TCP port: a local process that takes the port of a stopped backend gets the connections and the identities; behind a published port, a local process can relay a live header with its own data; a verifier in more than one process has more than one replay cache; no revocation of a statement before the end of its certificate; a backend that does not verify the signature takes each false header |
| Attachments of documents (release 0.51, plan 60) | A6 (one server node gives another file), A5 (an owner publishes a CA certificate), the user who adds the certificate to a trust store | The voters sign a statement of the hashes of the attachments; the agent checks the hash, the statement and the limits before it shows or saves a certificate (the CLI, the TUI, the web GUI; MCP since S-438); a document with an attachment is high and only owners approve it; the save refuses a platform that does not enforce the limits of the certificate | A CA in the trust store of a device: each web site that the CA signs inside its limits; the limits of an intermediate are the duty of the admin (S-440: the recipe excludes all IP addresses) |
| Unsafe routes and the local network (release 0.52, question 534; E-06 and S-473 of SR-2026-12-22) | A2 (the operator of a Wi-Fi, or a host on it with a false DHCP server or false router advertisements), the user (a host of the local network with the address of a remote host) | Linux and Windows: the metric 30000 of the unsafe routes (question 169), so an equal local network wins, unless the client setting `routes.forced` has the route; the kernel sends a more specific local network to the underlay (the longest prefix). Android without an exit node: the VpnService excludes a connected network that is more specific than an unsafe route, but not inside a route of `routes.forced` (S-473), and never an overlay network. A full tunnel does not change (its local networks are the setting `block_local_network`). The overlap check: a warning in the status of the device and in all frontends; the posture has the route and the path, not the local network | The accepted risk of question 534: without `routes.forced`, the local network selects which part of an unsafe route leaves the tunnel. The operator of a Wi-Fi can give the device a prefix inside the route (for example `192.168.5.0/24` inside `192.168.0.0/16`) and answer as a remote host without the tunnel; the warning on the device is the only control. On Linux, the BSDs, macOS and Windows a more specific local network wins also over a forced route (the kernel rule). The secure option for an admin: `routes.forced` (on Android it keeps the whole route in the tunnel), or an exit node |
| The diagnosis data (release 0.52, question 535; E-06 and S-467 of SR-2026-12-22) | A5 (a user with the role `debugger`, an admin who starts a session under the debug grant), A7a (a member of the group of the agent: `nebula-log.txt`), the receiver of a shared log (Android) | The debug consent of the device (a session of the user, the debug grant, the local consent of a service device) and the check of each query by the agent; the text of the debug grant (generator version 2) and the question of each frontend name the local networks, the DNS servers of the local network and the lines of Nebula; under a grant of the version 1 the agent leaves them out (S-467); the posture has no local network; `nebula-log.txt` has the mode 0640 and the group of the agent; the resolver of the Android core logs no query name; "Share the logs" shows a question with the content first | A debugger in a session learns where the device is (the local networks, the DNS servers of the local network) and the underlay addresses and the names of its peers; at the log level `debug`, Nebula logs the addresses and the ports of dropped packets. `nebula-log.txt` stays in the runtime folder after "Forget network" until Nebula or the host starts again (C-06; the system log has the same lines). A shared log is outside the control of Magrathea |
| The reporting grant (release 0.53, plan 65 §3, §4, §7, ADR-0096) | A5 (an admin or an owner: more data, the differencing of anonymous data), A6 (one node: its store, the reads, the alert of missing reports), A3 (a device with false or no reports), A4 (a user who does not accept) | Only owners publish the grant (high; a wider version critical); a device sends only the classes and the limits of the version that it accepted, and the agent keeps its own copy (a node can not make it larger); no free text in a report; the rate and the size limits; `identified` values stay in the local store of each node and are read only with a read ticket in the state (an audit event, quorum, 5 minutes, only its creator, a rate limit); the user sees each read, who can read now, and a notification of the device; the statistics only with the minimum group size; the role `monitor` reads nothing; MCP only when the version permits it | A node reads and keeps the values of its own store without an audit event, and can lie about the reads, the anonymity and the missing reports; anonymous data is a statistical protection: an admin who adds users that the admin controls can make the value of one user visible (S2-05); a device can lie in its reports; "MCP off" controls only the MCP server of Magrathea: a reader can copy the values into each program, also an AI tool that runs the CLI (S-487) |
| The required debug grant (release 0.53, plan 65 §5, §6, ADR-0096) | A5 (an admin: a permanent view into a device), A6 (one node: a session alone, the queries), A4 (a user who withdraws) | The grant can be required; a session without an end or without the end by the user is critical, only owners approve; each session of an admin under the generator version 3 needs a statement of more than half of the voters (`admin-session`, at most 3 hours old): one node can not open a session; the agent takes the end of the grant only from the hashed limits; the withdrawal ends the session locally at once and restricts the device at once; the device shows each session, again each day | The queries in an open session have no proof: the node of the long-poll can send its own queries in the scopes of the session without an audit event (S2-01); the end by the user is a compliance setting, not a security control (root on the device controls the agent); the indicator is best effort on each platform |
| The network access limit: a confirmation limit of 1 hour or more for user devices (release 0.55, plan 68, ADR-0099) | A3 (a stolen or lost user device that nobody revoked), A7a (a thief at an unlocked device), A9 (an IdP: the memberships, `auth_time`), A6 (one server node or one credential node), A1 (a phishing link of the flows `web` and `device`) | No certificate of a device (operational, bridge, services, Kubernetes proxy with a profile limit) is valid after the due time: one helper caps each issue (`TestAccessCapOnePath`), and the node refuses the operational certificate 10 minutes before the due time; a confirmation is only a login of the owner on the device (a step-up and a login of another user do not confirm), and it needs the Raft quorum (no local queue); the start is `min(login, auth_time, the time of the state machine)` (a clock ahead does not make an access longer); the IdP gets `max_age` (1/2 of the limit) and, for `web` and `device`, `prompt=login`, and the node checks `auth_time` (also at an IdP enrollment); a join token for a user with a short limit needs a step-up, and a new IdP login gives the step-up only when `auth_time` is in the flow (S-545); a limit of more than 24 hours confirms at the time of the login, not at an old `auth_time` (S-546); the group layer gives the shortest value, and a change that makes the effective limit of a user device longer is high on each layer (S-547); the floor of the transition never makes an access longer; WireGuard peers end with the network access of their owner (the bridge with its own clock); a refusal by the limits gives its rate token back only from a small bucket of each device (S-554); the agent takes at most one `RenewNow` of the socket in 30 seconds and does not stop the dead-man check for it (S-548, S-549), and a key rotation obeys the mark of `connection.end_session` (S-555); the review warns about the kill switch of IdP users and about the bridges, exit nodes and gateways on user devices (S-551, S-560); the alerts `MagratheaLimitLonger` and `MagratheaIdpAuthTime` and their webhook events (S-567) | A stolen user device keeps its access for the rest of its network access; with an unlocked device and an IdP session younger than 1/2 of the limit, the thief can log in through the flow `loopback`, and the access then ends at `auth_time` + the limit (that login has no step-up); with `web` and `device` the thief needs the owner to type the credentials (phishing); a compromised server node can still renew a device after its due time, and a compromised credential node can confirm each device (both help only an attacker who also has the signing key of the device, ADR-0059); the IdP is trusted for the group memberships; a shorter limit acts on the existing certificates only at their end (one operational lifetime), and a node without contact to the cluster issues with the old limit for up to the outage budget; `connection.end_session` is not a control (a modified client keeps its certificate); the unmanaged devices have no limit; a short limit depends on the quorum, a credential node and the IdP (ADR-0002: the default is the resilient one): without quorum the devices of all users, also of the admins, stop at the end of their network access, so an admin who reaches the server nodes only through the overlay loses that path (`doc/admin/runbooks.md` says it; the recovery steps have no test, S-570); `admin idp list` counts only the IdP logins without `auth_time`, not an old `auth_time` (S-563) |
| Workload classes and `libmagrathea-embed` (release 0.58, plan 73, ADR-0102) | A12 (the application, a token of the class), A6 (one node: the statement in the ServiceAccount mode, a false renewal answer), A1 (`EnrollWorkload` without a login), A7a (the key directory) | §3 A12; the library checks each renewed certificate (the key, the CA, the time; S-622); the class tokens only as a hash with a proof key; the limits before the log; the state machine removes ended instances; the revocation of an instance records the pod and revokes the tokens with its name (S-625) | §3 A12 "Stays"; the ServiceAccount mode trusts each node for the enrollment (A6) |
| `magrathea workload run` (release 0.60, plan 78, ADR-0106) | A12 (a compromised handler), A3 (a permitted caller: process starts), A7a (a local user of the same user as the command) | The limits `-max-handlers`, `-max-handlers-per-caller` (checked in `internal/embed` before the queue) and `-timeout`; a handler gets only the descriptors 0, 1 and 2, no `MAGRATHEA_` variable of the command, no variable of systemd for the command and no variable with the path of a secret; the identity only in four variables that are always set, never in the arguments; the command is not dumpable and clears its inheritable and ambient capabilities and sets `no_new_privs`; a process group for each handler with SIGTERM, then SIGKILL; the stop of a handler when its caller identity changes; `-handler-user` with a warning without it, and the refusal of root and of the own user | A handler with the user of the command reads the key directory and the files of the secrets (the default, with a warning: the risk of the library, ADR-0002); a child outside the process group lives until the control group of the unit ends it; a caller can use the CPU and the memory of the host up to the limits of the unit |
| The local diagnostic capture (release 0.59, plan 75, ADR-0103) | A7 (a local attacker: the file, a start without the knowledge of the user), A5 (an admin who wants the data), the receiver of an exported file; the reader of a capture file (a person or a tool: other parties control a part of its text, for example the DNS names of web pages and the names in the certificates of the peers) | Only the local user starts it: the rights of a change of the settings (root, the group `magrathea-settings`, the user of `up`, polkit), on Android the user of the app and the lock of the phone for the share; an admin can not start it and its data never goes to the server nodes; the device shows a running capture in each frontend; a fixed end (at most 24 hours) and a size limit; the file has the mode 0600 and the user of the agent, never keys, tokens or the content of the traffic; the export shows a warning with the content first; the client setting `debug.capture` (an admin can lock `deny`) | A person with the rights of the settings captures the DNS names of all users of a computer (as with `tcpdump` as root); `debug.capture deny` is not a control (ADR-0014); an exported file is outside the control of Magrathea; on Android, logcat has the lines of a running capture (readable through `adb` and in a bug report of Android); the reader of a file: `show` escapes the control characters on a terminal and in the TUI, the reader has a limit of the line and of the memory (S-655), and `doc/admin/debug.md` says that the content is data, not instructions (not for a tool that can run admin commands); a reader that does not obey it can act on a text of another party |
| An external gatekeeper (release 0.60, plan 79, ADR-0105) | A1 with a stolen gatekeeper token, A9 (a false or broken device management system), A6 (a false server node), A5 (an admin), A7 (root on a device), A3 | The key reaches only the six procedures of its kind (fail closed), with rate limits; the scope is one group or one profile, without the devices that carry traffic or have no agent; never a server node, never the last free device of the active owners, and a restricted owner reaches the API of the server nodes (the exemption, the pause); only less access: each cause ends alone, `ok` ends only the cause of the same gatekeeper; the state machine of each node checks the signature of the batch and its time (later than the last batch, near the time of the state); the other hosts close the tunnels of the old certificates and check the open flows again with the new certificate (Nebula patch 0004); the brake with the limits of one hour and of 72 hours (at most half of the scope, at most 500), and 1,000 in 72 hours for all gatekeepers of the network; a brake by missing verdicts stops the mode `required`; the creation, the key rotation and each larger power are critical and need an owner; the exemption of the own device needs a second person; the expiry (at most 365 days) with alerts before it; the revocation ends all causes with an alert; the texts are plain text with the label "not verified"; the proof of a device ID needs the statements of a majority of the voters, and the verifier keeps the longest chain that it saw; the client checks the result on another server node | Up to the brake of restrictions for each gatekeeper; a thief of the token can end each restriction of this gatekeeper until the rotation or the revocation (the event `gatekeeper.released` shows it), and reads the scope (device IDs, names, key IDs) and, with the right, the presence; a verdict is only as good as the reports of the other system (ADR-0014): root on a device can run the agent of the other system on another machine, and can sign a proof for each audience; a proof does not say that the device is active; an open connection stops only at a destination with release 0.60 or later that sees a packet of it after the change: a connection that is silent for the usual timeout, or a restart of Nebula on the destination, lets a packet of the destination start it again (S-672; a denied TCP flow stays denied for at least 24 hours, Nebula patch 0005; strict outbound prevents it, IDEA-0082); the mode `verdict` does not stop a new join (a new device ID); without quorum no restriction starts or ends; with one server node, no other node checks the answer |

## 5. The accepted risks (plan 30)

- S-02 (the limit of unmanaged clients upstream, question 130), S-07 (the pinned vulnerability database), P-01 to
  P-03 (process risks).
- M-5: no password protocol without the password on the server (OPAQUE); passkeys are the answer for users with a role.
- C-09 of SR-2026-12-02: the D-Bus menu of the tray is open to the programs of the user (ADR-0061; the menu has only
  actions of the CLI without a step-up).
- The changes that an old cluster accepted during a partition after a recovery are lost (ADR-0063).

## 6. Tests of the controls

The negative tests of ADR-0027 (plan 14), the VM tests of each control (`cluster`, `device-keys`, `edge`, `edge-k3s`,
`tui`, `debug-mode` (also the local diagnostic capture), `oidc`, `restore`, `wireguard`, `embed` (also `magrathea
workload run`), `device-services`, `k8s-services` and `signed-identity` (the identity of the caller, also with the mode
certificate), `gatekeeper` (the nine criteria of plan 79 §6)), the oracles of the identity of the caller
(`TestIdentityOracle`, `TestIdentityOracleKinds`, `TestIdentityEpochOracle`, `TestIdentityFieldsOracle`), the fuzz
targets (`check` runs them shortly, `fuzz-long` long), and the long test `vm-test chaos`. The table "Runs of the long
tests" of plan 14 records the long runs.

## 7. Maintenance

- A security round (the skill `security-round`) checks this document against the code and changes it.
- A new ADR that changes a control names the attackers of this document that it changes (the line in
  `adr/template.md`, E-04 of SR-2026-12-02b).
