# 02 – Architecture

## Components

```
                ┌──────────────────────── Magrathea cluster ────────────────────────┐
                │  node A (lighthouse)     node B (lighthouse)     node C (any host) │
                │  ┌───────────────┐       ┌───────────────┐       ┌──────────────┐  │
                │  │ magrathea     │◄─raft─►│ magrathea     │◄─raft─►│ magrathea    │  │
                │  │  server, CA_A │       │  server, CA_B │       │  server, CA_C│  │
                │  │ magrathea     │       │ magrathea     │       │ magrathea    │  │
                │  │  nebula (LH)  │       │  nebula (LH)  │       │  nebula      │  │
                │  └──────▲────────┘       └──────▲────────┘       └──────▲───────┘  │
                └─────────┼───────────────────────┼───────────────────────┼──────────┘
                          │ API through Nebula (primary) / public HTTPS (bootstrap, fallback)
      ┌───────────────────┼───────────────────┬───────────────────┐
  magrathea agent    magrathea agent     Android app        magrathea tui / gui
  + nebula child     + external nebula   (VpnService +
  process            (distro package)    Nebula library)
```

- **`magrathea server`** contains the API, the signer, the policy compiler, the replicated state store, the
  enrollment endpoints, the overlay DNS server, the MCP endpoint (Streamable HTTP), the monitoring endpoints
  (Prometheus, OTLP export, monitoring stream for `magrathea monitor`; refer to 12) and, optionally, the web GUI
  files.
- **`magrathea agent`** (client) keeps the device identity key. It enrolls the device, renews the certificates
  and receives the configuration. It also configures DNS (stub resolver) and routes, and keeps the user
  overrides (refer to 10). It operates in one of two modes:
  - *Embedded mode*: The agent starts `magrathea nebula` as a child process. This child process contains the
    `slackhq/nebula` library.
  - *External mode*: The agent writes `config.yml` and the certificates for a `nebula` from a distribution
    package. Then it sends SIGHUP to `nebula`.
- **TUI** (`magrathea tui`) is a frontend for admins and users. It also shows the status of the local client.
- **Local web GUI** (`magrathea gui`) is a local web server on `127.0.0.1` with pages from the Go server
  (ADR-0041). It has the same functions as the TUI. It connects to the cluster API through Nebula (ADR-0025).
- **Web GUI on the server nodes** is optional. It needs a TLS certificate that the browsers trust. By default,
  the admin functions are available only through Nebula.
- **Android app** is a client (VpnService + Nebula through gomobile). It also has some admin functions: it can
  approve pending devices, and it can scan and show join QR codes.

All frontends use one API (Connect/gRPC with a JSON mapping, refer to 04). Thus, the web GUI, the TUI, the mobile
app and the MCP server use the same schema. The MCP server is one more frontend (refer to 11). The CLI, the TUI,
the local web GUI, the Android core and later desktop apps use one **Go client library** (refer to 13).

All changes to the configuration are change sets. The user reviews and approves them. Each applied change set
makes a revision (refer to 11).

### Process model

On desktops and servers, Magrathea and Nebula are **two processes from one binary**. A failure of the control
plane thus does not stop the tunnels. With systemd, they are two units. The agent controls Nebula through the
local control socket of Nebula (ADR-0009). Refer to [08-resilience.md](08-resilience.md), G1.

## PKI: one CA for each node

Nebula has no intermediate CAs. But Nebula can trust **more than one CA** at the same time (`pki.ca` can be a
bundle). Magrathea uses this function:

- Each Magrathea node has **its own Nebula CA**. The CA key never leaves its node (at a later time: TPM/HSM).
- The bundle has a maximum of 16 CAs (configurable). Voters always get a CA. Non-voters get a CA while the bundle
  has space. A node without a CA forwards renewals to a node with a CA. It still supplies configurations, DNS and
  API reads.
- **Placement**: By default, `server init` and a node join put Magrathea on a lighthouse. The admin can also run
  lighthouses without Magrathea (as managed devices) and put nodes on other hosts. Example: keep the CA keys off
  the hosts that the internet can reach.
- The **CA bundle** of the network contains the CAs of all nodes. It is replicated state. Magrathea sends it to
  all hosts.
- Each node can sign certificates for all devices without other nodes. There is no shared secret, and no quorum
  is necessary.
- A server node signs its own certificates with its own CA. The lifetime is 30 days. The node renews them
  itself (refer to 08).
- If an attacker gets access to a node, remove the CA of that node from the bundle. Then send the new bundle to
  all hosts. The devices then receive new certificates from the other nodes. Policies use *groups* and not
  `ca_name`. Thus, the policies stay valid.
- **Offline root** (default on): An admin keeps a root key offline. This root key signs the cluster manifest
  (see below). The agents verify this signature. Thus, an unauthorized node cannot add itself to the cluster.
  The admin can opt out with `server init --no-offline-root` (ADR-0006).
- **Cluster manifest** (ADR-0027): The CA bundle, the node list, the node API keys, the TLS pins and the
  endpoints are one signed document with a version number that only increases. The agent refuses a manifest
  with a lower version than its current manifest. Thus, a stale or compromised node cannot send an old bundle
  that contains a removed CA. With the offline root, the root signs the manifest. Without the offline root, the
  agent uses trust on first use: the network fingerprint is the hash of the first manifest. Each new manifest
  must have the signatures of a majority of the voters in the previous manifest. Thus, one compromised node
  cannot change the manifest. A network with one node signs alone.

### What a compromised node can do

Each node CA can sign a certificate with **any** groups and **any** IP. Raft does not tolerate a malicious
member. Thus, a compromised node is a compromise of the network until the admin removes its CA. The per-node CA
limits the exposure of keys and makes removal possible. It does not limit the effect of a compromised node.
Countermeasures (ADR-0027):
- Each change set in the Raft log contains the signatures of its author and its approvers. Each node verifies
  these signatures in `FSM.Apply`. A node rejects a command without valid signatures. Thus, a compromised
  follower cannot forward false admin changes. Commands that nodes make themselves (IP leases, renewal logs,
  token counters) have a node signature. The FSM accepts only these command types from a node signature.
- Each node records each certificate that it issues (fingerprint, device, groups, IP, expiry) and replicates
  this log. Other nodes compare the log with the replicated state. A difference causes an alert.
- Treat each node, voters and non-voters, as a host with the highest protection level. Each node has a CA key,
  the credential database (refer to 13) and the full state.

Phase 0 verified the multi-CA bundle, the removal of one CA and the hot reload of `pki.ca`, `pki.cert`, the
blocklist and the firewall without loss of other tunnels (spikes two-certs and pki-reload).

**Certificate version**: new networks use **v2 certificates only** (IPv6 and more than one network for each host;
spike v1-v2). Each Nebula 1.10 or later accepts v1 and v2 peers. Thus, the external mode requires Nebula 1.10 or
later; the agent refuses an older Nebula with a clear message.

## Certificate lifecycle

Each device has two types of certificate. Both use the **same** identity key and the **same** Nebula IP.

| Certificate | Lifetime | Groups | Purpose |
|-------------|----------|--------|---------|
| **Bootstrap certificate** | long (default 90 days, the admin can change it for each profile) | only `mg:bootstrap` | lets the device connect only to the Magrathea API on server nodes |
| **Operational certificate** | outage budget + renewal interval (refer to 08) | the real groups of the device | all other traffic |

- The firewall rules from Magrathea accept `mg:bootstrap` only at the Magrathea API port of the server nodes.
  Thus, the bootstrap certificate lets the device do only one thing: renew its certificates.
- The API port also has admin, MCP and monitoring functions. Thus, the server authorizes each request also by
  the groups in the peer certificate. A peer with only `mg:bootstrap` can call only these functions: enrollment
  status, renewal, configuration download and OIDC login. It cannot query the overlay DNS (ADR-0027).
  Phase 1 (step 9g): the server checks the state of the device of the signed request, also on the underlay. A
  pending or quarantined device (it has only the bootstrap certificate) can call only `AgentService` and
  `GetEnrollmentStatus`. Other calls get HTTP 403 (`permission_denied`). A suspended or revoked device can not
  sign requests. The OIDC login comes later.
- Nebula lighthouses answer host queries without a firewall check. Thus, a device with only a bootstrap
  certificate can learn the underlay addresses of other hosts. This is an accepted risk with a low effect: the
  firewall still blocks all traffic. We propose a group check for lighthouse queries to upstream Nebula.
- The admin does not set the lifetime directly. The admin sets the **outage budget B** in the profile. B is the
  time that the fleet must operate when no Magrathea node is reachable. The lifetime is B plus the renewal
  interval. Refer to [08-resilience.md](08-resilience.md), G4.
- The agent renews the bootstrap certificate after 1/2 of its lifetime, together with a normal renewal.
  Magrathea does not renew it for a suspended or revoked device. A device that is offline for longer than the
  lifetime uses the public HTTPS fallback.
- **Key rotation**: The agent makes new keys. It sends a rotation request with signatures from the old and the
  new signing key. The device and its IP stay the same. Magrathea issues new certificates and puts the old
  certificates on the blocklist. The agent rotates automatically every 12 months (configurable for each
  profile). If the old key is lost or possibly compromised, an admin starts a new enrollment of the device.
- The certificate `name` is the FQDN of the device in the overlay zone (for example,
  `laptop.alice.acme.internal`, refer to 10). Each name is unique. The name is visible to all peers.
- The **bootstrap certificate** has the device ID as its name (for example, `dev_01JD8Z4K6Q3M9X2V7T5R8N1B0C`),
  not the FQDN. Thus, a firewall rule `host: <FQDN>` for the device never matches its bootstrap certificate
  (Nebula `host` and `groups` are alternatives), and `mg:bootstrap` gets only the API port (08 G7, 17).
- The agent renews the operational certificate after 1/4 of its lifetime, with a random delay. If the renewal
  does not succeed, the agent installs the bootstrap certificate **before** the operational certificate expires
  (2 minutes before, plus the known clock error). Nebula does not do this itself: it continues with an expired
  own certificate, and the peers refuse it (spike two-certs). Then the agent renews through the bootstrap
  connection.
- After a change of the certificate (SIGHUP), the peers see the new groups after a re-handshake, approximately
  5 seconds after the next traffic (spike two-certs).
- If the bootstrap certificate is also expired, or if the overlay does not operate, the agent uses **public
  HTTPS** to a server node. The agent signs the request with its identity key.
- Each signed request contains a timestamp, a random nonce and the name of the target node. The server refuses
  old requests and nonces that it already saw. Thus, an attacker cannot replay a captured request (ADR-0027).
- The Nebula key is an X25519 (or P-256) key for key agreement. An X25519 key cannot make signatures. Thus, the
  device has a second key: an Ed25519 **device signing key** (or P-256 ECDSA in a keystore). The device makes
  it at enrollment. The enrollment request contains the two public keys and a proof of possession. The server
  binds the two keys to the device. "Identity key" in these plans means this pair.
- Revocation: If you suspend a device, Magrathea stops the renewals. The device loses access when its
  certificate expires. For immediate revocation, Magrathea adds the certificate fingerprint to `pki.blocklist`.
  Magrathea sends the blocklist to all hosts. It removes the entry after the certificate expires.
- **Revocation applies to the device, not to one certificate** (ADR-0027). A device can have more than one
  valid certificate: the bootstrap certificate, and operational certificates from different nodes. Renewals
  replicate asynchronously. Thus, one node does not always know all fingerprints. The replicated state records
  "device revoked". Each node adds to its blocklist all fingerprints of that device that it knows: from the
  replicated state and from its own local issue log. Each node also sends its local issue log for that device to
  the cluster immediately.
- The compiler always sets `pki.disconnect_invalid: true` (invariant). Thus, a blocklist change or a CA removal
  closes the existing tunnels.
- Magrathea issues certificates to lighthouses and relays in the same way. Server nodes issue their own
  certificates.

## Distributed state

There are two classes of data:

1. **Control-plane state**: users, devices, groups, policies, IP allocations, the cluster manifest and enrollment
   tokens.
   These writes must be strongly consistent. For example, two devices must not receive the same IP. Magrathea
   uses an **embedded Raft** cluster on the server nodes. Refer to [07-storage.md](07-storage.md). Writes
   require a quorum. Reads use the local SQLite copy.
2. **Data-plane operations**: certificate renewal and configuration requests. **Each node must do these
   operations alone**, from its local copy. These operations do not write to the replicated state. Each node
   writes renewal events and audit logs to a local log. The node sends this log to the cluster at a later time.

Result: Without quorum, admins cannot make changes. But the fleet continues to renew its certificates. Refer to
[08-resilience.md](08-resilience.md) for all guarantees.

Cluster transport: Raft and replication use **Nebula** between server nodes. As a fallback, they use public
mTLS. The mTLS keys are the node API keys in the cluster manifest.

Write forwarding: A follower forwards a change set to the leader with the original signatures of the users.
The leader does not trust the follower. The FSM verifies the signatures on all nodes (refer to *What a
compromised node can do*).

Small installations: A single node is a Raft cluster with one voter. The code is the same. To add nodes at a
later time, use `AddVoter`.

## Policy compiler

The admin writes rules. Examples:

```
allow  from group:developers  to group:staging-servers  tcp/22,443
allow  from user:alice        to device:nas             any
allow  from any               to group:lighthouses      icmp
allow  from group:developers  to route:office-lan       tcp/443
allow  from group:remote      to exit:eu-1              any
```

Destinations `route:` and `exit:` give rules on the gateway, with `local_cidr` (refer to 10).

### Policy language

The language and the compiler are in [17-policy-language.md](17-policy-language.md). Summary: one `allow` rule on
each line, default deny, selectors `group:`, `user:`, `device:`, `any`. `any` means "each device with an
operational certificate" (group `mg:member`), never Nebula `host: any`.

The compiler makes this output for each host:
- `firewall.inbound`: one rule for each policy rule where the `to` selector matches the host. The rules use
  `groups`, `host` or `cidr`, as Nebula supports them.
- `firewall.outbound`: by default, all traffic (the Nebula convention). A profile can turn on **strict
  outbound**. The compiler then makes outbound rules from the inbound rules of the peers. Strict outbound
  protects only the device itself (ADR-0014).
- `static_host_map`, `lighthouse.hosts`, `relay.relays`, `tun.unsafe_routes`, `pki.blocklist` and tun
  settings.
- The Magrathea settings for the agent: DNS mode and zones, exit nodes, override rules (refer to 10).

The compiler also adds **invariants**. The admin cannot remove them. Refer to
[08-resilience.md](08-resilience.md), G7.

The compiler changes selectors such as `user:alice` into per-user groups (`u:alice`). These groups are in the
certificates. Thus, the rules do not contain lists of IPs, and they stay valid after renewal.

Each configuration has a version and a content hash. Agents use a long-poll or a stream to find new versions.
They then download the differences.

## API security

- Through Nebula: Magrathea identifies the caller from its Nebula IP and its certificate. The agent also signs
  each request with its identity key. Thus, a false source IP is not sufficient for an attack.
- Admin API: A user session is necessary (local user with password + TOTP or passkey, or OIDC; refer to 13).
  The session is bound to the device identity key. RBAC roles control the access: `owner`, `admin`,
  `approver` (only pending devices and access requests), `viewer` and `user` (manages only own devices).
- Enrollment endpoint (only for enrollment and fallback renewal): HTTPS with a public certificate (ACME), or a
  certificate that the join descriptor pins. Without a public certificate, pins are mandatory (ADR-0024). The
  endpoint must be reachable from new devices, but not necessarily from the internet.
- Rate limits from Phase 1 (ADR-0027): for each source address, each token and each user, on enrollment,
  login, TOTP and fallback renewal. Login attempts have an increasing delay for each user and each source
  address. There is no lockout, because a lockout lets an attacker block a known user (for example, the only
  owner). Many failures cause an alert. The server limits the number of parallel argon2id operations. Thus,
  password guessing and CPU exhaustion are difficult.
- Technical defaults of the rate limits (Phase 1 step 9a, `internal/ratelimit`, `server.DefaultLimits`). The data
  is in memory on each node (07). A refused request gets `resource_exhausted` and a `Retry-After` header:
  - Login and step-up: for each user and each source address (IPv4 address, IPv6 /64), 3 failures without a
    delay. After that, the delay is 1 s and doubles after each failure, to a maximum of 1 minute. A success
    removes the delay. An unknown login has delays too. Each attempt reserves its delay, so parallel attempts
    can not pass it.
  - Alert: a warning in the log at each 20 failures of one key (a metric comes with step 9b).
  - argon2id: a maximum of 2 parallel operations (64 MiB each).
  - Enrollment: for each source address, 20 requests at once, then one request each 30 s; 5 failures without a
    delay, then 1 s that doubles to a maximum of 5 minutes. For each token, 50 enrollments at once, then one each
    10 s. The node refuses an unknown token before Raft, so that wrong tokens do not fill the Raft log.
  - Renewal (also the fallback renewal): for each device, 10 at once, then one each 6 minutes.
  - Each limiter has a maximum of 65536 keys. When it is full, it removes old keys, and then random keys.
