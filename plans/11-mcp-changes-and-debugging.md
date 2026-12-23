# 11 – MCP server, change review and debug mode

This document describes three related parts:
1. the embedded MCP server (ADR-0020);
2. change proposals with review, and the versioned, audited configuration (ADR-0021);
3. the debug mode for clients (ADR-0022).

## 1. MCP server

### Transports

| Transport | Command / endpoint | Authentication | Use |
|-----------|--------------------|----------------|-----|
| stdio | `magrathea mcp` | the session of the local CLI user (same as `magrathea admin …`) | AI tools on the workstation of the admin or user |
| stdio, local agent | `magrathea mcp --local` | permission on the local agent socket | state of the own device; no network access necessary |
| Streamable HTTP | `https://<node>/mcp` on each server node | OAuth 2.1 (MCP authorization). Magrathea is the authorization server. Login through local users or OIDC. | remote AI tools and agents |

- Use the official Go SDK (`github.com/modelcontextprotocol/go-sdk`). It supports the two transports.
- By default, the Streamable HTTP endpoint is available **only through Nebula**. The admin can also make it
  available on the public endpoint (high-risk change set). This needs a TLS certificate that browsers trust, and
  DPoP (see below). The rate limits of the public endpoint apply.
- Each node supplies the MCP endpoint. Read tools use the local replica. Thus, the MCP server has the same
  resilience as the API (refer to 08).

### Principle: the MCP server offers what the user can do

- The MCP server is one more frontend on the same API, like the TUI, the web GUI and the app.
- An MCP session has **the permissions of its user, or fewer**. It never has more permissions.
- The user can give a session a smaller scope. Examples: read-only, only one group of devices.
- The admin can set a maximum MCP scope for each role. Example: MCP sessions of `viewer` are always read-only.
- The tools come from the API definition (protobuf). Each tool has MCP annotations (`readOnlyHint`,
  `destructiveHint`, `idempotentHint`).

### Tool classes

| Class | Examples | Approval |
|-------|----------|----------|
| **Read** | list devices, users, groups, routes; show policy; show certificate expiry; show cluster health; show the audit log; show revisions | none |
| **Analyze** | "can A reach B on tcp/22?" (explain with the rules); simulate a policy change; compare two revisions; find unused rules; diagnose a device | none |
| **Propose** | change policy, groups, routes, DNS records, settings, profiles; approve a pending device; revoke a device; make a join token | **a change proposal**. Nothing changes until the user approves it in a Magrathea UI (refer to part 2). |
| **Debug** | state, logs and metrics of a client in debug mode (refer to part 3) | the debug mode of the client must be active |
| **Never** | read private keys, CA keys, tokens in clear text; approve a proposal; enable the debug mode of a client | not available through MCP |

The MCP server also supplies:
- **Resources**: the network map, the policy as text, the documentation of the policy language.
- **Prompts**: for example, "diagnose the connection between A and B" or "review my policy for problems".

### Security of the MCP server

- **Secrets never go through MCP.** The LLM provider can see all MCP data. Thus, the MCP server never returns
  private keys, CA keys, join tokens or OIDC secrets. A join token from a proposal goes only to the Magrathea UI.
- **Prompt injection**: Data in the network (device names, user names, posture reports, logs) can contain text
  that tries to control the AI. Thus:
  - An MCP session can only propose changes. A human approves them in a Magrathea UI.
  - The review shows the diff and the effects that **Magrathea** calculates. It does not show a summary from the
    AI.
  - The MCP server marks data from clients as untrusted (ADR-0014).
- **No approval through MCP elicitation.** The MCP client (the AI tool) controls the elicitation UI. Magrathea
  cannot trust that UI. Approval is possible only in a Magrathea UI.
- **Data minimization**: The hidden fields are configurable. Defaults: MCP hides email addresses and the real
  names of users. MCP shows users by login name and ID.
  - The admin sets the default for each role, and the **maximum** that a user can show (for example, "email and
    names permitted, underlay IPs never").
  - The user can show more fields for an own MCP session, up to this maximum. Example: a user with a trusted local
    model starts `magrathea mcp --show email,names`. The user can also hide more fields.
  - The audit log records the fields that each session shows.
- All MCP calls that propose or debug go into the audit log, with the session, the user and the MCP client name.
- **OAuth for Streamable HTTP** (ADR-0027):
  - PKCE (S256) is mandatory. Redirect URIs must match exactly. Without a public web presence, only loopback
    redirect URIs are permitted.
  - Access tokens have an audience (RFC 8707 resource indicators) and a short life (default: 1 hour). Refresh
    tokens rotate.
  - Dynamic client registration is off by default. If the admin turns it on, the consent screen shows the
    client name as "not verified" and shows the redirect URI.
  - The consent screen shows the scope, the role and the expiry. The user can revoke each MCP grant in each
    Magrathea UI.
  - Magrathea accepts DPoP-bound tokens (RFC 9449). On the public endpoint, DPoP is mandatory. Through Nebula,
    bearer tokens are permitted, because many MCP clients do not support DPoP. OAuth tokens are not bound to the
    device key. Thus, the maximum MCP scope for each role is read-and-propose.
- The MCP client name is a value from the client. It is not verified. The review screen shows it as such.

## 2. Change proposals, review and revisions

### All changes go through change sets

Each change to the replicated configuration is a **change set**, from all frontends: TUI, web GUI, app, CLI,
MCP. This gives one path for review, audit and rollback.

```
draft ──► proposed ──► approved ──► applied (new revision)
              │             │
              ├─► rejected  └─► (canary rollout, refer to 08 G7)
              ├─► expired
              └─► conflict ──► rebased ──► proposed (review again)
```

- A change set contains typed operations (the same domain commands as the Raft log, refer to 07). It has a base
  revision.
- **Proposed by MCP**: The change set waits for the user. The UIs of the user show a notification (TUI badge, web
  GUI, Android push).
- **Made in a UI**: The user makes and approves the change set in one step. High-risk changes still need a
  step-up (see below).
- If the base revision changes before the change set is applied, Magrathea rebases the change set
  automatically. The rebased change set is a new body: the author signs it again. If there is a conflict, the
  user must review it again.
- **Approval binds to the effects** (ADR-0027). Each approval is a signature over the hash of the change set (with
  the operations and the base revision), the base revision and the effects that the compiler calculated.
- **Each rebase makes all approvals invalid** (question 70, plan 16), also when the effects do not change. The
  compiler calculates the effects again, and the approvers must approve again. This also applies to approvals
  that wait for a second approver (four-eyes). If the effects did not change, the UI says so; then the new
  approval is one click (with the step-up of the risk class).
- A proposal expires after a time (default: 7 days).

### Review

The review screen (TUI, web GUI, app, and `magrathea change show` in the CLI) shows:
- the diff of the configuration (as text, in the policy language);
- the **effects** that the compiler calculates:
  - the reachability diff (example: "group:developers gets tcp/22 to 14 hosts");
  - the hosts that get a new configuration, and the devices that get new certificates;
  - the risk class;
- the origin: user, frontend, MCP client name and session.

### Risk classes and approval rules

| Risk class | Examples | Default approval |
|------------|----------|------------------|
| low | DNS record, description, rename, narrower rule, single-use user token for the own user | the user (self-approval) |
| medium | new rule, new group membership, approve a pending device, new route, user token for a different user, profile with debug mode permitted | the user, with step-up (WebAuthn or new login) |
| high | wider access to many hosts, exit node changes, revoke many devices, settings with `locked`, multi-use profile token with mode `auto`, DNS servers for `full` mode, OTLP endpoints, OIDC rules, gateway with more groups | step-up; four-eyes if the network has two or more admins |
| critical | CA bundle, node membership, offline-root operations, RBAC changes, OIDC issuer, less strict approval rules, permitted authentication methods (`auth.methods`) | four-eyes (another admin) + step-up; node membership also needs the offline root key |

Reasons for the new entries (ADR-0027): A multi-use `auto` token adds devices with real groups. DNS servers in
`full` mode and OTLP endpoints can see traffic metadata or logs of the fleet. OIDC rules and the issuer decide
who gets which groups.

- The admin can make the rules stricter. To make them less strict, the admin needs a critical change set.
- **Break-glass** (ADR-0035): an owner can approve a `high` or `critical` change set alone if it also has a
  signature of the offline root key. The step-up is still necessary; an audit event and a security alert record
  it. Without an offline root, there is no break-glass path.
- **No automatic approval.** Each change set needs the approval of a human in a Magrathea UI. This applies to all
  risk classes and all sources (MCP, CLI scripts, integrations). A low-risk change is one click.
- A user without an admin role can propose changes only to the own devices (settings, names). The user approves
  them in the own UI.
- Four-eyes: the second approver must be a different user with the role `owner` or `admin`. A second session of
  the same user is not sufficient.
- The role `approver` can only approve or deny pending devices and access requests. It cannot approve changes to
  policies, groups, RBAC, the CA bundle or nodes.

### Versioned, audited configuration

- Release 0.40 (plan 43, ADR-0073): the configuration of the network is also one document (`magrathea config
  export`); a change set of a document has the hash and the object types of the document, and so has its revision.
  A **proposer** (a CI job) can be the author of a change set, never an approver.
- Each applied change set makes a new **revision** with a number that increases by one.
- Each revision contains: the operations, the author, the approvers, the origin, the time, the base revision and
  the hash of the previous revision (**hash chain**). Thus, a change of old revisions is visible.
- **Rollback**: Make a new change set that reverts a revision. The history stays complete.
  - Phase 1 (step 8c): when the FSM applies a change set, it calculates the inverse of each operation from the
    state before it, and stores these undo operations (in reverse order) with the revision. `magrathea change
    rollback <revision>` submits them as a new change set; the FSM checks it as each change set (roles,
    conflicts with later changes). Operations without an inverse make a revision not reversible: deletion of a
    group, revocation of a token or a device, approval of a device, a new profile. A new user is reverted by
    `disabled` (there is no deletion of users).
  - `magrathea change list` shows the revisions and checks the links of the hash chain; `change show` shows the
    operations and the undo operations. `change approve` comes with proposals (Phase 2).
- The full configuration of a revision can be exported as text (YAML). Use this for backups and for a Git
  repository. Import of text through a change set (GitOps) is a later option.
- The audit log also records approvals, rejections, logins, debug queries and MCP sessions. Each node keeps the
  audit log locally and replicates it (refer to 07).
- **No control characters** (release 0.13, F32 and F33 of plan 30): one function (`internal/textsafe`) changes
  each control character, each control of the text direction and each byte that is not UTF-8 into a visible
  escape (`\x1b`). The node uses it for the audit events and the records of its log ring; the FSM stores the
  clean actor, action and target (feature gate `check/clean-audit`); the CLI, the TUI and MCP use it for the
  audit events and the logs of the nodes.
- Phase 1 (step 9g): the node records these events (actor, action, target, and details as JSON):
  `login`, `login.failed`, `step_up`, `step_up.failed`, `logout`, `credential.set` (actor: the user; for an
  unknown login `login:(unknown)`: from release 0.13, the node does not copy an unknown login, F32 of plan 30),
  `change_set.applied`, `change_set.rejected` (the FSM rejected it),
  `join_descriptor.made`, `device.enrolled` (actor: the token), `device.keys_rotated`, `agent.config_rollback`
  (the device reports it; informational, ADR-0014), `alert.login_failures`, `alert.enroll_failures` (actor:
  `source:<address>`). An attempt that a rate limit delayed is not a `login.failed`: it did not check the
  credentials. Rollback reports of one device have a rate limit (the values of the renewal limit, 02), so that a
  device can not fill the audit log. If the local write fails, the request does not fail (the change is already
  committed): the event goes into the operational log, and the metric `magrathea_audit_events_total{result="error"}`
  counts it.
- Release 0.47 (plan 56): `k8s.login` (actor `k8s:<cluster>/<namespace>/<ServiceAccount>`, with the pod and the
  Kubernetes node), `k8s.published` and `k8s.unpublished` (actor `k8s:<cluster>/<namespace>/<pod>` of the session),
  `k8s.proxy_enrolled` (target: the device), and
  `alert.k8s_unknown_key` (a token with a key ID that the cluster object does not pin; actor `source:<address>`).
- `magrathea admin audit list [-since 24h]` (the read roles) shows the replicated events from
  the local replica, the oldest first, in pages of up to 1000. The events of a node are in the list after the
  replication (some seconds).
- **Retention**: Magrathea keeps the audit log for 1 year and the issue logs until 90 days after the expiry of the
  certificate. The admin can change these values (the audit log: `admin audit retention <days>`, at least 30
  days; a value below 365 days is high risk, else medium). Revisions stay for the life of the
  network, because the hash chain needs them. For a longer retention, export the audit log (syslog, OTLP).
- Revisions and change sets are replicated state. Thus, approval and application need quorum (refer to 08, G3).
  Reads of revisions and of the audit log use the local replica.

## 3. Debug mode

### Development

During development, the MCP server helps to examine the system:
- The devshell command `run-cluster` starts a local test cluster (server nodes and agents in network namespaces
  or NixOS VMs). An MCP client connects to all nodes.
- Debug tools on servers: Raft state, FSM revision, replication lag, IP pool leases, compiler output for each
  host.
- Debug tools on agents: certificate metadata, configuration generations and rollbacks, Nebula host map,
  tunnels, relays, lighthouse queries, routes, DNS cache, logs, metrics.
- **Dev builds only**: A build with the Go build tag `dev` can apply change sets without review on a network that
  `server init --dev` made. A release build does not contain this code. Thus, a production network cannot use
  this function.

### Debug mode on clients in a running network

A client can **opt in** to a debug mode. Admins (and their MCP sessions) can then examine the state and the shape
of the client.

| Property | Design |
|----------|--------|
| Who enables it | The **user of the device**, on the device (UI in advanced mode, or `magrathea debug enable`). An admin can **request** it; the user confirms on the device. |
| Service devices | Devices without a human owner (servers): the admin can enable debug mode, if the profile permits it. |
| Duration | limited, default 4 hours, maximum 7 days. Then it stops automatically. The user can stop it at any time. |
| Scope | the user selects: `state` (configuration, settings, overrides, certificate metadata, versions, platform), `network` (host map, tunnels, relays, routes, DNS), `logs` (with level), `metrics`. |
| Never included | private keys, tokens, traffic content, packet capture, remote commands. Debug mode is **read-only**. It never lets an admin change the client. |
| Transport | The agent already has a connection to Magrathea (long-poll or stream). The debug queries go through this connection. No new inbound firewall rule is necessary. |
| Visibility | The client shows "debug mode active until …" and a list of all queries. The server records each query in the audit log. |
| Who can query | users with the role `debugger` (question 143: only an owner gives it; it is not part of owner or admin). Their MCP sessions only with the consent of the user (question 144): by default, the user permits MCP when they turn the debug mode on, for this debug session (default no); a setting on the device gives a permanent consent instead. |
| Admin policy | The admin can forbid debug mode for a profile. The admin cannot enable it on a user device without the user. On a service device, the admin turns it on with a change set, risk class medium (question 146). |

- The client signs its debug answers with its identity key. But the data is untrusted (ADR-0014). Use it for
  diagnosis, not for security decisions.
- MCP tools: `debug_list_clients`, `debug_get_state`, `debug_get_network`, `debug_get_logs`,
  `debug_get_metrics`, `debug_compare_with_expected` (compares the client state with the compiled
  configuration).
- Without debug mode, Magrathea knows only the posture report of the client (refer to 10), and the reports of the
  reporting grant when the device accepted it (plan 65 §3).
- **The debug grant** (plan 47 §6.1) lets an admin start a session in the limits that the device accepted. Plan 65
  §5 (ADR-0096) adds: the network can require the grant; a session can have no end and can have no end by the user
  (critical, only owners); each session of an admin under the generator version 3 needs a statement of the voters
  (the purpose `admin-session`, at most 3 hours old), so that one server node can not open a session alone. The
  remaining risk: the queries in an open session have no proof (plan 39).

### Diagnosis data (question 535; the field finding of 28, 2026-12-21)

The field finding of plan 28 ("No DNS on a new Wi-Fi without the exit node") showed gaps of the scopes. The
recommendation of question 535:

| Item | Platforms | Content |
|------|-----------|---------|
| The decisions of the DNS resolver of the core | Android (only there the core forwards the names outside the zone; on the other platforms the resolver of the system does it) | Each forward failure (the path: zone, underlay or tunnel; the server; the rcode or the error), and counters for each path. No query name: a name tells what the user does |
| The host configuration that Magrathea made | All | In the scope `network`: the routes, the excluded routes and the DNS servers that Magrathea set (the VpnService on Android, the routes and the DNS of the interface on Linux, the BSDs and macOS, the NRPT on Windows), the DNS servers and the connected networks of the underlay, and for each underlay DNS server whether it goes into the tunnel |
| The overlap check | All | A route of Magrathea that overlaps a directly connected network of the underlay: a warning in the scope `network` and in the status of the device (the frontends show it). The behaviour is question 534 |
| The logs of Nebula | All | The log lines of Nebula (and on Android of the core) in the scope `logs`, in the same ring as the lines of the agent or in a second ring. Today a remote session sees no handshake error on any platform: on Android they go to logcat, on the other platforms Nebula is its own process and logs to the system log |
| A local export of the logs | Android (and iOS later) | "Share the logs" in the app: the ring as a file, after a question to the user. The desktops have the system log and the files |


**Implementation (release 0.52, steps b and c).** All five items. The technical defaults that the implementation
decided (marked "TD"; they do not change the decision of question 535):

- The resolver of the core (`mobile/dnsdiag.go`) counts the queries and the failures of the paths `zone`, `underlay`
  and `tunnel`. A failure is SERVFAIL or REFUSED of a server, no DNS server outside the tunnel, a query through the
  tunnel without an answer in 30 s (the NAT timeout), or a full NAT table. NXDOMAIN is an answer, not a failure (TD).
  The same failure (path, server, error) within one minute is counted, and logged only once; the next line has the
  number of the repeats (TD: the ring of 2000 lines would else have only these lines).
- The host configuration (`internal/hostnet`; the object `host` in the scope `network`) is the configuration that
  the agent intended, not a read of the routing table of the system (TD: no new calls of the system for the routes):
  the files of the current generation (the certificate, `nebula.yml`, `routing.json`, `dns.json`), and on Android the
  settings of the VpnService. The connected networks come from the interfaces of Go (`net.Interfaces`; Android: from
  the app). The underlay DNS servers: Linux `/run/systemd/resolve/resolv.conf`, else `/etc/resolv.conf`; the BSDs and
  macOS `/etc/resolv.conf`; Windows `GetAdaptersAddresses`; Android the app (TD). The OpenBSD sandbox test checks the
  read of the interfaces under pledge.
- The overlap check: the routes of the kinds overlay and unsafe (not the default route of an exit node). The path of
  the addresses of the smaller of the two: `underlay`, `tunnel` or `unclear`. The rules (TD): the longer prefix wins;
  an equal network on Linux and Windows wins over an unsafe route (the metric 30000 of question 169) unless
  `routes.forced`; on the BSDs and macOS (no metric) and for an overlay network an equal network is `unclear`; on
  Android only the excluded routes stay on the underlay.
- The posture has the route and the path (`Posture.route_overlaps`, at most 16), not the local network: it tells the
  place of the device (TD, as question 440). The server node keeps only a network in its canonical form and a known
  path. No feature gate: information only, an older server node ignores the field (as `android_vpn`). The local
  status and the scope `network` have the local network.
- The logs of Nebula (TD): `magrathea nebula` keeps its newest 1000 lines (at most 2048 bytes each) and writes them
  each 5 s after a change into `nebula-log.txt` of its runtime folder (mode 0640), as the status files of the firewall
  and of the DNS (`internal/nebulalog`). The agent reads the file for the scope `logs` and adds the lines after its own
  lines; each part has at most half of the 256 KiB when both are there. Reasons: Nebula is a separate unit (systemd,
  launchd, the service of Windows, rc), not a child of the agent, so the agent can not read its pipe; the runtime folder
  is the existing channel from Nebula to the agent, and the agent needs no new right. On Android one ring of the core
  has the lines of the core, the agent and Nebula (Nebula from the level info: its debug lines can come for each
  packet).
- "Share the logs" (TD): the section "Logs" of the screen "Debug mode", a question with the content of the file, then
  the file `magrathea-log.txt` in the cache of the app through a FileProvider (only that folder) and the share sheet,
  without the app itself. The text is the ring at the level info and higher, at most 256 KiB, after a line with the
  version and the time.
- The consent texts (S-467 of plan 30, SR-2026-12-22): the text of the limits of the debug grant has the generator
  version 2 (`internal/consent`): it names the local networks and the DNS servers of the local network (`network`,
  and the overlaps in `state`) and the lines of Nebula with the addresses of the peers (`logs`). The server nodes write
  the version 2 only with the gate `check/fixes-0.52`. The agent keeps the generator of the accepted grant
  (`agent.json`; none: version 1); in a session of an admin under a grant of the version 1 it leaves out the object
  `host`, the local network of `route_overlaps` and the lines of Nebula (on Android the ring marks them). The
  question of the TUI, the scopes of the web GUI, the labels of the Android app, the usage of `magrathea debug on`
  and the descriptions of the MCP tools use the same words.
