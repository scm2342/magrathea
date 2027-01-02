# 06 – Open questions

1. ~~Language~~: **Decision: Go.**
2. ~~Default outage budget~~: **Decision:** 1 day for laptops and phones, 3 days for servers. The admin can
   change B for each profile (refer to 08).
3. ~~Bootstrap path~~: **Decision:** the bootstrap certificate through Nebula first. HTTPS with pins to the
   enrollment endpoint is the last fallback. The endpoint must be reachable from new devices, but not necessarily
   from the internet (ADR-0024).
4. ~~Must each lighthouse run Magrathea?~~ **Decision:** no. By default, nodes run on the lighthouses. Other
   placements are possible (refer to 02).
5. ~~Offline root key~~: **Decision:** default on. `server init` makes it. The admin can opt out with
   `--no-offline-root` and then uses trust on first use (ADR-0006).
6. ~~More than one network~~: **Decision:** the data model has a network ID from Phase 1. The CLI and the UIs
   manage only one network in v1.
7. ~~Outbound firewall~~: **Decision:** `outbound: any` by default. Strict outbound is an option for each profile
   (refer to 02).
8. ~~Local users~~: **Decision:** local users are a full function (password, TOTP, passkeys). OIDC is optional
   (ADR-0026).
9. ~~Android scope~~: **Decision:** client in Phase 5, approver functions in Phase 6 (ADR-0028).
10. ~~Web frontend~~: **Decision:** SvelteKit as a static SPA (refer to 04). **Superseded (2026-11-27)** by question
    132: pages from the Go server, without a JavaScript toolchain (ADR-0041).
11. ~~License~~: **Decision:** MIT or Apache-2.0, at the choice of the user (ADR-0029).
12. ~~Names in certificates~~: **Decision:** the FQDN of the device in the overlay zone (refer to 02 and 10).
13. ~~Storage~~: **Decision:** hashicorp/raft + SQLite state machine (ADR-0008). Embedded etcd stays the fallback.
14. ~~`max_replica_staleness`~~: **Decision:** on, equal to B of each profile, configurable (refer to 08).
15. ~~Enrollment without quorum~~: **Decision:** permitted for profile tokens and OIDC rules by default. The admin
    can turn it off (refer to 03).
16. ~~Signing accounts~~: **Decision:** plan these platforms, but delay them until the purchase (refer to 09,
    ADR-0011).
17. ~~Repository hosting~~: **Decision:** a hosted service at a later stage (ADR-0012). **Time (2026-12-03, the owner,
    question 303):** select the service at the publication, with the move to GitHub. **Decision (2026-12-05, the
    owner, question 356):** GitHub, for the soft release (release 0.38, plan 48).
18. ~~Self-update from the cluster~~: **Decision:** yes, for tarball installations. Only the release key signs the
    binaries (refer to 09).
19. ~~Order of the stage 3 platforms~~: **Decision:** macOS, Windows, FreeBSD, then OpenBSD and NetBSD (ADR-0030).
20. ~~Default overlay DNS zone~~: **Decision:** `<network>.internal` (refer to 10).
21. ~~Kill switch default~~: **Decision:** off for `default-on`, on for `required`. The admin can change both.
22. ~~Override rules~~: **Decision:** the defaults in 10. The admin can set each overridable setting, also DNS.
23. ~~MDM~~: **Decision:** Android Enterprise first (refer to 05).
24. ~~Desktop URL handler~~: **Decision:** no. The landing page shows the command (refer to 03).
25. ~~Join host~~: **Decision:** only join hosts of the organizations. No central page (refer to 03).
26. ~~Risk classes~~: **Decision:** the defaults in 11 apply. No automatic approval for any class.
27. ~~MCP over the public endpoint~~: **Decision:** off by default; the admin can turn it on, with DPoP (refer to 11).
28. ~~MCP data minimization~~: **Decision:** configurable. Defaults hide email addresses and real names. The admin
    sets a maximum, and each user can show more for an own session (refer to 11).
29. ~~Debug mode for service devices~~: **Decision:** yes, if the profile permits it (refer to 11).
30. ~~Metrics for each device~~: **Decision:** off by default; the admin can turn them on (refer to 12).
31. ~~Telemetry of service devices~~: **Decision:** OTLP export and optional `/metrics` on the Nebula IP, if the
    profile permits it (refer to 12).
32. ~~Pins~~: **Decision:** the offline root key if it exists, else the TLS keys of all current nodes (ADR-0024).
33. ~~Security keys in the TUI and the CLI~~: **Decision:** password + TOTP in the TUI and the CLI. Passkeys and
    security keys through the local web GUI (refer to 13).
34. ~~Passkeys with the RP ID `localhost`~~: **Decision:** permitted, with the mitigations in 13.
35. ~~Desktop apps~~: **Decision:** Wails, after Phase 8 (refer to 13). Changed by question 252 (2026-12-02): a
    tray in pure Go in the magrathea binary, Linux before Phase 8; Wails or a helper only for macOS (plan 37,
    ADR-0061).
36. ~~Push without Google~~: **Decision:** UnifiedPush next to FCM. Both optional, push carries no data.

## Questions from the concept review (2026-11-22)

The security review added these questions. The security fixes are in ADR-0027. Each question names the document
with the context.

### Security

37. ~~Trust anchor without the offline root~~: **Decision:** the fingerprint is the hash of the first manifest.
    Each new manifest needs the signatures of a majority of the voters in the previous manifest (refer to 02).
38. ~~Lighthouse queries from quarantined devices~~: **Decision:** accepted risk, documented in 02. Propose a group
    check to upstream Nebula.
39. ~~Device signing key~~: **Decision:** a separate Ed25519 signing key, next to the X25519 Nebula key. Where
    a keystore does not support Ed25519, the signing key is P-256 ECDSA. The Nebula key stays in process memory.
40. ~~App Links for join hosts of organizations~~: **Decision:** no App Links; "Continue in app" with an intent URL
    (refer to 03).
41. ~~Credentials on non-voters~~: **Decision:** a setting for each node. Default: voters have the credentials,
    non-voters store them encrypted and forward logins (refer to 07).
42. ~~Upgrades and revocation~~: **Decision:** a node that cannot apply renews for B after its last applied entry,
    then stops all device renewals (refer to 08).
43. ~~Zone view for each host~~: **Decision:** filtered by default. The admin can turn on the full zone (refer
    to 10).
44. ~~Traffic from site networks into the overlay~~: **Decision:** off by default; the admin can permit it for each
    route (refer to 10).
45. ~~Remote MCP and bearer tokens~~: **Decision:** DPoP supported; mandatory on the public endpoint (refer to 11).
46. ~~Four-eyes roles~~: **Decision:** `owner` and `admin` count for four-eyes. `approver` decides only on pending
    devices and access requests (refer to 11).
47. ~~Devices with more than one user~~: **Decision:** one owner. Other local users can log in to the UIs, but the
    network access stays the access of the owner (refer to 13).
48. ~~Rate limits and lockout~~: **Decision:** only increasing delays for each user and each source address, and
    an alert. No lockout (refer to 02).

### Unclear parts of the concept

49. ~~Bootstrap certificate renewal~~: **Decision:** default lifetime 90 days, configurable for each profile.
    Renewal after 1/2 of the lifetime. No renewal for suspended or revoked devices (refer to 02).
50. ~~Rotation of the device keys~~: **Decision:** rotation in place, and automatic rotation every 12 months
    (configurable for each profile). Refer to 02.
51. ~~Lifetime and rotation of node CAs~~: **Decision:** 2 years. The node starts the rotation 6 months before
    the expiry. L for the overlap is the largest lifetime of all profiles (refer to 08). Implemented in release
    0.14: ADR-0047.
52. ~~Certificates of server nodes~~: **Decision:** lifetime 30 days, renewal after 1/4 of the lifetime (refer to
    08).
53. ~~Sessions in the cluster~~: **Decision:** signed session tokens that each node accepts. TOTP replay check is
    local and replicates asynchronously (refer to 13).
54. ~~Life of pending and quarantined devices~~: **Decision:** they expire after 30 days (configurable). Refer to
    03.
55. ~~`auto-restricted`~~: **Decision:** the group gets only the overlay DNS and the Magrathea API. The admin adds
    more with policy rules (refer to 03).
56. ~~CA bundle size~~: **Decision:** maximum 16 CAs (configurable). Voters always have a CA; non-voters while the
    bundle has space (refer to 02).
57. ~~IP allocation~~: **Decision:** lease of 64 addresses for each node, configurable (refer to 07). IPv6 and v2
    details come with the Phase 0 spike for v2 certificates.
58. ~~Clock source of the nodes~~: **Decision:** a node stops issuing when its clock differs by more than 5
    minutes from the other nodes (refer to 08).
59. ~~Audit log retention~~: **Decision:** 1 year for the audit log; issue logs until 90 days after the expiry
    of the certificate; revisions for the life of the network (refer to 11).
60. ~~Phase 1 scope~~: **Decision:** smaller phases (ADR-0028, refer to 05).
61. ~~Policy language~~: **Decision:** a line DSL (`.mgpolicy`), only allow rules (refer to 02). The final
    grammar comes in Phase 1.
62. ~~Approval of a new device by the user~~: **Decision:** yes, if the mode of the token permits it. With the
    mode `approval`, only approvers decide. Step-up and the verification code are necessary (refer to 03).
63. ~~Signature on the `.well-known` descriptor~~ (03): **Decision (2026-11-28):** yes: the descriptor carries the
    signed manifest chain as the other join channels; a client that knows the network fingerprint (a QR code, a file,
    the admin) checks it; with an offline root, the root signs it too; a client without a fingerprint trusts the web PKI
    at its first join (Phase 7). Today, only HTTPS with a public certificate protects the `.well-known` descriptor. A
    person who can change the web server of the organization can thus send users to false endpoints. Do we also sign
    this descriptor (offline root, or the network fingerprint as in the other channels)? A client without a known
    fingerprint still depends on the web PKI at the first join. Refer to IDEA-0007.
64. ~~Routers~~ (09, 10): **Decision (2026-11-28):** not in the roadmap now: IDEA-0016. Nebula runs on routers, and we
    build Linux binaries for mips and arm. But the plans have no router support:
    - Which routers: OpenWrt, OPNsense and pfSense (FreeBSD), VyOS (Debian), MikroTik RouterOS (only containers)?
    - Packages: OpenWrt uses its own package format and the UCI configuration. Do we make a package and a LuCI
      page?
    - Size: one Go binary with Nebula, the server, the TUI, the GUI and MCP is possibly larger than the free flash
      of small routers. Do we make a small build (build tag `agent`: only the agent and Nebula)? Or do we use
      the external mode with the Nebula package of the router?
    - The main use is a router as a subnet gateway or an exit node (10). Which phase?
    - Facts (spike cross-sqlite): the agent with Nebula is approximately 8 MiB (stripped). On mips, a router can
      be an agent, a gateway or a lighthouse, but not a Magrathea node (no SQLite).

### Questions from the readiness review

65. ~~Signer of join descriptors~~: **Decision:** the node key of the node that makes the token, plus a root
    signature over the node key if an offline root exists (refer to 03).
66. ~~Code hosting, CI and the Go module path~~: **Decision:** private Gitea only for git hosting, local checks,
    GitHub later. Module path `github.com/scm2342/magrathea` (ADR-0034).

### Questions from the Phase 0 spikes

67. ~~Service layout on systemd~~: **Decision:** two units, `magrathea-nebula.service` and `magrathea-agent.service`.
    The agent controls Nebula through the control socket. Re-adoption only without a service manager (ADR-0009).

### Questions from the Phase 1 design

68. ~~Default IPv4 network~~: **Decision:** a random /16 in 10.0.0.0/8, without 10.0–10.15, 10.23 and 10.42, and
    without networks in the routes of the host (refer to 15).
69. ~~Passkey step-up for critical changes~~ (11, 16; from Phase 6): **Decided (2026-11-27)** by question 133. Only
    a passkey step-up protects against a compromised credential node (16). When passkeys are available, do we require a
    passkey step-up for the risk class `critical` (CA bundle, nodes, RBAC)? Until Phase 6, password + TOTP is the only
    step-up. Decided now (2026-11-22): keep TOTP until Phase 6; no earlier public-key step-up. The admin selects the
    permitted authentication methods for the network (`auth.methods`, 13); a method that is off has no data in the
    state.
70. ~~Approvals after a rebase~~ (11, 16): **Decision (2026-11-22):** the strict rule of 16. Each approval
    contains the base revision, so each rebase makes all approvals invalid, also when the effects do not change.
    The server rebases automatically; the author signs the rebased change set again, and the approvers approve
    again (one click if the effects did not change). Plan 11 is updated.

### Questions from Phase 1 step 9i (release)

71. ~~Release before the move to GitHub~~ (09, ADR-0034): **Decision (2026-11-23):** step 9i makes a local
    release build: `nix build .#release` (static Linux tarballs, `SHA256SUMS`) and the devshell command
    `release-sign` (minisign). No upload. GitHub Releases and keyless `cosign` come with the move to GitHub and
    CI. Plan 09 is updated.
72. ~~Custody of the release key~~ (09, question 18): **Decision (2026-11-23):** the user makes the minisign key
    offline (`minisign -G`, with a passphrase) and keeps the secret key offline. Only the public key goes into the
    repository (`release/minisign.pub`); the agent binary contains it for the self-update. Agents never see the
    secret key.
73. ~~Version scheme~~ (09): **Decision (2026-11-23):** SemVer from git tags (`v0.1.0`, …; Phase 1 is `v0.1.0`).
    Builds without a release tag have the version `<next>-dev+<commit>`. Plan 09 is updated.

### Questions about the end-user mode (before Phase 2)

74. ~~A single command without systemd~~ (18, ADR-0009): **Decision (2026-11-23):** yes, as an alternative; the
    systemd units stay. `sudo magrathea up [<join file | MGJ1 text>]` joins if necessary, starts Nebula as a child
    process in a new session (ADR-0009, spike re-adopt) and runs the agent in the foreground. `magrathea down` and
    `magrathea status` complete it. Only `up` uses root: Nebula runs as the calling user with only `CAP_NET_ADMIN`,
    the agent as the calling user without privileges. `up` refuses to start while the systemd units are active.
75. ~~State directory of `up`~~ (18): **Decision (2026-11-23):** `~/.local/state/magrathea` of the calling user
    (`SUDO_USER` under sudo; without sudo, `up` stops with a message). The device belongs to this user.
76. ~~Stop of `up`~~ (18, 08): **Decision (2026-11-23):** Ctrl-C, SIGTERM and `magrathea down` stop the agent and
    Nebula: the user must not get a surprise. A crash of the agent does not stop Nebula; the next `up`
    re-adopts it. With systemd, the resilience rule stays: a stop or a crash of the agent never stops Nebula.
77. ~~Installation command~~ (09): **Decision (2026-11-23):** `sudo magrathea install [-server]` makes the users,
    installs the units and the commands, and enables the path units: one command instead of the steps of
    `contrib/`. The units make their directories (`StateDirectory=`, `RuntimeDirectory=`), so the tmpfiles files
    go away. `contrib/` stays for package builders. `install` warns if a state of `up` exists.
    When (74–77): a short step before Phase 2 (roadmap, Phase 1 step 10), because it makes the exit test of
    Phase 1 easier.
78. ~~Uninstallation~~ (09): **Decision (2026-11-23):** `sudo magrathea uninstall [-server] [-purge]` stops and
    disables the units and removes the units, the commands, the sysusers file and the binary. It keeps the state
    directory and the users, so that a new installation continues with the same identity. `-purge` also removes
    the state and the users. On a device, it tells the user to revoke the device (`admin device revoke`). On a
    server node, the state is the network: `-purge` asks for the name of the network (or `-yes`). For `up`:
    `magrathea down -purge` (question 156).

### Questions from the Phase 2 design

79. ~~Order of Phase 2~~ (05): **Decision (2026-11-24):** governance first, in the CLI. Release 0.2: more users,
    roles, invitations, approval mode, risk classes, step-up, four-eyes, the effects in the review. 0.3: the TUI on
    top of it. 0.4: overlay DNS (`split`). 0.5: the MCP server through stdio. The roadmap is updated.
80. ~~Notification of approvers~~ (03): **Decision (2026-11-24):** in Phase 2: a badge in the TUI, pending devices
    first in `admin device list`, an audit event, and the metric `magrathea_devices{state="pending"}` for an alert
    rule. No outgoing connections from the node. A webhook is IDEA-0009.
81. ~~Break-glass for four-eyes~~ (11): **Decision (2026-11-24):** an owner can approve a `high` or `critical`
    change set alone with a signature of the offline root key; audit event and security alert; without an
    offline root, no break-glass path (ADR-0035).
82. ~~DNS without systemd-resolved~~ (10): **Decision (2026-11-24):** Phase 2 supports split DNS only with
    systemd-resolved. Without it, `magrathea status` says that DNS is off and why. The fallback through
    `resolv.conf` comes later if necessary.
83. ~~Scope of the TUI~~ (20): **Decision (2026-11-24):** the daily tasks: the views, device and user actions,
    change sets (approve, reject), the policy edit in `$EDITOR` with the review, and "add device". User creation,
    roles, tokens for other users, profiles, rollback, break-glass and the credential setup stay in the CLI in 0.3.
84. ~~Start of the TUI~~ (20): **Decision (2026-11-24):** only `magrathea tui`. A bare `magrathea` shows the help.
85. ~~"Add device" for a user without a role~~ (20): **Decision (2026-11-24):** an active user without the role
    `owner` or `admin` can create a join token only for the own user, single-use, in the mode `approval`. An admin
    approves the new device (badge, question 80). Owners and admins keep the mode `auto` for their own tokens.
86. ~~Who sets systemd-resolved~~ (21): **Decision (2026-11-24):** `magrathea nebula` runs `resolvectl` for the
    Nebula interface, from the DNS settings that the agent writes into the generation. The agent gets no new
    privilege for it. After spike 0.4a (`CAP_NET_ADMIN` is not enough for resolved): a polkit rule permits only the
    user `magrathea-nebula`, only the resolve1 actions set-dns-servers, set-domains and revert. Without polkit, DNS
    is off. In `magrathea up`, the root parent process sets the link DNS (`plans/spikes/resolved.md`).
87. ~~Address of the stub resolver~~ (21): **Decision (2026-11-24):** the agent listens on its own overlay
    addresses, port 53, with only `CAP_NET_BIND_SERVICE`.
88. ~~DNS of the server nodes in 0.4~~ (21): **Decision (2026-11-24):** no; 0.4 has only the stub resolver of the
    agent with a local cache. The DNS of the nodes comes with the mode `full` (Phase 4).
89. ~~Records in 0.4~~ (21): **Decision (2026-11-24):** the automatic names (A, AAAA), the filtered zone view, and
    admin records A, AAAA and CNAME with priority over the automatic names. SRV, TXT, more zones, reserved names
    and the primary device come later.
90. ~~Tools of the MCP server in 0.5~~ (22): **Decision (2026-11-24):** read, analyze and propose, also join tokens;
    the value of a token never goes to the AI (a local file of the user; the CLI and the TUI show the join text
    after the approval). No debug tools.
91. ~~Approval of an MCP proposal~~ (22): **Decision (2026-11-24):** the author approves it in the CLI or the TUI
    (the approval of the author; the risk rules stay). The change set records the origin (`mcp: <client name>`,
    not verified).
92. ~~`magrathea mcp --local` in 0.5~~ (22): **Decision (2026-11-24):** yes, the state of the own device.
93. ~~Devshell `run-cluster` with MCP~~ (22): **Decision (2026-11-24):** moved to Phase 3, as IDEA-0010.

### Questions from the Phase 3 design

94. ~~Releases of Phase 3~~ (23): **Decision (2026-11-24):** one release, 0.6, with all of Phase 3 (steps 0.6a to
    0.6i).
95. ~~Approval of a new server node~~ (23): **Decision (2026-11-24):** risk class critical; with an offline root, the
    root signs the manifest with the new node; without it, a majority of the voters signs it automatically.
96. ~~Voters and non-voters~~ (23): **Decision (2026-11-24):** configurable. The setting `voter_management` is
    `manual` (default: the admin chooses; voters until `voter_target`, default 3, then non-voters; no automatic
    change) or `automatic` (the leader proposes promotions; an owner or admin approves them).
97. ~~Nodes with different versions~~ (23): **Decision (2026-11-24):** a feature gate: each node reports its versions;
    the leader uses a new command version only when all voters support it.
98. ~~The proposal of the automatic voter management~~ (23): a change set needs a user as its author; a node can
    not be the author. **Decision (2026-11-24):** a recommendation. The leader writes it into the replicated
    state; `node list`, the TUI and the MCP server show it, with an alert (0.6h). An owner or admin applies it with
    one command, as a normal critical change set.
99. ~~The comparison of the issue logs~~ (02, 23, step 0.6e2): **Decision (2026-11-24):** both checks. (1)
    Observation: each lighthouse compares the certificates in its Nebula hostmap with the replicated issue log and
    its own log; a certificate of a cluster CA that no node logged within 10 minutes causes an alert. (2) Content:
    the FSM checks each logged certificate against the state (issuer active, groups and lifetime within the limits
    of the device and its profile) and records a difference as an alert.
100. ~~The enrollment without quorum in 0.6~~ (07, 08 G3, 23, step 0.6e3): **Decision (2026-11-24):** fully in 0.6:
    IP pool leases; a node enrolls with a profile token from its lease with local token counters; it treats its
    queued devices as known (authentication, renewal, configuration) until the cluster has them; it sends the
    queue when quorum returns.

### Questions from the Phase 4 design

101. ~~Releases of Phase 4~~ (24): **Decision (2026-11-25):** two releases: 0.7 routing (subnet gateways and exit
     nodes), 0.8 the settings with layers, advanced mode, the posture report and the DNS mode `full`.
102. ~~Which devices can be a gateway or an exit node~~ (24): **Decision (2026-11-25):** each device that an admin
     assigns, also devices of users. The review shows the groups that the hosts behind the gateway get (24).
103. ~~Risk class of routing changes~~ (24): **Decision (2026-11-25):** high (step-up; four-eyes with two or more
     owners or admins); also the permission of new connections from a site, with a warning in the review.
104. ~~The exit node selection in 0.7~~ (24): **Decision (2026-11-25):** the admin sets the exit mode and the offered
     exit nodes for each profile or group; the user selects with `magrathea exit use <name>|off` (stored on the
     device; also in the TUI).

### Questions from the design of release 0.8 (24)

105. ~~Settings of release 0.8~~ (24): **Decision (2026-11-25):** a first set: the exit node settings, the DNS mode
     with the DNS servers and the search domains, the use of a subnet route, the additional and excluded routes,
     MTU and log level. Relay use, listen port and the underlay ranges come later.
106. ~~The exit node offers of 0.7 and the layers~~ (24): **Decision (2026-11-25):** one model: the offer is the
     profile/group layer of the exit node settings; `SetExitOffer` stays an operation.
107. ~~Conflicts in the profile/group layer~~ (24): **Decision (2026-11-25):** an explicit priority for each group
     setting; on the same priority the profile before the groups, then the group name; the review warns.
108. ~~The DNS servers of the mode `full`~~ (24): **Decision (2026-11-25):** the admin writes the policy rule; the
     review warns when a device in the mode `full` can not reach its DNS server.
109. ~~The posture report~~ (24): **Decision (2026-11-25):** replicated to all nodes asynchronously in batches,
     only the last report of each device.
110. ~~Advanced mode~~ (24): **Decision (2026-11-25):** for the device; each user of the agent socket can turn it on
     after the warning.

### Questions about unmanaged Nebula clients (25)

111. ~~Unmanaged Nebula clients~~ (25): **Decision (2026-11-26):** yes, an exception from the short-lived
     certificates with automatic renewal (01), only behind a gate of the network (off by default; ADR-0036).
112. ~~Their certificate lifetime~~ (25): **Decision (2026-11-26):** default 30 days, at most 90 days.
113. ~~Who gives the public key~~ (25): **Decision (2026-11-26):** the admin enters it; a token flow for the user is
     an idea (IDEA-0012).
114. ~~The formats~~ (25): **Decision (2026-11-26):** both ways: (1) the device makes the key; Magrathea gives the
     certificate and the CA bundle as QR codes and as text, and the lighthouse and the firewall as text; (2) the
     CLI of the admin makes the key and writes one YAML file with all parts, for the import "from file" of Mobile
     Nebula (the key leaves the device of the admin: a conflict, ADR-0036). Also a `nebula.yml` for the Nebula
     CLI.
115. ~~When~~ (25): **Decision (2026-11-26):** release 0.9, before Phase 5 (Android); Phase 5 starts with 0.10.


### Questions from real use

116. ~~Policy rules for the server nodes~~ (17, 08 G7): **Decision (2026-11-26):** a selector `node:<name>`, as source
     and destination; a rule that opens a port on a server node has the risk class high and a warning (a CA host,
     ADR-0002); a feature gate; release 0.9.1. The question: a server node is not a device. Its operational certificate
     has only `mg:member`, so the policy can select it only with `any` (that also selects all devices). An admin
     who runs services on a server node (a lighthouse) can not allow them for some users only. The options:
     (a) a selector `node:<name>` (the node name, as in `<node>.<zone>`), as source and destination; (b) a system
     group `mg:server` for all server nodes; (c) groups of the admin for the nodes (in their certificates); (d) the
     agent as a second device on the same host (two Nebula interfaces in the same overlay network: route conflicts,
     not tested). A rule that opens a port on a server node makes the attack surface of a CA host larger (ADR-0002):
     thus the review gives it the risk class high and a warning. Old nodes do not parse the selector: a feature gate,
     as `route:` (24). **Recommendation:** (a), with the risk class high and the warning, in a small release 0.9.1.
117. ~~Groups of server nodes and of users~~ (26): **Decision (2026-11-26):** the admin gives groups to server
     nodes (into their operational certificates) and to users (the commands for `SetGroupMembers`); ADR-0037.
118. ~~The overlay DNS on the host of a server node~~ (26): **Decision (2026-11-26):** yes, the zone view of the
     node, as on a device (21).
119. ~~Server nodes in the views~~ (26): **Decision (2026-11-26):** the device list, the TUI and MCP show them as
     hosts of the kind "node"; strict outbound for a node; no gateway, exit node or client settings on a node
     (IDEA-0014). Containers or virtual machines are an option, never a requirement.

### Questions about gateways and exit nodes on server nodes (27)

120. ~~A gate~~ (27): **Decision (2026-11-26):** yes: a server node can be a gateway or an exit node only when a gate
     of the network is on; off by default; to turn it on is critical (ADR-0038).
121. ~~Constrained node CAs first~~ (27): **Decision (2026-11-26):** no, IDEA-0004 is not a condition: every node signs
     for all devices and groups, so a constraint can only limit the overlay ranges.
122. ~~The risk class~~ (27): **Decision (2026-11-26):** critical for a route with a server node as a gateway and for
     an exit node on a server node (high for a device).
123. ~~The release~~ (27): **Decision (2026-11-26):** 0.9.5; Phase 5 (Android) stays at 0.10.

### Questions of Phase 5, the Android client (28)

124. ~~Scope of release 0.10~~ (28): **Decision (2026-11-27):** the client only; admin and approver functions in
     Phase 6 (ADR-0039).
125. ~~Minimum Android version~~ (28): **Decision (2026-11-27):** Android 13, API 33.
126. ~~The keys of an Android device~~ (28): **Decision (2026-11-27):** the signing key is ECDSA P-256 in the Android
     Keystore; the Nebula X25519 key is in the app storage, encrypted with an AES key from the Keystore.
127. ~~The Android SDK in Nix~~ (28): **Decision (2026-11-27):** yes; the flake accepts the Android SDK License.
128. ~~Tests of the app~~ (28): **Decision (2026-11-27):** the Go core in the checks on Linux, and an emulator test in
     `check`; a manual test on a phone for each release.
129. ~~Application ID~~ (28): **Decision (2026-11-27):** `io.github.scm2342.magrathea`.

### Questions about the patches of Nebula (ADR-0040)

130. ~~Report the conntrack flaw to upstream~~ (ADR-0040, `third_party/README.md`): a firewall reload that removes the
     rule of a running flow does not stop the flow when the next packet goes in the other direction. The user first
     reviews the flaw and the patch. **Recommendation:** yes, after the review, as a private security report
     (`SECURITY.md` of Nebula), with the unit tests and patch 0001; remove the patch when a release has a fix.
     **Status (2026-12-04, the owner):** not yet; the question stays open until the owner reviewed the flaw and the
     patch. **Decision (2026-12-13, the owner):** the owner reported the flaw to upstream. Patch 0001 stays until a
     release of Nebula has a fix. The fix is the pull request slackhq/nebula#2132 (open on 2027-01-02).

### Questions of Phase 6, frontends on more devices (29)

131. ~~Releases of Phase 6~~ (29): **Decision (2026-11-27):** three releases: 0.11 the local web GUI, 0.12 passkeys,
     0.13 the Android admin functions, the debug mode and `auto-restricted`; the exit test after 0.13 (29).
     Changed (2026-11-27): these move to 0.14; 0.13 fixes the findings of the security review (plan 30).
132. ~~Technology of the web GUI~~ (29, ADR-0025, 09): **Decision (2026-11-27):** pages from the Go server
     (`html/template`, a small JavaScript file of our own), no JavaScript toolchain (ADR-0041; supersedes question 10).
133. ~~Passkey step-up for critical changes~~ (29, question 69): **Decision (2026-11-27):** the setting
     `auth.step_up.critical` = `any` (default) or `webauthn`; `webauthn` is a critical change and is refused while an
     owner or admin has no passkey; the GUI and the TUI recommend it (29).
134. ~~The Android app in Phase 6~~ (29): **Decision (2026-11-27):** the approver functions, the review and approval
     of change proposals, the "add device" QR codes, the passkey login (changed by question 139: with Phase 7); the
     policy stays in the web GUI, the TUI and the CLI.
135. ~~Debug mode on Android~~ (29, 11): **Decision (2026-11-27):** yes, the same as on Linux.
136. ~~End of `auto-restricted`~~ (29, 03): **Decision (2026-11-27):** the device becomes pending (only the
     bootstrap certificate, a notification to the approvers, expiry after 30 days); 03.
137. ~~First release of the web GUI~~ (29): **Decision (2026-11-27):** all admin views and the client view of the
     TUI, and the review of change proposals, in 0.11.

### Questions of release 0.12, passkeys (29)

138. ~~Passkey alone as a login~~ (29, 13): **Decision (2026-11-27):** yes, with user verification
     (`userVerification: required`); without it the server refuses the passkey; a passkey is also a step-up (29).
139. ~~Passkeys on Android~~ (29, question 134): **Decision (2026-11-27):** (a): passkeys on Android come with Phase
     7, with the domain of the public web presence; until then the app uses the password and TOTP; the Android-only
     factor is IDEA-0015. Question 134 changes for the passkey login.
140. ~~Registration of a passkey~~ (29, 13): **Decision (2026-11-27):** in the web GUI, with a session and a valid
     step-up; a name, more than one per user, list and remove (removal with a step-up); the first credentials stay
     password and TOTP, and they stay as the fallback; no attestation (29).

### Questions of release 0.13, the security fixes (30)

141. ~~A process with the session file uses the CLI itself~~ (30, F31): **Decision (2026-11-27):** a setting of the
     network `auth.step_up.each_change` (default off): when it is on, each change set needs a step-up for this change
     set (TOTP or a passkey) at each risk class; for hosts with untrusted AI tools.
142. ~~The order after release 0.13~~ (30): **Decision (2026-11-27):** groups C, D and E of the security review first,
     then the functions of plan 29 (the Android admin functions, the debug mode, `auto-restricted`).
143. ~~Who can query the debug mode~~ (11, 29): **Decision (2026-11-27):** (a): a new role `debugger`; only an owner
     gives it, and it is not part of owner or admin.
144. ~~The debug mode and MCP~~ (11, 22): **Decision (2026-11-27):** (a) by default: the user permits MCP when they turn
     the debug mode on, for this debug session (default no). Configurable on the device: a permanent consent of the user
     (each later debug session permits MCP) instead of the consent for each session.
145. ~~Who can use `auto-restricted`~~ (03, 29, question 85): **Decision (2026-11-27):** (b): owners and admins in their
     tokens and profiles; and the devices of users without a role instead of `approval`, when a setting of the network
     permits it (default off).
146. ~~The debug mode on a service device~~ (11): **Decision (2026-11-27):** a change set, risk class medium (with the
     step-up).
147. ~~The releases of groups C, D and E~~ (30, question 142): **Decision (2026-11-27):** all three groups in one
     release, 0.14 (with the designs of group E: the key lifecycle, backup and restore); the functions of plan 29 in
     0.15.

### Questions of release 0.14, groups C, D, E of the security review (30)

148. ~~The configuration of an agent from one node~~ (30, F28, F09, F06): **Decision (2026-11-27):** (b): the local
     checks (a typed allowlist of the Nebula settings, no older version, the CA bundle from the manifest) and the
     agreement of a second node on the hash of the compiled configuration (with two or more nodes), on by default; the
     admin can turn it off (ADR-0043).
149. ~~The freshness of the manifest~~ (30, F06): **Decision (2026-11-27):** (b): the agent asks two nodes for the
     newest manifest and drops the endpoints of the join descriptor that are not in it; each hour a majority of the
     voters signs a freshness statement; older than 7 days: the agent asks all nodes and alerts (ADR-0043).
150. ~~A factor of the user in the approval~~ (30, F21): **Decision (2026-11-27):** (a): with the policy
     `auth.step_up.critical webauthn`, a critical approval contains a passkey assertion over the approval, checked in
     the FSM; the policy can also include high (a new value).
151. ~~The risk classes~~ (30, F18): **Decision (2026-11-27):** (a): the membership of a group that is a source in the
     policy is high; a join token for another user is high.
152. ~~The feature reports~~ (30, F23): **Decision (2026-11-27):** (a): a ratchet: an enabled feature stays enabled; a
     node without it stops at the next entry that needs it until it is upgraded (changes the rule of question 97).
153. ~~The offline root~~ (30, F10): **Decision (2026-11-27):** (a): `magrathea root init` on the machine of the admin,
     `server init` with the public key, a detached signing flow, a rotation signed by the old root; the old way as an
     option for a lab (ADR-0044).
154. ~~The CA keys of the nodes~~ (30, F12, F29): **Decision (2026-11-27):** (a): a separate signer process with its own
     user and socket, the key in systemd credentials (sealed with the TPM if present), sandboxed units (ADR-0045).
155. ~~Backup and restore~~ (30, group E): **Decision (2026-11-27):** (a): an encrypted backup of the replicated state
     without the keys of the nodes, to age recipients of the admin; a restore makes new nodes with new CAs (ADR-0046).

### Questions of the reset of a host (request of the user, 2026-11-27; refer to 09)

156. ~~A reset command~~ (09): **Decision (2026-11-27):** no new command. `sudo magrathea uninstall -purge
     [-server]` already stops the units and removes the state and the users (a server node asks for the name of the
     network; VM test `plain-systemd`). For the state of `magrathea up` (decision of the user): `magrathea down
     -purge` stops `up` and then deletes `~/.local/state/magrathea`, after a `[y/N]` question (`-yes`: none); as
     root without following the links of the user (F25 of plan 30).

### Questions of the admin functions in the web GUI (29)

157. ~~The release of the admin functions in the web GUI~~ (29, 05): **Decision (2026-11-27):** the user wants them,
     in two steps (the daily admin work, then "Advanced"), in release 0.15, right after 0.14; the functions of
     plan 29 (the Android admin functions, the debug mode, `auto-restricted`) move to 0.16. Moved by question 173
     (2026-11-28): the web GUI admin functions in 0.16, the plan 29 functions in 0.17.

### Questions of the node keys (30, F11c, F11d)

158. ~~The TLS identity of a server node~~ (30, F11d; 02): **Decision (2026-11-28):** (a). Today the node key makes a
     self-signed TLS certificate, and the agents pin its SPKI hash from the manifest. (a) The node key of the manifest
     (the "identity key") signs a short-lived TLS key (for example 30 days); the clients check this chain, so the TLS
     key rotates without a manifest change. (b) A separate TLS key, pinned in the manifest; a rotation is a manifest
     change with two pins during an overlap. Recommendation: (a): less manifest changes (with an offline root, each one
     needs the root), and a leaked TLS key ends by itself.
159. ~~The separate keys of a node~~ (30, F11d): **Decision (2026-11-28):** (a). (a) two keys in the manifest: the
     identity key (node commands, the API, the TLS chain of 158, seals, attestations, freshness) and a vote key (only
     the signatures of manifests); (b) three keys (TLS, API, votes), as in the finding; (c) one key, as today.
     Recommendation: (a) with 158 (a): the vote key changes the trust anchor of the agents, so it is the key to protect
     most (in the signer of ADR-0045, never used for the API); TLS is covered by 158.
160. ~~The rotation of the node keys~~ (30, F11c): **Decision (2026-11-28):** (a). (a) on a command of the admin (`admin
     node rotate-keys <node>`, a manifest change; with an offline root, the root signs), and `node list` warns when a
     key is older than 2 years; (b) automatic each year, as the CA (ADR-0047). Recommendation: (a): an Ed25519 key does
     not expire, and a rotation is necessary mainly after a suspected compromise; an automatic rotation in a network
     with an offline root needs the root each year for each node.
161. ~~The order of F11c, F11d and F12~~ (30): **Decision (2026-11-28):** (a). (a) F11d (the key separation and the new
     manifest format), then F11c (the rotation), then F12 (the signer holds the new keys); (b) F12 first.
     Recommendation: (a): the signer of F12 then holds the final set of keys, and its request formats include the votes
     from the start.
     **Decision (2026-12-20, the owner):** the design first (a plan and an ADR for all items). No implementation and
     no release before the owner approves the design. The design decides between steps and one release.

### Questions of the signer process (30, F12, ADR-0045)

162. ~~The keys of the signer at rest, with rotations~~ (30, F12; ADR-0045, ADR-0047, ADR-0048): **Decision
     (2026-11-28):** (a), ADR-0049. ADR-0045 puts the keys into systemd credentials, but the CA and the node keys now
     change while the node runs, and only root can seal a new credential. (a) A systemd credential holds one wrapping
     key (sealed with the TPM, else with the host key of systemd; made by `magrathea install -server` or the NixOS
     module); the signer encrypts each key file with it (AES-256-GCM), also the new keys of a rotation; the files
     without the wrapping key give nothing. (b) The signer runs as root (with a strong sandbox, no network) and seals
     each new key as a credential. (c) Plain files of the signer user (only the separation of the process, no encryption
     at rest). Recommendation: (a): no process runs as root, the rotations work, and a copy of the data directory is
     useless without the TPM or the host.
163. ~~The checks of the signer~~ (30, F12): **Decision (2026-11-28):** (a), ADR-0049. (a) the signer signs only the
     fixed purposes of the node key and the vote key, makes each certificate itself from a request (it checks the CA,
     the lifetime and the format), writes it into its own issue log, and does not check the state (the server does); (b)
     as (a), and the signer also checks the authorization in a copy of the state. Recommendation: (a): ADR-0045 says it;
     a check of the state would need the state machine in the signer.

### Questions of Phase 7, OIDC (request of the user, 2026-11-28; refer to 05, 13, ADR-0026)

164. ~~The provisioning and the offboarding of OIDC users~~ (05 Phase 7, 13; ADR-0024, ADR-0026): **Decision
     (2026-11-28):** (a), both; the details with the design of Phase 7. with OIDC as a login only, the IdP is asked only
     at a login or an enrollment, and a device renews its certificates with its own keys: a user that the IdP disables
     keeps the access to the network until an admin disables the user in Magrathea too. Groups from claims change only
     at the next login. (a) Both: (1) for each OIDC network, the server keeps the refresh token of each OIDC user and
     refreshes it at the renewals (at most each few hours); when the IdP refuses it (the user is disabled or deleted),
     Magrathea suspends the user and the devices (as F34); it needs no endpoint that the IdP reaches; (2) optional, with
     the public web presence (ADR-0024): a SCIM 2.0 endpoint for Users and Groups, only for the users and groups that
     the IdP manages (never local users, roles, the policy text, the server nodes or the settings); a bearer token for
     each IdP, stored as a hash, with a rate limit; a deactivation and a change of low risk apply at once, a change that
     gives an admin role or a group with critical access is a proposal for a human; each change is in the audit log with
     the actor `scim:<idp>`. (b) Only the refresh check. (c) Only SCIM. (d) Neither (offboarding by the admin).
     Recommendation: (a): the refresh check closes the gap for each OIDC network, also without a public web presence;
     SCIM gives the immediate offboarding and the group sync where the IdP can reach the network. Decide the details
     with the design of Phase 7. Changed by the design of Phase 7 (32, ADR-0053, 2026-11-29): a background task
     refreshes the token of each *user* (one refresher in the cluster), not the renewals; a renewal reads only the
     lapse in the state; the user lapses (the device state `lapsed`), not suspended.

### Questions of the restore from a backup (30, ADR-0046)

165. ~~The credentials after a restore~~ (30, ADR-0046; 07): **Decision (2026-11-28):** (b), ADR-0050. the FSM encrypts
     the credential records (password hashes, TOTP seeds, the OIDC client secret) with the credential key, which only
     the credential nodes have (sealed to their own keys). After the loss of all nodes, the key is lost too, and the
     backup does not have it: after a restore, nobody can log in, also not the owner. (a) The backup also has the
     credential key (encrypted to the age recipients, as the state): the logins work after a restore; a holder of the
     backup and a recipient key can read the password hashes and the TOTP seeds. (b) The backup does not have it: the
     restore makes a new credential key, all users must set their credentials again, and the restore makes a new owner
     invitation (the root signs the restore). Recommendation: (b): a stolen backup with a recipient key then gives no
     credentials; a total loss is rare, and the restore needs the offline root anyway.

### Questions of the migration of a plain Nebula network (request of the user, 2026-11-28; refer to 10, 24, 05)

166. ~~Relays~~ (10, 24; question 105): **Decision (2026-11-28):** (a), ADR-0051, plan 31. Magrathea configures no
     relays; a device behind CGNAT can not reach a device behind another NAT without hole punching. (a) A relay switch
     for each server node (`magrathea admin node relay <node> on|off`, off by default; risk high: more traffic and the
     metadata of who talks to whom): only the nodes with the switch are relays (`am_relay`); the devices get
     `relay.relays` = the overlay addresses of these nodes and `use_relays` when there is one, as new keys of the
     allowlist of `nebulacfg` (the values checked against the relays of the state); the client setting `relay.use` (rule
     `advanced`) turns the use off on a device; later, devices with the profile flag `relay`; (b) each server node is a
     relay; (c) no relays. Recommendation: (a): the admin selects the relays (the user, 2026-11-28: not each server
     node); a relay sees only encrypted packets (ADR-0014 holds).
167. ~~A fixed listen port of a device~~ (10; question 105): **Decision (2026-11-28):** (a), plan 31. `CheckDevice`
     refuses each port other than 0. (a) A client setting `listen.port` and an optional advertised endpoint
     (`lighthouse.advertise_addrs`) for a device, set by an admin only (not by the user; risk medium), for a host behind
     a port forward; (b) no. Recommendation: (a).
168. ~~Stable overlay addresses~~ (15): **Decision (2026-11-28):** (c), both, plan 31. after a reinstall (new keys), a
     host is a new device with a new address, and services that bind to overlay addresses need a change of their
     configuration. (a) "Replace a device": a new join takes over the name, the groups, the owner and the address of a
     revoked device (the old certificates are on the blocklist first); (b) an address in the token (`token create
     -ip4`); (c) both. Recommendation: (a): no free choice of addresses; the reuse stays bound to the same name.
169. ~~A route that is also a local network~~ (24): **Decision (2026-11-28):** (a), plan 31. when a route network (for
     example 192.168.178.0/24) is also the network of a local interface, the route through the overlay can win over the
     local network. (a) The agent sees it and prefers the local network (a higher metric or an `ip rule`, as for
     `routes.excluded`), shows it in `magrathea status`, and a setting forces the route; (b) a flag of the route that
     the admin sets; (c) as today. Recommendation: (a), first reproduced in a VM test.
170. ~~DNS while an exit node is in use~~ (24): **Decision (2026-11-28):** (a), plan 31. with `dns.mode split`, the
     other names go to the resolver of the local network, outside the tunnel. (a) While an exit node is in use, all
     names go to `dns.servers` (the setting `exit.dns`: `servers`, the default when `dns.servers` is set, or `keep`); a
     warning in `magrathea status` without `dns.servers`; the same in the Android app; (b) as today. Recommendation:
     (a): else the queries leak.
171. ~~A declarative join on NixOS~~ (09): **Decision (2026-11-28):** (a), plan 31. (a)
     `services.magrathea.agent.joinFile` (a path, for example a sops secret), `joinName` and a required
     `networkFingerprint`; a oneshot unit joins once when the device has no state; the join refuses a descriptor of
     another network; `magrathea install` gets the same with flags; (b) no. Recommendation: (a): a pinned fingerprint
     replaces the interactive check.
172. ~~A change of the endpoints of a server node~~ (23): **Decision (2026-11-28):** (a), in release 0.15, plan 31. (a)
     a change set for the endpoints (risk critical; the root signs the manifest), with a time where both endpoints are
     in `static_host_map`; (b) an idea for later. Recommendation: (b): there is a workaround (keep the port), and it
     touches the signed manifest and the join descriptors.
173. ~~The release of the items 166 to 171~~ (05): **Decision (2026-11-28):** (a), plan 31; question 157 moves to 0.16
     (the web GUI), the plan 29 functions to 0.17; 172 is in 0.15 too. (a) a release 0.15 for the migration of a plain
     Nebula network (166 to 171, the VM test of a gateway and an exit node on one host, the documentation), then the
     admin functions in the web GUI in 0.16 and the plan 29 functions in 0.17 (this moves the decision of question 157);
     (b) after 0.15 (web GUI) as 0.16; (c) in 0.14 (0.14 comes later). Recommendation: (a): the migration waits for
     these items, and 0.14 stays the release of the security review.
174. ~~The ratchet for the devices~~ (23): **Decision (2026-11-28):** (a), in release 0.16 (plan 23, "Device
     features"). Today the feature gate counts only the server nodes (a feature opens when each
     active node reports it), and the servers make the old formats for old agents too (for example the signature of
     the manifest with the node key for the agents before release 0.14; release 0.15 removes it, because no network
     is in use yet). After the first public release, such formats never go. (a) The server nodes
     stay as today (all nodes; a node without a feature stops at its first entry); the agents report their features
     too, and a device feature opens after a quota of the active devices (default 90 %), a notice (`magrathea
     status`, the GUI and the app on the old devices, an alert to the admins) and a grace period (default 10 days;
     both settings of the network); then the servers stop the old format, and the old devices drop out until they
     update; (b) (a), and also for the nodes: the gate opens after the notice when a quorum of the voters has it (the
     other nodes stop until their upgrade); (c) as today. Recommendation: (a), in release 0.16 or with the first device
     feature that needs it; it needs the update of the agent (question 18). The
     report of a device comes from the client (ADR-0014): a lying device breaks only itself, but many enrolled
     devices could reach the quota early; the admin sets the quota and the grace period.
175. ~~The fixed address of a token in an IP pool lease~~ (07, 31; a bug of release 0.15): **Decision
     (2026-11-28):** (a) and the size of 1/8, in release 0.16. Each server node leases the
     highest free 64 host numbers as its IP pool for the enrollments without quorum (07), and `token create -ip4`
     refuses each leased address. In a `/24`, the first node leases `.191` to `.254`, so the migration with the same
     addresses (question 168) fails for the high addresses (for example `.254` of a gateway). The workaround is a
     network of the next size from the old range (`10.23.42.0/23` for `10.23.42.0/24`): the leases go into the
     upper half. The state machine can not simply ignore the lease: a node in a partition can have given the
     address to an offline enrollment, and only that node knows its queue. (a) Two steps through the state: a token
     with an address in the lease of node N records a release request (with quorum, as each change); N reads it in
     its lease loop (each 10 s), and when the address is not in its local queue, it submits a node command
     `ReleaseLeaseHost`; then the token is made (the CLI waits up to 30 s; when N does not answer: the error "N is
     not reachable"); a new command with its node gate (23); (b) the API forwards the request to N, and N releases
     the address and makes the token (a new RPC between the nodes); (c) the lease does not take the high addresses
     (helps only when the tokens come before the lease); (d) no lease in a network with one voter (helps only until
     a second node joins). Also: the size of the lease does not depend on the network: with 3 nodes in a `/24`, the
     leases hold 192 of 238 device addresses; the lease of a node could be at most 1/8 of the free device addresses
     (1 to 64). Recommendation: (a) and the size of 1/8, in release 0.16, with a failing test first (a `/24`, a lease
     of 64, `-ip4 .254`) and the VM test of the migration with a host at `.254`; the documentation tells the limit
     and the workaround now.
176. ~~The removal of a user~~ (13; found in the migration of a network, release 0.16): **Decision (2026-11-29):**
     a removal makes a tombstone, in release 0.17.0. The user is hidden in all lists, and the login is free for a
     new user. The removal revokes the devices and the open tokens of the user, and deletes the credentials, the
     passkeys, the roles and the group memberships (risk high, with the step-up). Always a tombstone (no real
     delete of an unused user), and no revive. Refer to 13, "Removal of a user".
177. ~~The security review of 2026-11-29~~ (30; `assessment/`, not in git, commit 10c0891): **Decision
     (2026-11-29):** release 0.17.1 (a patch) fixes S-05 (a dummy hash for an unknown login) and S-04 (limits for
     connections and long-polls, a rate limit for the open procedures), and documents S-03 (the recommended setup for
     networks with more than one person) and S-06 (the client checks the length of a password). Release 0.18 is a
     security release: S-01a (a numbered issue log that the signer signs; each node finds a gap) and S-01b (the
     signer refuses a certificate that the state does not know), with a batch of design questions first; the next
     work (Phase 7) moves to 0.19. Accepted: S-02 (the upstream report stays question 130), S-07, P-01 to P-03.
     Refer to 30, "The review of 2026-11-29".
178. ~~The design of the security release 0.18~~ (30, ADR-0052): **Decision (2026-11-29):** S-01b: the signer
     issues only with an entitlement (the device, its name, addresses, groups and Nebula key) that a majority of the
     voters signed; renewals need no quorum. Enrollment without quorum: the voters also sign the profile tokens and
     the IP pool leases; the signer checks the proof of the token. S-01a: a numbered issue log that the signer signs;
     each node reports a gap; an alert when a node issues nothing while its devices renew elsewhere. On by default
     when all nodes have 0.18; an admin can turn it off (critical).
179. ~~The switch of the entitlements and the trust anchor of the signer~~ (30, ADR-0052): **Decision (2026-11-29):**
     the switch is a field of the manifest (as `node config-agreement`): the signer trusts only the manifest, not its
     server. New networks (`server init` of 0.18) have it on; an existing network turns it on once after the upgrade
     of all nodes (`admin node entitlements on`, critical; with an offline root, with the root key). The signer of an
     existing node gets the network fingerprint from an install step (root writes it into the directory of the
     signer: `magrathea install`, the NixOS module); until then it requires nothing, and `node list` shows it.

### Questions of the design of Phase 7 (32; the draft of the user, 2026-11-29; ADR-0053 to ADR-0055)

The user decided these questions in the design draft of Phase 7 (branch `phase7-design`, 2026-11-29). The draft
had the numbers 179 to 204; here each number is one higher (179 was already the switch of the entitlements).

180. ~~The default times of the liveness of an OIDC user~~ (32, ADR-0053): **Decision (2026-11-29):** the refresh
     interval 1 h, the browser check 30 days, the authentication age off, the grace for an IdP that does not answer
     24 h (the secure default; the admin can make it longer, or `unlimited`).
181. ~~The effect of a logout at the IdP~~ (32, ADR-0053): **Decision (2026-11-29):** `sessions` by default (a
     logout token ends the Magrathea sessions of the user); `devices` (also the network: a lapse) with the coupling
     `session`.
182. ~~The effect of a lapse: at once, or at the end of the certificate lifetime~~ (32, ADR-0053): **Decision
     (2026-11-29):** at once (the blocklist). The lapse is soft: the new device state `lapsed`, and a login resumes.
     A fault of the client registration is never a lapse; a brake stops the lapses when many users of one IdP are
     refused in 1 hour.
183. ~~The edge: a subcommand of the one binary, or a separate binary~~ (32, ADR-0054): **Decision (2026-11-29):**
     a subcommand, `magrathea edge` (ADR-0004); the same OCI image.
184. ~~The channel between the edge and the cluster~~ (32, ADR-0054): **Decision (2026-11-29):** the pull relay:
     the nodes poll the edge; no inbound port in the cluster, no secret of the network on the edge.
185. ~~The high availability of the edge in the first release~~ (32, ADR-0054): **Decision (2026-11-29):** one
     replica in Phase 7, with an internal interface for the waiting requests. A later release: more replicas with
     NATS as the shared queue (the chart can deploy it). Kafka and Redis: IDEA-0020.
     **Changed by question 267** (ADR-0064): no external queue.
186. ~~The discovery order for a domain~~ (32): **Decision (2026-11-29):** `https://<domain>/.well-known/magrathea`,
     then `https://magrathea.<domain>/.well-known/magrathea`; no discovery through DNS alone.
187. ~~Request access through `.well-known`: on or off by default~~ (32): **Decision (2026-11-29):** off; the admin
     turns it on for each network.
188. ~~SCIM without OIDC~~ (32): **Decision (2026-11-29):** no: SCIM does not authenticate a person.
189. ~~The expression language of the identity rules~~ (32, ADR-0055): **Decision (2026-11-29):** CEL (`cel-go`)
     in a line format in the style of `.mgpolicy`; one node evaluates, and the result goes into the state.
190. ~~Roles from claims~~ (32, ADR-0055): **Decision (2026-11-29):** yes, as a proposal: a rule can give a role
     (never `owner`); the first time for each user and role, a human approves a proposal with the risk class
     critical; a role that the rule does not give any more goes at once.
191. ~~How the identity rules combine~~ (32, ADR-0055): **Decision (2026-11-29):** `deny` wins; `grant`: the union
     of the groups; `enroll`: the first match; an error of an expression never opens access (an error in `deny`
     denies).
192. ~~The mass brake of SCIM~~ (32): **Decision (2026-11-29):** 10 % of the IdP users, at least 20, in 1 h; the
     admin can change the two values and the time (`scim.mass_limit`); the rest becomes one proposal.
193. ~~The user key of an OIDC user~~ (32): **Decision (2026-11-29):** (`iss`, `sub`) by default; the admin can
     select another claim for each IdP (`key`); the key can not change while the IdP has users; the review warns
     for a claim that can change or move to another person (`email`).
194. ~~The client types at the IdP~~ (32): **Decision (2026-11-29):** confidential (`private_key_jwt` preferred,
     or a secret) and public with PKCE; one to three clients for each IdP (`browser`, `device`, `web`); the server
     is always the only caller of the token endpoint.
195. ~~A device of a user with a profile (15: the owner is a user or a profile)~~ (32, 15): **Decision
     (2026-11-29):** the owner stays the user; the profile gives only the settings of the device and its groups.
196. ~~Liveness and quorum: without quorum, no lapse can be written~~ (32, ADR-0053, 08): **Decision
     (2026-11-29):** the default accepts it (ADR-0002, a written conflict): the renewal reads only the lapse in its
     replica. Configurable: `max_replica_staleness` (it exists) and the new `oidc.max_verdict_age` (default off). A
     refused renewal ends the access only at the end of the certificate.
197. ~~The lapse for an IdP that does not answer~~ (32, ADR-0053): **Decision (2026-11-29):** after the grace
     (question 180). The resume is automatic at the next successful refresh (the default); the setting
     `oidc.unreachable_resume login` makes a login of each user necessary.
198. ~~The RP ID of the Android passkeys is the host of the edge~~ (32, ADR-0054; question 139): **Decision
     (2026-11-29):** accept it for the first release (the session is bound to the device key), and document that
     the operator of the edge is a trusted party for the passkeys.
199. ~~The edge for more than one organization~~ (32, ADR-0054): **Decision (2026-11-29):** one instance for each
     organization; it serves all networks and domains of the organization, and the network is in each relay path.
     An operator for many instances is IDEA-0005.
200. ~~The list of the networks in the discovery document~~ (32): **Decision (2026-11-29):** opt-in for each
     network (`listed`, default off).
201. ~~The TLS of the edge~~ (32): **Decision (2026-11-29):** three modes: the built-in ACME (TLS-ALPN-01 and
     HTTP-01, no DNS-01, a state directory), files, or a proxy that ends TLS (the default of the Helm chart; a
     passthrough is optional). The chart makes an `HTTPRoute` or an `Ingress` and never owns the Gateway.
202. ~~A Helm chart or an operator~~ (32): **Decision (2026-11-29):** the Helm chart only in Phase 7; the operator
     stays IDEA-0005.
203. ~~Invitations~~ (32): **Decision (2026-11-29):** an invitation link without a token for each network with
     OIDC; no list of the networks by the permissions of a user; the app store referrer is IDEA-0019.
204. ~~The edge as a member of the overlay~~ (32, ADR-0054): **Decision (2026-11-29):** the pull relay stays. The
     relay listener and the relay URL are configurable; a membership of the overlay is a deployment that the
     documentation describes with its cost, not a function of the edge.
205. ~~Groups directly from a claim~~ (32, ADR-0055): **Decision (2026-11-29):** `give groups from '<CEL>'`; the
     IdP fills only the groups that the admin marked as IdP-managed (a name in Magrathea and the value of the IdP);
     the other values are candidates that the admin can adopt.

### Questions of release 0.19, which devices are connected (33; request of the user, 2026-11-29)

206. ~~Which devices are connected: the release, the visibility, the default and the precision~~ (33): **Decision
     (2026-11-29):** release 0.19, before Phase 7 (Phase 7 moves to the releases 0.20 to 0.23; a patch release has
     only fixes). The owners, admins and viewers see all devices; each user sees the own devices; only the newest
     time, no history. On by default; an owner or an admin can turn it off for the network (risk high). The precision
     is 5 minutes: each node sends its observations in a batch every 5 minutes; "online" is a device that a node saw
     in the last 10 minutes.

### Questions of the maturity review of 2026-11-29 (30; `SECURITY-AND-MATURITY-REVIEW.md`, not in git)

207. ~~What to do with the maturity review of 2026-11-29~~ (30): **Decision (2026-11-30):** release 0.20 is a short
     hardening release; Phase 7 moves to the releases 0.21 to 0.24. In 0.20: a warning in the documentation and in
     `root init` to keep an offline backup of the root key and its passphrase; a page for the users about the
     security of a network (what the confirmation screen protects, what the operator can see); a command for long
     fuzz runs of all fuzz targets; a chaos VM test; an SBOM of each release (`release sign`). The long fuzz runs and
     the chaos test are not part of `check` (it runs long already): the release procedure runs them every few
     releases. Not now: an external review, a second maintainer, and the report upstream (question 130 stays open).

### Questions of release 0.21, OIDC without the edge (32; spikes S7-3 and S7-4)

208. ~~The size of CEL~~ (32, ADR-0055; spike S7-4: about 6.7 MB, +14 %): **Decision (2026-11-30):** CEL behind a
     build tag: the default build stays one binary with CEL (ADR-0004); a build without the server role can leave
     it out with the tag. ADR-0055 stays; plan 32 has the real size.
209. ~~The limits of the identity rules~~ (32, ADR-0055; spike S7-4): **Decision (2026-11-30):** only typed claims
     (`string`, `bool`, `int`, `list(string)`; no `map`, no `dyn`), sorted list results without duplicates, a cost
     limit of 10⁵ for each evaluation, at most 256 values in a list claim and 256 bytes in a string claim; the
     server refuses a certificate above 1100 bytes (an error for the user and an alert); `oidc.max_idp_groups` 16.
210. ~~An OIDC enrollment without quorum~~ (32, 03, 08; ADR-0052): **Decision (2026-11-30):** without quorum, a new
     device of a known OIDC user gets only the bootstrap certificate and waits as pending; it becomes active when
     the quorum is back (the voters sign its entitlement). The devices that exist renew as before. Voter-signed
     entitlements of OIDC users, for the full function without quorum: IDEA-0021.
211. ~~The IdP secrets and the nodes that talk to the IdP~~ (32, ADR-0050, ADR-0053): **Decision (2026-11-30):**
     the client secret or the `private_key_jwt` key and the refresh tokens are in the state, encrypted with the
     credential key (as the TOTP seeds); only credential nodes exchange codes and refresh tokens, and one of them
     holds the refresher lease; the other nodes forward the OIDC steps to a credential node.
212. ~~The guard of the signer and an OIDC enrollment without quorum~~ (32, ADR-0052; question 210): **Decision
     (2026-11-30):** no rule in the guard. On a node with the guard of the signer, an OIDC enrollment without quorum
     is refused with a clear error; the local queue of question 210 works only on a node without the guard. The full
     function without quorum stays IDEA-0021 (voter-signed entitlements of OIDC users).
213. ~~The rest of release 0.21~~ (32 §11.5): **Decision (2026-11-30):** in 0.21: a profile in an `enroll` rule (a
     device with a user as the owner and a profile, question 195), the groups with `approve` (a proposal for an
     approver), and the IdP-managed groups (`give groups from`, the candidates, adopt). Later: the proposal of the
     brake of mass refusals (in 0.21 an alert; the brake holds until a restart of the node).

### Questions of release 0.23, SCIM and the Android parts (32 §6, §10)

214. ~~SCIM users before the first login~~ (32 §6): **Decision (2026-11-30):** pre-create. `POST /Users` of a person
     who never logged in makes an OIDC user of that IdP (no devices, no credentials); the first login with the same
     IdP account binds to it.
215. ~~The match of a SCIM user to the IdP account~~ (32 §6): **Decision (2026-11-30):** the SCIM `externalId` is the
     value of the key claim of the IdP (Entra ID: the key claim `oid`; Okta: `sub`); `userName` is the login of a new
     user. The documentation names the key claim for each IdP.
216. ~~A SCIM group that Magrathea does not know~~ (32 §6, §7.5): **Decision (2026-11-30):** a candidate, as the
     values of `give groups from` (release 0.21): an admin adopts it as an IdP-managed group. SCIM answers at once.
217. ~~The order of release 0.23~~ (32 §10): **Decision (2026-11-30):** one release: SCIM through the edge (with the
     mass brake) first, then the Android parts (App Links, "Continue in app", the invitation link without a token,
     passkeys). Also the parts of the Helm chart of §8 that 0.22 lacks (`HTTPRoute`, the NetworkPolicy).
218. ~~The Android parts of release 0.23~~ (32 §10, §13; question 217): **Decision (2026-11-30):** not in Phase 7.
     App Links, "Continue in app", the invitation link without a token and the passkeys on Android need spike S7-1 and
     tests on a real phone with a public domain and a Google account. They are IDEA-0022 for a later phase. Release
     0.23 is SCIM and the Helm parts of §8; release 0.24 stays MCP over Streamable HTTP, the web GUI on the server
     nodes and push.

### Questions of release 0.24 (32 §9, §10)

219. ~~Push to the Android app~~ (32 §9; question 36): **Decision (2026-12-01):** not in Phase 7, with the other
     Android parts in IDEA-0022: it needs tests on a phone, and FCM needs a Firebase project of the operator.
220. ~~The web GUI on the server nodes~~ (32 §9; ADR-0026): **Decision (2026-12-01):** not in Phase 7: IDEA-0023. The
     local web GUI, the TUI, the CLI and the Android app stay the admin frontends; a browser without a device key
     needs a new ADR.
221. ~~MCP over Streamable HTTP with OAuth 2.1~~ (32 §9; ADR-0020): **Decision (2026-12-01):** not in Phase 7:
     IDEA-0024 (spike S7-2 first). The stdio MCP server stays. Release 0.24 is not planned: Phase 7 ends with release
     0.23.

### Questions of release 0.24, the topology view (34; request of the user, 2026-12-01)

222. ~~The live paths of the devices~~ (34, ADR-0056): **Decision (2026-12-01):** a network setting, off by default;
     an owner or an admin turns it on (risk high, an audit event). The relay data of the server nodes shows always.
223. ~~Who sees the live paths~~ (34, ADR-0056): **Decision (2026-12-01):** as presence (question 206): `owner`,
     `admin` and `viewer` see all paths; each user sees the paths of the own devices.
224. ~~The history of the live paths~~ (34, ADR-0056): **Decision (2026-12-01):** configurable (the answer of the
     user). Default by the agent: only the current state; an owner or an admin can set up to 7 days (risk high).
225. ~~The order~~ (34): **Decision (2026-12-01):** all three levels in release 0.24; Android and the desktop app
     later; Phase 8 after 0.24.

### Questions of the security assessment of 2026-12-01 (30; `SECURITY-ASSESSMENT.md`, not in git)

226. ~~What to do with the assessment of 2026-12-01~~ (30): **Decision (2026-12-01):** a patch release 0.23.1 (the
     branch `release-0.23`, also on `main`) with the fixes S-01 to S-07 (the debug consent, SCIM, back-channel
     logout, the SCIM token in the relay, the documentation), before the topology view.
227. ~~The hardening of the signer~~ (30, ADR-0052): **Decision (2026-12-01):** release 0.24, with a new ADR: S-08
     (no issue without a verified policy) and S-09 (the clock of the signer, a maximum lifetime that the voters
     authorize). The topology view (34) moves to release 0.25; Phase 8 after it.
228. ~~What to do with the second assessment of 2026-12-01~~ (30; ADR-0052; IDEA-0025, IDEA-0026): **Decision
     (2026-12-01):** release 0.23.1 also gets S-11 (the callback of the edge, from the backlog), S-14 (the queue of
     the edge), S-15 (HSTS) and more documentation in S-07. Release 0.24 also gets S-16 (an OIDC device of a user
     with a role needs an approval: the finding H-1), S-17 (a longer verification code) and S-18. S-19 to S-21 are
     the backlog.
229. ~~S-16: the limit for a new OIDC device of a user with a role~~ (30, ADR-0052; IDEA-0025): **Decision
     (2026-12-01):** a network setting with a strict default. Defaults by the agent: the setting `oidc.role_device`
     with the values `role-waits` (default: the device is active with the mode of the rules; the roles of the user
     have no effect on this device until an approver approves the device, or break-glass), `device-waits` (the
     device waits in the mode `approval`) and `none` (no limit; the review warns, risk critical).
230. ~~0.23.1: old and new versions of the edge and the nodes~~ (30, 32): **Decision (2026-12-01):** no
     compatibility. A 0.23.1 node refuses a relay request with the clear SCIM token. The documentation gives the
     order: the edge first, then the nodes.
231. ~~S-08: a way back to the legacy mode of the signer~~ (30, ADR-0052): **Decision (2026-12-01):** no. A repair
     command on the node sets the pin again from a fingerprint that the admin gives.
232. ~~The signature of the image of the edge~~ (30, 09): **Decision (2026-12-01):** from 0.23.1, `release sign`
     also makes the image tarball of the tag, adds it to `SHA256SUMS` and signs it with the minisign key.
233. ~~The channel for security reports~~ (30): **Decision (2026-12-01):** `SECURITY.md` with the address
     `magrathea@sven.cc` (the answer of the user). Defaults by the agent: a report by email, not in a public issue;
     the supported version is the last release; no promise of a response time (one maintainer).
234. ~~The live paths as a graph~~ (34): **Decision (2026-12-01):** a second drawing on the page Topology, drawn by
     the server as SVG: the server nodes in the center, the hosts on a ring around them (a fixed order: by group, then
     by name). Direct paths are solid lines, a relayed path goes through its relay node, stale paths are grey, the
     reports of the devices are thin lines. Filters by host and by group; the list stays below the drawing.
235. ~~The live paths in the other frontends~~ (34): **Decision (2026-12-01):** `admin paths -dot` (Graphviz), a
     view of all live paths as a table in the TUI, MCP `get_paths` as now (the same data). The Android app later.
236. ~~A faster hostmap read for the live paths~~ (34): **Decision (2026-12-01):** no. The server nodes read the
     hostmap each minute as now; the page shows the age of the data.
237. ~~A state filter for the tables~~ (29): **Decision (2026-12-01):** the owner asked for a filter by state, at
     least for the devices; revoked devices are not interesting. Defaults by the agent: the device lists (web GUI
     Devices and Certificates, the TUI, `admin device list`) hide the revoked devices by default and show their
     number, as `admin user list` hides the removed users; the filter `current`, `waiting`, each state, and `all`
     (the TUI: the key `s` with `current`, `waiting`, `revoked`, `all`). MCP `list_devices` is not changed (all
     devices, with the state). The other tables keep the text filter.
238. ~~The idle limit of devices~~ (35, ADR-0059): **Decision (2026-12-01):** yes, for user devices and service
     devices. A device that did not renew for longer than its limit needs a login of its owner on the device (a user
     device) or the confirmation of an admin (a service device), then it continues without a new join. The value has
     layers: the network default, then the user or the profile, then the device; the most specific value applies.
     Defaults by the agent: the node measures the idle time from the last issued certificate, not before the feature
     gate switched on; `confirm-idle` is risk medium (admin or approver) and is good for one renewal in 7 days.
239. ~~The risk class of a longer idle limit~~ (35, ADR-0059): **Decision (2026-12-01):** a value that is longer than
     the layer above, or `off` under a duration, is risk high (the network default: critical); a shorter value is risk
     low (the network default: medium). The review warns about the longer values.
240. ~~The minimum idle limit~~ (35): **Decision (2026-12-01):** at least 2 × the operational lifetime of the device,
     and at least 7 days.
241. ~~The defaults of the idle limit~~ (35, ADR-0059): **Decision (2026-12-01):** two network defaults instead of
     one: user devices 30 days, service devices `off`.
242. ~~A device that stays on and renews all the time~~ (35, ADR-0059): **Decision (2026-12-01):** a second limit,
     the confirmation limit: a maximum time since the last confirmation, also for an active device, with the same
     layers (network, user or profile, device), risk classes and minimum. Defaults by the agent: one confirmation
     counts for both limits; a warning 14 days before the end; a login of the owner on the device confirms it (the
     node writes the confirmation into the state; the agent needs no session); a user device is a device with an
     owner user (also with a profile); the server nodes, the unmanaged devices and the devices that are not active
     are not included.
243. ~~The defaults of the confirmation limit~~ (35, ADR-0059): **Decision (2026-12-01):** user devices 180 days,
     service devices `off`.
244. ~~The delay of the relay~~ (36): **Decision (2026-12-02):** not in this release: no patch of Nebula now;
     IDEA-0028.
245. ~~The change of a relayed tunnel to direct~~ (36): **Decision (2026-12-02):** not in this release: IDEA-0028.
246. ~~Hole punching on by default for managed devices~~ (36, ADR-0060): **Decision (2026-12-02):** yes: `punch` and
     `respond` on, `target_all_remotes` off, the client setting `punchy` (advanced) to turn it off.
247. ~~The NixOS module: a fixed port and the firewall~~ (36): **Decision (2026-12-02):** yes, `nebulaPort` and
     `openFirewall` with source networks, default off.
248. ~~The hint "should be direct"~~ (36): **Decision (2026-12-02):** yes, in this release; the design of the graph
     later.
249. ~~Upstream~~ (36): **Decision (2026-12-02):** report the behavior and offer the patches of IDEA-0028 after they
     operate here.
250. ~~The release~~ (36): **Decision (2026-12-02):** release 0.28, together with the idle limit (0.28 waits).
251. ~~Close a tunnel in the frontends~~ (36 §3a): **Decision (2026-12-02):** yes, a local function of the device
     through the agent socket with the right of the local settings: one tunnel and all (not the server nodes) on
     Linux (CLI, TUI, web GUI), one tunnel on Android; release 0.28.
252. ~~Question 35 again: the desktop app~~ (37, ADR-0061): **Decision (2026-12-02):** a tray in pure Go in the
     `magrathea` binary, Linux now, before Phase 8; Wails or a helper only for macOS in Phase 8. Question 35 changes
     (plan 13).
253. ~~The window of the desktop app~~ (37, ADR-0061): **Decision (2026-12-02):** the default browser, or a browser
     in the app mode; no embedded web view.
254. ~~The events and the defaults of the notifications~~ (37): **Decision (2026-12-02):** as in the table of plan 37
     §3.3; each event has a switch on the page "Desktop".
255. ~~Quiet hours~~ (37): **Decision (2026-12-02):** not in the first release (the desktop has its own "do not
     disturb").
256. ~~Polling or a new long-poll call~~ (37, ADR-0061): **Decision (2026-12-02):** the long-poll call `WatchStatus`
     in the agent socket now, not polling; polling only as the fallback for an older agent.
257. ~~"A new version is available"~~ (37): **Decision (2026-12-02):** no notification for this now (the feature gate
     of question 174 already says when an update is necessary).
258. ~~The release of the desktop app~~ (37): **Decision (2026-12-02):** after 0.28, before Phase 8: release 0.29.
259. ~~The release of the high findings of SR-2026-12-02~~ (30): **Decision by the agent (auto mode, SR-2026-12-02):**
     S-23 and S-24 (high) in the patch release 0.29.1 (with the two fixes of 2026-12-02 already on the branch) and on
     `main`; the documentation findings S-31, S-42 and S-43 also on the branch (classification.md §6).
260. ~~The release of the medium and low findings of SR-2026-12-02~~ (30): **Decision by the agent (auto mode,
     SR-2026-12-02):** release 0.30 on `main`: S-25 to S-30, S-32 to S-34, S-36, S-38 to S-41 and S-44; S-37 the
     documentation in the round (classification.md §6: medium in the next minor; low when small and safe).
261. ~~The backlog of SR-2026-12-02~~ (30): **Decision by the agent (auto mode, SR-2026-12-02):** S-35 and the code part
     of S-37 go to the backlog of plan 30 (they need a design; low).
262. ~~The scope of IDEA-0005 in release 0.31~~ (38): **Decision (2026-12-02):** finish the chart of the edge
     (cert-manager, the VM test `edge-k3s`); server nodes in Kubernetes and an operator stay in IDEA-0005.
263. ~~The default of the device keys in a systemd credential~~ (38, ADR-0062): **Decision (2026-12-02):** on when the
     device has a TPM2, else plain files; the posture report shows it; not a condition for admins.
264. ~~The info items of SR-2026-12-02 in release 0.31~~ (38): **Decision (2026-12-02):** all: the build hygiene, the
     threat model (plan 39), the fuzz targets of the join texts, and the tests of the Kotlin code.
265. ~~IDEA-0010 (`run-cluster`) in release 0.31~~ (38): **Decision (2026-12-02):** no; the idea stays open.
266. ~~The default scope of `debug service on`~~ (38, S-37): **Decision by the agent (2026-12-02, a small technical
     default):** the scope `state` without `-scope`; `-scope all` for all; an existing consent stays.
267. ~~More replicas of the edge in release 0.31~~ (38, ADR-0064): **Decision (2026-12-02):** yes; the replicas share
     the requests between them (a headless Service, TLS and a shared key); no external queue: NATS, Kafka and Redis
     go (ADR-0054 in part superseded, IDEA-0020 rejected). The default stays one replica, without the headless
     Service, the shared key and the peer rule of the NetworkPolicy (the owner). It changes question 185.
268. ~~The method of ADR-0062~~ (38, ADR-0062): **Decision (2026-12-02):** the method of the signer (ADR-0049): root
     makes two wrapping keys one time (`agent-key`, `nebula-key`), the agent encrypts the keys itself, `magrathea
     nebula` decrypts the Nebula key in memory. A device without a TPM2 seals with the host key of systemd (changes
     the "plain files" of question 263); plain files only without systemd or with `keyProtection = "off"`.
269. ~~The guard of ADR-0063 while the node runs~~ (38, ADR-0063): **Decision (2026-12-02):** yes; each 5 minutes,
     and the node stops its Raft when a newer manifest of the root demotes it.
270. ~~The place of the guided onboarding in the roadmap~~ (40, O-1): **Decision (2026-12-02):** before Phase 8:
     release 0.31 (Linux: steps a to c) and 0.32 (Android, the web GUI, the tray: steps d and e); the onboarding of
     each new platform uses the engine.
271. ~~Who can start a join on a Linux host from the TUI, the GUI or the tray~~ (40, O-2, ADR-0065): **Decision
     (2026-12-02):** the members of `magrathea-users` with the installation; with `magrathea up`, the user who called
     `sudo` (the agent runs as this user, its socket has mode 0700; plan 40 §3.2). Not polkit, not only root.
272. ~~The OIDC flow of Android~~ (40, O-3): **Decision (2026-12-02):** web through the edge first, loopback without an
     edge, the device grant on request (plan 40 §3.3).
273. ~~The content of the QR codes~~ (40, O-4): **Decision (2026-12-02):** links when the network has an edge, else
     `MGJ1:` (plan 40 §3.5).
274. ~~App Links and "Continue in app"~~ (40, O-5, IDEA-0022): **Decision (2026-12-02):** later, in IDEA-0022; only
     `assetlinks.json` in the bundle with step d.
275. ~~The command of the guided onboarding~~ (40, O-6): **Decision (2026-12-02):** `magrathea join` and `magrathea up`
     without an argument; no new command; the flags stay.
276. ~~A pending access request on Android when the app stops~~ (40, O-7): **Decision (2026-12-02):** it continues when
     the app opens again (the request lives 7 days); no new request.
277. ~~The patch release of S-47 (SR-2026-12-02b)~~ (30): **Decision (2026-12-02, the owner):** no patch release
     0.30.1; release 0.31 comes at once and has the fix (the agent first chose 0.30.1 by classification §6).
278. ~~The fixes of SR-2026-12-02b in release 0.31~~ (30, 38): **Decision by the agent (auto mode, SR-2026-12-02b):**
     each fix whose code is in 0.31 goes into the branch `release-0.31` (S-45 to S-51, S-53 to S-68 where the code is
     in 0.31); 0.31 is not released yet, so it is the next minor release (classification §6: high and medium).
279. ~~The fixes of SR-2026-12-02b in release 0.32~~ (30, 40): **Decision by the agent (auto mode, SR-2026-12-02b):**
     all of S-45 to S-68 on `main` (release 0.32).
280. ~~The info items of SR-2026-12-02b~~ (30): **Decision by the agent (auto mode, SR-2026-12-02b):** remarks in plan
     30; the text of C-07 and D-10 is corrected in the round; E-04 goes into plan 39 with the next round.
281. ~~The scope of release 0.33~~ (41): **Decision (2026-12-02, the owner):** the user switch and "Forget network",
     the backlog S-64, E-03, E-04 and E-07, runbooks, webhooks (IDEA-0009) and a minimal agent (IDEA-0029); not the
     upgrade test of more steps.
282. ~~What "disconnect" does~~ (41, ADR-0066): **Decision (2026-12-02, the owner):** Nebula stops and stays off after
     a reboot until the user connects again; the agent keeps running; the admin sees "disconnected by the user".
283. ~~Who may switch, and "always on"~~ (41, ADR-0066): **Decision (2026-12-02, the owner):** the members of
     `magrathea-users` and root; the setting `connection.user_disconnect` (default `allow`) lets an admin forbid it.
284. ~~The guard of "Forget network"~~ (41, ADR-0066): **Decision (2026-12-02, the owner):** the user types the network
     name; Android also asks for the lock of the phone; no step-up of the user.
285. ~~The names in a webhook body~~ (41, ADR-0068): **Decision (2026-12-02, the owner):** IDs and names; the
     documentation lists each field.
286. ~~The format of a webhook body~~ (41, ADR-0068): **Decision (2026-12-02, the owner):** one JSON format with a
     field `text`; other chat products through a relay of the admin.
287. ~~The minimal agent~~ (41, ADR-0067): **Decision (2026-12-02, the owner):** a minimal client only,
     `magrathea-agent`, with tarballs in the release and an option of the NixOS module; no minimal server node.
288. ~~"Forget network" on a gateway or an exit node~~ (41, ADR-0066): **Decision (2026-12-02, the owner):** permitted,
     with a warning in the confirmation; the revocation removes the role.
289. ~~The switch and the idle limit~~ (41, ADR-0066): **Decision (2026-12-02, the owner):** a disconnected device is
     not idle (it renews and reports); the presence shows "disconnected by the user". **Changed by question 292:** the
     disconnect is silent, so a disconnected device can get idle.
290. ~~Polkit and the groups~~ (41, ADR-0069): **Decision (2026-12-02, the owner):** the groups `magrathea-users` and
     `magrathea-settings` stay as a second way (a shipped polkit rule).
291. ~~Polkit for a remote or inactive session~~ (41, ADR-0069): **Decision (2026-12-02, the owner):** the password of
     an admin; a member of `magrathea-users` needs none.
292. ~~The review of ADR-0066 to ADR-0069~~ (41): **Decision (2026-12-02, the owner):** all four accepted, with two
     changes: the disconnect is silent (the agent sends one last report, then no contact with the nodes until the
     connect; the device can get idle; this changes question 289), and the webhook receiver must not be a loopback
     or link-local address (private ranges are permitted). ADR-0068 also says that a node sends the alerts that only
     it sees.
293. ~~Who may forget a host and switch it (P-02 of the review of plan 41)~~ (41, ADR-0070): **Decision (2026-12-02,
     the owner):** the user who joined the host, root and `magrathea-users`; "forget" asks that user for their own
     password; another user of an active session needs the password of an admin.
294. ~~"Always on" with a required exit node (P-09)~~ (41, ADR-0070): **Decision (2026-12-02, the owner):** with
     `exit.mode` `required` or the kill switch on, the default of `connection.user_disconnect` is `deny`.
295. ~~The webhook secret (P-06)~~ (41, ADR-0070): **Decision (2026-12-02, the owner):** only the credential nodes
     can read it and send; a node-local alert goes through a credential node.
296. ~~The record of the amendments (the review of plan 41)~~ (41): **Decision (2026-12-02, the owner):** ADR-0070
     amends ADR-0066 to ADR-0069 with all fixes of the review (P-01 to P-15).
297. ~~Do the long tests guard `release sign`?~~ (14, 30; E-04, S-65): **Decision (2026-12-03, the owner):** not before
     release 1.0. The owner records each run of `fuzz-long` and `vm-test chaos` in plan 14; before 1.0 a missing run is
     a warning of `release sign`; from 1.0.0 on, `release sign` refuses a tag without them (the rule of S-65).
298. ~~The release of S-69 (high; SR-2026-12-03)~~ (30): **Decision (2026-12-03, the owner):** only release 0.33,
     marked as a security release; no patch release 0.32.2 (the recommendation was 0.32.2 for the lease of the
     refresher, and 0.33).
299. ~~The release of the medium findings S-70 to S-75 (SR-2026-12-03)~~ (30): **Decision (2026-12-03, the owner):**
     all in release 0.33 (the recommendation).
300. ~~The release of the low findings S-76 to S-91 (SR-2026-12-03)~~ (30): **Decision (2026-12-03, the owner):** all
     in release 0.33 (the recommendation).

### Questions of Phase 8a, Linux for end users (05; the owner, 2026-12-03)

301. ~~The editor of the NetworkManager VPN plugin~~ (05, Phase 8a): **Decision (2026-12-03, the owner):** no editor:
     only the D-Bus service of the plugin in pure Go (ADR-0004: no cgo). The connection is in the network menu of GNOME
     and KDE (connect, disconnect); its settings come from Magrathea.
302. ~~The distributions of the Linux packages~~ (05, 09): **Decision (2026-12-03, the owner):** Debian 13, Ubuntu 24.04
     (deb), Fedora 43 (rpm) and Alpine (apk). Each one has a VM test that boots the pinned image of the distribution.
     Alpine has OpenRC, not systemd. **Addition (2026-12-03, the owner):** Alpine gets only the minimal agent (an apk
     package `magrathea-agent`, ADR-0067) with an OpenRC service; the agent runs Nebula itself (the mode of `magrathea
     up`). The keys of the device are plain files (mode 0600; no systemd credentials, ADR-0062; the posture report
     shows `key_protection: none`): accepted and documented. A seal to the TPM without systemd is IDEA-0032.
303. ~~The time of the selection of the hosting service (question 17)~~ (09): **Decision (2026-12-03, the owner):** at
     the publication, with the move to GitHub. Phase 8a builds and tests the packages and puts them into the signed
     release (`dist/`, `SHA256SUMS`).
304. ~~The external mode (Nebula of the distribution)~~ (05, 09): **Decision (2026-12-03, the owner; replaced by
     question 305):** opt-in. The default is the bundled, patched Nebula (ADR-0002). The admin of the host can select
     the Nebula of the distribution; the agent checks a minimum version and warns; the posture report shows "external,
     without the patches"; a setting of the network can refuse such devices.
305. ~~The external mode and the Nebula versions of the distributions~~ (05; IDEA-0033): **Decision (2026-12-03, the
     owner):** not in Phase 8; it is IDEA-0033. The agent needs the control socket of Nebula 1.12 (ADR-0009), and the
     selected distributions have older versions (Debian 13 1.9.3, Ubuntu 24.04 1.6.1, Fedora 43 1.10.3, Alpine 3.23
     1.9.7; Repology, 2026-12-03). The packages contain the bundled Nebula.
306. ~~The releases of Phase 8a~~ (42): **Decision (2026-12-03, the owner):** one release 0.34 with all parts (the
     packages, the NetworkManager plugin, the self-update), not three releases (the draft of plan 42 had 0.34 to 0.36).
     **Changed (2026-12-04, the owner):** 0.34 has the steps a to d (the packages for Debian, Ubuntu, Fedora and
     Alpine) and the findings of the review of the GUI; the steps e to g go into 0.35. **Changed again (2026-12-04,
     the owner, question 344):** only step e goes into 0.35; step f goes into 0.36; step g has no release yet.
307. ~~The signature of the packages~~ (42, ADR-0071): **Decision (2026-12-03, the owner):** only the minisign
     signature of `SHA256SUMS`, as the tarballs; no package signature and no new key. Alpine users verify
     `SHA256SUMS` and use `apk add --allow-untrusted` (the recommendation was a signed apk with one more offline key).
308. ~~`apt purge`~~ (42, ADR-0071): **Decision (2026-12-03, the owner):** purge also deletes the state
     (`/var/lib/magrathea`), as `magrathea uninstall -purge`; the documentation and a message say `magrathea forget`
     first.
309. ~~The NetworkManager plugin in ADR-0071~~ (42): **Decision (2026-12-03, the owner):** ADR-0071 has only the
     packages and is accepted; the plugin gets its own ADR (ADR-0072) after its spike.
310. ~~The process model of the OpenRC service (Alpine)~~ (42 §2.4): **Decision (2026-12-03, the owner):** a new root
     supervisor, `magrathea service`: the agent as the user magrathea, Nebula as magrathea-nebula with the group
     magrathea (the users and capabilities of the systemd units); the switch through the file `disconnected` (the
     supervisor stops and starts Nebula, the agent waits). Not the model of `magrathea up` (one user), not two OpenRC
     services (the agent can not stop a service).
311. ~~The kill switch of Android in the app~~ (28): **Decision (2026-12-04, the owner):** the app reads "Always-on
     VPN" and "Block connections without VPN" from its running VPN, shows them, shows the hint only for a switch that
     is off, asks before "Disconnect", warns at "Forget network" and on the join screen when Android started the VPN
     before a join (bug report of 2026-12-04, after "Clear storage"); in release 0.34. The report of the switches to
     the admin goes into release 0.35 (the recommendation).
312. ~~`magrathea install` without polkit~~ (42 §6): **Decision (2026-12-04, the owner):** install refuses a device
     without the polkit daemon (the agent can not stop and start Nebula, and Nebula can not set the overlay DNS), with
     the flag `-without-polkit` to install anyway (a warning names what does not work). Small default (the agent): a
     server node gets only a warning, because only its overlay DNS needs polkit; the edge needs nothing.
313. ~~SR-2026-12-04: the release of S-92 (high)~~ (30): **Decision (2026-12-04, the owner):** only release 0.34, no
     patch release 0.33.3 (the recommendation was 0.33.3 and 0.34).
314. ~~SR-2026-12-04: the release of S-93 to S-102 (medium)~~ (30): **Decision (2026-12-04, the owner):** release 0.34.
315. ~~SR-2026-12-04: the release of S-103 to S-108 (low)~~ (30): **Decision (2026-12-04, the owner):** release 0.34.
316. ~~SR-2026-12-04: the fix of S-100~~ (30, 42): **Decision (2026-12-04, the owner):** the supervisor starts the
     agent and Nebula with `no_new_privs`, the capability bounding set with only the necessary capability and umask
     0027; the read-only system and the system call filter are the accepted limit of Alpine.
317. ~~IDEA-0034: the goal of the declarative configuration~~ (43; IDEA-0034): **Decision (2026-12-04, the owner):**
     all four steps in one design and one release: the canonical document, `magrathea config plan` and `propose`,
     the rules for deletions and the drift report, and the managed scopes (a critical change set marks object types as
     managed by a file; the frontends then refuse direct changes there, except with break-glass). The recommendation
     was the managed scopes as a later part.
318. ~~IDEA-0034, IDEA-0036: who proposes a change set from a file~~ (43, 45): **Decision (2026-12-04, the owner):** a
     new service identity that can only propose change sets (no approval, no read of secrets, a rate limit); CI jobs
     and the OpenTofu provider use it. The approval stays with humans in a Magrathea frontend (the recommendation).
319. ~~IDEA-0034: an approval after a rebase~~ (43, question 70): **Decision (2026-12-04, the owner):** no change of
     question 70: an approval binds to the base revision; a change that is applied first makes it invalid, and the
     tools propose again (the recommendation).
320. ~~IDEA-0035: the targets of the automatic backup~~ (44; IDEA-0035): **Decision (2026-12-04, the owner):** the
     targets and their credentials are in the replicated state, not in the host configuration, so that all admins
     and all nodes see where the backups go (the hosts can have different admins). Three guards: only users with the
     role `owner` approve a change of a target (two different owners when the network has two or more), a new or
     changed target becomes active only after a waiting time with a notice to all owners (they can cancel it), and
     each upload is an audit event. The nodes use the URL rules of the webhooks (ADR-0068); the credentials are
     sealed to the credential key. The recommendation was the host configuration, or named targets on the hosts.
321. ~~IDEA-0035: which node makes the automatic backup~~ (44): **Decision (2026-12-04, the owner):** only the Raft
     leader; the state records the last backup, and each node alerts when it is too old (the recommendation).
322. ~~IDEA-0035: the targets of the first version~~ (44): **Decision (2026-12-04, the owner):** a spool folder, S3
     (and compatible storage; object lock or versioning is the documented secure default) and WebDAV (with a warning:
     the credentials of a node can delete). The recommendation was the spool folder and S3 only.
323. ~~IDEA-0036: the goal of OpenTofu~~ (45; IDEA-0036): **Decision (2026-12-04, the owner):** both: a provider for
     the network configuration and a module that deploys server nodes and the edge (the recommendation).
324. ~~IDEA-0036: the first version of the provider~~ (45): **Decision (2026-12-04, the owner):** a provider at once,
     on the API of plan 43, not first `local_file` and `magrathea config` (the recommendation).
325. ~~IDEA-0036: the place of the provider~~ (45): **Decision (2026-12-04, the owner):** a second Go module in this
     repository, with its own `go.mod`, built and tested by the flake; the `magrathea` binary does not get its
     dependencies (the recommendation).
326. ~~IDEA-0038: a missing acceptance~~ (47; IDEA-0038): **Decision (2026-12-04, the owner):** after a notice and a
     grace period, the device is restricted (it reaches only the server nodes, so that the user can still accept); a
     role holder without the attestation loses the role (the recommendation).
327. ~~IDEA-0038: who accepts~~ (47): **Decision (2026-12-04, the owner):** each user accepts the terms of use and the
     notices once for all devices; each device accepts a grant with its device key, because its agent enforces it
     (the recommendation).
328. ~~IDEA-0038: a debug session under a grant~~ (47, ADR-0022): **Decision (2026-12-04, the owner):** in the limits
     of the grant, an admin starts the session; the device shows a notification, and the user can end it at each
     time. A new ADR supersedes ADR-0022 for this point (the recommendation).
329. ~~A proposer through the edge~~ (43 §6, ADR-0073): can a proposer call `ConfigService` through the edge (ADR-0054),
     or only the API port of the server nodes? **Decision (2026-12-04, the owner):** the recommendation: only the server
     nodes in this design; the edge would see the requests of the proposer. A later idea can add it.
330. ~~The default of a managed scope~~ (43 §7.3): **Decision (2026-12-04, the owner):** the recommendation: each change
     set with a document of an owner or an admin passes a managed scope, so that a human can still propose when the CI
     is down; the option `-only <proposer>` binds a scope to the token of the CI. A conflict of security and resilience
     (ADR-0002), written down.
331. ~~The owner rule for the backup recipients~~ (44 §10, 44-A): should `SetBackupRecipients` also need the approval of
     owners only, and should the uploads to remote targets wait for the waiting time after a change of the recipients
     (the spool and the manual backup continue)? **Decision (2026-12-04, the owner):** the recommendation: yes to both:
     a target and the recipients together are the path of an exfiltration; today one owner and one admin can change the
     recipients.
332. ~~A leader that is not a credential node~~ (44 §10, 44-B): it can not open the secrets of the targets. **Decision
     (2026-12-04, the owner):** the recommendation: it skips the remote targets and gives an alert, with a warning in
     the frontends; voters are credential nodes by default. The other option: it gives the upload to a credential node
     with a lease.
333. ~~Break-glass and the waiting time of a target~~ (44 §10, 44-C, ADR-0035): **Decision (2026-12-04, the owner):**
     the recommendation: a root approval activates a target at once, with the security alert; else a network after a
     restore has no remote backup for 3 days.
334. ~~A check of the upload by a second node~~ (44 §10, 44-D): another credential node reads the metadata (HEAD) of the
     newest object, so that a false record of a compromised leader shows. This needs credentials that can read the
     encrypted objects. **Decision (2026-12-04, the owner):** the recommendation: on by default for S3 and WebDAV.
335. ~~A join of a server node that the root authorized before the VM exists~~ (45 §10): **Decision (2026-12-04, the
     owner):** the recommendation: not in plan 45; the human step with the offline root stays; an idea for later.
336. ~~The GPG signature for the OpenTofu registry~~ (45 §10): the registry verifies providers with GPG; Magrathea signs
     with minisign. **Decision (2026-12-04, the owner):** the recommendation: no registry before the move to GitHub; at
     the move, one more offline GPG key only for the provider, and the release tool signs with both.
337. ~~`FLAG_SECURE` on the native screens of the app~~ (46): the Account screen (the TOTP secret, the recovery codes)
     and "Add a device" (the QR code and the `MGJ1:` text) have none. **Decision (2026-12-04, the owner):** the
     recommendation: add it, in the same release as plan 46 or earlier.
338. ~~A screen lock before the web GUI in the app~~ (46): **Decision (2026-12-04, the owner):** the recommendation: no;
     the session and the step-up protect the changes, and the Admin tab does not ask either.
339. ~~The carrier grant by default~~ (47 §13, C1, question 102): must the owner of a user device agree before an admin
     makes it a gateway or an exit node? **Decision (2026-12-04, the owner):** the recommendation: required by default
     in new networks (ADR-0002), off in networks that exist, with a release note.
340. ~~A restricted device without quorum~~ (47 §4.4, C2): no acceptance can be recorded, so the device stays restricted
     until the quorum is back. **Decision (2026-12-04, the owner):** the recommendation: keep this secure default; the
     runbooks describe it.
341. ~~Access reviews for service devices and debug grants~~ (47 §13, C3): **Decision (2026-12-04, the owner):** the
     recommendation: no; the confirmation limit (ADR-0059) covers service devices.
342. ~~The reason of a break-glass approval~~ (47 §7.3, ADR-0035): when a network requires it, the root approval
     contains a reason; ADR-0077 adds this condition to ADR-0035 (the path never waits for another person). **Decision
     (2026-12-04, the owner):** the recommendation: yes.
343. ~~Two gaps of `magrathea gui` on Linux~~ (30, 46 §4.6): **Decision (2026-12-04, the owner):** record them in plan
     30 (S-109, S-110, medium, plausible) and fix both on `main` for release 0.35, with failing tests first; no patch
     release (the attacker is another user of the same host). The recommendation.
344. ~~The content of release 0.35~~ (05, 42, 46, 47; changes question 306): **Decision (2026-12-04, the owner):**
     release 0.35 has plan 42 step e (the desktop files, AppStream, the packages in the signed release), the Android
     kill switch part 4 (the device reports its settings), plan 46 steps a to f (the web GUI in the Android app), plan
     47 steps a and b (the consent documents: the base and the frontends), E-04 and E-05 of SR-2026-12-04, and a
     security round. Plan 42 step f (the NetworkManager plugin) goes into 0.36. Plan 42 step g (the self-update) has
     no release yet: its design comes with Phase 8b or 8c, because the packages update through the package manager.
     Plan 47 steps c to g have no release yet. The recommendation of the agent; the owner proposed the change.
345. ~~The releases of the findings of SR-2026-12-04b~~ (30): **Decision (2026-12-04, the owner):** all 20 findings
     (S-111 to S-130) are fixed on `main` for release 0.35; no patch release (0.34 does not have the code; S-114 is
     also in the mode `auto-restricted` of release 0.17, a medium finding: the next minor release). The recommendation.
346. ~~`device/consent` enables by itself~~ (30 S-117, 47 §11, 23): **Decision (2026-12-04, the owner):** keep the rule
     of plan 23: the device feature enables by itself (the quota, then the grace period), also in a network without
     documents; then the agents before 0.35 get no certificate. The fix of S-117 is the documentation (the page of the
     server nodes, the update section, the release notes). The recommendation was a feature that waits (held) until an
     admin needs it.
347. ~~A patch release for the version of the Android agent~~ (28, 33): **Decision (2026-12-04, the owner):** the
     patch release 0.35.1 on the branch `release-0.35`: the app reports the version of its core, not `dev` (since
     release 0.19 all Android devices showed `(agent dev)`). The owner: no full `check` for the patch release (the
     tests of `mobile/`, the check `helm-version` and the build of the release APK ran). The recommendation was 0.36.
348. ~~The information in MCP~~ (22, question 28): **Decision (2026-12-04, the owner):** the MCP server shows all
     information that the other frontends (CLI, TUI, web GUI, tray, app) show, except the sensitive fields of plan 22
     ("Parity with the other frontends"). A test makes each new field of a read response a decision: shown in MCP,
     or in the list of the sensitive fields. Release 0.36. The recommendation of the agent.
349. ~~Local credentials for the users of an IdP~~ (32 §2.11, 13, ADR-0002): a user of an IdP could also set up a
     password and TOTP of Magrathea: a second login past the IdP (its MFA, its offboarding). **Decision (2026-12-04,
     the owner):** the network setting `oidc.local_credentials` (`refused`, `permitted`); the credential nodes enforce
     it. Release 0.36. The technical defaults (decided by the agent; plan 32 §2.11): a new network has `refused`; a
     network from an older release keeps `permitted`, and the admin UIs recommend `refused`; the credentials that
     exist stay, but their logins stop; the conflict with the resilience (an outage of the IdP) is written down.
350. ~~The Account screen of the Android app~~ (32 §2.11, 28): the screen offers the setup of a password and TOTP to
     each user without credentials, also to a user of an IdP and to a user without a role (found on a phone,
     2026-12-04). **Decision (2026-12-04, the owner):** release 0.36: no setup for a user of an IdP with `refused`;
     for a user without a role, "This device needs no login" first. The recommendation of the agent.
351. ~~Passkeys of the users of an IdP~~ (32 §2.11, question 133): does `refused` also refuse passkeys? A passkey
     login is also a login past the IdP, but the step-up policy `webauthn` needs a passkey for a critical change.
     **Decision (2026-12-04, the owner):** a user of an IdP keeps passkeys only for the step-up (after a login with
     the IdP), not for the login. The recommendation of the agent.
352. ~~The IdP login in the Android app~~ (32 §2.11, 46 §2.5, 40): with `refused`, a user of an IdP with a role can
     not log in in the app. **Decision (2026-12-04, the owner):** release 0.36: the IdP login for the session of the
     app with a Custom Tab (the same flow as the IdP login of the guided onboarding, plan 40), not in the WebView of
     the web GUI. The recommendation of the agent.
353. ~~Who can switch through the NetworkManager plugin~~ (42 §3.1, ADR-0072, ADR-0069, the spike nm-plugin):
     NetworkManager starts the plugin as root, so the agent does not know the user who switched in the menu of the
     desktop. **Decision (2026-12-04, the owner):** the agent accepts the switch from the plugin; the polkit action
     `org.freedesktop.NetworkManager.network-control` decides who can use the menu; the setting
     `connection.user_disconnect` of the network still applies (the agent enforces it). The documentation says that
     an admin who restricts `org.magrathea.agent.switch` must also restrict NetworkManager. The recommendation of the
     agent. Technical default (the agent): the profile has `connection.permissions` with the user who joined the
     device, as the rule of `SetConnected` (only that user, root and the socket group switch without `switch-other`);
     a device that root joined gets a profile without permissions.
354. ~~A patch release for the idle connections of the agent socket~~ (42 step f, 30 S-80): the frontends of the
     releases 0.33 to 0.35.1 keep their idle connections to the agent socket; a tray reaches the limit of 16
     connections for each user after some minutes, and then each call of the user fails with "unexpected EOF" (found
     by the VM test `nm-plugin`; the fix in `internal/devclient`). **Decision (2026-12-04, the owner):** no patch
     release; the fix comes with release 0.36 (a restart of the tray helps until then). The agent server gets no
     idle timeout (the client and the agent come from the same package).
355. ~~The releases of the findings of SR-2026-12-05~~ (30): S-131 (high) is in code of release 0.36 that is not
     released; S-132 to S-144 (medium and low) have small fixes; S-138 and S-139 are low findings in released code.
     **Decision by the agent (auto mode, SR-2026-12-05):** all in release 0.36 on `main`, no patch release
     (classification §6: a high finding in code that is not released goes into the release that brings the code; a low
     finding with a small and safe fix into the next minor release).

### Questions of the soft release (48; the owner, 2026-12-05)

356. ~~The hosting of the soft release~~ (48 §4, question 17): **Decision (2026-12-05, the owner):** GitHub (the
     recommendation of the agent). The app ID `io.github.scm2342.magrathea` stays.
357. ~~macOS~~ (48 §5, ADR-0011, ADR-0030): **Decision (2026-12-05, the owner):** the owner has a Mac for the tests; no
     Apple Developer Program yet: an unsigned build through a Homebrew tap; notarization after the purchase.
358. ~~The first release~~ (48 §2): **Decision (2026-12-05, the owner):** 0.37 the server nodes on other distributions
     and the automatic backups; 0.38 the public setup; 0.39 macOS; 0.40 plans 43 and 47 (the recommendation of the
     agent). FreeBSD (phase 8b) and Windows after the soft release.
359. ~~The gate of the soft release~~ (48 §6): **Decision (2026-12-05, the owner):** a security round, the long tests,
     and a test of the installation from the public channels. Not in the gate: a website of the documentation, the
     external review, exit tests on real hosts.
360. ~~The server node in the packages~~ (48 §3): a separate package `magrathea-server` (the units of the server, the
     signer and the Nebula of the server; it needs the package `magrathea`), or a role of the package `magrathea`
     (`magrathea install -server` after the package)? **Recommendation:** a separate package: a device does not get
     the units of a server, and the update of a server node is the update of its package. **Decision (2026-12-05, the
     owner):** a separate package `magrathea-server` (the recommendation).
361. ~~The edge on the distributions~~ (48 §3): a package too, or the Helm chart and `magrathea install -server` as
     today? **Recommendation:** as today (the edge usually runs in a cluster); a package later on request. **Decision
     (2026-12-05, the owner):** a package `magrathea-edge` too, in release 0.37, with its VM test on a distribution.
362. ~~The order of the targets~~ of the automatic backups (48 §3, plan 44): **Recommendation:** the spool (a directory)
     and S3 in release 0.37, WebDAV later. **Decision (2026-12-05, the owner):** all three (the spool, S3 and WebDAV) in
     release 0.37.
363. ~~The bot and the Gitea~~ (48 §4): Renovate or Dependabot; the private Gitea as a read-only mirror, or no Gitea?
     **Recommendation:** Renovate (it updates the flake inputs and the Gradle dependencies, Dependabot not all of them);
     the Gitea as a read-only mirror until the first release from GitHub, then no Gitea. **Decision (2026-12-05, the
     owner):** the recommendation.
364. ~~The check of each change~~ (48 §4, ADR-0034): the full `check` needs KVM. **Recommendation:** on each change the
     fast checks (the build, the unit tests, the lint, `govulncheck`) on the runners of GitHub; the full `check` with
     the VM tests on a runner of the owner with KVM (a self-hosted runner, only for changes of members) or with
     `check-remote` on nixbuild.net, before a merge into `main`; a new ADR replaces ADR-0034. **Decision (2026-12-05,
     the owner):** only local, as today: GitHub runs the fast checks of each change; the full `check` stays on the
     machine of the owner before a push. ADR-0034 gets an addition (the fast checks on GitHub), no new ADR.
365. ~~When is the soft release~~ (48 §2)? **Recommendation:** after release 0.39 (macOS); plans 43 and 47 follow in
     0.40. **Decision (2026-12-05, the owner):** after release 0.40 (with the declarative configuration and plan 47).
     **Changed (2026-12-05, the owner):** the soft release after release 0.39 (macOS), before the declarative
     configuration (0.40).
366. ~~The visibility before the soft release~~ (48 §4): a public repository from release 0.38, or a private repository
     with invited users until the soft release? **Recommendation:** private with invited users until the soft release
     (the setup is the same as for a public project: the bot, the check, the advisories); public at the soft release.
     **Decision (2026-12-05, the owner):** private with invited users until the soft release (the recommendation).

#### Release 0.37: the packages magrathea-server and magrathea-edge (42, 48 §3)

367. ~~`apt purge magrathea-server`~~ (42, 48 §3): delete the state of the network (`/var/lib/magrathea-server`,
     `/var/lib/magrathea-signer`), as the device packages do, or keep it and print the command to delete it?
     **Recommendation:** keep it and print the command and a warning: the state is the network (the CA, the devices, the
     history); `magrathea uninstall -purge -server` asks for the name of the network, a package script can not ask, and
     a purge of the last node by mistake deletes the network (ADR-0002). **Decision (2026-12-05, the owner):** delete
     it, as the device packages do (ADR-0071). The conflict of ease of use and resilience (ADR-0002) is written down: a
     purge of the last node by mistake deletes the network; the documentation of the package warns before a purge on a
     server node, and the automatic backups of plan 44 (release 0.37) are the way back.
368. ~~The device agent on a server node and on the host of the edge~~ (42, 48 §3): the package `magrathea` starts the
     agent at the first installation, so each server node would run an agent that did not join. **Recommendation:** the
     scripts of `magrathea-server` and `magrathea-edge` stop and disable the agent when the host did not join as a
     device, and the script of `magrathea` does not start it when the unit of the server or the edge exists; no new
     package layout. **Decision (2026-12-05, the owner):** the recommendation.
369. ~~The dependency of `magrathea-edge`~~ (42, 48 §3): the package `magrathea` (one binary, one update path), or a
     package with its own copy of the binary (the edge alone on a public host)? **Recommendation:** the package
     `magrathea` (with the exact version); the other files of it (polkit, the desktop, NetworkManager) do nothing on
     such a host. **Decision (2026-12-05, the owner):** the recommendation (`magrathea` of the exact version).
370. ~~A guard against an update without a backup and against a downgrade~~ (42, 48 §3): **Recommendation:** only the
     documentation in 0.37, with the automatic backups of plan 44; the binary already refuses a newer state, and a
     refusal in a package script blocks the package manager. **Decision (2026-12-05, the owner):** the recommendation
     (only the documentation).

#### Release 0.37: the automatic backups (44)

371. ~~The rule of the owners on a network with one owner and one or more admins~~ (44 §3.2): plan 44 lets the one owner
     change the targets and the recipients alone; today `SetBackupRecipients` (critical) needs four-eyes (the owner and
     an admin). **Recommendation:** four-eyes stays the floor: with one owner, an admin still approves; with two or more
     owners, the second approver must be an owner (ADR-0002: the new rule adds a requirement and removes none).
     **Decision (2026-12-05, the owner):** the recommendation (four-eyes stays the floor).
372. ~~A change of only the secret of a target~~ (the same location; also the secret again after a restore): does it
     wait the 72 hours (44 §3.3)? **Recommendation:** no waiting time (the owner rule and the notice stay): a new secret
     does not change where the state goes; else a rotation of a key stops the remote backups for three days, and each
     restore needs a break-glass for them. **Decision (2026-12-05, the owner):** the recommendation (no waiting time for
     a new secret at the same location).
373. ~~The risk classes of `SetBackupTarget` and `RemoveBackupTarget`~~ (44): **Recommendation:** a remote target
     critical (as `SetBackupRecipients`: the target and the recipients are the way of an exfiltration; critical brings
     the passkey policy of question 133), the removal and the spool target high. **Decision (2026-12-05, the owner):**
     the recommendation (a remote target critical; the removal and the spool high).

391. ~~The release of the findings of SR-2026-12-05b~~ (30): **Decision by the agent (auto mode, SR-2026-12-05b):**
     S-146 to S-156 and S-159 to S-162 in release 0.37 (the code is not released, or a medium of 0.36 for the next
     minor release); S-157 in release 0.38 (the credential key in the signed manifest is a change of the wire format
     and of the voters: a design first); S-164 in the backlog of plan 30; the findings of the documentation in the
     round.

#### Release 0.38: the public setup (48 §4)

374. ~~Where the friends get the packages and the release files while the repository is private~~ (48 §4, question 366):
     **Recommendation:** a second, public GitHub repository only for the releases and the package repositories (apt,
     dnf, the F-Droid repository) with GitHub Pages (free for a public repository); the code stays private. **Decision
     (2026-12-05, the owner):** no package repositories before the soft release: the friends download the release files
     from the private repository (as invited collaborators); the repositories come with the soft release (public).
375. ~~The key of the package repositories~~ (48 §4): apt and dnf need a GPG signature of the metadata; minisign can not
     do it. **Recommendation:** a new GPG key (ed25519) only for the repositories, offline as the minisign key; `release
     sign` signs the metadata; the public key in the repository and in the documentation. **Decision (2026-12-05, the
     owner):** the recommendation.
376. ~~A personal GitHub account or an organization~~ (48 §4): **Recommendation:** the personal account `scm2342` (the
     app ID `io.github.scm2342.magrathea` follows it; invited collaborators on a private repository cost nothing there);
     an organization later, with a transfer. **Decision (2026-12-05, the owner):** the recommendation.
377. ~~The cache of Nix for the fast checks on GitHub~~ (48 §4, question 364): **Recommendation:** the cache of GitHub
     Actions (free, about 10 GB) through an action for Nix; no paid binary cache (Cachix is free only for public
     repositories). **Decision (2026-12-05, the owner):** the recommendation.
378. ~~The security contact~~ (48 §4, `SECURITY.md`): **Recommendation:** the e-mail address stays; the private
     vulnerability reports of GitHub in addition from the soft release (when the repository is public). **Decision
     (2026-12-05, the owner):** the recommendation.

#### Release 0.39: macOS (48 §5)

379. ~~The tray on macOS~~ (48 §5): the tray of Linux uses D-Bus; a menu bar icon needs the system frameworks of macOS,
     and Magrathea has no cgo (ADR-0004). Options: no tray on macOS in 0.39 (the CLI and the web GUI); calls into the
     frameworks without cgo (`purego`); a small native app. **Recommendation:** a spike of `purego` first; if it is not
     reliable, no tray in 0.39 (the web GUI in the browser), a native app later. **Decision (2026-12-05, the owner):**
     the recommendation (the spike of `purego` first).
380. ~~The rights of the agent socket on macOS~~ (48 §5): no polkit. **Recommendation:** the socket for root and the
     group `admin` (the administrators of the Mac) and the user who joined, as the groups of Linux without polkit
     (ADR-0069); no prompt for a password in 0.39. **Decision (2026-12-05, the owner):** the recommendation.
381. ~~The keys of a device on macOS~~ (48 §5): **Recommendation:** files of root with mode 0600 in 0.39 (as Alpine,
     ADR-0071; the documentation says it); the keychain and the Secure Enclave in Phase 9. **Decision (2026-12-05, the
     owner):** try `purego` (the spike of question 379 also tests the Security framework): if it works, the system
     keychain in 0.39; else files of root with mode 0600.

#### Release 0.40: plans 43 and 47 (48 §2)

382. ~~Consent documents in the network document of plan 43: **Recommendation:** not in version 1~~ (a new version of a
     document makes the people accept it again, and the debug grant needs the approval of an owner); a later document
     version can add them; ADR-0077 "Related ideas" changes to "a later document version". **Decision (2026-12-05, the
     owner):** in version 1: an object type `documents` for the texts and the settings of the documents of the admins
     (not the generated notices); a new text is a new version of the document (the people accept it again); ADR-0077
     "Related ideas" stays.
383. ~~One release or two for plans 43 and 47~~ (48 §2, question 365): **Recommendation:** 0.40 has plan 43 and plan 47
     steps c, d and e; 0.41 has plan 47 steps f and g (role attestations, access reviews, break-glass reasons: the
     governance of organizations, not of friends); the soft release stays after 0.40. **Decision (2026-12-05, the
     owner):** the recommendation (0.40: plan 43 and plan 47 steps c, d, e; 0.41: steps f and g; the soft release after
     0.40). The soft release moved before 0.40 (question 365, changed). Changed by question 424: steps f and g are in
     release 0.40 too.
384. ~~The device features of the grants of plan 47 and question 346~~: by question 346 a device feature enables by
     itself; then 0.40 locks out the older agents (also the macOS agents of 0.39) in networks without grants.
     **Recommendation:** these features stay held until the first document of their type is published. **Decision
     (2026-12-05, the owner):** the recommendation (held until the first document of the type).
385. ~~The format inside the state machine for plan 43~~: the state machine parses the YAML of the document (plan 43
     §8.3), or it compares canonical sections that our own deterministic writer makes, and never parses YAML?
     **Recommendation:** the canonical sections: with the automatic updates of the dependencies (Renovate), a change of
     the YAML library could make the nodes disagree. **Decision (2026-12-05, the owner):** the recommendation (no YAML
     in the state machine).
386. ~~The carrier grant "required by default in new networks"~~ (question 339): the device feature is not enabled in a
     new network. **Recommendation:** a new network starts with `device/carrier-grant` enabled and the document required
     (a new network has no old agents). **Decision (2026-12-05, the owner):** the recommendation.

#### Release 0.39: the tests on the Mac of the owner (48 §5; the owner, 2026-12-05)

387. ~~The Mac as a remote builder~~ (48 §5): **Decision (2026-12-05, the owner):** nix-darwin on the M1 of the owner (a
     laptop only for tests); the Mac is a Nix builder for `aarch64-darwin` in `nix.conf` of the main machine (the Nix
     daemon has the SSH key, outside the sandbox of the agent); the devshell command `check-darwin` runs the macOS tests
     through it, not a part of `check` (the Mac is often off).
388. ~~The server node of the macOS test~~ (48 §5): **Decision (2026-12-05, the owner):** on the Mac itself (a network
     of the test for a short time; it also tests the server on macOS).
389. ~~The levels of the tests on the Mac~~ (48 §5): **Decision (2026-12-05, the owner):** three levels. A: the unit
     tests of the macOS code through the remote builder (`check-darwin`, the agent, at any time when the Mac is on). B:
     the integration tests that need root and no desktop (the server node on the Mac, the launchd daemon, `utun`, the
     overlay ping, `/etc/resolver`, disconnect and connect, the update, the removal), run by the agent (question 390).
     C: the steps that need the desktop session of the owner (the menu bar icon and its menu, the notifications, the
     keychain, the installation from the Homebrew tap with the Gatekeeper behavior, the real network for some days): a
     script guides the owner and writes a report; the owner copies it to `.cache/darwin-test/`.
390. ~~Who starts level B~~ (48 §5): **Decision (2026-12-05, the owner):** the agent, through a test account on the Mac
     with an SSH key that the sandbox of the agent can read (in `~/.cache/magrathea/`), with a forced command: run the
     darwin test of a given build (a path in `/nix/store`) as root and return the report. The key is in practice root on
     the Mac, accepted for a laptop only for tests. The conflict (ADR-0002) is written down: before the Mac joins the
     real network of the owner (level C), the owner removes the test key from the Mac (else the agent could read the
     keys of that device); level B again only after the Mac left the real network.
395. ~~How the frontends check the credential key (S-157)~~ (30, question 391): **Recommendation:** a statement of the
     voters (as the freshness statement, ADR-0043) instead of a field of the manifest: the rotation of the key stays
     automatic, without a signature of the offline root, and the manifest format does not change. **Decision
     (2026-12-05, the owner):** the recommendation (ADR-0078); it replaces "in the manifest" of question 391.

#### Approval requirements for each risk class (50)

396. ~~The parts of a requirement~~ (50 §2): **Recommendation:** `step_up` (none, login, each change, passkey),
     `approvers` (0 to 2), `approver_role` (admin or owner, owner), `approver_step_up` (login, passkey); no third
     approver (a network with more persons can use a group of approvers later). **Decision (2026-12-05, the agent; a
     technical default):** the recommendation.
397. ~~The class of a stronger table~~ (50 §3): **Recommendation:** critical (it changes the control itself), under the
     requirement of before. Alternative: high. **Decision (2026-12-05, the owner):** the recommendation.
398. ~~The way down~~ (50 §4): **Recommendation:** critical under the requirement of before, then a waiting time of 72
     hours with a notice to all owners and admins; each one can cancel it alone. Not the consent of each person (one
     absent person blocks it; two persons can remove the others first). **Decision (2026-12-05, the owner):** the
     recommendation.
399. ~~The guards against a lock-out~~ (50 §5): **Recommendation:** the FSM refuses a table that the network can not
     satisfy, and the removal, the disable or the role change of a person that makes a class not satisfiable; the review
     says why; break-glass stays the way out. **Decision (2026-12-05, the owner):** the recommendation.
400. ~~Break-glass and a lowering~~ (50 §4): **Recommendation:** break-glass replaces the approvers, not the waiting
     time and not the cancel (else the holder of the root key makes the rules weak alone at once). **Decision
     (2026-12-05, the owner):** break-glass replaces the approvers and the waiting time, with the security alert to all
     admins, as for a new backup target (plan 44). The root key should not be with one person: IDEA-0041 (a root of k of
     n persons).
401. ~~The old settings~~ (50 §2): **Recommendation:** `auth step-up-critical` and `auth step-up-each-change` become
     parts of the table; the commands stay and set it; the owner rule stays as the floor of its operations. **Decision
     (2026-12-05, the agent; a technical default):** the recommendation.
402. ~~The waiting time of a lowering~~ (50 §4): **Recommendation:** 72 hours, a setting from 24 to 720 hours in the
     same table (a longer time is the way up, a shorter one a lowering). **Decision (2026-12-05, the agent; a technical
     default):** the recommendation.
403. ~~The release of plan 50~~: **Recommendation:** 0.41 with plan 47 steps f and g (the governance after the soft
     release). Alternative: 0.40. **Decision (2026-12-05, the owner):** before the soft release, in release 0.38.

#### The security round SR-2026-12-06 (30)

404. ~~The release of the findings of SR-2026-12-06~~ (30): **Decision by the agent (auto mode, SR-2026-12-06):**
     S-166 (high) in a patch release 0.37.1 on the branch `release-0.37` (the freshness statement, in v0.37.0) and in
     release 0.38 (also the credential key statement); S-167 to S-174 in release 0.38 (the code is not released, or
     a small and safe low fix); S-175 in the backlog of plan 30 until the soft release (the repository is private);
     S-176 (the documentation) in the round. **Decision (2026-12-06, the owner):** no patch release 0.37.1; S-166
     comes with release 0.38 (the branch `release-0.37` is not released).

#### Release 0.39: macOS (51)

405. ~~Exit node and kill switch on macOS~~ (51 §3): on Linux they use `ip rule`, a routing table, `so_mark` and nftables;
     macOS needs pf and the route socket, a separate design. **Recommendation:** not in 0.39; the agent of a macOS
     device reports that it can not do them, and the review of a change that gives a macOS device an exit node or the
     kill switch shows a warning. **Decision (2026-12-06, the owner):** the recommendation;
     it must be transparent: the device and the review say it.
406. ~~The limit of the system keychain~~ (51, ADR-0080): the system keychain is not bound to the hardware (its key is a
     file of root on the same disk): it protects against a copy of the state folder, not of the whole disk.
     **Recommendation:** the keychain in 0.39 after the tray, with the limit in the documentation. **Decision
     (2026-12-06, the owner):** the recommendation.
407. ~~The keychain and the update on macOS~~ (51, ADR-0081): level C found that an update stops the device (macOS
     gives the items only to the binary that made them; a binary without a signature of Apple changes at each
     version). **Recommendation:** the device keys as files, as on Alpine, until a binary with a Developer ID; not
     `/usr/bin/security` in the access list (each local user could read the keys). Alternative: the old binary gives
     the trust to the new one at each update. **Decision (2026-12-07, the owner):** the recommendation.
408. ~~The long tests in the gate of the soft release~~ (48 §6; it changes question 359): **Decision (2026-12-07, the
     owner):** `fuzz-long` and `vm-test chaos` are not a condition of the soft release; they are conditions of the
     releases from 1.0 on (release/README.md). The owner can run them before.
409. ~~The deadlock of the Raft pipeline~~ (07, 23; third_party/raft-pipeline-deadlock.md): in hashicorp/raft v1.8.0
     the sender of the pipeline of the replication can block forever after its decoder stops; the follower then gets
     no new entries, and the shutdown of the leader hangs. The check found it in a unit test. **Decision (2026-12-07,
     the owner):** the patch release 0.39.1 before the soft release, made on `main`: Magrathea turns the pipeline off
     (Raft then sends each `AppendEntries` and waits for the answer), and a bug report in `third_party/` keeps the
     bug for a later report upstream.

#### The security round SR-2026-12-08 (30)

410. ~~The release of S-177 and S-178~~ (30): two high findings of one compromised server node (A6), also in release
     0.39.1: a seal time far ahead stops the state machine of the cluster (S-177); one node ends the TOTP login of all
     local users (S-178). **Decision by the agent (auto mode, SR-2026-12-08):** the patch release 0.39.2 on the branch
     `release-0.39` (from `v0.39.1`) and `main`, behind the gate `check/fixes-0.39.2` (classification §6: high).
411. ~~The release of the other findings of SR-2026-12-08~~ (30): the agent decided (auto mode): S-179 to S-185 in
     release 0.40, S-186 to S-188 (P-DOC) in the round on `main` (classification §6). **Decision (2026-12-08, the
     owner):** all findings of the round in the patch release 0.39.2 (a clean start for the next release), behind the
     same gate `check/fixes-0.39.2`.

#### Windows (52)

412. ~~The Windows versions~~ (52 §2): Windows 10 has no support from Microsoft since 2025-10-14. **Decision
     (2026-12-08, the owner):** Windows 11 is the target; Windows 10 is "not tested".
413. ~~The product key in the test image~~ (52 §5.1): a key in the image is readable by each local user through the Nix
     store. **Decision (2026-12-08, the owner):** no key; the test VMs run without activation.
414. ~~The test environment of Windows~~ (52 §5, ADR-0082): the owner has no Windows machine. **Decision (2026-12-08,
     the owner):** VMs on the host of the owner from an image that Nix makes from the ISO of the owner and keeps in the
     store; no WSL2, no Windows machine.
415. ~~The transport of the agent socket~~ (52 §4): the frontends dial a Unix socket. Windows has AF_UNIX (from Windows
     10 1803) with the peer process (`SIO_AF_UNIX_GETPEERPID`); the ACL of the socket file controls the connect. A named
     pipe is the usual way of Windows (`GetNamedPipeClientProcessId`, the ACL of the pipe), but all clients need a
     second transport. In both cases the agent gets the SID of the peer from the token of its process, and it keeps the
     process open during the check (no reuse of the process ID). **Recommendation:** AF_UNIX with the ACL and the SID
     from the token; a named pipe only if the spike finds a problem. **Decision (2026-12-08, the owner):** the
     recommendation. **Change (2026-12-17, by the condition of the decision):** the spike windows-peer found the problem
     (a virtual service account can not open the process of a peer): a named pipe with impersonation (ADR-0088).
416. ~~The users of the agent socket on Windows~~ (52 §4): on Linux and macOS these are root, a group of administrators
     and the user who joined. On Windows an administrator without elevation has the group Administrators only as a "deny
     only" SID (UAC). **Recommendation:** SYSTEM, the members of Administrators with an elevated token (as `sudo`), and
     the user who joined (by SID); a frontend without elevation of an administrator acts as a normal user. Alternative:
     each member of Administrators, also without elevation (no UAC prompt, but each program of an administrator can then
     change the device). **Decision (2026-12-08, the owner):** the recommendation.
417. ~~The processes on Windows~~ (52 §4): wintun needs the rights of an administrator; on Linux the agent and Nebula
     run as separate users with few rights. **Recommendation:** two services: `MagratheaAgent` runs the agent as a
     virtual account (`NT SERVICE\MagratheaAgent`, no rights of an administrator; it owns the state); `Magrathea` runs
     `magrathea service` as LocalSystem: Nebula and the DNS keeper, started and stopped by the switch of ADR-0066. The
     code that runs as LocalSystem is the code that runs with `CAP_NET_ADMIN` on Linux (the conflict of ADR-0002, as on
     macOS). Alternative: one service as LocalSystem for all (simple, but the agent then has all rights). **Decision
     (2026-12-08, the owner):** the recommendation.
418. ~~The device keys on Windows~~ (52 §4): **Recommendation:** DPAPI with the scope of the machine and the service SID
     in the ACL of the file: it protects against a copy of the state folder, not against an administrator or a copy of
     the whole disk; the protection `dpapi` in the posture; the TPM (through TBS, with `go-tpm`) as a later step.
     Alternative: the TPM in the first release (more work; the TPM of each machine must operate); or files, as on macOS
     (question 407). **Decision (2026-12-08, the owner):** the recommendation.
419. ~~Exit node, kill switch and the DNS mode full on Windows~~ (52 §4): Windows needs routes to wintun and WFP filters
     for the kill switch (the WFP code of Nebula and of wireguard-windows is a model). **Recommendation:** as on macOS
     (question 405): not in the first Windows release; the device says it, and the review warns. Alternative: in the
     first release (the largest single part of the work). **Decision (2026-12-08, the owner):** the recommendation.
420. ~~The order after the soft release~~ (52; plan 48, ADR-0030): ADR-0030 has Windows before FreeBSD; plan 48 has
     FreeBSD and Windows both "later". **Recommendation:** Windows first (the workstations of the admins, ADR-0030);
     FreeBSD after it. **Decision (2026-12-08, the owner):** the recommendation. Replaced by question 479 (2026-12-15):
     OpenBSD, FreeBSD, then Windows.

#### The conference field test of 2026-12-08 (24, 49)

421. ~~Two bugs of the field test~~ (24, 36): on `laptop`, (1) the DNS of an exit node did not fall back with the
     routes: without the kill switch, the traffic went directly after 30 seconds without the exit node, but all names
     still went to `dns.servers`, which a captive portal blocks; (2) each device reports all its underlay addresses
     (also of virtual interfaces, ULAs and NAT64 addresses of private IPv4 addresses), and Nebula logs an `ERROR` at
     each handshake to an address that it can not reach. **Decision (2026-12-08, the owner):** both fixes in the
     patch release 0.39.2.

#### The security round SR-2026-12-09 (30)

422. ~~The releases of the findings of SR-2026-12-09~~ (30): S-189 to S-214; all but S-195 are in code of release 0.40
     only; S-195 (medium) is also in 0.39.2. **Recommendation (classification §6):** all into release 0.40 on `main`;
     no patch release (no critical, and the high findings are not in a released version); S-205 partly backlog.
     **Decision by the agent (auto mode, SR-2026-12-09):** the recommendation.
423. ~~The versions of the carrier grant and of the locked settings~~ (47 §6.2, §6.3): the plan has one document of
     each type for the network, but the text that Magrathea makes names the routes and exit nodes (or the locks) of one
     device, and a new route makes a new version. **Recommendation:** a version for each device: one document of each
     type, and for each device a generated version whose hash covers the device ID and its roles or locks; it is not
     in `document_versions`; the acceptance keeps the accepted roles or locks; the compiler and the agent offer and
     apply only those. **Decision (2026-12-09, the owner):** the recommendation, in release 0.40.
424. ~~Plan 47 steps f and g in release 0.40~~ (47, 48; changes question 383): a full check takes about two hours, and
     each release needs one, a security round and an upgrade test. **Recommendation:** release 0.40 also has plan 47
     steps f and g; the order is 47 e, f, g, the security round of the release, one full check. **Decision
     (2026-12-09, the owner):** the recommendation. There is no separate release 0.41 for plan 47.
425. ~~The releases of the findings of SR-2026-12-09b~~ (30): S-215 to S-242; all are in code of release 0.40 only (no
     critical, no high). **Recommendation (classification §6):** all into release 0.40 on `main`; no patch release.
     **Decision by the agent (auto mode, SR-2026-12-09b):** the recommendation.
426. ~~The page Advanced of the web GUI~~ (53, release 0.40.1): one page of about 10,000 px with 14 sections.
     **Recommendation:** a contents list with links and a list "Needs attention" at the top; each section collapses,
     closed by default, open when it needs attention or a value is not the default; the warnings stay visible.
     **Decision (2026-12-10, the owner):** the recommendation.
427. ~~The connection state first in all frontends~~ (53): **Recommendation:** the TUI and the web GUI show the
     connection first on "This device" (also on a device that can not disconnect); the title of the tray keeps the
     state and adds the count of the items that need attention. **Decision (2026-12-10, the owner):** the
     recommendation.
428. ~~The menu of the tray~~ (53; the exit nodes that a tray host did not show): **Recommendation:** a stable
     structure (all items always there, disabled when not possible), in groups (the connection, Magrathea, "Forget
     network…", "Quit"); "Notifications…" becomes "Desktop settings…". **Decision (2026-12-10, the owner):** the
     recommendation.
429. ~~One verb for the closing of a tunnel~~ (53): **Recommendation:** "Reconnect" in the labels of all frontends
     (the CLI command `tunnel close` stays). **Decision (2026-12-10, the owner):** the recommendation.
430. ~~The keys of the TUI~~ (53): **Recommendation:** `D` asks before it turns on the debug mode (off without a
     question); the exit node on "This device" moves from `x` to `e`, so that `x` is "reject" in each view.
     **Decision (2026-12-10, the owner):** the recommendation.
431. ~~The questions of the CLI~~ (53): **Recommendation:** `[y/N]` accepts `y` and `yes`; the questions go to
     stderr; a refusal names `-yes`. An admin change without a terminal and without `-yes` still applies in 0.40.1,
     with a note on stderr. **Decision (2026-12-10, the owner):** the recommendation. Open for 0.41: refuse such a
     change without `-yes`, and an exit code of its own for "proposed". **Scope (2026-12-10, the owner):** in 0.41.
     Done (0.41): the CLI refuses an admin change, an approval or a rollback without a terminal and without `-yes`
     (`config manage|unmanage` and `consent backup-key attest` got `-yes`); a change that became a proposal that
     waits for approvals ends with the exit code 3 (`change rebase` and `config propose` only propose: 0; S-251).
432. ~~The notification of a debug session always on~~ (53): **Recommendation:** always on (security). **Decision
     (2026-12-10, the owner):** no; it stays a choice on the page Desktop.
433. ~~A shape for the icon "disconnected"~~ (53): **Recommendation:** a slash in the icon. **Decision (2026-12-10, the
     owner):** no; the icons stay.
434. ~~A search in the documentation~~ (22, release 0.40.1; the suggestion of the owner, 2026-12-10): the AI tool and
     the user find a flag, a setting or an error text without reading all pages. **Recommendation:** the read tool
     `search_documentation` in `magrathea mcp` (also `-local`) and `magrathea docs search`, one function in
     `internal/userdocs` (words in one section or RE2, `prefix`, `limit` at most 50); in 0.40.1 as an exception to
     "no new function" (read only, data of the binary). **Decision (2026-12-10, the owner):** the recommendation.
435. ~~The full tunnel on a path with packet loss~~ (24; the report of the slow API, 2026-12-10): without the kill
     switch, the full tunnel falls back only after 30 s without a tunnel to the exit node (`fallbackAfter`); a tunnel
     with packet loss that still exists does not fall back, and the traffic and the DNS stay on the bad path. A fallback
     sends the traffic outside the tunnel (a security choice, ADR-0002), and a shorter limit makes roaming flap.
     **Recommendation:** not in a patch release; for 0.41, measure the loss to the exit node (the answers of the
     forwarder of the DNS mode full, or a probe) and show it in the status and the tray first; a fallback on loss only
     as a choice of the admin, off by default.
     **Decision (2026-12-10, the owner):** in 0.41: the measurement and the display (the recommendation).
     **Changed (2026-12-10, the owner):** not in 0.41; back to the ideas (IDEA-0045). The method needed a decision:
     Nebula 1.12 has no loss value and no probe in its `Control`; a probe with the test packets of Nebula needs the
     first feature patch of Nebula (ADR-0040), and the forwarder of the DNS mode full measures only in that mode.
436. ~~An agent that did not run the new binary after `nixos-rebuild switch`~~ (09; the owner, 2026-12-10): the unit
     `magrathea-agent.service` named the new binary, but the agent that ran (started one second before the new system)
     still had the old code, until `systemctl restart magrathea-agent`. A possible cause: `magrathea-agent.path`
     started the service from the old unit during the switch. **Recommendation:** reproduce it in the VM test
     `upgrade` (a check that the running agent has the version of the new system after the switch: the agent
     reports a build ID in its status); then fix the module (for example `restartTriggers` with the package).
     **Decision (2026-12-10, the owner):** in 0.41 (the recommendation; not in 0.40.1, the owner).
     Done: the cause is the stop before the activation: the path units start the stopped services again from the old
     units. The module sets `stopIfChanged = false` (a restart after the activation); the VM test `upgrade` checks the
     binary of each running service after the switch, without a restart by hand.
437. ~~The forwarding of the other interfaces~~ (54 §5, S-243 of plan 30): when Magrathea turns on the forwarding of a
     gateway or an exit node, the host also forwards between its other interfaces. A drop of that traffic is
     secure, but stops Docker, libvirt or LXD when they start later on the same host (the drop of Magrathea wins).
     **Recommendation:** release 0.41: the drop only when Magrathea turned the forwarding on, a flag of
     `magrathea nebula` for the old behavior, a warning in the status when the drop counter increases, and a note
     in the documentation of gateways and exit nodes. Not in a patch release (a change of the behavior).
     **Decision (2026-12-10, the owner):** the recommendation.
438. ~~The firewall modes of a host~~ (54 §3, IDEA-0043): **Recommendation:** two modes, `managed` (default, as now) and
     `protect` (Magrathea writes only the drops that protect: the site block, the input limit, the kill switch; the
     host admin writes the accept, the NAT and the forwarding), a flag of `magrathea nebula` that only root
     changes, and `magrathea gateway rules` to show the rules. No mode without rules of Magrathea in 0.41
     (ADR-0002).
     **Decision (2026-12-10, the owner):** three modes: `managed`, `protect` and `off` (Magrathea writes no rules;
     the host admin is responsible also for the protections). ADR-0002: `off` is the less secure option that the
     admin can select; the default stays `managed`; the frontends show `off` as a warning of the device.
439. ~~The firewall mode in the frontends~~ (54 §3): **Recommendation:** the agent reports the mode; the device views
     of all frontends show it when it is not `managed`. The network can not change it.
     **Decision (2026-12-10, the agent; a small default):** the recommendation; `off` is a warning.
440. ~~The diagnosis of a drop of another table~~ (54 §4): **Recommendation:** the keeper reads the ruleset and the
     status names a base chain of another table with the policy `drop` on a hook that the routes or the exit node
     need; a warning of the device in all frontends. In both modes.
     **Decision (2026-12-10, the owner):** yes, in both modes, but without sensitive details: the status and the
     frontends get only the hook and the kind ("another firewall of the host drops on the hook forward"), not the
     names of tables and chains, not rules or addresses. The details only on the host: in the log of `magrathea
     nebula` and with a local command as root.
441. ~~The local hooks~~ (54 §6, IDEA-0044): **Recommendation:** a separate service `magrathea hooks` (root, off by
     default) that watches the agent and runs `/etc/magrathea/hooks.d/*` with the event in `argv[1]` and as JSON
     on stdin; only files that root owns in directories that root owns and that nobody else can write; a timeout of
     30 s; the events `connected`, `disconnected`, `exit-changed`, `addresses-changed`. The agent stays without
     privileges.
     **Decision (2026-12-10, the owner):** the recommendation.
442. ~~Gateways and exit nodes on hosts that are not Linux~~ (54 §10; the owner, 2026-12-10): FreeBSD (phase 8b),
     OpenBSD (the request of a beta tester), macOS. **Recommendation (the proposal of the owner):** in their first
     release, Magrathea does not change the firewall, the forwarding or the NAT there: the mode is always `off` (the
     other modes refused), and the host admin sets all with the local hooks (pf). The Nebula firewall still
     enforces the policy. Conditions: the frontends show `off` as a warning; the documentation names the rules that
     protect (the site block, the input limit) with a pf example, marked "not tested"; the events of the hooks have
     the data for the rules (the overlay interface and networks, the networks of the routes, NAT or routed, the exit
     node) and an event when the routes change; the hook service runs also with rc.d.
     **Scope (2026-12-10, the owner):** not in 0.41; the question stays open.
     **Decision (2026-12-13, the owner):** the recommendation is the rule for all hosts that are not Linux. No release
     yet: a later release decision gives the first platform (not 0.44).
443. ~~The releases of the findings of SR-2026-12-10~~ (30): S-244 to S-260; no critical, no high; all in code of
     release 0.40.1 or of `main` (0.41). **Recommendation (classification §6):** all into release 0.41 on `main`; no
     patch release of 0.40. **Decision by the agent (auto mode, SR-2026-12-10):** the recommendation.
444. ~~The package repositories of the soft release~~ (48 §4, §6; 09; questions 302, 374, 375): plan 09 names a hosted
     service (Cloudsmith, packagecloud, Gemfury); question 375 decided an own offline GPG key that `release sign`
     uses for the metadata. Neither is implemented. **Recommendation:** static apt and dnf repositories (Nix makes the
     metadata; `release sign` signs it with the key of question 375) on GitHub Pages of the public repository; Alpine
     keeps the files of the release (question 302); no hosted service (no new account, the key stays offline, the
     release files stay the source). The own F-Droid repository later. The Homebrew tap: the repository
     `scm2342/homebrew-magrathea` with the formula of `release homebrew`.
     **Decision (2026-12-12, the owner):** the recommendation (release 0.42).
445. ~~The releases of the findings of SR-2026-12-12~~ (30): S-261 to S-279; one high (S-261, the risk class of the
     documents after the operations; since 0.35 and 0.40). **Recommendation (classification §6):** S-261 needs the
     gate `check/fixes-0.42` (a change of a result of the state machine), so not a patch release 0.41.1: release
     0.42, marked as a security release, at the end of this round; the medium and the small low findings also into
     0.42; S-273 into the backlog. **Decision by the agent (auto mode, SR-2026-12-12):** the recommendation.
446. ~~The freshness of the package repositories~~ (30 S-271; 09; 39): the signed metadata has no end of validity,
     so who can write `gh-pages` can serve an older signed state. A `Valid-Until` closes it, but the offline key must
     then sign the metadata again before the end (for example each 60 days); if the owner does not, apt refuses the
     repository on each host. **Recommendation:** no `Valid-Until` now: an accepted risk (the attacker needs the
     GitHub account and gets only an older signed release, no own package); the `Date` of apt is the time of the
     commit (two releases of a day differ, apt refuses an older one after a newer one); `doc/installation.md` says
     that the repositories do not prove the newest release; plan 39 has the row. Again when a second person can sign.
     **Decision by the agent (auto mode, SR-2026-12-12):** the recommendation.
447. ~~The changes that MCP does not propose~~ (55 §3, 22, 11): MCP missed about 56 proposals of the CLI.
     **Decision (2026-12-13, the owner):** MCP proposes each change of the CLI, except the guard rails of MCP itself
     and the commands of the offline root (the list of plan 55 §3: the authentication, the approval requirements, the
     roles, the identity rules and role-device, the trust of the nodes and the root, `token create -replace`,
     `device revoke -local`); the rules of plans 22, 11, 43, 44 and 47 stay. The recommendation of the agent.
448. ~~The TUI for all functions~~ (55 §4, 20): **Decision (2026-12-13, the owner):** all functions of the CLI in the
     TUI too, except a passkey and the offline root (not possible in a terminal): generic screens for each admin area,
     with forms from one description of the operations that the CLI and the TUI share, and key screens by hand for the
     documents, the debug mode, the network configuration, the monitor and the settings of this device. The
     recommendation of the agent.
449. ~~The release of the parity~~ (55 §9, 05): the recommendation was 0.43 for the bug and the web GUI, 0.44 for MCP
     and 0.45 for the TUI. **Decision (2026-12-13, the owner):** all of plan 55 in release 0.43.
450. ~~The releases of the findings of SR-2026-12-13~~ (30): S-280 to S-293; two high (S-280, the proposals of a user
     without a limit; S-281, the kill switch after a reboot in the documentation). **Recommendation:** all fixes in
     0.43, marked as a security release: S-280 changes a result of the state machine (the gate `check/fixes-0.43`), a
     patch release can not make it (§6 high); S-281 is only documentation, and a patch release 0.42.2 would change no
     host. S-291 (low, the binding of the stub to the interface) to the backlog; the kill switch at boot (the rest of
     S-281) to the backlog. **Decision by the agent (auto mode, SR-2026-12-13):** the recommendation.

#### After release 0.43 (05)

451. ~~The signatures of the commits and the tags~~ (48 §6; release/README.md): the ruleset of `main` requires
     verified signatures of the commits; the commits of the agent have none (the sandbox has no keys), and each push
     bypasses the rule. **Decision (2026-12-13, the owner):** the owner signs the release tags with gitsign; the
     other rules of signatures go (no signatures of the commits).
452. ~~The status of ADR-0073, ADR-0076 and ADR-0077~~: implemented and released (0.35, 0.40), but "Proposed".
     **Decision (2026-12-13, the owner):** Accepted.
453. ~~The releases of the findings of SR-2026-12-13b~~ (30): S-294 to S-301; no critical or high. **Recommendation:**
     all in 0.44 (not tagged yet; S-294 is a regression of the fix of S-273 in 0.44, and S-294 and S-299 change a
     result of the state machine: the gate `check/fixes-0.44`). **Decision by the agent (auto mode, SR-2026-12-13b):**
     the recommendation.
454. ~~The releases of the findings of SR-2026-12-13c~~ (30): S-302 to S-315; 1 high (S-302), 3 medium.
     **Recommendation:** all in 0.45 (not tagged yet; the soft release; S-302 and S-303 change a result of the state
     machine: the gate `check/fixes-0.45`). **Decision by the agent (auto mode, SR-2026-12-13c):** the
     recommendation.
455. ~~The image of the edge in a public registry~~ (05, 09; ADR-0033 deferred it while the repository was private):
     **Recommendation:** `ghcr.io/scm2342/magrathea-edge` in 0.46: `release publish` pushes the signed tarball with
     skopeo (only version tags), the release records the digest, the docs and the Helm chart pin the digest; keyless
     cosign later. **Decision (2026-12-13, the owner):** the recommendation, for 0.46.
456. ~~The warnings of the OpenSSF Scorecard~~ (05): six Go vulnerabilities at the level of the modules; one in the
     main module (etcd v3.6.4, not called), five only in the old `go.mod` files of `spikes/`. **Recommendation:** the
     etcd update in 0.46, the spikes current or deleted, Renovate for each Go module. **Decision (2026-12-13, the
     owner):** in 0.46; delete the spikes (those that a check still uses: refer to 05).
457. ~~Post-quantum backup recipients~~ (05; ADR-0046, ADR-0074): age 1.4 deprecates X25519 recipients (not
     post-quantum); an encrypted backup at a remote target is the case "store now, decrypt later". age does not mix
     hybrid and X25519 recipients in one file. **Recommendation:** accept hybrid recipients, keep X25519 with a
     warning. **Decision (2026-12-14, the owner):** there are no relevant backups in the field: post-quantum only for
     a new setting (with a gate); existing X25519 recipients still work with a warning until the admin replaces them.
458. ~~The TUI on charm v2~~ (05, 20): bubbletea, bubbles and lipgloss v1 are deprecated (v2 at `charm.land`).
     **Recommendation:** an idea for later. **Decision (2026-12-14, the owner):** in 0.46.
459. ~~The releases of the findings of SR-2026-12-14~~ (30): S-316 to S-330; 1 high (S-316), 3 medium.
     **Recommendation:** all in 0.46 (not tagged yet; S-316 changes a result of the state machine: the gate
     `check/fixes-0.46`; thus 0.46 is a security release and 0.45 gets no patch release). **Decision by the agent
     (auto mode, SR-2026-12-14):** the recommendation.

#### Kubernetes Services in the overlay (56)

460. ~~The identity of a Kubernetes Service in the overlay~~ (56 §3; ADR-0085): a gateway with routes to the
     ClusterIPs (IDEA-0006 level 1; the ranges of clusters are often the same), a gateway with virtual overlay
     addresses, or a device for each Service. **Recommendation:** a device for each Service: a proxy pod with its own
     certificate, address, name and groups. **Decision (2026-12-14, the owner):** the recommendation.
461. ~~The enrollment of the proxies~~ (56 §5): the ServiceAccount tokens of the cluster, or a profile token of the
     operator. **Recommendation:** the ServiceAccount tokens, with the keys of the cluster pinned in the state; no
     secret of Magrathea in the cluster. **Decision (2026-12-14, the owner):** the recommendation. The binding to the
     profile and the groups comes from the cluster object and the publication, not from a CEL rule (56 §5.4; the
     agent).
462. ~~The names of the Services~~ (56 §7): **Recommendation:** in the overlay zone below a cluster label,
     `<svc>.<ns>.<cluster>.<zone>` (never `svc.cluster.local`); a short name below the label by annotation; a name
     directly in the zone only from a list of the cluster object or with an approval; no forward to the cluster DNS.
     **Decision (2026-12-14, the owner):** the recommendation.
463. ~~The replicas of a proxy~~ (56 §9.4): **Recommendation:** one replica, Kubernetes starts it again. **Decision
     (2026-12-14, the owner):** one replica, if a later change to "the admin selects the number for each Service" is
     not difficult. It is not: a publication has a list of devices, and a service name has the addresses of all of
     them.
464. ~~The publications inside the scope of a cluster~~ (56 §6; ADR-0085): the operator must publish a new Service
     without a person, but a proposer (43) can only propose. **Recommendation:** a cluster is a new principal; inside
     the scope of its cluster object (namespaces, groups, names, limit) a publication applies without an approval;
     `PutK8sCluster` is critical; a name directly in the zone outside `zone_names` is a proposal. **Decision
     (2026-12-14, the owner):** the recommendation, and a setting `publish` of the cluster object: `auto` (the
     default) or `approval` (each publication inside the scope is a proposal).
465. ~~The data path of the proxy~~ (56 §9.2): the user-space stack of Nebula (the package `service` of upstream Nebula
     1.12, gvisor, IDEA-0031), or a TUN device with `NET_ADMIN`. **Recommendation:** the user-space stack: no
     capabilities, the Pod Security Standard `restricted`, one process. A spike first checks the throughput. TCP
     needs no patch; `Listen` of the package accepts only TCP, so UDP needs a patch or a TUN device. **Decision
     (2026-12-14, the owner):** the user-space stack; TCP first, without a patch; a UDP port gets the condition
     `ProtocolNotSupported`; a UDP listener for the package goes upstream, and UDP comes when upstream has it (a patch
     of ADR-0040 only if necessary). No TUN mode.
466. ~~The device keys of a proxy~~ (56 §9.3): **Recommendation:** a Secret for each proxy, readable only by its
     ServiceAccount; a restart needs no server node. The other option (keys only in memory, a new enrollment at each
     start) needs the quorum for each restart. **Decision (2026-12-14, the owner):** both, a setting `proxy_keys` of
     the cluster object; the Secrets of a cluster are often not well protected, so the default is `memory` (the agent
     selected it, ADR-0002: the secure option first, the admin can select `secret`).
467. ~~The namespace of the proxies~~ (56 §3, §10): **Recommendation:** the namespace of the operator
     (`magrathea-system`): the admins of the namespace of a Service can then not read the keys of its proxy or make
     tokens of its ServiceAccount. The other option, the namespace of the Service, gives the namespace admins the
     control of the proxy. **Decision (2026-12-14, the owner):** the recommendation.
468. ~~The groups of a Service~~ (56 §8): **Recommendation:** the annotation `magrathea.io/groups`, only with groups
     from the list of the cluster object; each device also has the groups of the profile of the cluster. **Decision
     (2026-12-14, the owner):** the recommendation.
469. ~~A restart of a proxy without quorum~~ (56 §5.5, §9.3): with `proxy_keys: memory`, each restart of a proxy pod is
     an enrollment, and restarts are normal in Kubernetes. **Recommendation:** a node issues for the new key of an
     existing publication without quorum (the signer checks the token, question 471); the blocklist entry of the old
     certificates follows with the quorum; the certificates of a cluster profile have a short lifetime (1 day). The
     other option: a restart waits for the quorum, and the admin selects `proxy_keys: secret` for more resilience.
     **Decision (2026-12-14, the owner):** the recommendation.
470. ~~The scope of a cluster for each namespace~~ (56 §4, §7.2, §8): all namespaces of a cluster share the names below
     the cluster label and, in the first draft, the list of groups. One namespace can then take the short name or
     the group of another one. **Recommendation:** `namespaces` is a list of entries (a name or `*`), each with its
     groups and its short names (names or patterns; none by default). The default name `<svc>.<ns>.<cluster>.<zone>`
     needs no entry. For a cluster of one team: one entry `*` with `*`. **Decision (2026-12-14, the owner):** the
     recommendation.
471. ~~The signer checks the ServiceAccount token~~ (56 §5.5; ADR-0052): in the first draft only the server process
     checks it, so a compromised server process (A6) can enroll a proxy for each publication. **Recommendation:** the
     voters sign the cluster object and each publication; the signer checks the token against the signed keys and
     issues only then. A6 can then only take the device of a proxy that enrolls at its node at that time. Not
     possible with `jwks_url` (the signer does not fetch keys). **Decision (2026-12-14, the owner):** the
     recommendation. Thus no `jwks_url` in plan 56 (the agent).
472. ~~A proxy and `any`~~ (56 §11.1): `any` is each device with an operational certificate, so each rule with `from
     any` admits a proxy whose keys an attacker has. **Recommendation:** the certificate of a proxy has the group
     `mg:service` and not `mg:member`; `from any` then does not admit it; the invariants give `mg:service` only the
     API port of the server nodes. The destination `any` (`to any`) still includes the proxies. The other option: only
     the warning in the review. **Decision (2026-12-14, the owner):** the recommendation.

#### Release 0.47: plan 56 (05, 56)

473. ~~The release of plan 56~~ (05, 56 §14): all five steps (a to e) in one release, or the state, the token check
     and the proxy first. **Recommendation:** all of plan 56 in 0.47, then a security round at the end: one release
     with a usable feature. **Decision (2026-12-14, the owner):** the recommendation.
474. ~~The status of ADR-0085~~ (56): **Recommendation:** Accepted now: questions 460 to 472 are decided, and the plan
     has a release; a later change of the design needs a new ADR. **Decision (2026-12-14, the owner):** the
     recommendation.
475. ~~UDP ports of a Service~~ (56 §9.2): the package `service` of Nebula has only a TCP listener. **Recommendation:**
     TCP only in 0.47; the agent writes the UDP listener and a pull request text, and the owner sends it upstream.
     **Decision (2026-12-14, the owner):** TCP only in 0.47, and no pull request now. A UDP port gets the condition
     `ProtocolNotSupported`; UDP is a later step.
476. ~~The spike of the user-space stack~~ (56 §9.2, §14): question 464 said "a spike first". **Recommendation:** the
     spike measures the throughput against the TUN mode, and the agent stops when it has less than half of it.
     **Decision (2026-12-14, the owner):** no gate for now: step c starts without the spike; a measurement can follow
     later.
477. ~~The releases of the findings of SR-2026-12-15~~ (30, 56): S-331 to S-360; 4 high (S-331 to S-334), 12 medium,
     14 low. **Recommendation:** all in 0.47 (the code of plan 56 is only in 0.47, which is not tagged; no patch
     release of 0.46). **Decision by the agent (auto mode, SR-2026-12-15):** the recommendation.
478. ~~Add the attacker A11 (a compromised Kubernetes cluster, plan 39) to the standard of the security round~~
     (`.claude/skills/security-round/classification.md` §1 and the rows of §3) (30, 39, 56): the list of §1 is closed
     at A10, so the reviewers rated the findings of a cluster against A3, A4 or A9. **Recommendation:** add A11 with the
     rows of A9 (high: a capability beyond the scope of the cluster object). **Decision (the owner, 2026-12-19):** the
     recommendation; A11 is in §1 and in the row "high" of §3 of the classification.

#### OpenBSD and FreeBSD (57)

479. ~~The order of the remaining stage 3 platforms~~ (57, 52; ADR-0030, question 420): **Decision (2026-12-15, the
     owner):** OpenBSD first (the request of a beta tester), then FreeBSD (both in one plan when it makes sense), then
     Windows. NetBSD only after a request. ADR-0086 supersedes ADR-0030. The agent: one plan (57) and one release for
     both BSDs; OpenBSD goes first in each step, and FreeBSD follows in the next release only when it blocks.
480. ~~A server node on OpenBSD and FreeBSD~~ (57 §4.2): `magrathea server` with the signer and its rc.d services.
     **Recommendation:** not in the first release; only the device, with the gateway through the hooks. A server node
     follows after a request. **Decision (2026-12-15, the owner):** the device and the server node in the first
     release. Without systemd, the wrapping key of the signer is a file (ADR-0049); the review warns.
481. ~~`pledge(2)` and `unveil(2)` on OpenBSD~~ (57 §4.1): **Recommendation:** yes, in the first release, for the
     agent only (no root; its state folder, its socket and the network). Not for Nebula (the TUN and the routes) and
     not for the hook service (it runs the programs of the host admin). **Decision (2026-12-15, the owner):** the
     recommendation.
482. ~~DNS of the zone on OpenBSD and FreeBSD~~ (57 §4.1): the systems have no resolver for each domain as
     `/etc/resolver` of macOS. **Recommendation:** when `unbound` runs with its control socket, `magrathea nebula`
     adds a forward zone at runtime (`unbound-control forward_add`; removed when Nebula stops; no file changes). Else
     it changes nothing, and the status says that the names of the zone do not resolve on the host; the documentation
     has the lines for `unbound.conf` and `unwind.conf`. **Decision (2026-12-15, the owner):** the recommendation.
483. ~~The release of plan 57~~ (05, 57): **Decision (2026-12-15, the owner):** OpenBSD and FreeBSD in the next
     release, 0.48 (all steps of plan 57 §6, then a security round before the tag).
484. ~~The releases of the findings of SR-2026-12-15b~~ (30, 57): S-361 to S-381; no critical, no high, 5 medium
     (S-361 to S-365), 14 low, 2 info. **Recommendation:** all in 0.48 (the code of plan 57 is only in 0.48, which is
     not tagged); the code part of S-366 (a value `host` for a node without a TPM) into the backlog. **Decision by the
     agent (auto mode, SR-2026-12-15b):** the recommendation.
     **Decision (2026-12-15, the owner, a change):** S-366 completely in 0.48 (the value `host` for a seal without a
     TPM, with a warning); S-363 as the recommendation (the documentation, `gateway rules` reads the file of the node,
     not tested); S-371 the watchdog in 0.48; S-370 the status file in 0.48.
485. ~~The Windows test image outside the Nix sandbox~~ (52 §5.1, ADR-0082): in the Nix sandbox, the first stage of
     Windows Setup hung (the spike windows-vm); outside the sandbox, the same installation completed each time. Options:
     more work on the sandbox, or the devshell command `windows-image` outside the sandbox (the image in
     `.cache/windows/image`; the runs outside the sandbox too). **Recommendation:** outside the sandbox now.
     **Decision (2026-12-16, the owner):** outside the sandbox now; a new attempt in the sandbox at a later date (the
     derivation `windowsTests.image` stays for it; plan 52 §5.1).
     **Change (2026-12-17, the owner agreed to the new attempt):** two builds of `windowsTests.image` in the Nix
     sandbox completed (686 and 671 seconds), and the spike runs as the derivation `windowsTests.runs.spike`. The image
     and the runs are again in the Nix sandbox (ADR-0082 as at the start); `windows-image` and `windows-run` stay as
     a fallback. The causes of the hang: the warm reset of QEMU and a firmware that waited for an event of the QEMU
     monitor (plans/spikes/windows-vm.md).
486. ~~The releases of the findings of SR-2026-12-17~~ (30, 52): S-382 to S-402; no critical, no high, 8 medium
     (S-382 to S-389), 13 low. **Recommendation:** all in 0.49 (the code of plan 52 is only in 0.49, which is not
     tagged; S-383 is older, a medium for the next minor release); the documentation in the round; S-399 to S-402 (low,
     not small) into the backlog. **Decision by the agent (auto mode, SR-2026-12-17):** the recommendation. **Changed
     by the owner (2026-12-17):** the small ones of the backlog also go into 0.49: S-400, S-401 and S-402 are small;
     S-399 stays in the backlog (not small: the user of a pipe client is known only after its first data, so a separate
     pipe for the administrators is necessary).

#### The WireGuard bridge (58; IDEA-0050; the owner, 2026-12-18)

487. ~~The WireGuard range~~ (58 §2, ADR-0089): the pool of a bridge must be outside the overlay networks (the spike
     `wireguard-bridge`). **Recommendation:** one WireGuard range for the network; each bridge gets a `/24` of it.
     **Decision (2026-12-18, the owner):** the recommendation.
488. ~~The key of a WireGuard peer~~ (58 §2, ADR-0089): **Recommendation:** both ways, as for unmanaged devices: the
     client makes the key (recommended), or the frontend makes it and shows the configuration once; the server nodes
     never see a private key. **Decision (2026-12-18, the owner):** the recommendation (MCP never makes a key: a
     technical default of the agent).
489. ~~Who adds a WireGuard peer~~ (58 §6, ADR-0089): **Recommendation:** a user for themselves up to a quota, an
     admin also for others; each peer is high with step-up. **Decision (2026-12-18, the owner):** the
     recommendation (the quota `wireguard_peers_per_user`, default 3: a technical default of the agent).
490. ~~The next step after the spike~~ (58): **Recommendation:** a plan and an ADR (Proposed), no release.
     **Decision (2026-12-18, the owner):** the recommendation (plan 58, ADR-0089).
491. ~~A bridge on a server node~~ (58 §6, ADR-0038): a server node has the CA keys and the signer; a bridge has a
     public WireGuard port and the traffic of other devices. **Recommendation (first):** not in the first release.
     The owner asked why: a small network with one server node has no other host with a public address. **Changed
     recommendation:** yes, in the first release, behind the gate of ADR-0038 (`admin node routing on`), class
     critical; the review warns. Kernel WireGuard answers only to known keys, and the forwarding is the same as of a
     gateway or an exit node on a server node. **Decision (2026-12-18, the owner):** the changed recommendation.
492. ~~IPv6 addresses of the WireGuard peers~~ (58 §2): each device of Magrathea has an IPv4 and an IPv6 address; the
     zone has A and AAAA records. With IPv4 only, a peer gets AAAA answers that it can not use (slow fallbacks, or
     errors), and it can not reach a service on an IPv6 overlay address only. **Recommendation (first):** IPv4 only.
     **Changed recommendation:** dual stack in the first release, as the devices (the same host number; an IPv6 pool
     for each bridge); the spike `wireguard-bridge` W8 passed with IPv6. **Decision (2026-12-18, the owner):** the
     changed recommendation.
493. ~~The release of plan 58~~ (05, 58): **Recommendation (first):** the owner decides it when the roadmap after
     Phase 8 is set (Phase 9 first). **Recommendation (2026-12-18, the owner started a new release):** plan 58 in
     release 0.50, with S-291 and S-399 of the backlog (plan 30); nothing else, because plan 58 is large.
     **Decision (2026-12-18, the owner):** the recommendation. ADR-0089 is Accepted.
494. ~~The groups of a WireGuard peer~~ (58 §2, ADR-0089): **Recommendation:** only the group `wireguard:<bridge>`, so
     that the policy names the peers on purpose. **Decision (2026-12-18, the owner):** a setting. The setting is on
     the offer (decided by the agent): `-groups none` (default, the recommendation) or `-groups inherit` (also the
     groups of the owner; the review warns).
495. ~~The Nebula identity of a WireGuard bridge~~ (58 §2, §3, ADR-0090; the review of the design, 2026-12-18, M2 and
     M4): with the identity of its host, each rule that permits the host also permits each peer of the bridge, and on a
     host with unsafe networks the compiler gives each outbound rule `local_cidr: any`. **Recommendation:** an own
     identity: a second Nebula instance with its own certificate (only the pools, only the system group
     `mg:wireguard-bridge`), as the proxies of ADR-0085. **Decision (2026-12-18, the owner):** the recommendation.
496. ~~Exit nodes can send as a WireGuard peer~~ (58 §2, ADR-0090; the review, M3): the certificate of an exit node
     has `0.0.0.0/0` and `::/0`, and a `cidr` rule matches only the source address. **Recommendation:** the exit nodes
     get only the public ranges in their certificates (behind a gate of the certificates); the WireGuard ranges must be
     outside the public ranges; a route must not overlap a WireGuard range. Alternatives: a Nebula patch, or accept the
     risk. **Decision (2026-12-18, the owner):** the recommendation.
497. ~~The traffic of a peer outside Nebula~~ (58 §3, ADR-0090; the review, M1): a packet of a peer to the bridge host,
     to its local network or to another peer of the same bridge does not go through the Nebula firewall.
     **Recommendation:** the agent drops each packet from `wg0` that does not go to the Nebula device of the bridge
     identity or to the DNS of the pools; no traffic between peers in the first release; no bridge in the firewall
     modes `protect` and `off`. **Decision (2026-12-18, the owner):** the recommendation.
498. ~~Who approves a WireGuard peer~~ (58 §2, §6, ADR-0090; the review, M9): with `-groups inherit` a user adds a peer
     with the groups of the user without an admin; an unmanaged device needs an admin. **Recommendation:** an approval
     for each peer with `-groups inherit`, self-service with `-groups none`. **Decision (2026-12-18, the owner):** a
     setting of the offer: `-approval admin|none`, default `admin` (the approval mode `approval` of plan 03). `any`
     never selects a peer as a source (decided by the agent).
499. ~~More names for a Kubernetes Service, and their sources~~ (59 §3, ADR-0091): a gateway controller serves many
     web sites behind one Service. **Recommendation:** a list of names in an annotation of the Service, and the
     routes of the Gateway API, read by the operator; no provider for external-dns, no Ingress and no own CRD in the
     first step (IDEA-0053). **Decision (2026-12-18, the owner):** the recommendation; the Gateway API has a switch
     (decided by the agent: the field `gateway_api` of the cluster object, default `off`, and a value of the chart).
500. ~~More zones for names of a public domain~~ (59 §6.1): **Recommendation (first):** in the plan, so that a network
     with a zone such as `acme.internal` gets certificates of a public CA. **Changed recommendation:** not in the
     plan: with a private CA, the names can stay in the zone, and more zones change the DNS setup of all platforms.
     **Decision (2026-12-18, the owner):** the changed recommendation. IDEA-0051.
501. ~~HTTPS for the web sites of the overlay~~ (59 §6, ADR-0091): **Recommendation:** no code in Magrathea: the proxy
     sends TCP, cert-manager in the cluster makes the certificates with a private CA; the documentation has the
     recipe and a VM test checks it. **Decision (2026-12-18, the owner):** the recommendation.
502. ~~Wildcard names and the PROXY protocol~~ (59 §4, §5): **Recommendation:** both in plan 59. A wildcard name with a
     wildcard certificate needs no change for a new route; the PROXY protocol gives the gateway the overlay address
     of the client. **Decision (2026-12-18, the owner):** the recommendation.
503. ~~How the devices get the root certificate of a private CA~~ (60, ADR-0092): A: Magrathea does nothing (the
     device management, or by hand). B: Magrathea shows the certificate for a download. C: the agent installs it.
     **Recommendation:** A, or B. **Decision (2026-12-18, the owner):** B, as an attachment of a document (plan 47);
     C is IDEA-0052 (the owner is sceptical: the trust store is not a part of a virtual network).
504. ~~Attachments of a fixed list of types~~ (60 §3.1, §3.2, ADR-0092): the owner proposed small attachment files for
     documents in general, only files that Magrathea can handle internally. A file without a type lets one admin
     send a program or an HTML file to all users. **Recommendation:** a fixed list of types in the binary; the state
     machine parses each attachment and refuses the rest; the first type is `ca-certificate`; at most 4
     attachments of 16 KiB for each version. **Decision (2026-12-18, the owner):** the recommendation.
505. ~~The limits of a CA certificate in a document~~ (60 §3.3, ADR-0092): a device that trusts a root accepts each
     certificate of it; an admin with an exit node could read the TLS traffic of the users. **Recommendation:** the
     state machine refuses a CA certificate without critical name constraints: DNS names only in the zone, IP
     addresses only in the overlay ranges or none. A root without these limits can not go through a document.
     **Decision (2026-12-18, the owner):** the recommendation.
506. ~~Who approves a document with a CA certificate~~ (60 §4): **Recommendation:** risk class high, and only owners
     approve it (the rule of plan 47 §3.5, as a debug grant). **Decision (2026-12-18, the owner):** the recommendation.
507. ~~A wildcard name owns its subtree~~ (59 §4, ADR-0091): a host has only the names in its zone view that it can
     reach; a wildcard would answer for a name of another Service that the host can not see. **Recommendation:** no
     name of another owner below the parent of a wildcard; no wildcard directly below the zone, a cluster label, a
     login, a device or a node. The cost: with the template `{svc}.{ns}`, a wildcard below a namespace label is
     refused while another Service of the namespace is published.
     **Decision (2026-12-18, the owner):** the recommendation.
508. ~~The release of plans 59 and 60~~ (05): **Recommendation:** after release 0.50 (plan 58): plan 59 steps a to d and
     plan 60 in one release (0.51), because the recipe of plan 59 step e needs the attachments.
     **Decision (2026-12-18, the owner):** the recommendation.
509. ~~One server node can give a user another root certificate~~ (60 §3.4, ADR-0092; the review of 2026-12-18, R-01):
     a frontend gets a document from one node and compares it only with the hash of the same node. A compromised
     node (A6) shows its own CA, with the fixed text of Magrathea. **Recommendation:** the voters sign a statement
     of each version with an attachment (as the credential key, ADR-0078); the agent checks the statement and runs
     the check of the certificate again; the frontends get an attachment only from the agent; no attachment in a
     required document, in the join flow or on the edge.
     **Decision (2026-12-18, the owner):** the recommendation.
510. ~~Platforms that do not enforce the limits of a root that the user installed~~ (60 §3.3, §5.1, ADR-0092; R-03):
     RFC 5280 permits a client to ignore the name constraints of a trust anchor. By the code of Chrome (not
     tested), its trust store of Android does so; then the root is good for each web site there. **Recommendation:**
     a test of each supported platform as the first step of plan 60; a platform that fails gets no "save" and a
     text that says why; the admin uses the device management there. The alternative is option A of question 503
     for all platforms.
     **Decision (2026-12-18, the owner):** the recommendation.
511. ~~The scope of a Service that a gateway controller makes~~ (59 §3.2, §3.4, ADR-0091; R-02, R-05): Envoy Gateway
     makes the Service of each Gateway in its own namespace and copies the annotations of the Gateway to it. Then
     each author of a Gateway gets the names and the groups of that namespace. **Recommendation:** a namespace
     entry of the kind `controller`: a Service there has the scope of the namespace of its Gateway, found through
     the labels of the controller; the link of a Gateway to a publication comes only from the Service, never from
     `status.addresses`; a namespace entry of the kind `routes` gives names without the right to publish a Service.
     **Decision (2026-12-18, the owner):** the recommendation.
512. ~~The name space below the cluster label~~ (59 §3.6, §4, ADR-0091; R-07, R-08, R-09): the first rule ("the form
     of a default name") had gaps and refused the own example `*.apps.prod`. **Recommendation:** the subtree
     `<namespace>.<cluster>` belongs to its namespace with each template; other names with more labels only below a
     free label that the cluster object lists (`free_labels`); the right for a wildcard is a separate literal list
     (`wildcards`), and a route never gives a wildcard; no extra name below a login, a device, a node or another
     cluster, also not with an approval.
     **Decision (2026-12-18, the owner):** the recommendation.

#### The security round SR-2026-12-18 (30, 58)

513. ~~The releases of the findings of SR-2026-12-18~~ (30, 58): S-403 to S-430; no critical, 4 high (S-403,
     S-405 to S-407), 16 medium (S-404 after the verification), 8 low. **Recommendation:** all in 0.50 (the code of plan 58 is only in 0.50, which is not
     tagged; no patch release, because no released version has the code); the documentation in the round; S-430
     (low, not small) into the backlog. **Decision by the agent (auto mode, SR-2026-12-18):** the recommendation.

#### Services of a device (61; IDEA-0054; the owner, 2026-12-19)

514. ~~The release of plan 61~~ (05, 61): **Recommendation of the agent:** the servers first (0.52), the devices of
     users after a review. **Decision (2026-12-19, the owner):** the service idea is in release 0.51, with plans 59
     and 60.
515. ~~MCP and the services of a device~~ (61 §10, ADR-0020): a pre-approval of the user could let MCP publish a
     service without a person. **Decision (2026-12-19, the owner):** no change of the strategy of MCP for now. MCP
     proposes the admin operations; the MCP of a device has no tool that publishes a service.
516. ~~The names of a service of a user device~~ (61 §6, ADR-0093): **Recommendation:** only the name below the device
     (`<svc>.<device>.<login>.<zone>`); never a short name, a name directly in the zone or a wildcard, also not with
     an approval. A service that needs a short name belongs on a server. A stopped service keeps its name and its
     address for 30 days, so an old DNS answer gives the same service or no connection.
     **Decision (2026-12-19, the owner):** the recommendation.
517. ~~The consent of the user and the pre-approval~~ (61 §8): **Recommendation:** each new service, backend and start
     on a device of a user needs the own password (polkit, as a grant). A pre-approval (`service allow`) lists local
     ports, the audience and an end (at most 30 days); inside it the CLI publishes without the password. The
     alternative is no pre-approval: the password each time.
     **Decision (2026-12-19, the owner):** the recommendation: the own password, and a pre-approval.
518. ~~The principal and the defaults of an offer~~ (61 §4.2, §4.3, ADR-0093): **Recommendation:** the device key signs
     each request (no session of the user: root on the device has the device key, and the server nodes enforce the
     offer). An offer has the defaults: no group, `approval: admin`, 3 services for a device of a user with at most
     8 hours, 5 for a device of a profile. A service with only the audience `own` (the other devices of the same
     user) needs no approval. A user can not give a service to a named other user in this plan.
     **Decision (2026-12-19, the owner):** the recommendation: the device key is the principal; the
     secure defaults.
519. ~~ADR-0093~~ (61): **Recommendation:** Accepted after the security review of the design and the answers to 516
     to 518. **Decision (2026-12-19, the owner):** Accepted, after the review (R-01 to R-08).
520. ~~A login and a device name must not be equal~~ (61 §6, ADR-0093; the review of 2026-12-19, R-03): today a device
     of a profile can have the name of a login. With plan 61, a service of that device is then in the name subtree
     of the user, and two equal certificate names stop the compile of the network. **Recommendation:** behind a
     gate, the state machine refuses a new name of a device, a node or a peer that is a login (also a removed one),
     and a new login that is such a name. Names that are equal today stay; such a host can not have a service. The
     rule applies to each network, also without services.
     **Decision (2026-12-19, the owner):** the recommendation.

#### The security round SR-2026-12-19 (30, 59, 60, 61)

521. ~~The releases of the findings of SR-2026-12-19~~ (30, 59, 60, 61): S-431 to S-454; no critical, 1 high (S-431),
     9 medium, 14 low. **Recommendation:** all in 0.51 (the code of plans 59 to 61 is only in 0.51, which is not
     tagged; no patch release, because no released version has the code); the documentation in the round; S-442 and
     S-443 (low, not small) into the backlog. The findings of the review of plan 59 (area A2, S-455 to S-461: 5 medium,
     2 low) follow the same rule.
     **Decision by the agent (auto mode, SR-2026-12-19):** the recommendation.
522. ~~The way to post-quantum cryptography~~ (62 §12.3): one breaking release for all items, or steps behind gates.
     **Recommendation:** steps, in the order of 62 §12.3, each behind a feature gate (plan 23). The items of class K
     come first, because an attacker can record data now. The signatures follow. A network in use then needs no new
     start.
523. ~~Hybrid or only post-quantum algorithms~~ (62 §8): **Recommendation:** hybrid in each place, as the backups have
     it (question 457): ML-KEM-768 with X25519 for a key agreement and for encryption, ML-DSA-65 with Ed25519 for a
     signature. The verifier needs the two signatures. A fault in a new algorithm or in its code then does not make
     Magrathea weaker than today.
     **Decision (2026-12-20, the owner):** the recommendation, hybrid in each place.
524. ~~The Nebula handshake~~ (62 PQ-01, ADR-0040): a patch for a pre-shared key, our own post-quantum handshake, or
     wait for upstream ("pqIX"). **Recommendation:** first a small patch for a pre-shared key that the server nodes
     give to the devices and change regularly (protection against an attacker who was never a member), and a
     question to the Nebula project about its plan. No own post-quantum handshake before the upstream design is
     known: a fork of a security protocol needs a review that we cannot give.
     **Decision (2026-12-20, the owner):** wait for upstream. No patch of Nebula for a pre-shared key and no own
     handshake. The traffic of the overlay stays open to "store now, decrypt later"; the design and the
     documentation say so.
525. ~~A pre-shared key for the WireGuard bridge~~ (62 PQ-03; changes a decision of 58): **Recommendation:** yes. The
     frontend makes the key for each client and seals it to a key of the bridge in the new hybrid format of
     PQ-02. The server nodes store only the sealed key.
     **Decision (2026-12-20, the owner):** the recommendation. This changes the decision of 58 §"no preshared
     key"; the design gives the details.
526. The first step and its release (62 §12.3, 05): **Recommendation:** release 0.52 with PQ-05 (the hybrid key
     agreement of TLS is mandatory between Magrathea parts), PQ-04 (no new backup to an X25519 recipient) and
     PQ-02 (the credential key in a hybrid format, with a new seal of all records and a notice to replace the
     old secrets).
     **Changed after question 522 (2026-12-20):** the design is plan 63. **Recommendation:** three releases after
     the owner approves the design: step A (63 §4), step B (63 §6), step C (63 §7, §8); step D (the classical paths
     go away) one release later.
527. The signing key of an Android device (62 PQ-08): the Keystore has only classical keys. **Recommendation:** the
     device has the P-256 key in the hardware and an ML-DSA key in software (sealed by the Keystore), and signs
     with the two keys. This question waits for the step of the signatures.
528. TLS to external parties (63 §4.1): a browser, an IdP, a storage service or a reverse proxy can select a classical
     key agreement. **Recommendation:** do not refuse. The client offers the hybrid key agreement first, and a
     metric and the status of each target show the result. Only the edge target of a server node gets a setting
     `require_pq`. A refusal would stop logins and backups because of a service that we do not control.
529. Backups to X25519 recipients (63 §4.2; a conflict of security with resilience, ADR-0002): **Recommendation:**
     refuse a new backup to such a recipient. The network setting `backup.allow_classic_recipients` (critical)
     permits it, with a warning in each frontend.
530. MCP and WireGuard peers after the gate `wireguard/psk` (63 §4.4): MCP never makes a private key, and a
     pre-shared key is a secret of the same kind. **Recommendation:** MCP cannot make a peer after the gate; the
     tool tells the user to use the CLI, the TUI or the web GUI. No bridge without a pre-shared key for MCP.
531. The join text without a signature (63 §6.3): a hybrid descriptor does not fit into a QR code.
     **Recommendation:** the text `MGJ2:` and the link have the network fingerprint, the endpoints with their
     pins, the token and the end time, and no signature. The device verifies the manifest chain against the
     fingerprint. The file form keeps the signed descriptor. The design review checks what the signature
     protects today.
532. The secrets with the mark `classical_exposure` (63 §4.3): **Recommendation:** a view in each frontend with the
     action for each secret, and a network setting that requires a new TOTP enrollment for all users. No
     mandatory replacement: the admin decides how probable a copy from before is.
533. ADR-0094 (63): **Recommendation:** Accepted after the security review of the design (63 §11) and the answers
     to 526 to 532.

#### The field test of 2026-12-21: no DNS on Android without the exit node (28 "Field findings", 11 §3)

534. ~~A route of Magrathea that overlaps a directly connected network of the underlay~~ (28, H1; a conflict of security
     and ease of use, ADR-0002). Without an exit node, Android sends the whole unsafe route into the tunnel, also
     the work LAN and its DNS server inside it; Linux sends a longer connected prefix to the LAN. **Recommendation:**
     the rule of Linux on all platforms: the longer prefix wins, so a connected network that is longer than the
     unsafe route stays on the underlay (Android: the app reads the connected networks of the underlay and gives
     them to the core, the core excludes them with `excludeRoute`; the app needs Android 13, so it has the API).
     An underlay DNS server in a connected network never goes into Nebula. A connected network that is equal to or
     shorter than the route stays in the tunnel (the admin wants the route). The device shows a warning for each
     overlap, and the scope `network` has it (question 535). With a full tunnel and `BlockLocalNetwork`, nothing
     changes (no leak past the exit node). The risk that stays: at that place, a host of the home LAN with the same
     address is not reachable, and a user can reach a work host when they expect the home host; the warning tells
     it.
     **Decision (2026-12-22, the owner):** the recommendation, in release 0.52. The work starts now, without the
     confirmation of H1: the rule is correct also when H1 is not the cause, and the diagnosis data of 535 finds the
     real cause.
     Note (2026-12-22, the implementation): on Linux, a local network that is equal to the route also stays on the
     underlay (the agent gives the route the metric 30000), unless `routes.forced` has it. Android follows the
     decision: only a more specific network. A later question can make the two equal.
535. ~~The diagnosis data of the debug mode~~ (11 §3, "Diagnosis data"): **Recommendation:** all five items of the
     table, in this order: the logs of the resolver of the core and the host configuration in the scope `network`
     (first, so that the next field failure can be examined), then the logs of Nebula in the scope `logs` on all
     platforms, the overlap check, and the export of the logs on Android. No query names in a log. The consent of the
     debug mode does not change: the scopes `network` and `logs` are the same scopes with more content.
     **Decision (2026-12-22, the owner):** the recommendation: all five items, in release 0.52.
536. ~~The content of release 0.52~~ (05): **Decision (2026-12-22, the owner):** questions 534 and 535; the backlog
     items S-430, S-442 and S-443 of plan 30; IDEA-0056 (a narrower source for the VM tests, promoted to plan 14);
     a security round before the tag. Added (2026-12-22, the owner, question 537): plan 64.

#### The identity of the caller for a service (64; IDEA-0057; the owner, 2026-12-22)

537. ~~The way of the SDK for services~~ (IDEA-0057, 64): E, the application embeds Nebula and an agent core; or H,
     the host is connected and the proxy of plan 61 gives the identity. **Recommendation:** H; E stays an idea.
     **Decision (2026-12-22, the owner):** H, in release 0.52 with a Go package that reads the identity
     (`pkg/serviceid`) and a format page; E stays in IDEA-0057.
538. ~~The non-goal "not an identity provider"~~ (01, 64 §2): **Recommendation:** "Magrathea gives the identity of its
     users and devices to the applications in its overlay. It is not an identity provider for other services."
     **Decision (2026-12-22, the owner):** the recommendation.
539. ~~A backend on a unix socket~~ (64 §4): a loopback TCP backend can get a false header from each local process.
     **Recommendation:** a backend `unix:<path>`; the identity goes only to such a backend, which checks the peer
     credentials. **Decision (2026-12-22, the owner):** the recommendation.
540. ~~Groups that change~~ (64 §6): **Recommendation:** the live identity of the generation; the proxy closes an open
     connection whose identity changed. **Decision (2026-12-22, the owner):** the recommendation.
541. ~~The source of the profile and of the live groups~~ (64 §6): **Recommendation:** a signed table in the
     generation of the host of a service, no change of the certificates. **Decision (2026-12-22, the owner):** the
     recommendation.
542. ~~The isolation of the proxies from the backends of other services~~ (64 §4, R-04): all proxies run as one
     user, and Landlock does not limit a connect to a unix socket with a path. **Recommendation:** the supervisor
     connects to the backend and passes the descriptor; seccomp refuses `AF_UNIX` in the proxy.
     **Decision (2026-12-22, the owner):** the recommendation.
543. ~~A false backend on the socket path~~ (64 §4, R-05): **Recommendation:** the configuration records the uid of the
     owner of the socket, and the supervisor checks it at each connect; the path check of S-245; no path that the
     unit can not see. **Decision (2026-12-22, the owner):** the recommendation.
544. ~~When a host gets the identities~~ (64 §7, R-06): **Recommendation:** an option of a service of an admin or a
     field of an offer, off by default; on a device of a user on by default for the audience `own`; each proxy gets
     only the rows of its own service. **Decision (2026-12-22, the owner):** the recommendation.

#### The security round SR-2026-12-22 (30, 64)

545. ~~The releases of the findings of SR-2026-12-22~~ (30): S-466 to S-484. **Recommendation of the agent (§6 of the
     classification):** all into 0.52: the code of all findings except S-472 is only in 0.52 (not tagged); S-472 is
     medium (the next minor release). No patch release. **Decision by the agent (auto mode, SR-2026-12-22):** the
     recommendation.

546. ~~A patch release for S-485~~ (30, 28): the Android app took its own VPN as the underlay (false overlap warnings,
     the DNS servers of the VPN as upstream servers, a nested unsafe route out of the tunnel). **Decision of the
     owner (2026-12-23):** a patch release 0.52.1 on the branch `release-0.52`. The decision of question 534 does not
     change; only its implementation had the defect.

#### The first connect to a peer (IDEA-0058, IDEA-0059)

547. ~~Where the measurement of the first connect is visible (IDEA-0058): in the debug mode, or with a separate
     telemetry setting?~~ **Recommendation:** no separate setting. Level 1 (local, always) and level 2 (the scopes
     `network` and `metrics` of the debug mode, ADR-0022) first, in one release; level 3 (the time of the handshake in
     the live path report of ADR-0056) only when the data shows the need, with a new ADR. A third consent model makes
     the privacy page and the threat model longer for little gain. **Decision (2026-12-23, the owner):** level 1 and
     the debug mode, and a requirable grant `reporting` instead of a separate setting (questions 548 to 557; plan 65,
     ADR-0096). The measurement is in release 0.53.

548. ~~Required diagnosis data of user devices: push, pull or both~~ (IDEA-0058, 47, ADR-0077): **Decision (2026-12-23,
     the owner):** both. A new grant `reporting` for the classes that the device sends on a schedule (push), and the
     `debug-grant` for the debug sessions (pull). An admin can make each of them required: a missing acceptance starts
     the gate of 47 §4.4 (notice, grace period, restricted). The requirement can be temporary (an end) or permanent.
     This changes ADR-0077 (a debug grant does not gate): a new ADR.
549. ~~The data classes that an admin can require~~ (IDEA-0058): `health` (no peers), `services` (the time and the path
     to the services of the network and to the server nodes), `peers-anonymous` (the time to user devices, only their
     kind), `peers` (each peer with its name). **Decision (2026-12-23, the owner):** all classes; the admin selects
     them. The generated text of the document names each class; `peers` has a higher risk class (only owners approve)
     and a shorter maximum retention. Changed: the risk classes of all `reporting` operations (65 §3.3); `peers`
     needs the path reports (567); the class `peers-anonymous` is now named `peer-kinds` (65 §3.1).
550. ~~The transparency of the reads of pushed data~~ (IDEA-0058, ADR-0014): **Decision (2026-12-23, the owner):** each
     user always sees the reads of the data of the own devices (the audit events) in the frontends; a setting of the
     user adds a notification on the device. The text tells that the server sends the notification (ADR-0014): it is
     not a guarantee. In a debug session (pull) the device sees each query itself.
551. ~~Who reads the required data~~ (IDEA-0058): **Decision (2026-12-23, the owner):** the reader depends on the class
     and on the attribution of the data:
     - each class has two levels of attribution: `anonymous` (only aggregates over the network, no names of devices or
       users, at least the minimum group size) and `identified` (the values of one device and its user, also a group
       of 1). The document names the class and the level of each item; its generated text tells the user which data
       an admin can see for the own device;
     - aggregates: owners and admins; viewers only when a setting of the network permits it (default off, ADR-0002;
       a technical default of the agent). Aggregates of `peers` only for owners and admins;
     - `identified` data: the role `debugger`; also admins for `health` and `services`;
     - the user always sees all data of the own devices;
     - MCP: the rules of the role of the user of the session, and a flag in the grant (default no), as `debug-grant`;
     - the minimum group size of an aggregate: default 5; an admin can make it larger, not smaller (a technical
       default of the agent). A smaller group shows no aggregate;
     - the retention: each class has a maximum, the admin sets the value (the values are open).
     Changed: the minimum group size and the readers of the aggregates are settings of each document (65 §3.3).
552. ~~The minimum group size of an aggregate~~ (IDEA-0058, 551): **Decision (2026-12-23, the owner):** a setting of the
     network (default 5), larger or smaller. The value is part of the generated text of the `reporting` document: a
     change makes a new version, and the user sees it (also when it becomes smaller). The smallest value is 2; a group
     of 1 is the attribution `identified` (a technical default of the agent). Changed: a setting of each document, not
     of the network (65 §3.3).
553. ~~The retention of each class~~ (551): **Decision (2026-12-23, the owner):** a setting of the document, with the
     maxima of the agent as the defaults: `health` 90 days, `services` 30 days, `peers-anonymous` 30 days, `peers`
     7 days.
554. ~~The interval and the size of a report~~: **Decision (2026-12-23, the owner):** a setting of the document;
     defaults: each 15 minutes, a maximum size, no report in the background on Android when the battery is low. Note:
     "the battery is low" is the battery saver of Android (65 §3.4).
555. ~~A device that sends no reports~~ (ADR-0014): **Decision (2026-12-23, the owner):** an alert to the admins, no
     restriction (the device can be offline; the data of a client is not trusted).
556. ~~The limits of a required debug grant~~ (47 §6.1, ADR-0077): **Decision (2026-12-23, the owner):** the admin sets
     in the grant whether the user can end a session, the time of a session (a period or no end), and the end of the
     grant (a date or no end): two separate settings (confirmed by the owner). Read-only, never keys, tokens, traffic or
     remote commands, the audit of each query and the notification on the device stay. Changed: the notification is best
     effort (562).
557. ~~Service devices~~ (47 §6.1, S-37): **Decision (2026-12-23, the owner):** the admin turns the reports on without a
     consent, as `debug service on`. The device feature gates a required `reporting` document, as in 47 (old agents).
     `doc/privacy.md` and the threat model (39) get a section on the data that an admin can require. Corrected by 566: a
     local consent of the admin of the host.
558. ~~The findings R-01, R-02, R-06 and R-09 of the security review of plan 65~~ (65 §11): **Decision (2026-12-23, the
     owner):** the recommendations: R-01, a session under a required grant, or a grant without an end or without the end
     by the user, needs a session record signed by the voters (ADR-0052), and its start is critical; R-06, the
     withdrawal of a required grant ends the session locally and restricts the device at once, without a grace period;
     R-09, `peers` aligns with the live paths of ADR-0056 (the same readers, only the level `identified`, a notice to
     each user of the network); R-02, the minimum group size counts users, applies to each cell, fixed populations and
     fixed windows, no filters, each read of an aggregate in the audit log. The other findings: technical defaults of
     the agent in plan 65 (the storage outside Raft, no reports in the backups, all settings in the hash, the version of
     the data, the deletion rules, a maximum report size of 64 KiB, default 16 KiB). Changed: the voter statement
     applies to each session of an admin (561), not only under a requirement.
559. ~~The limits of a permanent debug session~~ (65 §5, §8; R-05, R-18): a session without an end, or without the end
     by the user, is a permanent view into the device. **Recommendation:** (a) only on devices with a permanent
     indicator (Android: the VPN notification; the desktops: the tray or the banner of the frontends; a device feature);
     (b) the publication of such a grant is critical and gives a notice to each user of the target at once, not only at
     the acceptance; (c) the scope `logs` only in sessions with an end; a session without an end has at most `state`,
     `network` and `metrics`. **Decision (2026-12-23, the owner):** all three (a), (b) and (c). Changed: item (a) is
     replaced by 562.

#### The second review of plan 65 (2026-12-23; S2-01 to S2-18, A2-01 to A2-31)

560. ~~The release of plan 65~~ (65 §9): the review recommended 0.53 with steps a and b, then the rest in later
     releases. **Decision (2026-12-23, the owner):** all steps in release 0.53.
561. ~~The protection of a debug session of an admin~~ (65 §5; S2-01, S2-02, A2-08): **Decision (2026-12-23, the
     owner):** each session of an admin under the new version of the debug grant needs a statement of the voters (its
     own purpose), renewed with each freshness statement, at most 3 hours old; without a renewal the session stops.
     The queries in a session stay without a proof: the remaining risk "one node can query in the scopes of an open
     session" goes into plan 39. Critical only for a session without an end or without the end by the user. This
     replaces the condition "required" of question 558 (R-01).
562. ~~The indicator of a permanent session~~ (65 §5; S2-03): no platform has an indicator that the user can not turn
     off. **Decision (2026-12-23, the owner):** best effort and honest: the banner in each frontend, a notification
     each day, and the text says that a notification can be turned off on the device. This replaces item (a) of
     question 559.
563. ~~Fewer settings of a `reporting` document~~ (A2-13, A2-17): the review recommended fixed values and presets.
     **Decision (2026-12-23, the owner):** all settings stay configurable (questions 553 and 554).
564. ~~The withdrawal of a required document~~ (A2-09): **Decision (2026-12-23, the owner):** one rule for all required
     documents: a withdrawal restricts the device at once (this changes plan 47 §4.5 for the acknowledgements).
565. ~~A narrower version of a grant~~ (A2-10): **Decision (2026-12-23, the owner):** the agent accepts a version
     that is narrower in each setting by itself, records it, and shows the user a notice. A version that is wider in one
     setting needs the user.
566. ~~The reports of a service device~~ (S2-09, R-08): **Decision (2026-12-23, the owner):** the change set requests
     them, and the agent sends only after a local consent of the admin of the host (`magrathea reports service on` as
     root, as S-37). This corrects question 557.
567. ~~The class `peers` and the path reports~~ (S2-08): **Decision (2026-12-23, the owner):** a document with `peers`
     can be published only while the path reports of ADR-0056 are on; the same readers and the same maximum history as
     ADR-0056. When the path reports go off, the documents get a narrower version without `peers`.
568. ~~The releases of the findings of SR-2026-12-23~~ (plan 30): **Decision by the agent (auto mode, SR-2026-12-23):**
     all findings are in code of 0.53 (not tagged), except S-500 (low). The high, the medium and the small low
     findings (S-486 to S-512) go into 0.53; S-513 to S-519 go into the backlog of plan 30. No patch release.
569. ~~The proof of the identity for a Kubernetes backend~~ (66 §5, §6): the backend is a TCP endpoint; each pod can
     write a header. **Decision (2026-12-25, the owner):** both: a signed TLV `0xE1` (the base), and a sidecar in the
     pod of the backend that verifies it and gives the format of plan 64 on a unix socket. Not selected: mTLS to the
     backend, a NetworkPolicy as the only control (ADR-0097).
570. ~~The scope of the C ABI library~~ (66 §9): **Decision (2026-12-25, the owner):** a reader and a verifier from
     the Go code of `pkg/serviceid`, `-buildmode=c-shared`; cgo only for this library (ADR-0098). The embedded SDK
     (IDEA-0057 variant E) stays an idea.
571. ~~The place of the option `identity` of a publication~~ (66 §4): **Decision (2026-12-25, the owner):** in the
     state, set by an admin, with the gate `k8s/identity` and a proxy capability; not an annotation. **Changed by
     question 576:** the field is in the namespace entry, not in the publication.
572. ~~The identity behind Envoy Gateway~~ (66 §8): **Decision (2026-12-25, the owner):** a spike in 0.54; a recipe and
     a VM test assertion when it works, else the documented limit.
573. ~~The anchor of the signature key of the proxy~~ (66 §5): **Decision (2026-12-25, the owner, after the design
     review):** a statement of the node key under the new purpose `serviceid-key`, issued with each certificate of the
     proxy (the enrollment and each renewal) under the guard of the certificate; the backend pins the network
     fingerprint and verifies the statement through the manifest chain (the operator gives the chain as a ConfigMap).
     Not the CA key: each node has its own CA, and a CA key keeps one use (D-T02, D-T03).
574. ~~An address translation between the proxy and the backend~~ (66 §5): **Decision (2026-12-25, the owner):** the
     exact check of the source address and port by default; behind a NAT, a list of permitted source prefixes with a
     required replay cache of 60 seconds; no switch that turns the check off.
575. ~~The platforms of the C ABI library~~ (66 §9): **Decision (2026-12-25, the owner):** Linux amd64 and arm64 with
     glibc in 0.54; musl only when a spike passes (`dlopen` from C and Python on Alpine), else the sidecar covers
     Alpine; no `.dylib` and no `.dll`.
576. ~~The place of the permission of the identity for a Kubernetes publication~~ (66 §4; changes 571): the design
     review found that a publication is the request of the operator (D-I01, C-01). **Decision (2026-12-25, the
     owner):** the field `identity` of the namespace entry of the cluster object (Service names or patterns), set
     with `PutK8sCluster`; the annotation `magrathea.io/proxy-protocol: v2` requests it; both are necessary. The same
     model as the offer of a device service.
577. ~~The exit codes of the CLI~~ (67 §5 B24, CLI-06): **Decision (2026-12-25, the owner):** one table for all
     commands in `doc/frontends.md`: 0 done, 1 an error, 2 a usage error, 3 a proposal that waits, 4 refused (the
     guard, the policy, a missing right), 5 no server node reachable. A test checks the table; the CHANGELOG names the
     change for scripts.
578. ~~The verbs, the nouns and the place of `-yes` in the CLI~~ (67 §5 B24, CLI-07, CLI-13): **Decision (2026-12-25,
     the owner):** rename now, not only aliases. The verb and noun table is a proposal of the agent in plan 67 §5
     (B24); confirmed by the owner (2026-12-25). `-yes` is accepted before and after the subcommand.
579. ~~One verb to refuse~~ (67 §3, DOCS-FLOWS-08): **Decision (2026-12-25, the owner):** the recommendation: "reject"
     for a device that waits (the CLI gets `admin device reject`), "deny" for an access request, "revoke" for an
     approved device, in all frontends and `doc/`.
580. ~~The terms~~ (67 §3): **Decision (2026-12-25, the owner):** the recommendation: "your admin" for a user
     ("approver" only for the role), "join" everywhere, "waiting devices" for the sum.
581. ~~The confirmation of a critical change without a second approver~~ (67 §5 B23): **Decision (2026-12-25, the
     owner):** checklist rule 6 of plan 53 in all frontends: the name of the object typed; four-eyes or a step-up
     replaces the dialog.
582. ~~The step-up for each change in the TUI~~ (67 §5 B15): **Decision (2026-12-25, the owner):** implement it as
     in the CLI.
583. ~~The keys `x` and `l` of the TUI~~ (67 §5 B14): **Decision (2026-12-25, the owner):** `u` (unset) for the reset
     in Settings, `o` for the logs in Monitor, `h` and `l` in the help.
584. ~~The defaults of the MCP list tools~~ (67 §5 B6): **Decision (2026-12-25, the owner):** the state filter
     `current` by default, a limit of 200 with `truncated` and the total, filters for the owner and the group, the
     read-only hint for `reports_device`; tool subsets later (an idea).
585. ~~The responsiveness targets R1 to R8~~ (67 §4): **Decision (2026-12-25, the owner):** the numbers of §4 and a
     page limit of 100 rows in the web GUI, each with a Go test in `check`.
586. ~~A count call in the API~~ (67 §5 B7): **Decision (2026-12-25, the owner):** yes, with a feature gate (plan 23),
     in the later group of plan 67 (release 0.54, question 588).
587. ~~`-json` in the CLI~~ (67 §5 B22, CLI-05): **Decision (2026-12-25, the owner):** `-json` for all commands, also
     for the results of changes. `doc/` drops "for automation, use MCP or the API" for the read side and describes
     the JSON output and its version.
588. ~~The release of plan 67~~ (67 §7): **Decision (2026-12-25, the owner):** all of plan 67 in release 0.54,
     together with plan 66.
589. ~~The releases of the findings of SR-2026-12-25~~ (30, the section of SR-2026-12-25): **Decision by the agent
     (auto mode, SR-2026-12-25):** all findings S-520 to S-544 in release 0.54 (all in code of 0.54, or medium and
     lower; no patch release). The owner (2026-12-25): a low finding that is worth its cost goes into the current
     release, not into the backlog; the rule of the skill `security-round` (classification §6) says so now.

590. ~~The session limit: one limit or two~~ (68 §2, IDEA-0064): **Decision of the owner (2026-12-25):** one limit:
     the confirmation limit of a user device permits hours; the texts call a limit under 1 day a "session" (ADR-0099).
591. ~~The shortest session~~ (68 §4.1): **Decision of the owner:** 1 hour for user devices; service devices keep the
     minimum of ADR-0059.
592. ~~A layer for groups~~ (68 §4.1): **Decision of the owner:** yes, for user devices: device, user, the shortest
     value of the groups of the user, network; also for the idle limit.
593. ~~The end of the certificate~~ (68 §4.2): **Decision of the owner:** for all confirmation limits, no operational
     certificate is valid after the due time.
594. ~~IdP users and a fresh login~~ (68 §4.3): **Decision of the owner:** a confirmation login through an IdP with a
     limit under 1 day sends `max_age`; the node checks `auth_time`.
595. ~~The session at a disconnect~~ (68 §4.5): **Decision of the owner:** a client setting `connection.end_session`,
     default off, the admin can lock it; it is not a control.
596. ~~WireGuard peers and the session~~ (68 §4.6): **Decision of the owner:** the end of a peer is not after the due
     time of its owner; a renewal of the peer is its confirmation.
597. ~~The default~~ (68 §6): **Decision by the agent:** the default does not change (user devices: 180 days, no
     session); the review of a value under 1 day warns about the outage of the server nodes.
598. ~~The term of the limit for the users~~ (68 §2.1, USE-01, CON-04): **Decision of the owner (2026-12-25):** the
     texts for users say "network access" ("Network access until 17:30. Log in to continue." and "Network access
     ended. Log in to connect again."); the admins keep the term "confirmation limit"; the word "session" is not used
     for this limit; the texts of the login session do not change. The texts of network access apply to a limit of
     24 hours or shorter.
599. ~~The start of the network access of an IdP login~~ (68 §4.3, SEC-03, CON-19): **Decision of the owner
     (2026-12-25):** the network access of an IdP login starts at `auth_time` (end = `auth_time` + the limit), not
     at the time of the login on the device.
600. ~~The IdP flows `web` and `device`~~ (68 §4.3, SEC-04, CON-09): **Decision of the owner (2026-12-25):** with a
     limit of 24 hours or shorter, these two flows send `prompt=login` (and `max_age`); the node checks `auth_time`;
     an IdP that ignores it can not confirm, and the device names the browser flow on the same device.
601. ~~A confirmation without quorum~~ (68 §4.3, §6, SEC-07, CON-08): **Decision of the owner (2026-12-25):** a
     confirmation needs the Raft quorum; no local queue; the login tells the user "The server nodes can not start
     your network access now (no quorum). Try again later." The docs say "no quorum", not "an outage".
602. ~~The transition to a shorter limit~~ (68 §4.4, USE-04, CON-11): **Decision of the owner (2026-12-25):** a
     change that makes the limit shorter gives each affected device a due time of at least "the time of the change +
     the warning time" (1/4 of the limit, at most 14 days); the review shows the number of these devices; the risk
     class stays low.
603. ~~Users without credentials~~ (68 §4.4, USE-03): **Decision of the owner (2026-12-25):** the review of a limit
     of 24 hours or shorter lists the affected users without credentials (no password, no passkey, no IdP account),
     and the state machine refuses the change set until each of them has credentials or a user or device value; the
     devices of such users warn them to set credentials.
604. ~~WireGuard peers and a short limit~~ (68 §4.7, USE-20): **Decision of the owner (2026-12-25):** decision 596
     stays; each frontend gets one action "Renew all my peers" with one step-up, and the login offers it when peers
     end with the network access.
605. ~~User devices without a person~~ (68 §4.1, §4.4, USE-05, CON-14): **Decision of the owner (2026-12-25):** no
     new concept; the review of a limit of 24 hours or shorter lists the affected user devices that never had a login
     on the device, and the docs tell the admin to give them a device value or to move them to a profile (a service
     device).

606. ~~The releases of the findings of SR-2026-12-26~~ (30, the section of SR-2026-12-26): **Decision by the agent
     (auto mode, SR-2026-12-26):** all findings S-545 to S-570 in release 0.55 (S-545 is in code since 0.21, but 0.55
     is the next release and the finding is high, not critical; the others are in code of 0.55 only). No patch
     release. The change of the kill switch for the login through an IdP (S-551) is a new function: IDEA-0065.

607. ~~The release of S-571 (the plain credential key on the disk of a node)~~ (30, the reports of 2026-12-26):
     **Decision of the owner (2026-12-26):** release 0.56, as proposed: the docs first, then the wrapping key of the
     server process in a systemd credential, both credential files encrypted, the migration, `nebula.key` of the node
     with the encrypted key of ADR-0062. The limits stay and the docs say them: without a TPM a copy of the full disk
     opens the key; no condition on the boot state (IDEA-0007); OpenBSD and FreeBSD keep the wrapping key in a file;
     old copies keep the plain key.
608. ~~The release of S-572 (the wording of the relays)~~ (30): **Decision of the owner (2026-12-26):** release 0.56.
609. ~~The release of S-573 (the size limit of `nebula.log` of `magrathea up`)~~ (30, IDEA-0066): **Decision of the
     owner (2026-12-26):** release 0.56 with the fix of IDEA-0066. The additions of IDEA-0066 (the warnings of Nebula
     in the terminal, journald) stay in the idea.
610. ~~IDEA-0067, diagrams in the documentation~~ (IDEA-0067): **Decision of the owner (2026-12-26):** release 0.56,
     all of it: the rule in `AGENTS.md`, the diagrams of the three groups, and a check that parses each Mermaid block.
     The check of the drawn diagrams on GitHub, Forgejo and a phone is for the owner (the agent can not render them).
611. ~~A server node under systemd without its wrapping key~~ (69 §3.4, the design review A5; ADR-0100):
     **Decision of the owner (2026-12-26):** the server refuses to start when the unit has no credential, as the
     signer does; the flag `-allow-plain-keys` lets the admin start with plain key files (the node then reports the
     protection `none`). Encrypted key files without a wrapping key always stop the start (A4). The conflict of
     security and resilience is written in ADR-0100 (ADR-0002).
612. ~~The process that limits `nebula.log` of `magrathea up`~~ (69 §5, the design review C1 to C3): **Decision of the
     owner (2026-12-26):** `up` itself (IDEA-0066), with hardened file operations in the folder of the user (only a
     regular file of the user with one link, opened without a block; one descriptor for the copy and the truncation)
     and the truncation first when the disk is full or the file is very large.
613. ~~The check of the Mermaid blocks~~ (69 §7, the design review D1, D2): **Decision of the owner (2026-12-26):**
     `check` renders each block (`doc-diagrams`: mermaid-cli with headless Chromium in the Nix sandbox, the source
     only `doc/`, a negative self-test), and a Go rule test checks the format rules.
614. ~~`serviceid` on a socket of systemd~~ (69 §7a, a report of 2026-12-26): **Decision of the owner (2026-12-26):**
     release 0.56: `serviceid.FileListener` (a listener that the caller did not make, with the `Accept` of `Listen`),
     the unit tests, the docs, and a part of the identity VM test of the services with a systemd socket unit.

615. ~~The releases of the findings of SR-2026-12-26b~~ (30, the section of SR-2026-12-26b): **Decision by the agent
     (auto mode, SR-2026-12-26b):** all findings S-574 to S-588 in release 0.56 (the high finding S-574 is a
     statement that only 0.56 has; the others are medium or low). No patch release. The commands to renew the keys of
     a server node stay in IDEA-0068.
616. ~~The releases of the findings of the external assessment of 2026-12-27~~ (30, the section EA-2026-12-27; 70): the
     high finding S-589 (no read deadline and no total limit on the API listener before the authentication) and S-590
     (the log line of a refused request without a size limit) need no change of the state or of a wire format.
     **Recommendation** (the rules of the security round, §6: a high finding gets a patch release): the patch release
     0.56.1 on the branch `release-0.56` with S-589 and S-590, and the same commits on `main`; all other findings
     (S-591 to S-605) in release 0.57 (plan 70). Alternative: all in 0.57, if 0.57 comes soon and no network is on
     the internet now. **Note (2026-12-27):** 0.57 now also has plan 71 (a change of the state) and comes later: one
     more reason for 0.56.1. **Decision (2026-12-27, the owner):** the alternative: all in 0.57;
     no patch release 0.56.1.
617. ~~A limit of the number of devices of a user~~ (30, S-606; the assessment SEC-22): a user who can enroll alone (for
     example through an IdP) can enroll devices until the IP pool is full; the pending devices end, the audit log
     has each enrollment, an admin can revoke. A limit is a new setting in all frontends (the parity, plan 55).
     **Recommendation:** an idea in `ideas/` (a limit for each user with a default, the count in the device list, a
     notice before the refusal), not in 0.57; S-606 stays open in plan 30 with this reason.
     **Decision (2026-12-27, the owner):** build it in 0.57 (70 §10a). Question 621 has the default and the exceptions.
618. ~~The checkpoint of the state in the goroutine of the state machine~~ (30, S-593; ADR-0042): the hash and the copy
     of the full database stop the apply for their duration. A copy outside the goroutine (a read transaction at the
     index and the backup API of SQLite on another connection) is possible, but it changes the core of the
     replication. **Recommendation:** in 0.57 a benchmark of the checkpoint at a stated size (5000 devices, one year,
     with the removal of S-592) and a metric of its duration; the docs state the limit of the scale. The change of
     the goroutine only when the benchmark is above 1 s; else S-593 is done with the measurement and the docs.
     Alternative: the change of the goroutine in 0.57.
     **Measured (2026-12-27; 70 §6), the decision is open:** 2.0 s at 5000 devices with the removal of S-592, on a fast
     development host; the hash is 3/4 of it. This is above 1 s. **New recommendation:** the copy stays in the
     goroutine, and the hash is calculated from the copy outside it. This is a small change: no other connection, no
     read at an index. The full change (also the copy outside) only when the copy alone is above 1 s at the stated
     scale. **Decision (2026-12-27, the owner):** the new recommendation (option A) for now; the full change (option B)
     is IDEA-0069.
619. ~~The signing key of a service identity~~ (71 §3; changes a statement of ADR-0093): the owner wants the signed
     identity of the caller for a TCP backend of a device service in 0.57 (2026-12-27), as an option; the unix socket
     stays the default. The proxy needs a key to sign, and ADR-0093 says that a service identity has no signing key.
     **Recommendation:** an own Ed25519 key for each identity that uses the option. It signs only the purpose
     `serviceid`, the state machine accepts no signature of it, and the host records it with its device key. Thus no
     key of a service can sign for a user, as before. Not recommended: the device key of the host in the proxy.
     **Decision (2026-12-27, the owner):** the recommendation.
620. ~~The permission of the signed TCP backend~~ (71 §5, §7): the supervisor can not check the owner of a TCP port,
     so a local process that takes the port of a stopped backend gets the identities of the callers. **Recommendation:**
     the option `identity` that an admin sets now is sufficient; the host selects the form, as `unix:`, and the
     frontends show the limit. Alternative: a second permission of the admin for the TCP form (in all frontends).
     **Decision (2026-12-27, the owner):** the recommendation.
621. ~~The default and the exceptions of the device limit of a user~~ (question 617; 70 §10a): **Recommendation:** a
     network setting `devices.max_per_user` with the default 20, also for a network that is there now, and an own
     value for one user (higher or lower; 0: no limit). The devices that exist stay, also above the limit; only a new
     one is refused. Alternatives: the default "no limit" (the admin must know the setting; S-606 stays open until
     then); an exception for each group in place of each user (as the confirmation limit of plan 68; more rules when a
     user has many groups). **Decision (2026-12-27, the owner):** the recommendation.
622. ~~The releases of the findings of SR-2026-12-28~~ (30, the section of SR-2026-12-28): **Decision by the agent
     (auto mode, SR-2026-12-28):** all findings S-608 to S-619 in release 0.57. The high findings S-608 and S-609 are in
     the fixes of plan 70 (S-589, S-606), which the owner put into 0.57 without a patch release (questions 616, 617).
623. ~~The fallback of the exit node on Android~~ (24, 28; a field report of 2026-12-28): when the exit node has no
     tunnel and there is no kill switch, a Linux device sends the traffic and the DNS directly after 30 seconds. The
     Android app has no fallback (`doc/admin/routing.md` says it): "connected", but no internet and no names until the
     user selects "No exit node" or disconnects. The report proposes a fallback of the DNS only. That is not
     sufficient: the names then resolve, the local resolver sees them, and the connections still go into the tunnel to
     the exit node that does not answer. **Recommendation:** the same rule as on Linux for both (option A): the core
     watches the tunnel to the exit node; after 30 seconds without it and without the kill switch, the app makes a TUN
     without the default routes, the names go to the resolver of the network, and the tab Home and the status say it; the
     tunnel comes back with the exit node. With the kill switch, no change. The cost: a network that blocks the exit node
     can then move the traffic of the phone out of the tunnel, as on Linux; and each change makes a new TUN, which
     starts all tunnels again. Alternative (option B): no fallback, but the tab Home and a notification say "The exit
     node does not answer" with the button "No exit node": secure as now, and the user decides. In release 0.58, not in
     0.57: it changes the way of the traffic and needs a test on a phone. **Decision (2026-12-28, the owner):**
     option A, in release 0.58; S-620 goes into 0.57.
624. ~~The signed header and TLS on the path to the backend~~ (30, S-621; 66; a report of 2026-12-28): a relay on the
     path can keep the signed header of a caller and send its own TLS session after it. **Recommendation:** the docs
     (S-621) and a test of the known limit; no change of the header (the binding to a TLS session and mTLS go into
     IDEA-0070); the macOS keychain with a self-signed code signature into IDEA-0071. **Decision (2026-12-28, the
     owner):** as recommended, in release 0.58.

#### Dark services: the C library with Nebula (73; IDEA-0057 variant E; the owner, 2026-12-28)

The owner decided (2026-12-28): own deployments and programs for other people, without root; only a listener; the C
library first.

625. ~~The principal of an embedded instance~~ (73 §2): **Recommendation:** a new workload class, as the cluster object
     of ADR-0085: an admin makes it (critical) with its groups (destination-only), the maximum number of instances, the
     way of the enrollment and the option `identity`; each instance is a device of the class with `mg:service`, not
     `mg:member`. Alternative: a device of a profile (simpler, but it is a source in `any` and has the rights of a
     device).
     **Decision (2026-12-28, the owner):** the recommendation (a workload class).
626. ~~The first enrollment without root~~ (73 §3): **Recommendation:** a token of the class (the state keeps its hash;
     one use by default; an optional fixed instance name) and a Kubernetes ServiceAccount token of a pinned cluster; the
     OIDC tokens of the clouds and SPIFFE later. Alternative: only the token of the class.
     **Decision (2026-12-28, the owner):** the recommendation. The token of the class is the way outside Kubernetes (a
     VM, a container, a PaaS, a host of another person); the ServiceAccount token is only an addition for a pod without
     a stored secret.
627. ~~The keys of an instance between two starts~~ (73 §4): **Recommendation:** a key directory of the application
     (0700, the keys 0600; refused when another user can open it), encrypted when the application gives a wrapping key
     (a systemd credential, also of a user service, or 32 bytes through the API); only in memory with a ServiceAccount
     token. Alternative: only in memory (each start enrolls again; then a token of a class must have many uses, a
     long-lived secret).
     **Decision (2026-12-28, the owner):** the recommendation (a key directory, encrypted with a wrapping key when there
     is one).
628. ~~Several instances of one application~~ (73 §2): **Recommendation:** each instance is its own device with its own
     name `<instance>.<class>`; one name for several instances (load balancing) later. Alternative: one name with
     several devices now (the data model of ADR-0085 permits it; the names and the presence need more work).
     **Decision (2026-12-28, the owner):** the alternative: one shared name `<class>.<zone>` with all active instances
     from the start; each instance also keeps its own name (73 §2).
629. ~~The C API~~ (73 §7): **Recommendation:** a separate library `libmagrathea-embed` (soname `.so.0`, API version 0
     before 1.0); each accepted connection is one end of an unnamed socket pair, with the identity as JSON in the
     format of `pkg/serviceid`; Linux with glibc on amd64 and arm64 first. Alternative: read and write functions of the
     library (no copy, but no `poll` and no TLS library of the application).
     **Decision (2026-12-28, the owner):** the recommendation (`libmagrathea-embed`, a socket pair for each connection).
630. ~~The order and the release~~ (73 §9): **Recommendation:** the spike first (the silence of an instance, the library
     size, the stop of a flow without outbound rules on upstream Nebula, the socket pair), then the ADR and the design
     review, then the implementation in a release after 0.58 (not in 0.58). Alternative: start the implementation in
     0.58.
     **Decision (2026-12-28, the owner):** the recommendation (the spike first; the implementation after 0.58).
     **Changed (2026-12-28, the owner, after the spike `plans/spikes/dark-service.md`):** all of plan 73 (steps b to g)
     goes into 0.58.
631. ~~The end of an instance~~ (73 §2, the design review DR-1): the idle limit of service devices is `off` and only
     refuses a renewal, and each restart without a key directory makes a new device; the class reaches its maximum.
     **Recommendation:** the state machine removes an instance whose certificate ended without a renewal (with the
     keys only in memory at the end of the certificate, with a key directory after two lifetimes); a removed instance
     leaves the shared name and the count of the maximum. Also slots: a token with a fixed instance name can enroll
     again into the same device (new keys, the same name and address, the old certificate on the blocklist, at most 6
     enrollments in an hour), as a Kubernetes proxy. Alternatives: only the expiry; only a removal by hand.
     **Decision (2026-12-28, the owner):** the recommendation (the expiry and the slots).
632. ~~The quorum of the first enrollment of an instance~~ (73 §3, the design review DR-3): an enrollment of a device
     token without quorum uses a share of the uses for each node; for a class this can exceed the maximum.
     **Recommendation:** the first enrollment of an instance (also into a slot) needs the quorum, as the first
     enrollment of a Kubernetes proxy (ADR-0002: the secure default; a new instance can not start without quorum, a
     renewal and a start with a key directory can). Alternative: a share of the uses and of the maximum for each node.
     **Decision (2026-12-28, the owner):** the recommendation (the quorum).

#### One format of the identity of the caller (74; a review of 2026-12-28; the owner: breaking changes are possible)

633. ~~The meaning of the field `service`~~ (74 §3 step b, ID-1): it is the label (`gitlab`) on a unix socket,
     `<svc>.<device>` on a signed TCP port, `<svc>.<ns>.<cluster>` in Kubernetes, and the class name in plan 73.
     **Recommendation:** the name of the service in the overlay without the zone, on each transport (`gitlab.web1`,
     `web.shop.prod`, the class name). Breaking for the backends on a unix socket and the C mode UNIX: they change one
     string. Alternative: keep the four meanings and document them.
     **Decision (2026-12-28, the owner):** the recommendation.
634. ~~One version of the identity value~~ (74 §3 step c, ID-2): `"v"` is 1 on a unix socket and 2 in a signed header
     with the same fields. **Recommendation:** one `v` for all transports (the schema); the TLV 0xE1 is the proof of a
     signed header; the reader of a unix socket refuses a header with 0xE1. Breaking (the wire format); the readers
     accept both values for one release. Alternative: keep two values; plan 73 then needs its own value, and the docs do
     not bind `"v":1` to the check of the uid.
     **Decision (2026-12-28, the owner):** the recommendation.
635. ~~Readers that fail closed~~ (74 §3 step d, ID-3): the C mode UNIX does not require the check of the peer, and the
     Go `Listen` does not check `network` and `service`. **Recommendation:** both languages require all three: in C the
     uid of the peer is part of the policy (`accept` refuses without it); in Go `Listen` and `FileListener` take the
     network and the service; also a Go listener for the signed header. Breaking (the Go API, the C behavior).
     Alternative: only the docs.
     **Decision (2026-12-28, the owner):** the recommendation.
636. ~~The form of the identity in the C libraries~~ (74 §3 step e, ID-10): plan 73 gives a JSON string;
     `libmagrathea-serviceid` gives an object with access functions. **Recommendation:** the JSON of the identity value
     is the form for the exchange: `libmagrathea-embed` gives it, and `libmagrathea-serviceid` gets
     `magrathea_serviceid_identity_json` (an addition). Alternative: access functions in `libmagrathea-embed` too.
     **Decision (2026-12-28, the owner):** the recommendation.
637. ~~The certificate of an instance with a ServiceAccount token~~ (73 §13 d3, ADR-0102 decision 1): ADR-0102 says that
     the signer issues with the entitlement of the class and the token that it checks itself (the proxy model). The
     implementation of step d3 does more: the signer checks the token against the entitlement of the class at the
     enrollment (the statement), and the certificate then needs the entitlement of the voters on the key of the
     instance (the device model, as with a class token). The proxy model only gives a restart without quorum, and
     DR-3 refuses that for instances. **Recommendation:** keep the device model for both credentials, and record it
     in a note of ADR-0102 decision 1 (the signer issues for an instance only with the entitlement of its device;
     the entitlement of the class is only for the check of the token). Alternative: the proxy model as the ADR says
     (more code in the signer, and no gain while DR-3 holds).
     **Decision (the owner, 2026-12-29):** the recommendation; the note is in ADR-0102 decision 1.
638. ~~The releases of the findings of SR-2026-12-29~~ (30, the round of 2026-12-29): S-622 (high) and the medium and
     low findings S-623 to S-651. **Recommendation (§6 of the standard):** all into 0.58; S-622 needs no patch release
     of 0.57, because its part in released code (the agent, the Kubernetes proxy) is plausible only (rule 1 against
     drift: medium). **Decision by the agent (auto mode, SR-2026-12-29):** the recommendation.
639. ~~The attacker A12 in the classification standard~~ (30, the round of 2026-12-29, E-05): plan 39 has the attacker A12
     (a compromised application with `libmagrathea-embed`, plan 73), but the list of attackers of
     `.claude/skills/security-round/classification.md` §1 is closed and ends at A11, so a reviewer can not rate a
     finding against A12. A change of the standard is a decision of the owner. **Recommendation:** add A12 ("a
     compromised application of an instance of a workload class: its key directory, its Nebula, its process") to §1,
     and to the row high of §3 (as A11: a capability beyond its class); `adr/template.md` names A1 to A12.
     Alternative: keep the list; reviewers rate an instance as A3.
     **Decision (the owner, 2026-12-29):** the recommendation; A12 is in §1 and §3 of the standard and in
     `adr/template.md`.
640. ~~The release of the local diagnostic capture~~ (75 §2): the owner asked for it on 2026-12-29 (IDEA-0075).
     **Recommendation:** release 0.59, with all steps of plan 75 except the packet headers (question 642). Alternative:
     a later release, after the cleanup of IDEA-0072.
     **Decision (the owner, 2026-12-29):** release 0.59, all steps of plan 75 except the packet headers.
641. ~~The names of the DNS queries in the capture~~ (75 §3): they are the most useful data for a problem of the DNS,
     but the debug mode and its grant promise that they are not in the data. **Recommendation:** yes, in the capture: it
     is local, the user starts it and exports it, the export warns about the names, and the rights of a change of the
     settings are necessary (on a computer with more users, the names of all users). Alternative: a switch at the start
     (default off).
     **Decision (the owner, 2026-12-29):** yes, in each capture; the export warns about them.
642. ~~The headers of the packets in the tunnel~~ (75 §3, step g): on Android the TUN is in the process of the app, so
     the core can write the IP and TCP/UDP headers (no content); on a computer, `tcpdump` on the Nebula interface
     already does it. **Recommendation:** not in 0.59; a later step for Android only, after a capture without them shows
     that they are necessary. Alternative: Android in 0.59 behind the switch `-packets`.
     **Decision (the owner, 2026-12-29):** not in 0.59; a later step for Android only, when a capture without them is
     not enough.
643. ~~Logcat on Android~~ (75 §6): **Recommendation:** while a capture runs, the core and the app write all their lines
     to logcat too (the level debug); without a capture only the lines of today (the level info and higher; a
     correction of 2026-12-29: the question said that the Go core writes nothing to logcat). The logcat buffer
     of the system is readable through `adb` and goes into a bug report of Android, so the lines with addresses do not
     go there by default. Alternatives: always at the level info; never.
     **Decision (the owner, 2026-12-29):** only while a capture runs (all lines, the level debug); without a capture,
     only the lines of today.
644. ~~MCP and the capture~~ (75 §5): the MCP server of Magrathea is the admin side; a capture is local.
     **Recommendation:** no MCP tool for the capture; a person can give the exported file to an AI tool. The parity rule
     of plan 55 gets this exception (the data never goes through the server nodes). Alternative: a local MCP tool that
     reads an exported file.
     **Decision (the owner, 2026-12-29):** no MCP tool; the parity rule of plan 55 has this exception.
645. ~~A switch of the network that forbids the capture~~ (75 §7): **Recommendation:** no switch: the capture is local,
     needs the rights of a change of the settings on the device, and gives no data that such a person can not get with
     other tools; an organization limits these rights on its computers. Alternative: a client setting `debug.capture`
     (allowed by default) that an admin can lock.
     **Decision (the owner, 2026-12-29):** the alternative: the client setting `debug.capture` (`allow`, `deny`; default
     `allow`), which an admin can lock; behind the gate `setting/debug-capture`. Not a control: a person with root on
     the device can capture with other tools.
646. ~~The releases of the findings of SR-2026-12-29b~~ (30, the round of 2026-12-29b): S-652 to S-655 (medium) and
     S-656 to S-664 (low). **Recommendation (§6 of the standard):** all into 0.59; S-654 is in the code of 0.58 too, but
     a medium finding needs no patch release. **Decision by the agent (auto mode, SR-2026-12-29b):** the recommendation.

#### The identity of the caller from the certificate (ADR-0104; the limit of 2000 callers; the owner, 2027-01-01)

647. ~~The key of the caller on the path of the certificate~~ (ADR-0104 item 4): without a row, the proxy does not
     compare the key of the certificate with a recorded key. A holder of the key of a CA of a node can make a
     certificate for each login and each audience group; the firewall of each host has the same trust today.
     **Recommendation:** accept it, and give the option `identity: strict` (the table of today, with the key and the
     limit) for a service with a small audience and a high damage.
     **Decision (the owner, 2027-01-01):** the recommendation. Plan 39 records it for A6 with the key of a signer.
648. ~~Block the old certificate at each removal of a group~~ (ADR-0104, open point): the firewall and the identity end
     together, but a device without a reachable server node loses the overlay after a change of its groups.
     **Recommendation:** not in ADR-0104; an idea. **Decision (the owner, 2027-01-01):** the recommendation (IDEA-0077).
649. ~~The rule for a mass change~~ (ADR-0104 item 5; the second review): a group entry with a time ("a certificate
     issued after T") gives a node with an old replica a way to give the removed group back for approximately 3 days.
     **Recommendation:** an identity epoch: the devices that keep the group get `mg:epoch-<N>` in the certificate, and
     the entry gives the group only from a row or from an epoch of N or more; no time is compared. Alternative: the
     time rule, with the residual risk in plan 39 and an alert. **Decision (the owner, 2027-01-01):** the
     recommendation.
650. ~~A source that only a rule with a CIDR admits~~ (ADR-0104 item 2; the second review, F4): today it has no row and
     is `unknown`; on the path of the certificate it would get an identity. **Recommendation:** keep today: the
     configuration has the group rules, the host rules and the rules to `any` of the service, and the proxy gives an
     identity only when one of them admits the certificate. **Decision (the owner, 2027-01-01):** the recommendation.
651. ~~Which differences of an entitlement are a reduction~~ (77 §4.2; ADR-0104 item 3): the ADR says "each difference
     except added groups". The entitlement (`raftv1.Entitlement`) also has the lifetimes, the unsafe networks, the
     signing key and the Kubernetes fields. A change of the lifetime of a profile or of the network would then be a
     reduction of each device, and the rows of each service would be over the limit. The epoch group of item 5 is a
     group too: its removal would be a reduction of each device of the epoch. **Recommendation:** a reduction is
     only a difference that the identity uses: a removed group (not `mg:epoch-<n>`), another name (thus another
     login), another key, other networks, and an entitlement that is not operational or does not exist (the removal,
     the revocation, the suspension, the lapse, the restriction). The lifetimes, the unsafe networks, the signing key
     and the Kubernetes fields are not: the path of the certificate does not use them (an unsafe network gives no
     identity). The end of a reduction still uses the lifetime of the old entitlement. Alternative: the text of the
     ADR, with an epoch after each change of a lifetime.
     **Decision (the owner, 2027-01-01):** the recommendation.
652. ~~The condition for a new identity epoch~~ (77 §4.4; ADR-0104 item 5): the ADR says "when the rows of a service are
     more than the limit", but the state machine does not compile the policy after each command. **Recommendation:**
     the leader computes the rows (as the step of `alert.identity_limit`) and submits `START_IDENTITY_EPOCH` for one
     group; the state machine accepts it only when the group has at least 500 reductions that did not end (a quarter
     of the limit) and no epoch of the group started in the last hour. Thus a false leader can not start an epoch for
     each change (each epoch renews the certificates of the devices). Alternative: the state machine counts the rows
     of each service after each command (a compile of the policy in each command).
     **Decision (the owner, 2027-01-01):** the recommendation.
653. ~~Which devices get the epoch, and a later reduction during the entry~~ (77 §4.4; ADR-0104 item 5): the ADR says
     "each device that keeps the group G". **Recommendation:** (1) only the devices with an agent; not an unmanaged
     device and not a server node (they always have a row, and an unmanaged client can not renew by itself), and not
     a device of a Kubernetes Service or a workload instance (never a caller on the path of the certificate). (2) The
     entry replaces only the reductions of G up to the start of its epoch. A later reduction of G gets its own row: a
     device that had the epoch and then lost G has a certificate with the epoch and G, and the entry alone would give
     G back. When these rows go over the limit again, the leader can start the next epoch (question 652).
     Alternative for (2): each later reduction of G starts a new epoch (a renewal of all keepers each time).
     **Decision (the owner, 2027-01-01):** the recommendation.
654. ~~The start of the mode `certificate` after the gate~~ (77 §7; ADR-0104 item 7): before the gate, no node records
     the reductions, and a signature that a voter overwrote is gone. A device whose group was removed in the last days
     before the gate can have an old certificate, and the state does not know it. **Recommendation:** a warm-up: at
     the enable of the gate the state machine compares each stored signature once (as a reduction) and records the end
     of the warm-up: the time of the state + the longest end that a lost signature can have (the largest
     `SignedValidity` + the largest operational lifetime of a device with an agent + the tolerances; approximately 3
     days with the defaults, approximately 31 days with `max_replica_staleness` off). Until then, each host gets the
     table of today; the state of each service says `waits: warm-up`. Alternative: no warm-up, with the risk in plan
     39 (a network with few users now).
     **Decision (the owner, 2027-01-01):** the recommendation.

#### The content of release 0.60 and the external gatekeeper (IDEA-0078, IDEA-0079; the owner, 2027-01-01)

655. ~~The release of plan 77, IDEA-0078 and IDEA-0079~~: **Decision (the owner, 2027-01-01):** all three in the next
     release, 0.60.
656. ~~Can a machine identity (the gatekeeper of IDEA-0079) restrict a device and end its own restriction without a
     human~~? **Recommendation:** yes, only less access, with a scope (never a server node, never the last active
     owner), signed verdicts and a brake in the state machine; a new ADR. **Decision (the owner, 2027-01-01):** yes,
     with these limits. The owner asked whether it is a concept similar to the proposer (ADR-0073). **Answer of the
     agent:** yes: the gatekeeper and the proposer share one base of a machine identity (the token, the key, the
     expiry, the authentication, the audit); each kind has its own allow-list of procedures and its own rules in the
     state machine. The proposer only proposes; the gatekeeper applies a verdict in its scope.
657. ~~The mark of a restriction of a gatekeeper~~: **Recommendation:** the same `mg:restricted` as the consent gate,
     with a list of causes for each device; each cause ends alone, and the causes add up. **Decision (the owner,
     2027-01-01):** the recommendation.
658. ~~The parts of IDEA-0079 in 0.60~~: **Recommendation:** the MUST requirements; R-8 (the required verdict), R-9 (the
     presence) and R-16 (the destinations for the repair) later. **Decision (the owner, 2027-01-01):** all
     requirements, also R-8, R-9 and R-16, in 0.60.
659. ~~The restrictions of a revoked or expired gatekeeper~~: **Recommendation:** they end, with an alert. **Decision
     (the owner, 2027-01-01):** the recommendation.

#### The review of plan 77 (Fable, 2027-01-01; the owner, 2027-01-01)

660. ~~The certificates of a token and of a lease~~ (77; the review of plan 77, F1): the signer issues the operational
     certificate of a queued device with the name that the enroller selects and with the groups of the token, and the
     rows do not cover it. **Recommendation:** a queued device stays `unknown`, as today: the entitlements of a token
     and of a lease are subjects of the reductions; the free host numbers of the leases get no identity from a
     certificate (a short list of ranges); a queued device that commits gets a row with its key until its token
     signature and its certificate can not exist any more. **Decision (the owner, 2027-01-01):** the recommendation.
661. ~~The gaps of the identity epoch~~ (77 step e; the review of plan 77, F7): an epoch can repeat each hour; groups
     just under the threshold keep a service over the limit for days; a mass reduction of whole devices has no entry.
     **Recommendation:** count only the reductions of a group after its last epoch; also accept the group with the most
     reductions when the state has many reduced subjects; the time of the state, not of a node; a mass reduction of
     whole devices stays `waits: limit`, with the alert and the runbook. **Decision (the owner, 2027-01-01):** the
     recommendation; an epoch for the whole network is IDEA-0080.
662. ~~The size of release 0.60~~ (the review of plan 77, F14: plan 77 approximately 7,000 to 9,000 lines; plan 78
     approximately 2,750; plan 79 approximately 8,300). **Recommendation:** 0.60 with plan 77 without the epoch, plan
     78 and the first steps of plan 79; the rest in 0.61. **Decision (the owner, 2027-01-01):** all three plans
     completely in 0.60 (question 655 stays).

#### The review of ADR-0105 and of plans 78 and 79 (Fable, 2027-01-01; the owner, 2027-01-01)

663. ~~The paths that end all restrictions of a gatekeeper~~ (79; the review, G-02): a revocation or a pause (low),
     the expiry, and a stolen key (`ok` for the whole scope, a sequence number at its maximum). **Recommendation:**
     `RotateGatekeeperKey` (critical: a new key, the old key refused at once, the causes stay); the order of the
     verdicts by their time, not by a sequence number; a revocation and a pause are high when the gatekeeper has an
     active cause or the required mode, else low; alerts 30 and 7 days before the expiry and while a gatekeeper is
     paused. Question 659 stays. **Decision (the owner, 2027-01-01):** the recommendation.
664. ~~A new device in a required scope~~ (79; the review, G-03): **Recommendation:** a new device (a new join, or a
     device that enters the scope) is restricted (`missing`) until the first `ok`, not counted by the brake; an option
     gives a grace period after the join; the documentation says that the mode `verdict` alone does not stop a new
     join. **Decision (the owner, 2027-01-01):** the recommendation.
665. ~~The limit of the brake~~ (79; the review, G-07; replaces Q-e of plan 79): **Recommendation:** the brake of one
     hour stays, and a second limit: the causes of the gatekeeper that started in the last 72 hours are at most
     max(the count, the part of the scope), never more than half of the scope, and at most 500 (far below the limit
     of 2000 rows of plan 77). **Decision (the owner, 2027-01-01):** the recommendation.
666. ~~The proof of the device ID on Android~~ (79 Q-f): **Recommendation:** 0.60 without Android; Android later.
     **Decision (the owner, 2027-01-01):** the recommendation; IDEA-0081.
667. ~~The user of the handlers of `magrathea workload run`~~ (78 Q-a): **Recommendation:** an optional flag
     `-handler-user`, a warning at the start without it, and a separate user in the documented unit. **Decision (the
     owner, 2027-01-01):** the recommendation.
668. ~~The limit of each caller, `workload leave`, the minimal build~~ (78 Q-b, Q-c, Q-d): **Recommendation:**
     `-max-handlers-per-caller` (default 8) in `internal/embed`; `magrathea workload leave` in 0.60; the command also
     in `magrathea-agent`. **Decision (the owner, 2027-01-01):** the recommendation.
669. ~~The other questions of plan 79~~ (79 Q-a, Q-b, Q-c, Q-d, Q-g, Q-h, Q-i): **Recommendation:** a majority of
     the voters signs the statement of a device key; a pause keeps the causes (the risk class by effect, question
     663); the destinations for the repair are the union of the gatekeepers, none with a cause of the consent gate;
     gateways, exit nodes, bridge hosts and destinations for the repair are never in a scope; the creation and a
     larger power are critical and need an owner as the author or the approver; a device without a server node keeps
     its certificate until its end (documented); an owner or an admin gives an exemption of at most 7 days, not for
     the own device without a second person. **Decision (the owner, 2027-01-01):** the recommendation.

#### The revised plans 77 and 79 (the owner, 2027-01-01)

670. ~~The length of the warm-up~~ (77 §4.5; the review of plan 77, F6): **Recommendation:** at least the longest end
     that a lost signature can have; the short bound (approximately 3 days) only when the state shows that
     `max_replica_staleness_ms` and the outage budgets of the profiles did not become shorter in the last 30 days, else
     approximately 31 days + the longest lifetime. Until then the hosts keep the table. **Decision (the owner,
     2027-01-01):** the recommendation.
671. ~~The rules of plan 77 that are stricter than ADR-0104~~ (the end of a reduction, the tokens and the leases, the
     free host numbers of the leases): **Recommendation:** a section "Implementation notes" in ADR-0104, no new ADR.
     **Decision (the owner, 2027-01-01):** the recommendation.
672. ~~A limit of the brake for the whole network~~ (79 §4.5): with at most 500 causes for each gatekeeper in 72 hours
     and at most 8 gatekeepers, the sum can go over the limit of 2000 rows of plan 77. **Recommendation:** at most 1,000
     causes of all gatekeepers of a network in 72 hours; over it, a new cause is held as over the limit of a
     gatekeeper. **Decision (the owner, 2027-01-01):** the recommendation.
673. ~~The acceptance of ADR-0105 and ADR-0106~~ after the reviews and questions 663 to 672: **Decision (the owner,
     2027-01-01):** both accepted.
674. ~~Report the second conntrack flaw to upstream Nebula~~ (ADR-0040, `third_party/README.md`, patch 0004; plan 79
     step i): after a handshake with a new certificate of the peer, Nebula does not check a running flow again, so a
     peer that lost a group keeps its open connections. New connections are refused. **Recommendation:** yes, as in
     question 130: the owner reviews the text first and sends the report. The release does not wait for it.
     **Decision (the owner, 2027-01-02):** yes, as a private security report; the agent wrote the text and the patch, the
     owner reviews and sends them. Patch 0004 stays until a release of Nebula has a fix. **Changed (the owner,
     2027-01-02):** a public pull request on top of slackhq/nebula#2132, as for patch 0001: in a normal Nebula network
     the certificates change rarely and by hand, so the impact there is small. The pull request: slackhq/nebula#2174
     (open on 2027-01-02).
675. ~~The release of patch 0004~~ (question 674; the flaw is also in release 0.59 and older): with 0.60, or a patch
     release 0.59.1. **Decision (the owner, 2027-01-02):** with 0.60, no patch release.
676. ~~The releases of the findings of SR-2027-01-02~~ (30, the round of 2027-01-02): S-665 to S-694.
     **Recommendation:** all with 0.60; the high findings are only in code that no release has, and a medium or low
     finding needs no patch release. **Decision by the agent (auto mode, SR-2027-01-02):** the recommendation.
677. ~~Devices that enter a required scope through an identity provider~~ (79, ADR-0105 item 6, S-685): SCIM or an
     identity rule can add many users to the group of a gatekeeper in the mode `required`; their devices lose their
     access at once, outside the brake. **Recommendation:** count them in the brake. **Decision (the owner,
     2027-01-02):** the recommendation: each device stays restricted until its first `ok`; over the limits, the mode
     `required` stops with the alert, until a person resumes it.
678. ~~The attacker of a machine identity in the standard of the security rounds~~ (`classification.md` §1, E-08): a
     gatekeeper or a proposer of another system has no attacker ID; A9 is only "an IdP or a SCIM client".
     **Recommendation:** A9 becomes "an IdP, a SCIM client or another system with a machine identity (a gatekeeper, a
     proposer)". **Decision (the owner, 2027-01-02):** the recommendation.

#### The Go package for a workload (80, ADR-0107, IDEA-0083; 2027-01-02)

679. ~~The acceptance of ADR-0107~~ (80 §3): the repository gets a generated copy of the patched Nebula (approximately
     190 files), and all binaries use it. It is an exception to ADR-0040 ("only the patches") and to the non-goal of
     plan 01 ("no fork of Nebula"). It ends when upstream has the patches. **Recommendation:** accept. Without it, a Go
     program that imports our package gets Nebula without the security fix of patch 0004. **Decision (the
     owner, 2027-01-02):** accepted.
680. ~~The reports of the other patches to upstream Nebula~~ (80 §8, `third_party/README.md`): 0001 and 0004 have pull
     requests (#2132, #2174). 0002 (the number of handshake tries in a log line), 0003 (the keepalive of an accepted
     connection) and 0005 (the lifetime of a denied entry) are not reported, and the copy of Nebula can not go away
     before each one is merged or unnecessary. **Recommendation:** public pull requests for 0002 and 0003 now, because
     they depend on nothing; 0005 after the first answer of the maintainers to #2132 or #2174, because it needs both.
     The agent writes the patches and the texts, the owner reviews and sends them. The release does not wait for them.
     **Decision (the owner, 2027-01-02):** not the recommendation. All three wait: nothing goes to upstream until the
     maintainers answer on #2132 or #2174. The copy can stay longer (80 §8).
681. ~~An advisory of Nebula that affects our copy~~ (80 §5): the scanner of a user who imports our Go package does not
     see Nebula in it. **Recommendation:** for each such advisory, the owner publishes a security advisory for Magrathea
     on GitHub together with the fixed release, and asks for an entry in the Go vulnerability database. The agent writes
     the text. It is a standing duty as long as the copy exists. Without it, only the changelog tells these users.
     **Decision (the owner, 2027-01-02):** the recommendation (80 §5).
682. ~~The name of the public Go package~~ (80 §4): `pkg/embed` has the same package name as `embed` of the Go standard
     library, so a program that uses both must rename one import. **Recommendation:** `pkg/workload`. It is the term of
     the documentation and of `magrathea workload run`, and `workload.Start` reads well. The alternative: keep
     `pkg/embed`, as the C library `libmagrathea-embed`. A later change breaks each application.
     **Decision (the owner, 2027-01-02):** the recommendation, `pkg/workload`.
