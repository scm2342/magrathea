# 05 – Roadmap

Each phase gives a result that you can use. Each phase has an exit criterion. Refer to ADR-0028 for the rules of
the phases.

Rules:
- **Hard to change later → early.** Data formats and trust anchors start in Phase 1: the device signing key,
  versioned Raft commands, signed change sets, the cluster manifest, the hash chain of revisions. A later change
  of these items needs a migration of networks that operate.
- **Functions come in thin slices.** A function can start with fewer options, but its format is final.
- **Highest risk first.** Phase 0 tests the assumptions about Nebula.
- Each phase also adds the tests in [14-testing.md](14-testing.md).
- Each phase also adds its user documentation (`README.md`, refer to AGENTS.md). The documentation of a feature
  comes with the feature.
- An exit criterion closes a phase. It does not stop the work on the next phase: a long exit test (for example,
  the 2 weeks of operation of Phase 1) runs on a tagged release while the development continues. Its findings
  get fixes with priority, and a new patch release.
- After the first network operates with a release, a change of a data format needs a migration (no more changes
  of migration 1 in place).
- Platform order (ADR-0013): Linux first (Phase 1), Android second (Phase 5), all other platforms after that
  (Phase 8) in the order of ADR-0030: macOS, Windows, FreeBSD, then OpenBSD and NetBSD.

## Phase 0 – Spikes (risk reduction)

Preparation (before the first spike):
- [x] Remote on the private Gitea, only for git hosting. Checks run locally (`check`, `install-hooks`). Module
      path `github.com/scm2342/magrathea` (ADR-0034).
- [x] `LICENSE-MIT` and `LICENSE-APACHE` (ADR-0029).
- [x] Minimal Nix flake: flake-parts, devshell with Go, `nebula`, `nebula-cert`; `checks` for VM tests (ADR-0032).
- [x] Pin the Nebula version: 1.12.0 (`plans/spikes/README.md`).
- [x] Spike template in `plans/spikes/`: question, method, result, decision, effect on the ADRs. Each spike is a
      VM test where possible, so that it can run again after a Nebula upgrade.

Spikes:
- [x] Run Nebula as a library in a child process. Do a hot reload of `pki.cert`, `pki.ca` and the firewall.
      Make sure that the other tunnels continue to operate. Done with the `nebula` binary (spike pki-reload) and
      with `magrathea nebula` (check `embedded-pki-reload`, Phase 1 step 1).
- [x] Test a multi-CA bundle. Hosts with certificates from CA_A and CA_B must communicate. Remove CA_B from the
      bundle. Make sure that Nebula rejects its certificates and closes the tunnels (`pki.disconnect_invalid`).
- [x] Use a bootstrap certificate and an operational certificate with the same IP and key. Change between them
      during operation. Examine the behavior of the lighthouse and the peers. **If this fails, ADR-0007 needs a
      new design before Phase 1.**
- [x] Compare v1 and v2 certificates. Select the default (v2 for IPv6 and more than one network). Examine the
      compatibility. Result: v2 only (spike v1-v2).
- [x] Re-adopt a running `magrathea nebula` child process after a restart of the agent.
- [x] Subnet gateway with `unsafe_routes` and `local_cidr` rules. Verify more than one gateway for each route.
- [x] Cross-compile a static binary with Nebula for all targets of all stages (refer to 09). Make sure that no
      target needs cgo.
- [x] Check the platforms of `modernc.org/sqlite` and of the Raft log store (now `raft-wal`). Make a list of the
      platforms that can run `magrathea server`. Result: not on mips and NetBSD arm64 (spike cross-sqlite).
- Moved to later phases (2026-11-22): the gomobile core and the exit node on Android (Phase 5), the "Continue in
  app" intent URL (Phase 7), the signing key in the keystores (Phase 5 for Android, Phase 9 for TPM), the MCP
  clients with non-public TLS (Phase 7). They do not block Phase 1 (Linux only).
- **Exit:** The findings are in `plans/spikes/`. A go/no-go decision for ADR-0007 and ADR-0009. The architecture
  is updated where necessary.

## Phase 1 – One node replaces `nebula-cert` (Linux, CLI)

Design tasks at the start of the phase. Each task gives a short document in `plans/` or a `.proto` file, before
the code:
- [x] Wire formats and signatures: join descriptor, cluster manifest, signed requests, change sets and approvals,
      sessions (plan 16).
- [x] API definition (`.proto`, Connect) for the services of Phase 1 (`proto/`, checked by `buf lint`).
- [x] Data model and Raft command catalog (plan 15).
- [x] Final grammar and semantics of the policy language (plan 17).
- [x] Agent local state, processes, interface to Nebula, control loop (plan 18).
- [x] Network defaults: plan 15 (question 68). Certificates: v2 (spike v1-v2).

Implementation order (each step with tests, one commit or more):
1. [x] `magrathea nebula`: Nebula as a library; check `embedded-pki-reload`.
2. [x] Code generation (`gen/`) and `internal/sign` (plan 16): signatures, signed requests, replay protection.
3. [x] PKI (`internal/pki`), manifest chain (`internal/manifest`), offline root key (`internal/rootkey`).
4. [x] Storage, in sub-steps: 4a SQLite schema and migrations (done); 4b FSM with `InitNetwork` (done; deterministic
       Apply, signature checks of plan 16); 4c `EnrollDevice` with IP allocation (done; plan 15); 4d `ApplyChangeSet`
       (done; signatures, rebase rule, roles); 4e Raft with one voter (hashicorp/raft + raft-wal) around the FSM (done).
5. [x] Policy compiler (plan 17) with golden and property tests.
6. [x] Server API: EnrollService, AgentService (Connect, signed requests). Library `internal/server`; the CLI comes
       with step 7 (plan 18).
7. [x] Agent (plan 18) and NixOS module; first end-to-end VM test: init, join, renew, revoke. Sub-steps: 7a join
       descriptor (plan 16); 7b CLI `server init` and `server run`; 7c agent (`join`, `agent`); 7d minimal admin path
       (`SubmitChangeSet`, `admin token create`, `admin device revoke`, `admin policy set`); 7e NixOS module and the
       VM test `e2e-basic` (all done).
8. [x] Local users, sessions, change sets and review in the CLI. Sub-steps: 8a credentials (password, TOTP,
       recovery codes), login and sessions (done); 8b agent socket for local frontends (13; done); 8c change list, show
       and rollback in the CLI (done; `change approve` with proposals in Phase 2).
9. [x] Rate limits, monitoring basics, dead-man rollback; replication of the issue log (`RecordIssuedCerts`, with
       the later `reuse_after_ms`, plan 15); key rotation (`RotateDeviceKeys`); remaining Phase 1 items below.
       Sub-steps: 9a rate limits (02; done); 9b monitoring basics (12; done); 9c replication of the issue log
       (done); 9d key rotation (done); 9e dead-man rollback in the agent (18; done); 9f integration harness with network
       namespaces and the reachability matrix (14; done); 9g audit log, random renewal delay and negative tests
       of ADR-0027 (14) (done); 9h resilience tests for one node (14; done); 9i release build (09;
       done: tarballs, `SHA256SUMS`, `release-sign`; the upload comes with the move to GitHub).
10. [x] End-user mode and installation command (questions 74–78, plan 18; done): `magrathea up`, `down`, `status`
       (Nebula as a child process, re-adoption, privilege drop to the calling user); `magrathea install
       [-server]`, `uninstall`; units with `StateDirectory=` and `RuntimeDirectory=`; VM tests for both.

Phase 1 scope (all items):
- Nix flake (flake-parts, devshell, treefmt, checks), static Linux binary, tarball, NixOS module (refer to 09).
  GitHub Releases with signatures.
- `magrathea server init` makes a network and a CA. The storage is a Raft cluster with one voter and a SQLite
  state machine (refer to 07). Raft commands have a version.
- Domain model: users, devices, groups, profiles, policies.
- Device keys: the Nebula key and a separate signing key, with a proof of possession (refer to 02).
- Enrollment with user tokens and profile tokens: join file and `MGJ1:` text in the CLI. Modes `auto` and
  `holding`. TLS with mandatory pins. Signed join descriptors. Confirmation screen in the CLI (organization or
  network fingerprint). No public web presence is necessary (ADR-0024).
- Agent in embedded mode with the two-process model: enrollment, renewal, configuration download, bootstrap
  fallback.
- Local state: last-known-good generations, atomic writes, start of Nebula before contact with Magrathea.
  Agent-side validation and dead-man rollback of configurations.
- Outage budget per profile. Calculate the lifetime from it.
- Policy compiler for groups, users and devices, with all invariants (refer to 08, G7).
- Revocation of devices (all certificates) through the blocklist. `pki.disconnect_invalid` is an invariant.
- Signed cluster manifest with a version that only increases. The agent refuses an older manifest (ADR-0027).
- Offline root at `server init` (default on, question 5; plan 16).
- One local user with the role `owner`: password (argon2id), TOTP, recovery codes. Sessions bound to the device
  key and the local user (ADR-0026, ADR-0027).
- Rate limits on enrollment, login, TOTP and fallback renewal. Replay protection on signed requests (ADR-0027).
- Change sets with the signatures of the authors. The FSM verifies them. Only self-approval in this phase.
  Revisions (hash chain), audit log, `magrathea change show/approve`, rollback (refer to 11).
- CLI admin commands (`magrathea admin device approve …`).
- Go client library. The CLI uses it first (refer to 13).
- Monitoring basics: structured logs, Prometheus on server and agent, `/healthz` and `/readyz` (refer to 12).
- Integration test harness: N network namespaces with agents, inside one NixOS VM (ADR-0032). Compare the
  reachability matrix with the policy. Unit, property, golden and fuzz tests. Negative tests for ADR-0027.
  The resilience tests that apply to one node.
- **Exit:** A network with approximately 10 hosts operates for 2 weeks without manual certificate work. The
  resilience tests for one node pass.

## Phase 2 – Daily administration
- TUI: admin views (devices with pending devices first, users, groups, policies, certificate expiry, audit log)
  and the client view (own status, peers, "add device" QR code with `MGJ1:`).
- More than one user: RBAC roles, invitation through a user token.
- Mode `approval` with notification in the TUI. Verification codes (refer to 03).
- Risk classes and step-up (refer to 11). Approvals bound to the effects.
- Review screen with the reachability diff that the compiler calculates.
- Overlay DNS in the mode `split`: DNS server on the node, agent stub resolver, systemd-resolved, name rules
  (refer to 10).
- MCP server through stdio (`magrathea mcp`, `magrathea mcp --local`): read, analyze and propose tools (plan 22).
  The devshell command `run-cluster` with MCP moved to Phase 3 (question 93, IDEA-0010).
- Releases (question 79): **0.2** governance in the CLI (more users, roles, invitations, approval mode, risk
  classes, step-up, four-eyes with break-glass (ADR-0035), the effects in the review); **0.3** the TUI; **0.4**
  overlay DNS (`split`, systemd-resolved only, question 82); **0.5** the MCP server through stdio.
- Steps of 0.2 (plan 19): 0.2a users and roles in the CLI, pending devices first (done); 0.2b risk classes and effects
  in the preview and the review (done); 0.2c `ApplyChangeSet` version 2 (done); 0.2d proposals (four-eyes; done); 0.2e
  break-glass (done); 0.2f documentation, VM test with two admins (done), release 0.2.0.
- Steps of 0.3 (plan 20): 0.3a `magrathea tui`, login, badge, read views, client view (done); 0.3b device and user
  actions with the review and the step-up (done); 0.3c change sets and the policy edit (done); 0.3d "add device" with
  the QR code (question 85; done); 0.3e VM test `tui`, documentation (done), release 0.3.0.
- Steps of 0.4 (plan 21): 0.4a spike systemd-resolved (done); 0.4b admin records and the zone view (done); 0.4c stub
  resolver in the agent (done); 0.4d `magrathea nebula` sets resolved, DNS state (done); 0.4e VM test `dns`,
  documentation (done), release 0.4.0.
- Steps of 0.5 (plan 22): 0.5a `magrathea mcp` with the read tools, `mcp --local` (done); 0.5b analyze tools (done);
  0.5c propose tools with `ChangeSet.origin` (done); 0.5d join tokens through MCP (done); 0.5e VM test `mcp`,
  documentation (done), release 0.5.0.
- **Exit:** A small team operates one network. Each change has a review with the effects.

## Phase 3 – More than one node

Release 0.6 has all of Phase 3 (question 94, plan 23). Steps (all done): 0.6a spike Raft with three nodes; 0.6b
Raft transport and forwarding; 0.6c node join; 0.6d versions, voters, promote and remove, credential nodes; 0.6e
operation without quorum; 0.6f recovery; 0.6g staged rollout; 0.6h monitoring; 0.6i the VM test `cluster`,
documentation, release 0.6.0.

- Raft with more than one node (voters + non-voters) and one CA for each node. A new node makes its keys
  and a signed request; an owner or admin adds it (plan 23).
- Write forwarding with the original signatures. The FSM verifies them on each node (refer to 02).
- Lighthouse on the same host: `magrathea server` and `magrathea nebula` (lighthouse, relay) as two processes.
- Renewals from the local replica without quorum. Asynchronous replication of the audit logs and issue logs.
- Each node compares the issue logs of the other nodes with the replicated state, and alerts on a difference.
- IP pool leases for each node. Enrollment without quorum for profile tokens.
- `max_replica_staleness` from the last applied log entry (refer to 08).
- `magrathea server recover --from-local` with the security rules from 08.
- Staged rollout (canary) of policy changes. Four-eyes approval.
- `magrathea monitor` (serve, logs, traces, top), OTLP export, ring buffers. Grafana dashboards, Prometheus alert
  rules, `nix run .#monitoring-stack` (refer to 12).
- Add the resilience test matrix from [08-resilience.md](08-resilience.md) to CI as NixOS VM tests.
- **Exit:** All tests of the matrix in 08 pass in CI. This includes the 2/1 partition and the loss of 2 of 3
  voters.

## Phase 4 – Routing and client settings
Two releases (question 101, plan 24): 0.7 subnet gateways and exit nodes (done); 0.8 the settings with layers, the
simple and advanced mode, the posture report and the DNS mode `full` (done).
- Subnet gateways with minimal default groups (refer to 10).
- Exit nodes on Linux: modes, allow local network, kill switch. No access to the local networks of the exit node.
- Settings with layers and override rules. Simple mode and advanced mode in the CLI and the TUI.
- DNS mode `full`.
- **Exit:** Traffic to an office LAN and through an exit node operates. The reachability tests agree with the
  policy.

## Release 0.9 – Unmanaged Nebula clients (before Phase 5)
- Devices with a plain Nebula (Mobile Nebula, routers): long-lived certificates behind a gate, the export of the
  configuration (ADR-0036, plan 25, questions 111 to 115). Phase 5 starts with release 0.10.
- Done: the gate, both ways (the public key of the device; the key of the CLI), `nebula.yml`, the QR codes, the
  marks in the views; VM test `unmanaged` with the Nebula of nixpkgs.
- Releases 0.9.2 and 0.9.3: server nodes as participants (ADR-0037, plan 26, questions 116 to 119): `node:<name>`,
  the name clash, the groups of users and nodes (0.9.2; 0.9.1 was not released); the overlay DNS on the node, the
  nodes in the views, strict outbound, the TUI and MCP for them (0.9.4; 0.9.3 was not released). Done.
- Release 0.9.5: subnet gateways and exit nodes on server nodes, behind a gate (ADR-0038, plan 27, questions 120 to
  123). Phase 5 starts with release 0.10. Done.

## Phase 5 – Android client
- Plan 28, ADR-0039 (questions 124 to 129): release 0.10 is the client only; Android 13 (API 33) and later; the
  signing key in the Keystore (P-256); the emulator test in `check`; application ID `io.github.scm2342.magrathea`.
- Spikes first: gomobile build of the Nebula core; exit node on Android (done: app exclusion); the signing key in the
  Android Keystore (refer to `plans/spikes/README.md`).
- Kotlin/Compose app with a gomobile core (Go client library): join with a file or an `MGJ1:` QR code.
  VpnService, automatic renewal.
- DNS, routes and exit nodes through VpnService. Simple mode and advanced mode.
- Signing key in the Android Keystore.
- Delivery: our F-Droid repository and the APK from GitHub Releases. Then the F-Droid main repository.
- **Exit:** Android devices pass the same test scenarios as Linux clients.
- Release 0.10 (plan 28): done. The spikes (gomobile, keys, exit-node on Android: app exclusion), the P-256 device
  key in the server (feature gate, state migration 12), the Go core `mobile/` (the Keystore keys, Nebula in the
  process, the DNS of the zone in the TUN), the app (join with the QR code or a join file, the VpnService, "This
  device", the exit node, the settings, the account), the Nix build (`android-aar`, `android-apk`,
  `android-release`), `release-sign-android`, the emulator test in `check`, the F-Droid metadata (draft). The exit
  test on phones is open.

## Release 0.15 – The migration of a plain Nebula network (done)
- Plan 31 (questions 166 to 173, ADR-0051): relays on the server nodes that the admin selects, a fixed listen port
  of a device, stable overlay addresses (replace a device; an address in the token), a route that is also a local
  network, DNS while an exit node is in use, a declarative join on NixOS, a change of the endpoints of a server node,
  a VM test of a gateway and an exit node on one host, and a guide for the migration.
- **Exit:** A plain Nebula network with a phone behind CGNAT, a home gateway and an exit node changes to Magrathea
  without a loss of function.
- Also: the base features of the gate are the features of 0.15.0, and the code for older nodes and states went
  (plan 23); from 0.15.0, each new feature has its gate. After the release, the VM test `upgrade-v0.15.0` replaced
  `upgrade-v0.1.0` (plan 14).

## Phase 6 – Frontends on more devices
- Plan 29 (questions 131 to 137): release 0.11 the local web GUI, 0.12 passkeys, 0.16 all admin functions in the
  web GUI (question 157; moved from 0.15 by question 173), 0.17 the Android admin functions, the debug mode and
  `auto-restricted` (moved from 0.13: releases 0.13 and 0.14 fix the findings of the security review, plan 30,
  questions 142 and 147; 0.15 is the migration of a plain Nebula network, plan 31, question 173).
- Local web GUI: `magrathea gui` (local web server on `127.0.0.1`, pages from the Go server, ADR-0041), with the
  admin and client functions of the TUI (ADR-0025).
- Passkeys and security keys for local users in the local web GUI (release 0.12). Passkeys on Android: Phase 7
  (question 139).
- Review screen for change proposals in the web GUI and the Android app.
- Android approver functions: list of pending devices, approve or deny, show "add device" QR codes.
- Debug mode for clients (opt-in), with control in all UIs and MCP debug tools (refer to 11).
- Mode `auto-restricted`.
- **Exit:** An admin can do all tasks without the CLI. The web GUI gets all admin functions in two steps (the daily
  admin work, then "Advanced"; plan 29, question 157) in release 0.16. Release 0.16 also has the device features
  (question 174, plan 23): the agents report their features, and a feature opens after a quota, a notice and a
  grace period. And the fix of question 175 (plan 07): a token address in an IP pool lease, and a lease of at most
  1/8 of the free addresses.
- Release 0.16 (plan 29, questions 157, 174, 175): done. The web GUI has the daily admin work (DNS, routes, exit
  nodes, profiles and join tokens, users, client settings, revisions with rollback, rebase) and "Advanced" (server
  nodes, cluster, authentication, device features, unmanaged devices); a change with the offline root shows the CLI
  command. The VM tests `gui`, `token-address` and `upgrade-v0.15.0`. Next: release 0.17.
- Release 0.17 (plan 29, questions 134 to 136, 143 to 146): done. The mode `auto-restricted` (the group
  `mg:new-device`, the promotion, the expiry of pending devices), the debug mode (the session of the device, the role
  `debugger`, the queries through the state, the CLI, the TUI, the web GUI, MCP and Android), and the admin
  functions of the Android app (add device, the devices that wait, the proposals). The VM tests `auto-restricted`
  and `debug-mode`. Next: the exit test of Phase 6; the security releases 0.17.1 and 0.18 (question 177, plan 30);
  Phase 7 from release 0.19 (changed: release 0.19 is the view of the connected devices, plan 33; Phase 7 from
  0.20).
- Release 0.11 (plan 29): done. `magrathea gui` (`internal/gui`): the local web server (the single-use secret, the
  cookie, the Host and Origin checks, a strict CSP), This device, the login, add device, the pages of the TUI with
  their actions, the review and step-up, the proposals, the policy edit; the VM test `gui` with headless Chromium.
- Release 0.12 (plan 29, questions 138 to 140): done. Passkeys of local users (WebAuthn, RP ID `localhost`): the
  registration and the removal in the GUI, the login with a passkey alone, the step-up, `magrathea login -webauthn`;
  `auth.methods` and `auth.step_up.critical` (question 133); the VM test with the virtual authenticator.
  Android passkeys: Phase 7 (question 139).

## Security fixes – releases 0.13 and 0.14 (plan 30, within Phase 6)
- The security review of release 0.11.0 (46 findings). Release 0.13: groups A and B (the state machine is total,
  the snapshots are attested by the voters (ADR-0042), the disable of a user, the reserved name `any`, the roles of
  the decisions, the files of `magrathea up`, the GUI cookie and its link, the approval of MCP proposals, the
  settings of the host, the control characters) and the checks `golangci-lint`, `govulncheck` and `fuzz`. Done.
- Release 0.14 (questions 142 and 147): groups C (one compromised server node is contained), D and E (the key
  lifecycle, the audit, backup and restore), and the setting `auth.step_up.each_change` (question 141). Also
  shell completion for bash, zsh and fish (refer to 13), and the user documentation in the binary: for the AI tool
  through MCP, and `magrathea docs` (refer to 22). Done.

## Phase 7 – Optional public parts and OIDC
- Spikes first: "Continue in app" intent URL in the main Android browsers; MCP clients with a TLS certificate that
  browsers do not trust.
- The design is in [32-phase-7-oidc-edge-scim.md](32-phase-7-oidc-edge-scim.md) (questions 180 to 205, ADR-0053 to
  ADR-0055). Spikes S7-1 to S7-4 first; the releases 0.21 (OIDC without the edge), 0.22 (the edge), 0.23 (SCIM;
  the Android App Links and passkeys are IDEA-0022, question 218). Push (IDEA-0022), the web GUI on the nodes
  (IDEA-0023) and MCP over Streamable HTTP (IDEA-0024) are not in Phase 7 (questions 219 to 221): Phase 7 ends with
  release 0.23. Before Phase 7:
  release 0.19, which devices are connected (refer to 33, question 206), and release 0.20, the hardening of the
  maturity review (refer to 30, question 207).
- OIDC: the server is the OIDC client. Login for admins and MCP. Enrollment through the device grant (with the
  phishing countermeasure, refer to 03) and the browser flow. "Enroll first, log in later". The identity rules in
  CEL from claims to groups, modes and profiles (ADR-0026, ADR-0055). Enrollment without quorum for a known user.
- Provisioning and offboarding of OIDC users (question 164, ADR-0053): a refresher checks the refresh token of each
  user (a user that the IdP disables lapses within the refresh interval), a browser check, and optional SCIM 2.0
  through the edge.
- The `.well-known` descriptor carries the signed manifest chain (question 63).
- Public web presence: the edge (`magrathea edge`, ADR-0054) with a pull relay and least access; ACME, join link
  with the static landing page, `.well-known/magrathea` discovery, access requests without a credential (ADR-0019,
  ADR-0024). "Continue in app" and the invitation link without a token: IDEA-0022 (question 218).
- Not in Phase 7 (questions 218 to 221): MCP through Streamable HTTP with OAuth 2.1 (IDEA-0024), the web GUI on the
  server nodes (IDEA-0023), Android push, App Links and passkeys on Android (IDEA-0022).
- **Exit:** An organization with SSO adds users without join files.
- Releases 0.21 to 0.23 (plan 32): done. OIDC (identity providers, the login and the enrollment, identity rules in
  CEL, the liveness), the edge (the discovery by domain, the access requests, the OIDC redirect through the edge,
  back-channel logout, ACME, the Helm chart) and SCIM 2.0 with the mass brake. The VM tests `oidc` (Keycloak) and
  `edge` (Pebble, a SCIM client). The exit: a user of the IdP joins with `magrathea join <domain>` and a login at the
  IdP, without a join file. Not tested with a real Entra ID or Okta tenant. Next: Phase 8.

## Releases 0.23.1 and 0.24 – The fixes of the security assessments of 2026-12-01 (questions 226 to 228)
- 0.23.1 (a patch release, branch `release-0.23`): the debug consent on a device with a user, SCIM (no session after
  a deactivation, the order of a PATCH, a malformed `active`), back-channel logout with a custom key claim and the
  cutoff of the sessions in the state machine, no SCIM token in the relay, the corrections of the documentation.
- 0.24: the signer: no issue without a verified policy, the clock of the signer and a maximum lifetime that the voters
  authorize (a new ADR). Refer to [30-security-fixes.md](30-security-fixes.md) (S-01 to S-13).
- The second assessment (question 228): 0.23.1 also has the callback and the queue of the edge and HSTS (S-11, S-14,
  S-15); 0.24 also has the approval for an OIDC device of a user with a role (S-16), a longer verification code
  (S-17) and the status of the entitlements (S-18).
- Done (2026-12-01): 0.23.1 (S-01 to S-07, S-11, S-14, S-15, S-22; the gate `check/fixes-0.23.1`) and 0.24 (S-08,
  S-09, S-16 to S-18, ADR-0057; the gate `check/fixes-0.24`). Both are released together. The order of the update:
  the edge first, then the server nodes (question 230). S-10, S-12, S-13 and S-19 to S-21 stay in the backlog.

## Release 0.25 – The topology view (before Phase 8)
- This device (direct or through a relay), the intended topology as a graph in the web GUI with the path
  explanation, and the live paths (reports of the devices off by default, ADR-0056); the same data in the CLI, the
  TUI and MCP. Refer to [34-topology.md](34-topology.md) (questions 222 to 225). Android and the desktop app later.
- Done (2026-12-01): level 1 (`status -peers`, the TUI, the web GUI, MCP `device_status`), level 2 (the page
  Topology as SVG of the server, `admin topology`, `admin path`, MCP `get_topology`) and level 3 (the live paths of
  the nodes and, with the setting, of the devices; `admin paths`, MCP `get_paths`; ADR-0056 accepted).

## Release 0.25.1 – Security fixes (a patch release on the branch `release-0.25`)
- 0.25.1: the security review of the live paths (known hosts, a limit of the rows, the switch of the reports in the
  configuration of the devices; the gate `check/fixes-0.25.1`).

## Release 0.26 – The backlog of plan 30 and new designs of the frontends (before Phase 8)
- The planned patch release 0.25.2 is not released; its content is in 0.26 (the owner, 2026-12-01).
- Security: the backlog of plan 30 (S-10, S-12, S-13, S-19 to S-21; ADR-0058: the credential nodes in the manifest, the
  gate `op/73`), and two bug reports of 2026-12-01: a change set on a device of another owner fails at the review
  with the reason; the upgrade test is from v0.25.1, and its rotation is a step of the release.
- Designs: the design proposals of 2026-12-01 (the branch `design-proposals`, `designs/index.html`): three options
  for the web GUI, the TUI and the Android app. The recommended options are implemented: the web GUI option B on the
  visual system of option A, the TUI option A, the Android option B on the theme of option A. The owner accepted
  them (2026-12-01); the branch `design-0.26` is merged into `main`.
- Done (2026-12-01): released v0.26.0 (27426ad). The upgrade test is from v0.26.0; `VERSION` is 0.27.0.

## Release 0.26.1 – Not released (its fix is in release 0.27)
- The patch release 0.26.1 (the branch `release-0.26`) is not released; release 0.27 has its fix (the owner,
  2026-12-01): the Android app connects again after the operational certificate expired while the VPN was off (the
  core renews it, or installs the bootstrap certificate, before Nebula starts; bug report of 2026-12-01).

## Release 0.27 – The live paths as a graph (before Phase 8)
- The live paths as a graph on the page Topology, `admin paths -dot`, a view of the live paths in the TUI (plan 34,
  level 4; questions 234 to 236).
- The read-only admin pages for a login on a device of another owner (bug report of 2026-12-01, part 2).
- The state filter of the device tables: the revoked devices are hidden by default (question 237).
- The fix of the Android app of the patch release 0.26.1 (not released).
- Done (2026-12-01): all parts; released v0.27.0 (964d9e8). The upgrade test is from v0.27.0; `VERSION` is 0.28.0.

## Release 0.28 – The idle limit and the confirmation limit of devices (before Phase 8)
- A device that did not renew for longer than its idle limit needs a confirmation: a login of its owner on the
  device, or for a service device the confirmation of an admin. Then it continues without a new join. Two network
  defaults (user devices 30 days, service devices off), overrides for each user, profile and device (plan 35,
  ADR-0059, questions 238 to 243).
- The confirmation limit: the same confirmation at the latest after a maximum time, also for a device that renews
  all the time (user devices 180 days, service devices off; a warning 14 days before).
- The check of a device that was offline during a CA rotation or a change of the server nodes (plan 35 §5).
- The graph of the live paths: a relayed pair is a curve that bends toward its relay, not two lines on the direct
  lines to the relay (the owner, 2026-12-01).
- Done (2026-12-02): the limits (plan 35 §7a, ADR-0059 accepted) and the graph fix.
- Direct paths first (plan 36, ADR-0060, questions 244 to 250): hole punching on for the managed devices (a client
  setting to turn it off), the NixOS options for a fixed Nebula port and its firewall, the hint "should be direct"
  in the live paths. The Nebula patches are IDEA-0028 (the owner, 2026-12-02).
- Close a tunnel of this device in the frontends (plan 36 §3a, question 251).
- Fixes: a direct tunnel with a relay in Nebula stopped the live paths (bug report of 2026-12-02); the operations of
  a change set show the names of the IDs (a report of the owner, 2026-12-02).
- Done (2026-12-02): all parts. The check passed on the branch `release-0.28` at 40b54d4 (the commit of the
  release on main, 846d1a9, and the fix of the flaky test TestSocket of the signer); released v0.28.0 (40b54d4).

## Release 0.29 – The desktop app for Linux (before Phase 8)
- `magrathea tray`: a tray icon in pure Go (grey, in color, with a warning sign), notifications for the events of the
  device and of the admin work (each with a switch on the page "Desktop"), and the local web GUI as its window in the
  browser; the state through the new long-poll call `WatchStatus` of the agent socket; the autostart and a NixOS
  option. Plan 37, ADR-0061, questions 252 to 258; it promotes IDEA-0017 and changes question 35.
- Done (2026-12-02): all parts (plan 37 §7a); ADR-0061 accepted. Released v0.29.0 (0c79084). The upgrade test is from
  v0.29.0; `VERSION` is 0.30.0.

## Release 0.29.1 – A patch release (the branch `release-0.29`)
- Two reports of the owner (2026-12-02): under the passkey policy the CLI proposes a change and the web GUI approves it;
  the review names the credential nodes. The high findings of the security round SR-2026-12-02 (plan 30): S-23 (the
  idle limit on all paths that issue a certificate) and S-24 (the signer imports key files only when it has none);
  the documentation findings S-31, S-42 and S-43.
- Done (2026-12-02): the check passed at 603be5a; released v0.29.1 (603be5a).

## Release 0.30 – The security round SR-2026-12-02 (before Phase 8)
- The medium and low findings of the round (plan 30, questions 259 to 261), with the gate `check/fixes-0.30` (S-25,
  S-33). The backlog: S-35 and the code part of S-37.
- Done (2026-12-02): the check passed at 969ba6b; released v0.30.0 (969ba6b). The upgrade test is from v0.30.0;
  `VERSION` is 0.31.0.

## Release 0.31 – Hardening and the guided onboarding on Linux (before Phase 8)
- Plan 38, questions 262 to 266, ADR-0062 and ADR-0063: S-35 and the code part of S-37 (plan 30); the device keys in
  a systemd credential sealed with the TPM (IDEA-0026); the guard against old voters after a recovery (IDEA-0011);
  the edge chart with cert-manager and the VM test `edge-k3s` (IDEA-0005); more replicas of the edge without an
  external queue (ADR-0064, question 267; the default stays one); the build hygiene, the threat model (plan
  39), the fuzz targets of the join texts and the tests of the Kotlin code (the info items of SR-2026-12-02); a
  security round before the release.
- The guided onboarding on Linux (plan 40 steps a to c, ADR-0065, questions 270 to 276): the engine
  `internal/onboard`, the wizard of `magrathea join` and `magrathea up` without an argument, the agent mode "not
  joined" with the service `Onboard`, the TUI wizard, and the QR codes (CLI `-qr`, `magrathea admin invite`, the
  landing page of the edge, the page "Invitations").
- Done (2026-12-02): S-35, S-37, the build hygiene, the fuzz targets, ADR-0063 (the guard and the agent rule), plan 40
  steps a to c.
- Done (2026-12-02): the security round SR-2026-12-02b (S-45 to S-68, plan 30; no patch release 0.30.1, question
  277); released v0.31.0 (540b109) on the branch `release-0.31`.

## Release 0.32 – The guided onboarding on Android, in the web GUI and in the tray (before Phase 8)
- Plan 40 steps d and e, ADR-0065, questions 270 to 276: on Android the domain, OIDC (web through the edge, loopback,
  device grant) and the access request with the guided screens and the scanner of all QR contents; the wizard of the
  web GUI; "Join a network…" and "Add a device…" in the tray.
- Done (2026-12-02): released v0.32.0 (16a2acd) with the fixes of SR-2026-12-02b. The upgrade test is from v0.32.0;
  `VERSION` is 0.33.0.

## Release 0.33 – The switch, "Forget network", webhooks, runbooks, a minimal agent (before Phase 8)
- Plan 41, questions 281 to 296, ADR-0066 to ADR-0070: the user switch "connected / disconnected" with the admin
  setting "always on"; "Forget network" with the self-revocation of a device; webhook notifications (IDEA-0009);
  runbooks and the incident procedure; a minimal build of the agent (IDEA-0029); the backlog of SR-2026-12-02b (S-64,
  E-03, E-04, E-07); polkit for the agent socket (ADR-0069); a security round before the
  release.

## Phase 8 – Other platforms (stage 3)
- Phase 8a first (plan 42, ADR-0071; the plugin: ADR-0072 after its spike): release 0.34 has the Linux packages
  (with the findings of the review of the GUI); release 0.35 has the desktop files and the packages in the signed
  release; release 0.36 has the NetworkManager plugin, the parity of MCP with the other frontends (question
  348) and no local credentials for the users of an IdP (questions 349 to 352; plan 32 §2.11); the self-update has
  no release yet (questions 306, 344). macOS: release 0.39, plan 51.
- The order after macOS (question 479, ADR-0086, it supersedes ADR-0030): 8b OpenBSD and FreeBSD (plan 57: the agent
  on servers, firewalls and gateways, and a server node; OpenBSD first, FreeBSD in the same release when its
  difference is small; questions 480 to 482; release 0.48, question 483); then 8c Windows (plan 52, the tests in
  VMs from the ISO of the owner, question 414; release 0.49). NetBSD only after a request. iOS stays delayed until
  the purchase.
- Optional self-update from the cluster for tarball installations (refer to 09).
- Not in Phase 8: the external mode for Nebula from distribution packages (IDEA-0033, question 305).
- Channels from [09-build-and-distribution.md](09-build-and-distribution.md): Homebrew tap, Scoop, FreeBSD
  ports. Hosted package repositories (deb/rpm/apk) and AUR.
- Linux packages for end users (2026-12-02, the owner): the packages (deb, rpm, AUR, the Nix package) do the steps of
  `magrathea install` (the units, the users, the polkit rules), so that a user installs Magrathea through the package
  manager or the software center, without a terminal and without `sudo magrathea up`.
- A NetworkManager VPN plugin (2026-12-02, the owner): the network in the network menu of GNOME and KDE (connect,
  disconnect), through the agent socket.

## Release 0.35 – The packages in the release, the web GUI in the Android app, consent documents (question 344)
- Plan 42 step e: the desktop files, AppStream, and the packages in the signed release.
- The Android kill switch part 4: the device reports its settings to the admins.
- Plan 46, ADR-0076: the web GUI in the Android app (steps a to f; step f is the test on a phone by the owner).
- Plan 47, ADR-0077, steps a and b: the documents, the acceptance, the gate "restricted", and the frontends.
- E-04 and E-05 of SR-2026-12-04 (plan 30); a security round before the release.
- Done (2026-12-04): S-109 and S-110 (`magrathea gui`, plan 30); the upgrade test from v0.34.0.

## The soft release (plan 48, questions 356 to 366; the owner, 2026-12-05)
Not public yet, for friends and other early users, but set up as a public project.
- Release 0.37: the server nodes and the edge as packages on Debian, Ubuntu and Fedora; the automatic backups (plan
  44: spool, S3, WebDAV); the flaky tests.
- Release 0.38: the public setup on GitHub (the bot for the dependency updates, the check of each change, the signed
  package repositories, the files of a public project).
- Release 0.39: macOS (the agent and the tray, a Homebrew tap, not notarized).
- Release 0.39.1: no pipeline in the Raft replication (question 409, a deadlock of hashicorp/raft v1.8.0).
- Release 0.39.2: the fixes S-177 and S-178 of SR-2026-12-08 (question 410).
- The soft release after release 0.39 (question 365, changed).
- Release 0.40: the declarative configuration (plan 43) and plan 47 steps c to g (question 424: steps f and g moved
  from 0.41 into 0.40); ADR-0084; the fixes of SR-2026-12-09 and SR-2026-12-09b (questions 422 and 425). The owner
  asked to finish it before the soft release.
- Release 0.40.1 (the branch `release-0.40`): a usability round of all frontends and the docs (questions 426 to
  433), the search in the documentation (question 434).
- Release 0.41: plan 54, the host integration (the firewall mode of a host, the diagnosis of a drop of another
  firewall, local hooks; questions 437 to 441) and the fix of S-243; question 436 (the agent after `nixos-rebuild
  switch`), the follow-up of question 431 (an admin change without a terminal and without `-yes` is refused; an exit
  code for "proposed"). Not in 0.41: question 442; question 435 (the packet loss to the exit node: IDEA-0045).
  Gate (the owner, 2026-12-10): a security round after all changes of 0.41, before the tag; its fixes go into 0.41.
  Done: SR-2026-12-10 (S-244 to S-260; all fixed in 0.41 except S-256 and S-260, the backlog of plan 30).
- Release 0.42 (the owner, 2026-12-11; more can come): the preparation of the soft release. S-260 and S-256 (the
  backlog of plan 30), `check-status` shows only the builds that run, then the gate of the soft release below.
  Added by the owner (2026-12-12), the preparation of the public repository:
  - The notices of the other licenses: each binary that we distribute (the release archives, the deb, rpm and apk
    packages, the Android app) contains code under MIT, BSD, Apache-2.0 and MPL-2.0, and these licenses require their
    notices with the binary. A generated file with the notices of all modules in the build goes into the release and
    the packages; `magrathea licenses` shows it; the Android app shows its notices (also of the Android libraries). A
    check fails when the file does not agree with the modules. Done: `internal/notices` (generated by
    `update-notices`), the check `notices-up-to-date`; the Gradle task `androidLicenses` lists the libraries of the
    app and stops the build at a group without a reviewed license.
  - `github.com/mattn/go-localereader` has no license file (its README says MIT). Only the TUI library uses it, and
    only on Windows: the binaries of Linux, macOS and Android do not contain it. For Windows (plan 52): ask the
    author for a license file, or replace it.
  - The example domain `acme.org` (a real domain) is `example.org` in the docs, the tests and the plans. Done.
  - A privacy statement for the app stores (Google Play requires it for an app with `VpnService`): the project
    collects no data; each network is self-hosted. Done: `doc/privacy.md` (Google Play is delayed, plan 09; the page
    is also for the users of F-Droid and of the APK).
  - The DCO (`Signed-off-by`) for contributions in `CONTRIBUTING.md`. Done (the PR template too); the owner selects
    the enforcement on GitHub (for example the app DCO).
  - A read of the public files (the plans, the ADRs, `AGENTS.md`, the skills) for content that must not be public.
    Done: no secrets in the history (gitleaks, all commits); the private details were the host names (below).
  - The package repositories and the Homebrew tap for the installation test of the gate (question 444). Done:
    `nix/repo.nix`, `magrathea-repo-sign`, `release sign` and `release publish` (the branch `gh-pages`), the VM
    tests `pkg-repo-debian` and `pkg-repo-fedora`. The owner: the GPG key (`release/repo-key.asc`), the tap
    repository, GitHub Pages.
  - The owner: the settings of the GitHub repository (the private vulnerability reports, the secret scanning, the
    protection of the branches and the tags, a read-only token for the actions, the enforcement of the sign-off).
  - The real host names of the owner in tests and plans (`svencc`, `osborne1`, `eddie`, `grumbrecht`, the network
    `neuwerk`) are neutral names (`n1`, `laptop`, `desktop`, `exit1`, `home`). Done; older commit messages keep them.
- The gate of the soft release: a security round and a test of the installation from the public channels (the
  long tests from 1.0 on, question 408). FreeBSD (phase 8b) and Windows after the soft release.
  Done: SR-2026-12-12 (S-261 to S-279, questions 445 and 446): all fixed in 0.42 except S-273 (the backlog of plan
  30); 0.42 is a security release (S-261, high; the gate `check/fixes-0.42`). Open: the actions of the owner (plan 48
  §6), the release, then the installation test from the public channels.
  Released: v0.42.0 and the patch release v0.42.1 (Go 1.27.5 and three Go modules, 2026-12-13; the branch
  `release-0.42`). The repository is public.
- Release 0.43 (the owner, 2026-12-13, questions 447 to 449): the parity of the frontends, plan 55: each function
  in the CLI, the web GUI, the TUI and MCP; the bug of the device approval in the TUI and MCP first. At the end a
  security round (the owner, 2026-12-13).
  Done: plan 55 steps a to h; SR-2026-12-13 (S-280 to S-293, question 450): all fixed in 0.43 except S-291 (the
  backlog of plan 30); 0.43 is a security release (S-280, high; the gate `check/fixes-0.43`).
  Released: v0.43.0 (2026-12-13).
- Release 0.44 (the owner, 2026-12-13): two gaps of macOS as a device (plan 51), then a security round at the end.
  - The join through an IdP or an access request on macOS: `magrathea join` with `-idp`, `-device`, `-web` or
    `-request` goes through the agent of `magrathea service` (the guided onboarding of the agent has these methods),
    and not into the state folder as the caller. The documentation of macOS says what is supported.
  - The local hooks on macOS: `magrathea hooks` (plan 54 §6) as a service of root on macOS (off by default, as on
    Linux), with `install` and `uninstall`.
  - S-175: the flake input of the upgrade test is `github:scm2342/magrathea/<tag>` (the repository is public): no
    SSH key for the lock, and Renovate can fetch it.
  - macOS: `install` excludes the state folder `/var/db/magrathea` from Time Machine (the device keys are plain
    files, ADR-0081).
  - Two test gaps of SR-2026-12-13: a server test of the reads of the role `monitor` (A-04); `TestFrontendParity`
    checks that the named page of the web GUI, the screen of the TUI and the tool of MCP exist (E-06).
  - gofmt: the files that are not formatted, and a check for it.
  - The backlog of plan 30: S-273 (a confirmation of the access review counts for one period; with a gate) and the
    audit record of a withdrawn proposal (the second part of S-205; the signed replace stays in the backlog).
  - A security round after all other changes of 0.44, then the full check.
  Done: all items; SR-2026-12-13b (S-294 to S-301, question 453): all fixed in 0.44 (S-294 and S-299 with the gate
  `check/fixes-0.44`).
  Released: v0.44.0 (2026-12-13).
- Release 0.45, the soft release (plan 48 §6; the owner, 2026-12-13): the test of the installation from the public
  channels, the findings of the tests on a Mac (plan 51 step m) and of the web GUI on a phone, a security round.
  Done: the installation test (the apt and dnf repositories on clean images of Debian 13, Ubuntu 24.04 and Fedora
  43, the release files on Alpine 3.23, the APK on a phone, the Homebrew tap on a Mac); the settings of the
  repository (the DCO check); the six findings of the Mac (the tray after `install`, the OIDC login with Safari, the
  GUI after a join, the hint of `-remove-autostart`, the IdP-only login page); the web GUI in the Android app inside
  the system bars; SR-2026-12-13c (S-302 to S-315, question 454): all fixed in 0.45 (S-302 and S-303 with the gate
  `check/fixes-0.45`).
- [x] Release 0.46 (the owner, 2026-12-13, question 455): the image of the edge on `ghcr.io` (plan 09 §the channels).
  - Done: `nix build .#edge-image-oci` makes a deterministic OCI layout of the image (gzip layers). `release sign`
    signs the digest of its manifest (`magrathea-edge-image-<version>.digest`). `release publish` builds the layout
    of the tag again, checks it against the signed digest, and pushes it with `skopeo copy --preserve-digests` to
    `ghcr.io/scm2342/magrathea-edge:<version>`; then it compares the digest of the registry. The tarball does not go
    up: skopeo compresses its layers, and the digest then depends on skopeo. The owner runs it with a token with
    `write:packages`. Only version tags, no `latest` (no update by accident); an existing tag must have the same
    digest.
  - The image has the label `org.opencontainers.image.source`; the owner sets the package to public once.
  - The chart has `image.repository` `ghcr.io/scm2342/magrathea-edge` by default and the new value `image.digest`;
    the docs pin the digest of the signed file. The chart can not have the digest of its own image as its default:
    the image has the store paths of the source, and the source includes the chart.
  - Tests without the network: the check `release-tool-rules` (the rule of the digest, the label, a copy with
    `--preserve-digests`), the check `helm-lint` (the default image, the digest, a wrong digest).
  - Later, not in 0.46: a keyless cosign signature with the sigstore identity of the tag signatures (gitsign), for
    admission controllers.
  - [x] The warnings of the OpenSSF Scorecard (question 456): osv-scanner reads each `go.mod` of the repository at the
    level of the modules. `go.etcd.io/etcd/client/pkg/v3` to v3.6.14 (GO-2026-6107; only `fileutil` is used, through
    `hashicorp/raft-wal`: `govulncheck` finds no call), then `update-vendor-hash`. The Go modules of `spikes/` go
    (GO-2026-7051, -7052, -6860, -6866, -5932: old Go and `x/` versions): `cel`, `macos-purego`, `raftcluster`,
    `xbuild`, `android` (with `spike-android-emulator` in `nix/android.nix`) and `nmplugin` (with `spike-nm-plugin`);
    their results stay in `plans/spikes/`. `readopt` stays while the VM test `spike-readopt` of `check` uses it: it
    has no dependencies (only the standard library), thus no finding. Renovate then covers each Go module that stays.
  - All dependencies (the owner, 2026-12-14): the Go modules (OSV: `klauspost/compress` GO-2026-6865 in the build,
    no call), the flake inputs, the Android libraries (the Compose BOM, `browser`, AGP, the Kotlin Compose plugin).
  - [x] Post-quantum backup keys (question 457): age 1.4 deprecates X25519. With the gate `check/pq-backup`, the
    network accepts only hybrid recipients (`age1pq1…`, `age-keygen -pq`) for a new setting; existing X25519
    recipients still work, and `backup show` warns in each frontend and asks to replace them. The challenge of a
    backup key (plan 47 §7.4) follows the kind of the key (`internal/agekey`).
  - [x] The TUI on bubbletea, bubbles and lipgloss v2 (`charm.land/…`; v1 is deprecated; question 458). The colors
    follow the background that the terminal reports (`tea.BackgroundColorMsg`; not `lipgloss/v2/compat`, which asks
    the terminal at the start of each command of the binary).
  - [x] SR-2026-12-14 (S-316 to S-330, question 459): all fixed in 0.46 (S-316 with the gate `check/fixes-0.46`;
    the chart of the edge needs `image.digest` or `image.unpinned`). 0.46 is a security release.
  - Also in 0.46: S-164 (a subordinate UID counts as its user at the agent socket), plan 53 (the record of the
    usability round of 0.40.1), the Android test of the drop-down of `connection.user_disconnect`.
- [x] Release 0.47 (the owner, 2026-12-14, questions 473 to 476): Kubernetes Services in the overlay (plan 56,
  ADR-0085 Accepted). A Service with `type: LoadBalancer` and `loadBalancerClass: magrathea.io/lb` gets a device of
  its cluster: an overlay address, a name in the zone and groups. All steps of plan 56 §14:
  - [x] (a) The state: the object `k8s_cluster`, the publications with their devices, the destination-only groups,
    the reserved cluster label, the service names in the zone view; the operations; the feature gate.
  - [x] (b) The check of the ServiceAccount tokens and the RPCs of `K8sService`; the signatures of the voters and the
    check by the signer, also without quorum; the group `mg:service`.
  - [x] (c) The proxy (`magrathea k8s proxy`): the user-space data path of Nebula, TCP only (question 475: no UDP, no
    pull request now; question 476: no spike before it), the keys (`memory`, `secret`), the health.
  - [x] (d) The operator (`magrathea k8s operator`), the Helm chart `contrib/helm/magrathea-k8s` with the
    NetworkPolicies, the image `ghcr.io/scm2342/magrathea-k8s` (signed digest and push as the image of the edge).
  - [x] (e) The frontends (CLI, web GUI, TUI, MCP), the VM test `k8s-services`, `doc/admin/kubernetes.md`, plan 39
    (the attacker A11); the kind `service` in the device lists and the topology view; the object type `k8sClusters`
    of the network document (plan 43).
  - [x] The security round SR-2026-12-15 (auto; the owner wanted it before the tag, the earlier "no round" was only
    the budget of tokens): S-331 to S-360 in 0.47 (question 477). Then the full check and the status of the round.
- [x] Release 0.48 (the owner, 2026-12-15, question 483; released 2026-12-16): OpenBSD and FreeBSD (plan 57,
  Phase 8b, ADR-0086): the device and the server node, without a desktop. The steps of plan 57 §6:
  - [x] (a) `go vet` for `openbsd/amd64` and `freebsd/amd64` in the check `go-test` (both builds), and
    `govulncheck` of both systems.
  - [x] (b) The spike of the test VMs (ADR-0087), then level A (`check-bsd`).
  - [x] (c) to (i) The defaults and the peer credentials, `magrathea service`, `install`, the firewall mode `off`
    and the pf rules, DNS through `unbound`, `pledge` and `unveil`, no exit node in use, the server node.
  - [x] (j) The release files; (k), (l) level B (the device, the server node) and the documentation.
  - [x] A security round before the tag (SR-2026-12-15b, S-361 to S-381), then the full check and the status.
- [x] Release 0.49 (the owner, 2026-12-16): Windows as a device (plan 52, Phase 8c, ADR-0082, ADR-0083, ADR-0088).
  The steps of plan 52 §6:
  - [x] (a) The binary compiles for Windows; `go vet` for `windows/amd64` and `govulncheck` in the check `go-test`.
  - [x] (b) The spike of the test VM (ADR-0082: the image and the runs in the Nix sandbox, question 485; Nebula with
    wintun), then level A.
  - [x] (c) to (h) The identity of a local user, the agent socket (ADR-0088), the paths and ACLs, the services,
    `install`, Nebula with wintun, DNS through the NRPT, the keys with DPAPI, no exit node and no kill switch.
  - [x] (i) The tray; (j) the release files; (k) the documentation, levels B and C (level C waits for the owner).
  - [x] A security round before the tag (SR-2026-12-17, S-382 to S-402; S-399 in the backlog), then the full check
    and the status.

- [ ] Release 0.50 (the owner, 2026-12-18, question 493): the WireGuard bridge (plan 58, ADR-0090) and S-291 and
  S-399 of the backlog (plan 30). The steps of plan 58 §11:
  - [x] (a) ADR-0089 Accepted, plan 39; the review of the design: ADR-0090 (it supersedes ADR-0089), questions 495
    to 498.
  - [x] (b) The state, the operations and the feature gates; the ranges, the pools, the bridge identities, the peers;
    the exit nodes with the public ranges.
  - [x] (c) The compiler: the rules of the bridge identity and of the destinations, the routes, the device feature
    `firewall-cidr`, the DNS of the bridge.
  - [x] (d) The agent on the bridge: the second Nebula instance, WireGuard through netlink, the drops on `wg0`, the
    peers, the reports of the handshakes.
  - [x] (e) The frontends and the configuration file with the QR code.
  - [x] (f) The VM test `wireguard`, the documentation, the threat model.
  - [x] S-291 (the stub resolver on the Nebula interface) and S-399 (a pipe of the agent for the administrators).
  - [x] A security round before the tag (SR-2026-12-18, S-403 to S-430; S-430 in the backlog), then the full check
    and the status.

- [x] Release 0.51 (the owner, 2026-12-18, question 508): more names for a Kubernetes Service (plan 59, ADR-0091)
  and attachments of documents (plan 60, ADR-0092). The design had a security review (2026-12-18); questions 509 to
  512 are decided, and the ADRs are Accepted.
  Also in 0.51 (the owner, 2026-12-19, question 514): services of a device (plan 61, ADR-0093). The design had a
  security review (2026-12-19, R-01 to R-08 of plan 61 §15; their corrections are binding); questions 515 to 520
  are decided. The code starts when the owner says that release 0.50 is done.
  The order of the steps (the dependencies: one function "is this name free" for plans 59 and 61; plan 61 takes the
  generic parts out of `internal/k8sproxy` before plan 59 changes its forwarder; plan 61 uses the patterns of plan
  58):
  - [x] Plan 60 (a): the platform matrix. It is research without code, and its result can change plan 60 §5: do it
    first. Done (2026-12-19, the spike ca-trust): Linux, Windows and macOS enforce the limits; Android does not (no
    "save"); the check by hand on the Mac is not done (the owner: no tests by hand for a release).
  - [x] Plan 59 (a): the extra names of a Kubernetes Service, the gate `k8s/names`, the annotation. Done
    (2026-12-19): the state, the operator, the CLI, the web GUI, MCP, the network document (plan 59 §3.7).
  - [x] Plan 59 (b): the wildcards and the function "is this name free" (plan 59 §4), one function for all names.
    It has a place for the service names, the device names of the service identities and `<device>.<login>` of the
    devices and the peers (plan 61 §6). With it, question 520 behind a gate: a login and the name of a device, a node
    or a peer exclude each other, also for the automatic login of an OIDC user. Done (2026-12-19, plan 59 §4.1).
  - [x] Plan 61 (a): the state of the services, the offers, the gate `device_services`, the service identities with
    their follow rule (R-07), the names in the function of plan 59 (b), the operations of §4.1, the compiler
    (`mg:device-service` not in `any`, R-01), the feature gates. Done (2026-12-19, plan 61 §14).
  - [x] Plan 61 (b): first the generic parts of `internal/k8sproxy` in their own package (Nebula in user space, the
    forwarder); then the key statement, the entitlement, `RenewService`, the unit `magrathea-services` with its own
    user and wrapping key (R-06), the local backend. Use 1 operates. Done (2026-12-19, plan 61 §14); the admin
    commands of use 1 are in step d.
  - [x] Plan 59 (c): the Gateway API in the operator; the VM test `k8s-names`. Done (2026-12-19, plan 59 §3.8).
  - [x] Plan 59 (d): the PROXY protocol in the generic forwarder (for the Kubernetes proxy and the services). Done
    (2026-12-19, plan 59 §5).
  - [x] Plan 61 (c): the request of a device (the freshness, R-08; the rate in the state, R-04) and the offers to a
    profile. Use 2. Done (2026-12-19, plan 61 §14); the admin commands of the offers and the approval are in step d.
  - [x] Plan 61 (d): the admin frontends, the network document, the VM test `device-services`, the documentation of
    the servers. Done (2026-12-19, plan 61 §14); the device lists and the topology with the services are in step e.
  - [x] Plan 60 (b) to (d): the attachments: the state, the frontends, the VM test, the documentation.
  - [x] Plan 59 (e): the documentation with the recipe; the VM test `k8s-https`. Done (2026-12-19, plan 59 §11.1).
  - [x] Plan 61 (e): use 3, the devices of users: the offers to groups, `own`, the lifetime, the consent with
    polkit (R-05), the pre-approval, the tray and the local web GUI; the device lists and the topology with the
    identities of the services. Done (2026-12-19, plan 61 §14).
  - [x] Plan 39: the lines of plan 61 §12 for A3, A5 and A6 (with plan 61 (c)). Done (2026-12-19).
  - [x] A security round before the tag (SR-2026-12-19, S-431 to S-461; S-442 and S-443 in the backlog), then the
    full check and the status.

- [x] Release 0.52 (the owner, 2026-12-22, question 536): the field finding of 2026-12-21 (plan 28 "Field
  findings"), the diagnosis data (plan 11 §3), the backlog items S-430, S-442 and S-443 (plan 30) a narrower
  source for the VM tests (plan 14, IDEA-0056) and the identity of the caller for a service (plan 64). The steps:
  - [x] (a) Question 534 on Android: the app gives the connected networks of the underlay (`LinkProperties`) to the
    core; the core excludes each connected network that is more specific than a route of the VPN, and the app makes
    a new TUN when they change. An underlay DNS server in such a network goes on the underlay. Failing tests first
    (`mobile/vpn_test.go`, `mobile/dns_test.go`) with the scenario of H1. Done (2026-12-22, 1effbebf).
  - [x] (b) Question 535, the first part: the log of the decisions of the resolver of the core (no query names), and
    the host configuration of Magrathea, the underlay DNS servers and the connected networks in the scope `network`
    on all platforms.
  - [x] (c) Question 535, the second part: the overlap check on all platforms (the scope `network` and the status of
    the device in the frontends); the log lines of Nebula in the scope `logs` on all platforms; "Share the logs" in
    the Android app. Done (2026-12-22, 60b5df61, e99cfba5, bb2e6cd7; plan 11 §3); `check-bsd`, `check-windows` and
    `check-darwin` before the tag.
  - [x] (d) S-430 (the state of each bridge in the frontends, the monitoring and the runbooks), S-442 (the names of a
    request that waits stay in the request until the approval), S-443 (a revocation ends the service identities of
    the host). Done (2026-12-22, 21b244e4, b494956e, 18319d4f).
  - [x] (e) IDEA-0056: `mobile/` out of the source of the binary of the VM tests, then the documentation out of the
    binary of the VM tests (plan 14). Done (2026-12-22, 375121b3): only `mcp` and `android-emulator` of the VM
    tests depend on `doc/` or `mobile/`.
  - [x] (f) Plan 64 (ADR-0095, questions 537 to 541): the identity of the caller for the backend of a service. Its
    steps are in plan 64 §13; first the security review of the design. Done (2026-12-22, 59bc655d, 2048355f, the VM test
    with S-463 and S-465).
  - [x] (g) The documentation, then a security round before the tag (SR-2026-12-22, S-466 to S-484, all fixed in
    0.52, question 545), then the full check and the status.

- [x] Release 0.53 (the owner, 2026-12-23, question 560): plan 65 (ADR-0096), the required diagnosis data: the
  measurement of the first connect (IDEA-0058), the grant `reporting`, the required debug grant. The steps of plan 65
  §9, in this order:
  - [x] (a) The measurement of plan 65 §2 on all platforms; `status -peers` and the views of the own device. Done:
    88314531 (the Nebula patch for the tries, `internal/connstat`), c6791f2d (the agent), 04b50986 (the CLI),
    70d9d812 (Android), 4b2f69b4 (a stop deletes the values), eaf39000 (the web GUI and the tray, the TUI, MCP).
  - [x] (b) The measurement in the debug scopes `network` and `metrics`, with the new generator version of the debug
    grant. Done: 24c0e10c (the generator version 3 with the gate `check/admin-session`, the scopes), 8bba9f77.
  - [x] (f) The required debug grant: the new limits, the voter statement `admin-session`, the indicator, the
    withdrawal at once for each required document (question 564), the feature gates. Done: e0017371, bd7123fb,
    94bc9924, 5b96c707, b3464dce, eb59e02d (the VM test debug-mode).
  - [x] (c) The document type `reporting`: the classes, the levels, the settings in the hash, the generated text, the
    narrower version. Done: cc63299f.
  - [x] (d) The reports: the agent sends, the node stores, `ForwardReport` and the aggregation on the leader, the
    deletion. Done: 1d5a6091, fe70b7d3 (the battery saver of Android).
  - [x] (e) The readers, the read tickets and the audit, the frontends, the read events for the user. Done:
    1b6fd852, 9d9aec48, fbf5bc17 (a service device), 4adb2eca (plan 65 §7), 81f72270 (the VM test reports).
  - [x] (g) The documents of plan 65 §12 (c99e83cd), then a security round before the tag (SR-2026-12-23, S-486 to
    S-512 fixed in 0.53, S-513 to S-519 in the backlog, question 568), then the full check and the status.

- [x] Release 0.54 (the owner, 2026-12-25): plan 66 (ADR-0097, ADR-0098), the identity of the caller in Kubernetes
  (a signed TLV, a verifying sidecar, Envoy Gateway) and a C ABI library; the steps are in plan 66 §14, the design
  review is done (questions 569 to 576). Also plan 67 (question 588): the second usability round, consistency and
  responsiveness (the targets R1 to R8, 25 batches, questions 577 to 587). The implementation started on
  2026-12-25. Then a security round before the tag (SR-2026-12-25, S-520 to S-544, all fixed in 0.54, question 589),
  the full check and the status.
- [x] Release 0.55 (the owner, 2026-12-25): plan 68 (ADR-0099, questions 590 to 597), the session limit, short
  confirmation limits for user devices (IDEA-0064). First a design review by Fable reviewers (questions 598 to 605),
  then the implementation (the network access limit; also the fix of the stale relays of the live paths, plan 36),
  then a security round before the tag (SR-2026-12-26, S-545 to S-570, all fixed in 0.55, question 606), the GUI
  review of the new screens, the checks of BSD and Windows, the full check and the status.

## Designed, without a release (2026-12-04)
The owner promoted IDEA-0034 to IDEA-0038 to designs (questions 317 to 328). Plan 44 went into release 0.37; plan 43
and plan 47 into releases 0.35 and 0.40 (questions 344, 383, 424). Without a release:
- Plan 45, ADR-0075: OpenTofu: a provider for the network document (plan 43) and a module for the hosts.


## Phase 9 – Hardening
- Keep the device signing keys in a TPM or the Secure Enclave. Keep the node CA keys in an HSM or a TPM.
- Encrypted backup and restore, disaster recovery documentation (backup and restore: release 0.14, group E of plan
  30).
- External security review of the enrollment endpoints, the credential storage, TOTP and WebAuthn (ADR-0026).
- Review of the telemetry for secrets and personal data.

## Later: MDM investigation
- Investigate Android Enterprise first, then Apple configuration profiles and Intune (refer to 10, ADR-0018).

## Delayed: platforms that need a purchase
- Start these only after the purchase (refer to 09, ADR-0011): notarized macOS `.pkg`, signed MSI + winget,
  Google Play, iOS (NetworkExtension).
