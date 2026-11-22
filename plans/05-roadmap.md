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
- [ ] Run Nebula as a library in a child process. Do a hot reload of `pki.cert`, `pki.ca` and the firewall.
      Make sure that the other tunnels continue to operate. Hot reload: done with the `nebula` binary (spike
      pki-reload). Open: the same with Nebula as a library in `magrathea nebula` (first Phase 1 code).
- [x] Test a multi-CA bundle. Hosts with certificates from CA_A and CA_B must communicate. Remove CA_B from the
      bundle. Make sure that Nebula rejects its certificates and closes the tunnels (`pki.disconnect_invalid`).
- [x] Use a bootstrap certificate and an operational certificate with the same IP and key. Change between them
      during operation. Examine the behavior of the lighthouse and the peers. **If this fails, ADR-0007 needs a
      new design before Phase 1.**
- [x] Compare v1 and v2 certificates. Select the default (v2 for IPv6 and more than one network). Examine the
      compatibility. Result: v2 only (spike v1-v2).
- [ ] Make a gomobile build of a minimal Nebula core for Android.
- [x] Re-adopt a running `magrathea nebula` child process after a restart of the agent.
- [x] Subnet gateway with `unsafe_routes` and `local_cidr` rules. Verify more than one gateway for each route.
- [ ] Exit node on Linux and Android: find a method that prevents routing loops (fwmark, `protect()`,
      `excludeRoute`). Linux: done (spike routing). Open: Android (with the gomobile spike).
- [x] Cross-compile a static binary with Nebula for all targets of all stages (refer to 09). Make sure that no
      target needs cgo.
- [x] Check the platforms of `modernc.org/sqlite` and of the Raft log store (now `raft-wal`). Make a list of the
      platforms that can run `magrathea server`. Result: not on mips and NetBSD arm64 (spike cross-sqlite).
- [ ] Check the MCP clients: do they accept a Streamable HTTP endpoint with a TLS certificate that browsers do
      not trust? If not, `magrathea mcp` (stdio) is the main path without a public web presence.
- [ ] Check the "Continue in app" intent URL from the landing page in the main Android browsers (refer to 03).
- [ ] Check that a device can have an X25519 Nebula key and a separate signing key in all keystores (Android
      Keystore, TPM). The Nebula key must be in process memory for Nebula (refer to 02).
- **Exit:** The findings are in `plans/spikes/`. A go/no-go decision for ADR-0007 and ADR-0009. The architecture
  is updated where necessary.

## Phase 1 – One node replaces `nebula-cert` (Linux, CLI)

Design tasks at the start of the phase. Each task gives a short document in `plans/` or a `.proto` file, before
the code:
- [ ] Wire formats and signatures: join descriptor (CBOR, signed by the node key, refer to 03), cluster manifest,
      signed request envelope, change set and approval signatures, session token. Signatures are over the exact
      bytes that are sent (protobuf has no canonical encoding).
- [ ] API definition (`.proto`, Connect) for the services of Phase 1.
- [ ] Raft command catalog with versions, and the rules for command versions (refer to 08, *Upgrades*).
- [ ] Database schema for the domain model (refer to 01).
- [ ] Final grammar and semantics of the policy language (refer to 02): selectors, `group:all`, tags.
- [ ] Agent local state: directories, file modes, generations; the interface between the agent and the Nebula
      child process (ADR-0009).
- [ ] Network defaults: default overlay CIDR (IPv4 and IPv6). Certificates: v2 (spike v1-v2).

Implementation:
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
- MCP server through stdio (`magrathea mcp`, `magrathea mcp --local`): read, analyze and propose tools.
  Devshell `run-cluster` with MCP.
- **Exit:** A small team operates one network. Each change has a review with the effects.

## Phase 3 – More than one node
- Raft with more than one node (voters + non-voters) and one CA for each node. Nodes join with a signed
  invitation.
- Write forwarding with the original signatures. The FSM verifies them on each node (refer to 02).
- Lighthouse on the same host: `magrathea server` and `magrathea nebula` (lighthouse, relay) as two processes.
- Renewals from the local replica without quorum. Asynchronous replication of the audit logs and issue logs.
- Each node compares the issue logs of the other nodes with the replicated state, and alerts on a difference.
- IP pool leases for each node. Enrollment without quorum for profile tokens.
- `max_replica_staleness` from the last applied log entry (refer to 08).
- `magrathea server recover --from-local` with the security rules from 08.
- Offline cluster root (refer to 06, question 5).
- Staged rollout (canary) of policy changes. Four-eyes approval.
- `magrathea monitor` (serve, logs, traces, top), OTLP export, ring buffers. Grafana dashboards, Prometheus alert
  rules, `nix run .#monitoring-stack` (refer to 12).
- Add the resilience test matrix from [08-resilience.md](08-resilience.md) to CI as NixOS VM tests.
- **Exit:** All tests of the matrix in 08 pass in CI. This includes the 2/1 partition and the loss of 2 of 3
  voters.

## Phase 4 – Routing and client settings
- Subnet gateways with minimal default groups (refer to 10).
- Exit nodes on Linux: modes, allow local network, kill switch. No access to the local networks of the exit node.
- Settings with layers and override rules. Simple mode and advanced mode in the CLI and the TUI.
- DNS mode `full`.
- **Exit:** Traffic to an office LAN and through an exit node operates. The reachability tests agree with the
  policy.

## Phase 5 – Android client
- Kotlin/Compose app with a gomobile core (Go client library): join with a file or an `MGJ1:` QR code.
  VpnService, automatic renewal.
- DNS, routes and exit nodes through VpnService. Simple mode and advanced mode.
- Signing key in the Android Keystore.
- Delivery: our F-Droid repository and the APK from GitHub Releases. Then the F-Droid main repository.
- **Exit:** Android devices pass the same test scenarios as Linux clients.

## Phase 6 – Frontends on more devices
- Local web GUI: `magrathea gui` (local web server on `127.0.0.1` + SPA), with the admin and client functions of
  the TUI (ADR-0025).
- Passkeys and security keys for local users in the local web GUI. Passkeys on Android (Credential Manager).
- Review screen for change proposals in the web GUI and the Android app.
- Android approver functions: list of pending devices, approve or deny, show "add device" QR codes.
- Debug mode for clients (opt-in), with control in all UIs and MCP debug tools (refer to 11).
- Mode `auto-restricted`.
- **Exit:** An admin can do all tasks without the CLI.

## Phase 7 – Optional public parts and OIDC
- OIDC: the server is the OIDC client. Login for admins and MCP. Enrollment through the device grant (with the
  phishing countermeasure, refer to 03) and the browser flow. "Enroll first, log in later". Rules from claims to
  profiles (ADR-0026). Enrollment without quorum for OIDC rules.
- Public web presence: ACME, join link with the static landing page and "Continue in app",
  `.well-known/magrathea` discovery, access requests without a credential (ADR-0019, ADR-0024).
- MCP through Streamable HTTP with OAuth 2.1 (refer to 11).
- Optional: the web GUI on the server nodes, with a TLS certificate that the browsers trust.
- Optional: Android push through FCM or UnifiedPush. Push carries only a signal, never data.
- **Exit:** An organization with SSO adds users without join files.

## Phase 8 – Other platforms (stage 3)
- Agent in this order (ADR-0030): macOS, Windows (wintun), FreeBSD, then OpenBSD and NetBSD. iOS stays delayed
  until the purchase.
- Optional self-update from the cluster for tarball installations (refer to 09).
- External mode for Nebula from distribution packages.
- Channels from [09-build-and-distribution.md](09-build-and-distribution.md): Homebrew tap, Scoop, FreeBSD
  ports. Hosted package repositories (deb/rpm/apk) and AUR.

## Phase 9 – Hardening
- Keep the device signing keys in a TPM or the Secure Enclave. Keep the node CA keys in an HSM or a TPM.
- Encrypted backup and restore, disaster recovery documentation.
- External security review of the enrollment endpoints, the credential storage, TOTP and WebAuthn (ADR-0026).
- Review of the telemetry for secrets and personal data.

## Later: MDM investigation
- Investigate Android Enterprise first, then Apple configuration profiles and Intune (refer to 10, ADR-0018).

## Delayed: platforms that need a purchase
- Start these only after the purchase (refer to 09, ADR-0011): notarized macOS `.pkg`, signed MSI + winget,
  Google Play, iOS (NetworkExtension).
