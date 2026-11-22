# 05 – Roadmap

Each phase gives a result that you can use. The first phases test the assumptions that have the highest risk.

Platform order (ADR-0013): Linux first (Phase 1), Android second (Phase 5), all other platforms after that
(Phase 6). The order of the other platforms is not yet decided.

## Phase 0 – Spikes (risk reduction)
- [ ] Run Nebula as a library in a child process. Do a hot reload of `pki.cert`, `pki.ca` and the firewall.
      Make sure that the other tunnels continue to operate.
- [ ] Test a multi-CA bundle. Hosts with certificates from CA_A and CA_B must communicate. Remove CA_B from the
      bundle. Make sure that Nebula rejects its certificates and closes the tunnels (`pki.disconnect_invalid`).
- [ ] Use a bootstrap certificate and an operational certificate with the same IP and key. Change between them
      during operation. Examine the behavior of the lighthouse and the peers.
- [ ] Compare v1 and v2 certificates. Select the default (v2 for IPv6 and more than one network). Examine the
      compatibility.
- [ ] Make a gomobile build of a minimal Nebula core for Android.
- [ ] Re-adopt a running `magrathea nebula` child process after a restart of the agent.
- [ ] Subnet gateway with `unsafe_routes` and `local_cidr` rules. Verify more than one gateway for each route.
- [ ] Exit node on Linux and Android: find a method that prevents routing loops (fwmark, `excludeRoute`).
- [ ] Cross-compile a static binary with Nebula for all targets of all stages (refer to 09). Make sure that no
      target needs cgo.
- [ ] Check the platforms of `modernc.org/sqlite` and `raft-boltdb`. Make a list of the platforms that can run
      `magrathea server` (for example, mips is possibly not available). Agents do not need SQLite replication.
- [ ] Check the MCP clients: do they accept a Streamable HTTP endpoint with a TLS certificate that browsers do
      not trust? If not, `magrathea mcp` (stdio) is the main path without a public web presence.
- [ ] Check Android App Links with join hosts that are not in the app manifest (refer to 03).
- [ ] Check that a device can have an X25519 Nebula key and a separate signing key in all keystores (Android
      Keystore, TPM). The Nebula key must be in process memory for Nebula (refer to 02).
- Result: Write the findings in `plans/spikes/`. Update the architecture if necessary.

## Phase 1 – MVP with one node (Linux)
- Nix flake (flake-parts, devshell, treefmt, checks), static Linux binary, NixOS module (refer to 09).
- `magrathea server init` makes a network and a CA. The storage is a Raft cluster with one voter and a SQLite
  state machine (refer to 07).
- Domain model: users, devices, groups, profiles, policies.
- Enrollment with user tokens and profile tokens (file, `MGJ1:` text, join link in the CLI). Modes `auto` and
  `holding`. TLS with pins on the enrollment endpoint. No public web presence is necessary (ADR-0024).
- Signed join descriptors. The confirmation screen shows the organization or the network fingerprint.
- Confirmation screen before the enrollment (CLI).
- Agent in embedded mode with the two-process model: enrollment, renewal, configuration download, bootstrap
  fallback.
- Local state: last-known-good generations, atomic writes, start of Nebula before contact with Magrathea.
- Policy compiler with invariants. Revocation of devices (all certificates) through the blocklist.
- Rate limits on enrollment, login, TOTP and fallback renewal. Replay protection on signed requests (ADR-0027).
- Signed cluster manifest with a version that only increases. The agent refuses an older manifest (ADR-0027).
- Change sets with signatures of the authors and approvers. The FSM verifies them (ADR-0027).
- Overlay DNS (split mode) with the agent stub resolver and systemd-resolved. Subnet gateways (refer to 10).
- Settings with layers and override rules. Overrides through the CLI.
- Outage budget per profile. Calculate the lifetime from it.
- Agent-side validation and dead-man rollback of configurations.
- CLI admin commands (`magrathea admin device approve …`).
- Go client library for all frontends. The CLI uses it first (refer to 13).
- Local users: password (argon2id), TOTP, recovery codes, invitation through a user token. Invariant: at least
  one local `owner`. Sessions bound to the device identity key (ADR-0026).
- Change sets, revisions (hash chain), audit log. Review in the CLI (`magrathea change show/approve`) with the
  diff and the reachability effects. Risk classes and step-up (refer to 11).
- MCP server: stdio (`magrathea mcp`, `magrathea mcp --local`) and Streamable HTTP with OAuth 2.1 for local
  users. Read, analyze and propose tools.
- Debug mode for clients (opt-in) and debug tools for development. Devshell `run-cluster` with MCP.
- Monitoring: structured logs, Prometheus on server and agent, OTLP export, `/healthz` and `/readyz`,
  `magrathea monitor` (serve, logs, traces, top). `nix run .#monitoring-stack` (refer to 12).
- Integration test harness: N network namespaces or containers with agents. Compare the reachability matrix with
  the policy.

## Phase 2 – TUI and exit nodes
- Admin views: devices (pending devices first), users, groups, policies, certificate expiry, audit log, cluster
  health.
- Client view: own status, peers, "add device" QR code in the terminal (join link or `MGJ1:`).
- Client view: simple mode and advanced mode for the settings (refer to 10).
- Review screen for change proposals, with notifications. Debug mode control on the client.
- Exit nodes on Linux: modes, allow local network, kill switch. DNS mode `full`.

## Phase 3 – Distribution
- Raft with more than one node (voters + non-voters) and one CA for each node. Nodes join with a signed
  invitation.
- Lighthouse on the same host: `magrathea server` and `magrathea nebula` (lighthouse, relay) as two processes.
- Renewals from the local replica without quorum. Asynchronous replication of the audit logs.
- IP pool leases for each node. Enrollment without quorum for profile tokens and OIDC.
- `magrathea server recover --from-local`.
- Optional offline cluster root (refer to 06, question 5).
- Issue logs of all nodes: each node compares the certificates of the other nodes with the replicated state, and
  alerts on a difference (ADR-0027).
- `max_replica_staleness` from the last applied log entry (refer to 08).
- Staged rollout (canary) of policy changes.
- Grafana dashboards and Prometheus alert rules for the cluster.
- Add the resilience test matrix from [08-resilience.md](08-resilience.md) to CI as NixOS VM tests.

## Phase 4 – Local web GUI, OIDC and public web presence
The local web GUI does not depend on OIDC or on a public web presence. It can start earlier, after Phase 2.
- Local web GUI: `magrathea gui` (local web server on `127.0.0.1` + SPA), with the admin and client functions
  of the TUI (ADR-0025).
- Passkeys and security keys for local users in the local web GUI.
- Review screen for change proposals in the web GUI. Modes `approval` and `auto-restricted`, notifications.
- Optional: the web GUI on the server nodes, with a TLS certificate that the browsers trust.
- Optional: OIDC. The server is the OIDC client. Login for admins and MCP. Enrollment through the device grant and
  the browser flow. "Enroll first, log in later". Rules from claims to profiles (ADR-0026).
- Optional public web presence: ACME, `.well-known/magrathea` discovery, static landing page for join links on
  each node (ADR-0019, ADR-0024).

## Phase 5 – Android
- Kotlin/Compose app with a gomobile core (Go client library): join with a file, a QR code (join link or
  `MGJ1:`), a link or OIDC. VpnService, automatic renewal.
- DNS, routes and exit nodes through VpnService. Simple mode and advanced mode.
- Android App Links for the join URL (`assetlinks.json`), "Continue in app" on the landing page.
- Approver functions: list of pending devices, approve or deny, show "add device" QR codes.
- Review and approval of change proposals. Optional push notification; without push, the app uses the overlay.
  Debug mode control.
- Passkeys through the Android Credential Manager.

## Phase 6 – Other platforms (stage 3)
- Agent on macOS, Windows (wintun), FreeBSD, OpenBSD and NetBSD. The order is not yet decided.
- External mode for Nebula from distribution packages.
- Channels for these platforms from [09-build-and-distribution.md](09-build-and-distribution.md): Homebrew tap,
  Scoop, FreeBSD ports. (GitHub Releases, the flake and the OCI image start in Phase 1. F-Droid starts in Phase 5.)
- Hosted package repositories (deb/rpm/apk) and AUR.

## Later: MDM investigation
- Investigate Android Enterprise, Apple configuration profiles and Intune (refer to 10, ADR-0018).

## Delayed: platforms that need a purchase
- Start these only after the purchase (refer to 09, ADR-0011): notarized macOS `.pkg`, signed MSI + winget,
  Google Play, iOS (NetworkExtension).

## Phase 7 – Hardening
- Keep the device identity keys in a TPM, the Secure Enclave or the Android Keystore. Keep the node CA keys in
  an HSM or a TPM.
- Backup and restore (encrypted backups), disaster recovery documentation, security review of the enrollment
  endpoints. (Basic rate limits start in Phase 1.)
- Review of the telemetry for secrets and personal data.
