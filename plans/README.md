# Magrathea – planning documents

Magrathea is a management system for [Nebula](https://github.com/slackhq/nebula) overlay networks.
It controls the CA and the certificates, the central firewall policy, and the onboarding of devices.
Magrathea runs on the lighthouses. Thus, it has the same resilience as Nebula.

| Document | Subject |
|----------|---------|
| [01-concept.md](01-concept.md) | Problem, goals, non-goals, domain model |
| [02-architecture.md](02-architecture.md) | Components, PKI, certificate lifecycle, policy compiler |
| [03-onboarding.md](03-onboarding.md) | Join channels (QR, file, link, `.well-known`, OIDC), approval modes |
| [04-language-decision.md](04-language-decision.md) | Go or Rust: decision and stack |
| [05-roadmap.md](05-roadmap.md) | Phases and milestones |
| [06-open-questions.md](06-open-questions.md) | Decisions that are not yet made |
| [07-storage.md](07-storage.md) | Database: requirements, options, decision |
| [08-resilience.md](08-resilience.md) | How Magrathea keeps the resilience guarantees of Nebula |
| [09-build-and-distribution.md](09-build-and-distribution.md) | Nix build, targets, package formats, delivery channels |
| [10-network-services-and-client-settings.md](10-network-services-and-client-settings.md) | DNS, subnet gateways, exit nodes, user overrides, MDM |
| [11-mcp-changes-and-debugging.md](11-mcp-changes-and-debugging.md) | MCP server, change proposals and review, revisions, debug mode |
| [12-monitoring.md](12-monitoring.md) | Prometheus, logs, OpenTelemetry, `magrathea monitor` |
| [13-frontends-and-users.md](13-frontends-and-users.md) | TUI, local web GUI, client library, local users, OIDC, deployments without a public web presence |
| [14-testing.md](14-testing.md) | Test levels, environments, tests for each phase, tests in a sandbox |
| [15-data-model.md](15-data-model.md) | Entities, IDs, IP allocation, network defaults, Raft commands |
| [16-wire-formats.md](16-wire-formats.md) | Keys, signatures, signed requests, join descriptor, manifest, change sets, sessions |
| [17-policy-language.md](17-policy-language.md) | Policy language, selectors, compiler output, effects |
| [18-agent.md](18-agent.md) | Agent: users, units, files, generations, control loop, dead-man check |
| [19-governance.md](19-governance.md) | Governance in the CLI (release 0.2): users, risk classes, step-up, four-eyes, break-glass |
| [20-tui.md](20-tui.md) | The TUI (release 0.3): scope, screens, client view, "add device", policy edit, tests |
| [21-dns.md](21-dns.md) | Overlay DNS (release 0.4): stub resolver, systemd-resolved, zone view, admin records |
| [22-mcp.md](22-mcp.md) | The MCP server through stdio (release 0.5): tools, proposals, join tokens, data minimization |
| [23-cluster.md](23-cluster.md) | More than one server node (release 0.6, Phase 3): node join, voters, versions, steps |
| [24-routing.md](24-routing.md) | Routing and client settings (Phase 4): subnet gateways, exit nodes, settings, steps |
| [25-unmanaged-clients.md](25-unmanaged-clients.md) | Unmanaged Nebula clients (release 0.9): gate, certificates, export for Mobile Nebula and the Nebula CLI |
| [26-server-nodes-as-participants.md](26-server-nodes-as-participants.md) | Server nodes as participants (releases 0.9.2 to 0.9.4): `node:`, groups of users and nodes, DNS on the node, views |
| [27-routing-on-server-nodes.md](27-routing-on-server-nodes.md) | Subnet gateways and exit nodes on server nodes behind a gate (release 0.9.5, ADR-0038) |
| [28-android-client.md](28-android-client.md) | Android client (Phase 5, release 0.10, ADR-0039): Go core through gomobile, VpnService, keys in the Keystore |
| [30-security-fixes.md](30-security-fixes.md) | Security fixes from the assessment of 0.11.0: release 0.13 (groups A and B, govulncheck, fuzzing, lint), release 0.14 (groups C, D, E); the maturity review (0.20); the assessment of 2026-12-01 (0.23.1, 0.24) |
| [31-migration-of-a-plain-nebula-network.md](31-migration-of-a-plain-nebula-network.md) | The migration of a plain Nebula network: release 0.15 (relays, listen port, stable addresses, local routes, exit DNS, a declarative join, node endpoints) |
| [32-phase-7-oidc-edge-scim.md](32-phase-7-oidc-edge-scim.md) | Phase 7: OIDC (the liveness of the users, the identity rules in CEL), the edge (a public component with a pull relay), SCIM, the onboarding through a domain: releases 0.21 to 0.23 |
| [33-presence.md](33-presence.md) | Which devices are connected: the observations of the server nodes, release 0.19 |
| [34-topology.md](34-topology.md) | The topology view: this device, the intended topology, the live paths (direct or through a relay), release 0.25 |
| [35-idle-limit.md](35-idle-limit.md) | The idle limit and the confirmation limit of devices: a login of the owner or the confirmation of an admin after a long idle time or a maximum time, release 0.28 |
| [36-direct-paths.md](36-direct-paths.md) | Direct paths first, relays only as the fallback: hole punching, the NixOS options, the hint "should be direct", release 0.28 |
| [37-desktop-app.md](37-desktop-app.md) | The desktop app: a tray icon in pure Go, notifications, and the local web GUI as its window, release 0.29 |
| [38-hardening-031.md](38-hardening-031.md) | The hardening release 0.31: the backlog of SR-2026-12-02, the device keys in a systemd credential, the guard against old voters, the edge on Kubernetes with more replicas |
| [39-threat-model.md](39-threat-model.md) | The threat model: the parts and their trust boundaries, the assets, the attackers A1 to A10 with their controls and the risks that stay; the base of the security rounds |
| [40-guided-onboarding.md](40-guided-onboarding.md) | The guided onboarding: one engine for all frontends, the agent in the mode "not joined", the domain and OIDC on Android, QR codes; releases 0.31 and 0.32 |
| [41-release-033.md](41-release-033.md) | Release 0.33: the user switch "connected / disconnected", "Forget network", webhook notifications, runbooks, a minimal build of the agent, polkit for the agent socket, the backlog of SR-2026-12-02b |
| [42-phase-8a-linux-for-end-users.md](42-phase-8a-linux-for-end-users.md) | Phase 8a: the Linux packages (Debian, Ubuntu, Fedora, Alpine), the NetworkManager VPN plugin, the self-update from the cluster |
| [43-declarative-configuration.md](43-declarative-configuration.md) | The declarative configuration (IDEA-0034): the network document, `magrathea config plan` and `propose`, the proposer identity, the managed scopes; no release set |
| [44-automatic-backups.md](44-automatic-backups.md) | Automatic encrypted backups (IDEA-0035): targets in the state (spool, S3, WebDAV), the owner rule, the waiting time, the leader uploads; release 0.37 |
| [45-opentofu.md](45-opentofu.md) | OpenTofu (IDEA-0036): a provider for the network document (plan 43) as a second Go module, and a module for server nodes and the edge; no release set |
| [46-web-gui-in-the-android-app.md](46-web-gui-in-the-android-app.md) | The web GUI in the Android app (IDEA-0037): a loopback server only for the WebView of the app; release 0.35 |
| [47-consent-documents.md](47-consent-documents.md) | Consent documents (IDEA-0038): terms of use, notices, grants (debug grants), attestations, the gate "restricted"; steps a and b in release 0.35 |
| [48-soft-release.md](48-soft-release.md) | The way to the soft release: releases 0.37 to 0.39 (servers on other distributions, backups, the public setup on GitHub, macOS), the gate; after it 0.40 (plans 43 and 47) |
| [50-approval-requirements.md](50-approval-requirements.md) | Approval requirements for each risk class, as a ratchet: the way up at once, the way down after 72 hours with a cancel by each admin (IDEA-0040, ADR-0079) |
| [51-macos.md](51-macos.md) | macOS in release 0.39: the agent socket, the paths, Nebula as root, DNS with `/etc/resolver`, launchd, the tray and the keys after the `purego` spike, the Homebrew tap |
| [52-windows.md](52-windows.md) | Windows (Phase 8c after the BSDs, no release yet): the agent socket and the SID of the peer, the services, wintun, DNS with the NRPT, the tray, the zip and Scoop; the test VMs from an image that Nix makes from the ISO of the owner |
| [53-usability-round.md](53-usability-round.md) | The usability round (0.40.1): the checklist with sources, the 83 findings of the frontends and the docs, the decisions of questions 426 to 433 |
| [54-host-integration.md](54-host-integration.md) | Host integration (draft for 0.41): the firewall mode of a host, the diagnosis of a drop of another firewall, the forwarding of the other interfaces (S-243), local hooks |
| [55-frontend-parity.md](55-frontend-parity.md) | The parity of the frontends (0.43): each function in the CLI, the web GUI, the TUI and MCP; the exceptions of MCP (question 447), the generic screens of the TUI (question 448), the gaps of the audit of 2026-12-13 |
| [56-kubernetes-services.md](56-kubernetes-services.md) | Kubernetes Services in the overlay (release 0.47): the operator, one device for each Service with `loadBalancerClass: magrathea.io/lb`, the cluster object with its scope, the enrollment with ServiceAccount tokens, the names below a cluster label |
| [57-openbsd-and-freebsd.md](57-openbsd-and-freebsd.md) | OpenBSD and FreeBSD (Phase 8b, release 0.48): the agent and the server node on servers, firewalls and gateways; the paths and rc.d as macOS, the firewall mode `off` with pf rules in the hooks, DNS through `unbound`, the test VMs from Nix images |
| [58-wireguard-bridge.md](58-wireguard-bridge.md) | The WireGuard bridge (release 0.50): standard WireGuard clients in the overlay through a bridge; the range outside the overlay, the bridge with its own Nebula identity (`local_cidr`), the destination (`cidr`), the drops on `wg0`, the exit nodes with the public ranges, the gate, the quota and the approval (ADR-0090) |
| [59-kubernetes-names-and-https.md](59-kubernetes-names-and-https.md) | More names for a Kubernetes Service (draft, release 0.51): a list of names by annotation, the routes of the Gateway API with a switch, the scope by the namespace of the source, wildcard names, the PROXY protocol, HTTPS with cert-manager and a private CA (ADR-0091) |
| [60-document-attachments.md](60-document-attachments.md) | Attachments of documents (draft, release 0.51): a fixed list of types, the first one a CA certificate with name constraints for the zone; show and save in all frontends, no installation (ADR-0092) |
| [61-services-of-a-device.md](61-services-of-a-device.md) | Services of a device (draft, release 0.51): a publication without Kubernetes on a server or on a device of a user, with its own identity; offers with a scope, a quota and an approval; the backend only local; the consent of the user (ADR-0093) |
| [62-post-quantum-inventory.md](62-post-quantum-inventory.md) | Post-quantum cryptography (investigation, no release): the inventory of each place with cryptography that a quantum computer can break, by class and with the limits of a change |
| [63-post-quantum-design.md](63-post-quantum-design.md) | Post-quantum cryptography, the design (draft, no release): hybrid TLS, sealed values and signatures in the formats of Magrathea, a pre-shared key for the WireGuard bridge, the anchor manifest; Nebula waits for upstream (ADR-0094) |
| [64-identity-of-the-caller.md](64-identity-of-the-caller.md) | The identity of the caller for the backend of a service (draft, release 0.52): the device, the login, the profile and the groups in a TLV of the PROXY protocol to a unix socket backend that the supervisor connects; the certificate limits the table; an option of a service or an offer; `pkg/serviceid` (ADR-0095) |
| [65-required-diagnosis-data.md](65-required-diagnosis-data.md) | Required diagnosis data (draft, release 0.53): the time of the first connect on each device, the grant `reporting` with data classes and an attribution (anonymous or identified), the required debug grant, the gate of 47, the readers, the transparency for the user (ADR-0096) |
| [66-kubernetes-caller-identity-and-c-abi.md](66-kubernetes-caller-identity-and-c-abi.md) | The identity of the caller in Kubernetes and a C ABI library (draft, release 0.54): a signed TLV `0xE1`, a verifying sidecar, the option `identity` of a publication, Envoy Gateway, `libmagrathea-serviceid` with cgo (ADR-0097, ADR-0098) |
| [67-usability-round-2.md](67-usability-round-2.md) | The second usability round (draft, release 0.54): 132 findings of seven Fable reviewers, the terms of all frontends, the responsiveness targets R1 to R8, 25 batches, questions 577 to 587 |
| [68-session-limit.md](68-session-limit.md) | The network access limit (draft, release 0.55): confirmation limits of 1 hour and longer for user devices, a group layer, no certificate after the due time, the start at `auth_time` of an IdP login, WireGuard peers; revised after a design review (ADR-0099, questions 590 to 605) |
| [69-release-0.56.md](69-release-0.56.md) | Release 0.56 (design done): the keys of the server process encrypted (S-571, ADR-0100), the size limit of the log of `up` (S-573, IDEA-0066), the diagrams in the documentation (IDEA-0067), the long-poll and the error of each address; questions 607 to 613 |
| [70-release-0.57.md](70-release-0.57.md) | Release 0.57 (implemented): the fixes of the external assessment of 2026-12-27 (S-589 to S-605: the limits of the API listener, the staleness after a clock step, the size of the state, the checkpoint, the kept chain of the signer, operations, text); the rotation after v0.56.0; the device limit of a user; questions 616 to 622; also plan 71 |
| [71-signed-identity-for-a-device-service.md](71-signed-identity-for-a-device-service.md) | The signed identity of the caller for a TCP backend of a device service (release 0.57): the header `0xE1` of plan 66 as an option, an own signing key for each service identity, the device name as the field `service`; questions 619 and 620 (ADR-0101) |
| [72-release-0.58.md](72-release-0.58.md) | Release 0.58 (in work): the fallback of the exit node on Android (question 623), and its line in the status of all frontends |
| [73-dark-services.md](73-dark-services.md) | Dark services (draft): Nebula and an agent core in the process of an application, a C library without root, only a listener, the identity of the caller from the handshake (IDEA-0057 variant E); questions 625 to 630 |
| [74-one-identity-format.md](74-one-identity-format.md) | One format of the identity of the caller for all transports (draft): the meaning of `service`, one version, readers that fail closed, JSON in the C libraries; questions 633 to 636 (decided) |
| [75-local-diagnostic-capture.md](75-local-diagnostic-capture.md) | The local diagnostic capture (implemented for 0.59, ADR-0103, IDEA-0075): the user starts it on the device, all data of Magrathea and of the network into one file, nothing to the server nodes; questions 640 to 645 |
| [76-documentation-rules.md](76-documentation-rules.md) | The rules for the user documentation: the load on the reader, the structure, the words, the examples, the graphics (Mermaid), the completeness; the base of a documentation review |
| [77-identity-from-the-certificate.md](77-identity-from-the-certificate.md) | The identity of the caller from the certificate (implemented for 0.60, ADR-0104): two paths on the proxy, rows only for the callers whose entitlement became smaller, the server nodes and the unmanaged devices; the reductions in the state machine with their end; `identity: strict`; the identity epoch; the queued devices stay `unknown`; questions 651 to 654 and 660 to 662; the review of 2027-01-01 (F1 to F14) |
| [78-workload-run.md](78-workload-run.md) | `magrathea workload run` (implemented, release 0.60, ADR-0106, IDEA-0078): an instance of a workload class for each executable, one handler process for each connection, the identity in the environment, no secret for the handler, the limits; questions Q-a to Q-d |
| [79-external-gatekeeper.md](79-external-gatekeeper.md) | An external gatekeeper restricts a device (implemented, release 0.60, ADR-0105, IDEA-0079): a machine identity with signed verdicts for its scope, the causes of `mg:restricted`, the brake, the required verdict, the exemption, the destinations for the repair, the presence, the proof of the device ID and `pkg/deviceproof`; the key rotation, the limit of 72 hours; questions 655 to 659 and 663 to 669 |
| [80-go-package-for-a-workload.md](80-go-package-for-a-workload.md) | A Go package for an instance of a workload class (planned for 0.61, ADR-0107 Proposed, IDEA-0083): the public package, the generated copy of the patched Nebula in `internal/nebula` for all binaries, the scan for advisories of Nebula, the way back to upstream for each patch; questions 679 to 682 |
| [29-frontends-on-more-devices.md](29-frontends-on-more-devices.md) | Frontends on more devices (Phase 6, releases 0.11 and later): the local web GUI, passkeys, Android admin functions, debug mode |

Decisions are in [`../adr/`](../adr/README.md). Ideas for a later time are in [`../ideas/`](../ideas/README.md).
The presentation is in [`../docs/`](../docs/README.md). Rules for agents are in [`../AGENTS.md`](../AGENTS.md).

Status: **draft** (2026-11-22).

## Writing rules

All documents in this directory use **ASD-STE100 Simplified Technical English**:

- Write one topic in each sentence.
- Use a maximum of 20 words in a procedural sentence and 25 words in a descriptive sentence.
- Use the active voice.
- Use the imperative in instructions.
- Use the approved STE words with their approved meanings.
- Technical names (for example, "certificate", "lighthouse", "Raft") and code are permitted.
