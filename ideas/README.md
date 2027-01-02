# Ideas

This directory keeps ideas that we possibly examine at a later time. An idea is not a plan and not a decision.

| Idea | Title | Status | Related ADRs |
|------|-------|--------|--------------|
| [IDEA-0001](0001-gitops-import-of-the-configuration.md) | GitOps import of the configuration | Parked | ADR-0021 |
| [IDEA-0002](0002-shared-policy-compiler-in-wasm.md) | Shared policy compiler in WASM | Parked | ADR-0004, ADR-0025, ADR-0055 |
| [IDEA-0003](0003-group-check-for-lighthouse-queries-upstream.md) | Group check for lighthouse queries (upstream Nebula) | Parked | ADR-0027 |
| [IDEA-0004](0004-constrained-node-cas.md) | Constrained node CAs | Parked | ADR-0006, ADR-0027, ADR-0037 |
| [IDEA-0005](0005-kubernetes-hosting-of-the-public-parts.md) | Kubernetes hosting of the public parts | New (the edge chart: plan 38) | ADR-0006, ADR-0019, ADR-0024, ADR-0027, ADR-0054, ADR-0064 |
| [IDEA-0006](0006-kubernetes-network-integration.md) | Kubernetes network integration (CNI, Cilium, Multus) | Partly planned (plan 56: Services as devices) | ADR-0009, ADR-0014, ADR-0016, ADR-0027, ADR-0032, ADR-0038, ADR-0062, ADR-0085 |
| [IDEA-0007](0007-measured-boot-and-remote-attestation.md) | Measured boot and remote attestation | New | ADR-0002, ADR-0005, ADR-0006, ADR-0007, ADR-0008, ADR-0013, ADR-0014, ADR-0024, ADR-0027, ADR-0032, ADR-0062 |
| [IDEA-0008](0008-network-topology-view.md) | Network topology view in the TUI and the GUI | Promoted to plan 34 | ADR-0014, ADR-0020, ADR-0021, ADR-0022, ADR-0023, ADR-0025 |
| [IDEA-0009](0009-webhook-notifications.md) | Webhook notifications | Promoted to ADR-0068 / plan 41 | ADR-0002, ADR-0023, ADR-0024, ADR-0068 |
| [IDEA-0010](0010-run-cluster-with-mcp.md) | Devshell command run-cluster with MCP | New | ADR-0020, ADR-0032 |
| [IDEA-0011](0011-guard-against-old-voters-after-a-recovery.md) | Guard against old voters after a recovery | Promoted to ADR-0063 | ADR-0063, ADR-0027 |
| [IDEA-0012](0012-token-flow-for-unmanaged-clients.md) | A token flow for the public key of an unmanaged device | New | ADR-0036, ADR-0027 |
| [IDEA-0013](0013-renewal-helper-for-unmanaged-routers.md) | A small renewal helper for unmanaged routers | New | ADR-0036, ADR-0007, ADR-0014 |
| [IDEA-0014](0014-gateways-and-exit-nodes-on-server-nodes.md) | Subnet gateways and exit nodes on server nodes | Promoted to ADR-0038 | ADR-0038, ADR-0037, ADR-0016, ADR-0027, ADR-0002 |
| [IDEA-0015](0015-android-biometric-factor.md) | An Android-only factor: a Keystore key with the fingerprint or the PIN | New | ADR-0039, ADR-0026 |
| [IDEA-0016](0016-router-support.md) | The agent on routers (OpenWrt) | New | ADR-0030, ADR-0016, ADR-0036, ADR-0089, ADR-0090 |
| [IDEA-0017](0017-tray-icon.md) | A desktop client app with a tray icon | Promoted to plan 37 / ADR-0061 | ADR-0014, ADR-0041, ADR-0026, ADR-0004, ADR-0011, ADR-0061 |
| [IDEA-0018](0018-mcp-and-catalogs-on-the-public-web-presence.md) | MCP and the AI and API catalogs on the public web presence | New | ADR-0014, ADR-0020, ADR-0024, ADR-0026, ADR-0027, ADR-0053, ADR-0054 |
| [IDEA-0019](0019-invitation-through-the-app-store-installation.md) | Keep the invitation through the installation from an app store | New | ADR-0011, ADR-0019, ADR-0024, ADR-0027, ADR-0039, ADR-0054 |
| [IDEA-0020](0020-kafka-and-redis-as-the-queue-of-the-public-component.md) | Kafka and Redis as the shared queue of the public component | Rejected (ADR-0064) | ADR-0064, ADR-0004, ADR-0010, ADR-0024, ADR-0027, ADR-0054 |
| [IDEA-0021](0021-voter-signed-oidc-user-entitlements.md) | Voter-signed entitlements of OIDC users for the enrollment without quorum | New | ADR-0014, ADR-0052, ADR-0053, ADR-0055 |
| [IDEA-0022](0022-android-app-links-continue-in-app-and-passkeys.md) | Android App Links, "Continue in app", the invitation link without a token, passkeys and push | Parked (the invitation link without a token: plan 40) | ADR-0065, ADR-0024, ADR-0026, ADR-0054 |
| [IDEA-0023](0023-web-gui-on-the-server-nodes.md) | The web GUI on the server nodes | Parked | ADR-0024, ADR-0026, ADR-0054 |
| [IDEA-0024](0024-mcp-over-streamable-http.md) | MCP over Streamable HTTP with OAuth 2.1 on the server nodes | Parked | ADR-0020, ADR-0024, ADR-0026, ADR-0027 |
| [IDEA-0025](0025-idp-proof-checked-by-a-majority-of-the-credential-nodes.md) | The IdP proof checked by a majority of the credential nodes | New | ADR-0014, ADR-0052, ADR-0053, ADR-0055 |
| [IDEA-0026](0026-device-keys-in-a-tpm-on-linux.md) | The keys of a Linux device in a TPM or a systemd credential | Promoted to ADR-0062 | ADR-0062, ADR-0014, ADR-0049 |
| [IDEA-0027](0027-android-renewal-while-the-vpn-is-off.md) | The renewal of the certificates on Android while the VPN is off | Rejected | ADR-0059 |
| [IDEA-0028](0028-nebula-patches-for-direct-paths.md) | Nebula patches for direct paths: a later relay, and a relayed tunnel that becomes direct | New | ADR-0060, ADR-0040 |
| [IDEA-0029](0029-minimal-agent.md) | Minimal builds: a small binary without the frontends, for servers and small devices | Promoted to ADR-0067 / plan 41 (the minimal client) | ADR-0004, ADR-0025, ADR-0061, ADR-0067 |
| [IDEA-0030](0030-graphical-first-start.md) | A graphical first start that installs the service (pkexec) | New | ADR-0065, ADR-0069 |
| [IDEA-0031](0031-userspace-mode-without-root.md) | A userspace mode without root (gvisor, a proxy and forwarded ports) | New | ADR-0004, ADR-0040 |
| [IDEA-0032](0032-device-keys-sealed-to-a-tpm-without-systemd.md) | Device keys sealed to a TPM without systemd (Alpine, OpenRC) | New | ADR-0062, ADR-0004, ADR-0067 |
| [IDEA-0033](0033-external-nebula-from-the-distribution.md) | Nebula from the distribution (the external mode) | New | ADR-0009, ADR-0040, ADR-0062 |
| [IDEA-0034](0034-declarative-configuration-with-signed-approval.md) | Declarative configuration with signed approval (a file describes, a human approves) | Promoted to plan 43 / ADR-0073 (release 0.40) | ADR-0021, ADR-0027, ADR-0035, ADR-0043, ADR-0052, ADR-0002 |
| [IDEA-0035](0035-automatic-encrypted-backups-to-targets.md) | Automatic encrypted backups to targets (spool folder, S3, WebDAV) | Promoted to plan 44 / ADR-0074 (release 0.37) | ADR-0046, ADR-0050, ADR-0062, ADR-0068, ADR-0002 |
| [IDEA-0036](0036-opentofu-provider-and-module.md) | An OpenTofu provider (proposes the network configuration) and an OpenTofu module (deploys server nodes and the edge) | Promoted to plan 45 / ADR-0075 (no release set) | ADR-0021, ADR-0027, ADR-0004, ADR-0033, ADR-0044, ADR-0054, ADR-0002 |
| [IDEA-0037](0037-web-gui-in-the-android-app.md) | The web GUI in the Android app (an advanced function in a WebView) | Promoted to plan 46 / ADR-0076 (release 0.35) | ADR-0039, ADR-0041, ADR-0025, ADR-0014 |
| [IDEA-0038](0038-consent-and-acknowledgement-documents.md) | Consent and acknowledgement documents: terms of use, grants that the agent enforces (debug), attestations of roles | Promoted to plan 47 / ADR-0077 (steps a, b in release 0.35; c to e in 0.40; f, g in 0.41) | ADR-0022, ADR-0014, ADR-0002, ADR-0035, ADR-0059, ADR-0096 |
| [IDEA-0039](0039-pre-authorized-join-of-a-server-node.md) | A join of a server node that the root authorized before the VM exists | New | ADR-0044, ADR-0075 |
| [IDEA-0040](0040-configurable-approvals-by-risk-class.md) | Configurable approvals for each risk class, as a ratchet | Promoted to plan 50 / ADR-0079 | ADR-0035, ADR-0074, ADR-0002 |
| [IDEA-0041](0041-a-root-of-k-of-n-persons.md) | A root of k of n persons: shares of the root key, or k of n root keys | New | ADR-0044, ADR-0035, ADR-0079 |
| [IDEA-0042](0042-host-settings-at-the-installation.md) | Local host settings with a reported hash, for transparency (no code from the network) | New | ADR-0014, ADR-0002 |
| [IDEA-0043](0043-the-firewall-mode-of-a-host.md) | The firewall mode of a host: Magrathea writes the rules (default), or the host admin does | Promoted to plan 54 | ADR-0027, ADR-0002, ADR-0014 |
| [IDEA-0044](0044-local-hooks-of-the-agent.md) | Local hooks of the agent at events (only local files of root) | Promoted to plan 54 | ADR-0014 |
| [IDEA-0045](0045-the-packet-loss-to-the-exit-node.md) | The packet loss to the exit node in the status and the tray (question 435) | New | ADR-0040, ADR-0002 |
| [IDEA-0046](0046-hosted-server-nodes-for-other-organizations.md) | Hosted server nodes and a hosted edge for other organizations | Parked | ADR-0002, ADR-0024, ADR-0042, ADR-0052, ADR-0054 |
| [IDEA-0047](0047-one-cluster-for-many-tenants.md) | One cluster for many tenants, with shared lighthouses | Parked (plan 01 blocks it: a non-goal) | ADR-0006, ADR-0014, ADR-0024, ADR-0027, ADR-0042, ADR-0052 |
| [IDEA-0048](0048-a-macos-app-bundle.md) | A macOS app bundle with a signature of Apple | Parked (needs an account of Apple) | ADR-0011, ADR-0080, ADR-0081 |
| [IDEA-0049](0049-a-local-read-model-of-the-frontends.md) | A local read model for the frontends on a slow link | New | ADR-0014, ADR-0021, ADR-0025, ADR-0002 |
| [IDEA-0050](0050-wireguard-clients-through-a-bridge.md) | Standard WireGuard clients through a bridge into the overlay | Promoted to plan 58 / ADR-0089, superseded by ADR-0090 (release 0.50) | ADR-0089, ADR-0014, ADR-0036, ADR-0016, ADR-0038, ADR-0085, ADR-0059, ADR-0002, ADR-0004, ADR-0040 |
| [IDEA-0051](0051-names-of-a-public-domain-in-the-overlay.md) | Names of a public domain in the overlay (more zones) | New | ADR-0027, ADR-0091, ADR-0092 |
| [IDEA-0052](0052-the-agent-installs-a-root-certificate.md) | The agent installs a root certificate of the network | Parked | ADR-0014, ADR-0091, ADR-0092 |
| [IDEA-0053](0053-more-sources-of-names-and-the-identity-of-the-client.md) | More sources of names for Kubernetes, and the identity of the client for the backend | New | ADR-0014, ADR-0085, ADR-0091 |
| [IDEA-0054](0054-services-of-a-device-without-kubernetes.md) | Services of a device without Kubernetes (servers and devices of users) | Promoted to plan 61 / ADR-0093 (release 0.51) | ADR-0009, ADR-0014, ADR-0020, ADR-0052, ADR-0077, ADR-0085, ADR-0090, ADR-0091, ADR-0093 |
| [IDEA-0055](0055-x509-client-certificates-for-services.md) | X.509 certificates for the services behind Magrathea (a client CA, client certificates) | New | ADR-0014, ADR-0026, ADR-0052, ADR-0085, ADR-0091, ADR-0092, ADR-0093 |
| [IDEA-0056](0056-a-narrower-source-for-the-vm-tests.md) | A narrower source for the VM tests (`mobile/` and the documentation out of the binary of the VM tests) | Promoted to plan 14 (release 0.52) | ADR-0020, ADR-0032, ADR-0034 |
| [IDEA-0057](0057-an-sdk-for-applications.md) | An SDK for applications (Go, then a C ABI): Dial and Listen in the overlay without TUN and root, the verified identity of the caller | Variant H promoted to plan 64 / ADR-0095 (release 0.52); variant E stays | ADR-0004, ADR-0007, ADR-0014, ADR-0026, ADR-0040, ADR-0052, ADR-0075, ADR-0085, ADR-0093, ADR-0095 |
| [IDEA-0058](0058-the-time-of-the-first-connect.md) | Measure the time of the first connect to a peer: local, in the debug mode, later in the live path report | Promoted to plan 65 / ADR-0096 (Proposed, release 0.53) | ADR-0022, ADR-0056, ADR-0060, ADR-0096 |
| [IDEA-0059](0059-a-faster-first-connect.md) | A faster first connect: the handshake with the DNS answer, the path of each peer, new tunnels after a network change, keepalive, Nebula times | New | ADR-0022, ADR-0040, ADR-0056, ADR-0060, ADR-0096 |
| [IDEA-0060](0060-an-aggregation-without-a-promise-of-the-server-nodes.md) | An aggregation of the reports without a promise of the server nodes (secret sharing between two nodes) | New | ADR-0096, ADR-0014 |
| [IDEA-0061](0061-an-export-of-the-reports.md) | An export of the reports of the devices to an outside system (OTLP, Prometheus) | New | ADR-0096, ADR-0023 |
| [IDEA-0062](0062-one-model-for-services-of-devices-and-of-kubernetes.md) | One model for the services of devices and the publications of Kubernetes | New | ADR-0085, ADR-0093, ADR-0095, ADR-0097 |
| [IDEA-0063](0063-subsets-of-the-mcp-tools.md) | Subsets of the MCP tools (`-tools`, `-read-only`) and progress notifications | New | ADR-0020 |
| [IDEA-0064](0064-a-session-limit-for-user-devices.md) | A session limit for user devices (a login again after some hours) | Promoted to ADR-0099, plan 68 | ADR-0002, ADR-0014, ADR-0059 |
| [IDEA-0065](0065-the-idp-through-the-kill-switch.md) | The IdP through the kill switch after the end of the network access | New | ADR-0099, ADR-0014 |
| [IDEA-0066](0066-a-size-limit-for-the-nebula-log-of-magrathea-up.md) | A size limit for the Nebula log of `magrathea up` (a copy, then gzip; one old file) | Promoted to release 0.56 (S-573, question 609) | ADR-0009, ADR-0023, ADR-0002 |
| [IDEA-0067](0067-diagrams-in-the-documentation.md) | Diagrams in the documentation (Mermaid; a rule in `AGENTS.md`, the drafts of four diagrams) | Promoted to release 0.56 (question 610); done (plan 69 step d) | ADR-0003, ADR-0002 |
| [IDEA-0068](0068-renew-the-keys-of-a-server-node.md) | A command that renews the credential key and the key files of a server node | New | ADR-0100, ADR-0049, ADR-0078 |
| [IDEA-0069](0069-the-checkpoint-copy-outside-the-state-machine.md) | The copy of the checkpoint outside the goroutine of the state machine (option B of question 618) | New | ADR-0042 |
| [IDEA-0070](0070-the-signed-header-bound-to-a-tls-session.md) | The signed header bound to a TLS session between the proxy and the sidecar (S-621, question 624) | New | ADR-0097, ADR-0101 |
| [IDEA-0071](0071-a-self-signed-code-signature-for-macos.md) | A stable self-signed code signature for macOS, for the system keychain (question 624) | New | ADR-0081 |
| [IDEA-0072](0072-a-cleanup-release-without-old-compatibility.md) | A cleanup release without the compatibility with old releases | New | ADR-0097 |
| [IDEA-0073](0073-the-answer-of-an-earlier-debug-query.md) | The answer of an earlier debug query | New | ADR-0022, ADR-0103 |
| [IDEA-0074](0074-a-debug-query-that-waits-for-an-offline-device.md) | A debug query that waits for an offline device | New | ADR-0022, ADR-0103 |
| [IDEA-0075](0075-a-local-diagnostic-capture-in-the-release-build.md) | A local diagnostic capture in the release build | Promoted to plan 75 / ADR-0103 | ADR-0022, ADR-0077, ADR-0103 |
| [IDEA-0076](0076-the-identity-behind-a-shared-gateway.md) | The identity of the caller behind a shared gateway, by a lookup for each request | New | ADR-0085, ADR-0095, ADR-0097 |
| [IDEA-0077](0077-block-the-old-certificate-at-a-group-removal.md) | Block the old certificate at each removal of a group (the firewall and the identity end together) | New | ADR-0104, ADR-0002 |
| [IDEA-0078](0078-workload-run-for-any-executable.md) | `magrathea workload run`: an instance of a workload class for any executable, one process for each connection | Promoted to plan 78 / ADR-0106 (release 0.60) | ADR-0102, ADR-0004, ADR-0104, ADR-0106 |
| [IDEA-0079](0079-an-external-gatekeeper-restricts-a-device.md) | An external gatekeeper (for example Wonko) can restrict the network access of a device, with a brake and a proof of the device ID | Promoted to plan 79 / ADR-0105 (release 0.60) | ADR-0077, ADR-0014, ADR-0018, ADR-0073, ADR-0053 |
| [IDEA-0080](0080-a-network-wide-identity-epoch.md) | An identity epoch for the whole network, for a mass reduction of whole devices (ADR-0104) | New | ADR-0104 |
| [IDEA-0081](0081-the-device-proof-on-android.md) | The proof of the device ID for an external gatekeeper on Android | New | ADR-0105 |
| [IDEA-0082](0082-no-outbound-to-restricted-devices.md) | No outbound traffic to a restricted device by default | New | ADR-0040, ADR-0105 |
| [IDEA-0083](0083-a-go-package-for-an-instance-of-a-workload-class.md) | A Go package for an instance of a workload class (`pkg/workload`) | Promoted to plan 80 / ADR-0107 (release 0.61) | ADR-0107, ADR-0102, ADR-0040, ADR-0104, ADR-0004, ADR-0075 |

## Rules (ADR-0031)

- Use `template.md`. Give each idea a number with four digits. Do not use a number again.
- Status values: `New`, `Parked`, `Promoted` (to an ADR or to the roadmap), `Rejected`.
- An idea must not change an ADR or a plan implicitly. An ADR decides only from its own context.
- Each ADR has the section "Related ideas". It names each idea that the decision makes easier, more difficult or
  impossible. If there is no relation, write "None".
- Each idea lists its related ADRs. Keep the two lists the same.
- When an ADR blocks an idea, write this in the idea file. Do not delete the idea.
- To start work on an idea, promote it: write an ADR or add it to `plans/05-roadmap.md`. Then set the status to
  `Promoted` and add the reference.
