# Architecture Decision Records

Each important decision has an ADR. Refer to ADR-0001 for the rules. Use `template.md` for new ADRs.

| ADR | Title | Status |
|-----|-------|--------|
| [ADR-0001](0001-record-architecture-decisions.md) | Record architecture decisions | Accepted |
| [ADR-0002](0002-design-priorities.md) | Design priorities | Accepted |
| [ADR-0003](0003-asd-ste100-for-documentation.md) | ASD-STE100 for documentation | Accepted |
| [ADR-0004](0004-go-as-the-implementation-language.md) | Go as the implementation language | Accepted (amended by ADR-0098) |
| [ADR-0005](0005-nix-flakes-as-the-build-tool.md) | Nix flakes as the build tool | Accepted (amended by ADR-0098) |
| [ADR-0006](0006-one-nebula-ca-for-each-magrathea-node.md) | One Nebula CA for each Magrathea node | Accepted |
| [ADR-0007](0007-bootstrap-and-operational-certificates-with-an-outage-budget.md) | Bootstrap and operational certificates with an outage budget | Accepted |
| [ADR-0008](0008-storage-hashicorp-raft-with-a-sqlite-state-machine.md) | Storage: hashicorp/raft with a SQLite state machine | Accepted |
| [ADR-0009](0009-two-processes-control-plane-and-nebula.md) | Two processes: control plane and Nebula | Accepted |
| [ADR-0010](0010-package-formats.md) | Package formats | Accepted |
| [ADR-0011](0011-delay-platforms-that-need-a-purchase.md) | Delay platforms that need a purchase | Accepted |
| [ADR-0012](0012-hosted-service-for-package-repositories.md) | Hosted service for package repositories | Accepted |
| [ADR-0013](0013-order-of-platform-support.md) | Order of platform support | Accepted |
| [ADR-0014](0014-security-does-not-depend-on-the-client.md) | Security does not depend on the client | Accepted |
| [ADR-0015](0015-dns-service-in-the-nebula-network.md) | DNS service in the Nebula network | Accepted |
| [ADR-0016](0016-routing-subnet-gateways-and-exit-nodes.md) | Routing: subnet gateways and exit nodes | Accepted |
| [ADR-0017](0017-client-settings-with-user-overrides-in-advanced-mode.md) | Client settings with user overrides in advanced mode | Accepted |
| [ADR-0018](0018-mdm-support-at-a-later-time.md) | MDM support at a later time | Accepted |
| [ADR-0019](0019-one-join-url-for-installation-and-onboarding.md) | One join URL for installation and onboarding | Accepted |
| [ADR-0020](0020-embedded-mcp-server.md) | Embedded MCP server | Accepted |
| [ADR-0021](0021-change-proposals-and-a-versioned-audited-configuration.md) | Change proposals and a versioned, audited configuration | Accepted |
| [ADR-0022](0022-opt-in-debug-mode-for-clients.md) | Opt-in debug mode for clients | Accepted; in part superseded by ADR-0077 and ADR-0096 |
| [ADR-0023](0023-monitoring-with-prometheus-logs-and-opentelemetry.md) | Monitoring with Prometheus, logs and OpenTelemetry | Accepted |
| [ADR-0024](0024-public-web-presence-is-optional.md) | Public web presence is optional | Accepted |
| [ADR-0025](0025-frontends-in-the-magrathea-binary.md) | Frontends in the Magrathea binary | Accepted (in part superseded by ADR-0041) |
| [ADR-0026](0026-local-users-first-oidc-optional.md) | Local users first, OIDC optional | Accepted |
| [ADR-0027](0027-security-hardening-of-the-concept.md) | Security hardening of the concept | Accepted |
| [ADR-0028](0028-smaller-phases.md) | Smaller phases | Accepted |
| [ADR-0029](0029-license-mit-or-apache-2.0.md) | License: MIT or Apache-2.0 | Accepted |
| [ADR-0030](0030-order-of-the-stage-3-platforms.md) | Order of the stage 3 platforms | Superseded by ADR-0086 |
| [ADR-0031](0031-ideas-register.md) | Ideas register | Accepted |
| [ADR-0032](0032-network-tests-in-nixos-vms.md) | Network tests in NixOS VMs | Accepted |
| [ADR-0033](0033-private-development-then-github.md) | Private development first, then GitHub | Superseded by ADR-0034 |
| [ADR-0034](0034-local-checks-and-git-hosting-on-gitea.md) | Local checks, and git hosting on a private Gitea | Accepted |
| [ADR-0035](0035-break-glass-with-the-offline-root.md) | Break-glass approval with the offline root | Accepted |
| [ADR-0036](0036-unmanaged-nebula-clients-behind-a-gate.md) | Unmanaged Nebula clients behind a gate | Accepted |
| [ADR-0037](0037-server-nodes-are-participants-of-the-network.md) | Server nodes are participants of the network | Accepted (in part superseded by ADR-0038) |
| [ADR-0038](0038-gateways-and-exit-nodes-on-server-nodes-behind-a-gate.md) | Subnet gateways and exit nodes on server nodes behind a gate | Accepted |
| [ADR-0039](0039-android-client-foundations.md) | Foundations of the Android client | Accepted |
| [ADR-0040](0040-patches-of-nebula-in-third-party.md) | Patches of Nebula in third_party | Accepted (in part superseded by ADR-0107) |
| [ADR-0041](0041-web-gui-pages-from-the-go-server.md) | The web GUI is pages from the Go server, without a JavaScript toolchain | Accepted |
| [ADR-0042](0042-snapshots-verified-by-state-attestations.md) | Raft snapshots are checkpoints that a majority of the voters attests | Accepted |
| [ADR-0043](0043-agents-trust-no-single-node.md) | An agent trusts no single node for its configuration and its manifest | Accepted |
| [ADR-0044](0044-offline-root-on-the-admin-machine.md) | The offline root is made and used on the machine of the admin, and it can be rotated | Accepted |
| [ADR-0045](0045-ca-keys-in-a-separate-signer.md) | The CA keys of a node are in a separate signer process | Superseded by ADR-0049 |
| [ADR-0046](0046-encrypted-state-backup.md) | An encrypted backup of the replicated state, without the keys of the nodes | Accepted |
| [ADR-0047](0047-automatic-rotation-of-node-cas.md) | The automatic rotation of the CA of a server node | Accepted |
| [ADR-0048](0048-identity-key-vote-key-and-signed-tls-keys.md) | An identity key and a vote key for each server node, and short-lived TLS keys | Accepted |
| [ADR-0049](0049-signer-with-encrypted-keys.md) | The signer process keeps the keys of the node encrypted with a wrapping key | Accepted |
| [ADR-0050](0050-restore-resets-the-credentials.md) | A restore from a backup makes new credentials | Accepted |
| [ADR-0051](0051-relays-on-selected-server-nodes.md) | Relays on the server nodes that the admin selects | Accepted |
| [ADR-0052](0052-voter-signed-entitlements-for-the-signer.md) | The signer issues only certificates with an entitlement that the voters signed | Accepted |
| [ADR-0053](0053-liveness-of-oidc-users.md) | The liveness of OIDC users: an IdP proof for each user, and a soft lapse | Accepted |
| [ADR-0054](0054-the-edge-with-least-access.md) | The edge: an optional public component with least access and a pull relay | Accepted; in part superseded by ADR-0064 |
| [ADR-0055](0055-identity-rules-with-cel.md) | Identity rules with CEL: attributes become groups at the issue of a certificate | Accepted |
| [ADR-0056](0056-live-paths-of-the-devices.md) | The live paths between the devices: reports off by default | Accepted |
| [ADR-0057](0057-the-signer-without-a-legacy-mode.md) | The signer without a legacy mode, its own clock, the lifetimes of the voters, and the roles of a new OIDC device | Accepted |
| [ADR-0058](0058-the-credential-nodes-in-the-manifest.md) | The credential nodes in the manifest | Accepted |
| [ADR-0059](0059-the-idle-limit-of-devices.md) | The idle limit and the confirmation limit of devices | Accepted (amended by ADR-0099) |
| [ADR-0060](0060-direct-paths-first.md) | Direct paths first: hole punching on for the managed devices | Accepted |
| [ADR-0061](0061-the-desktop-app-a-tray-in-pure-go.md) | The desktop app: a tray in pure Go, the local web GUI as its window | Accepted |
| [ADR-0062](0062-device-keys-in-a-systemd-credential.md) | The keys of a Linux device, encrypted with wrapping keys in systemd credentials | Accepted |
| [ADR-0063](0063-guard-against-old-voters-after-a-recovery.md) | A guard against old voters after a recovery | Accepted |
| [ADR-0064](0064-edge-replicas-share-requests-between-them.md) | More replicas of the edge share the requests between them, without an external queue | Accepted |
| [ADR-0065](0065-one-guided-onboarding-engine.md) | One guided onboarding engine for all frontends; the agent in the mode "not joined"; the right to join | Accepted |
| [ADR-0066](0066-user-switch-and-forget-network.md) | The user switch "connected / disconnected" and "Forget network" | Accepted (amended by ADR-0070) |
| [ADR-0067](0067-minimal-build-of-the-agent.md) | A minimal build of the agent | Accepted (amended by ADR-0070) |
| [ADR-0068](0068-webhook-notifications.md) | Webhook notifications | Accepted (amended by ADR-0070) |
| [ADR-0069](0069-polkit-for-the-agent-socket.md) | Polkit decides the calls of the agent socket | Accepted (amended by ADR-0070) |
| [ADR-0070](0070-amendments-after-the-security-review-of-plan-41.md) | Amendments after the security review of plan 41 | Accepted |
| [ADR-0071](0071-linux-packages-for-end-users.md) | Linux packages for end users | Accepted |
| [ADR-0072](0072-the-networkmanager-vpn-plugin.md) | The NetworkManager VPN plugin | Accepted; `Disconnect` after a sleep or a lost device: superseded by ADR-0084 |
| [ADR-0073](0073-declarative-configuration-and-the-proposer.md) | Declarative configuration: the network document, the proposer and managed scopes | Proposed |
| [ADR-0074](0074-automatic-backups-to-targets.md) | Automatic encrypted backups to targets, approved by the owners | Accepted |
| [ADR-0075](0075-opentofu-provider-as-a-second-go-module.md) | The OpenTofu provider as a second Go module in this repository | Proposed |
| [ADR-0076](0076-the-web-gui-in-the-android-app.md) | The web GUI in the Android app: a loopback server only for the WebView of the app | Proposed |
| [ADR-0077](0077-consent-documents-and-debug-grants.md) | Consent documents, the gate, and debug sessions under a grant | Accepted; in part superseded by ADR-0096 |
| [ADR-0078](0078-the-credential-key-in-a-statement-of-the-voters.md) | The credential key in a statement of the voters (S-157) | Accepted |
| [ADR-0079](0079-approval-requirements-as-a-ratchet.md) | Approval requirements for each risk class, as a ratchet | Accepted |
| [ADR-0080](0080-macos-frameworks-through-purego.md) | The frameworks of macOS through purego: the tray and the keychain | Accepted; the keys: superseded by ADR-0081 |
| [ADR-0081](0081-macos-device-keys-as-files.md) | The device keys of macOS as files until a signed binary | Accepted |
| [ADR-0082](0082-windows-tests-in-vms-from-a-nix-image.md) | Windows tests in VMs from an image that Nix makes from a local ISO | Proposed |
| [ADR-0083](0083-the-security-model-of-windows.md) | The security model of Windows: the socket, the services and the keys | Accepted; the socket superseded by ADR-0088 |
| [ADR-0084](0084-a-deactivation-by-networkmanager-does-not-switch-the-agent.md) | A deactivation by NetworkManager itself does not switch the agent | Accepted |
| [ADR-0085](0085-kubernetes-services-as-devices-of-a-cluster.md) | Kubernetes Services as devices of a cluster | Accepted |
| [ADR-0086](0086-order-of-the-stage-3-platforms-after-macos.md) | Order of the stage 3 platforms after macOS: OpenBSD, FreeBSD, then Windows | Accepted |
| [ADR-0087](0087-bsd-tests-in-vms-from-nix-images.md) | OpenBSD and FreeBSD tests in VMs from images that Nix makes | Accepted |
| [ADR-0088](0088-the-agent-socket-of-windows-is-a-named-pipe.md) | The agent socket of Windows is a named pipe with impersonation | Accepted |
| [ADR-0089](0089-standard-wireguard-clients-through-a-bridge.md) | Standard WireGuard clients through a bridge | Superseded by ADR-0090 |
| [ADR-0090](0090-the-wireguard-bridge-with-its-own-identity.md) | The WireGuard bridge with its own identity | Accepted |
| [ADR-0091](0091-more-names-for-a-kubernetes-service.md) | More names for a Kubernetes Service, and HTTPS outside Magrathea | Accepted |
| [ADR-0092](0092-typed-attachments-of-documents.md) | Typed attachments of documents; a CA certificate only for the zone | Accepted |
| [ADR-0093](0093-services-of-a-device-with-their-own-identity.md) | Services of a device with their own identity, published inside an offer | Accepted |
| [ADR-0094](0094-hybrid-post-quantum-cryptography.md) | Hybrid post-quantum cryptography in the formats of Magrathea; Nebula waits for upstream | Proposed |
| [ADR-0095](0095-the-identity-of-the-caller-for-a-service-backend.md) | The identity of the caller for the backend of a service | Accepted (amended by ADR-0097; item 3 superseded by ADR-0104) |
| [ADR-0096](0096-required-reports-and-debug-grants.md) | Required reports of the devices and required debug grants | Accepted |
| [ADR-0097](0097-the-identity-of-the-caller-in-kubernetes.md) | The identity of the caller in Kubernetes: a signed TLV and a verifying sidecar | Accepted |
| [ADR-0098](0098-cgo-only-for-the-c-abi-library.md) | cgo only for the C ABI library | Accepted |
| [ADR-0099](0099-the-session-limit.md) | The network access limit: short confirmation limits for user devices | Accepted |
| [ADR-0100](0100-the-keys-of-the-server-process-encrypted.md) | The keys of the server process, encrypted with wrapping keys | Accepted |
| [ADR-0101](0101-the-signed-identity-for-a-device-service.md) | The signed identity of the caller for a TCP backend of a device service | Accepted |
| [ADR-0102](0102-dark-services-as-a-c-library.md) | Dark services: Nebula and an agent core in an application, as a C library | Accepted |
| [ADR-0103](0103-a-local-diagnostic-capture.md) | A local diagnostic capture beside the debug mode | Accepted |
| [ADR-0104](0104-the-identity-of-the-caller-from-the-certificate.md) | The identity of the caller from the certificate, with rows only for changed callers | Accepted |
| [ADR-0105](0105-an-external-gatekeeper.md) | An external gatekeeper can restrict a device without a human | Accepted |
| [ADR-0106](0106-workload-run.md) | `magrathea workload run`: an instance of a workload class for each executable, one process for each connection | Accepted |
| [ADR-0107](0107-a-generated-copy-of-the-patched-nebula.md) | A generated copy of the patched Nebula in the module, until upstream has the patches | Accepted |
