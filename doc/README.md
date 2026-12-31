# Magrathea documentation

> Magrathea is early software without guarantees. Read the [status](../README.md#status) before you use it.

The binary has this documentation too:

- `magrathea docs` lists the pages, and `magrathea docs <page>` shows one (for example `magrathea docs admin/policy`).
- `magrathea docs -out <dir>` writes all pages as Markdown files.
- `magrathea docs search <words>` finds the sections that have all the words (`-prefix admin/`, `-regex`, `-limit`).
  Put `--` before a word that starts with `-`, for example `magrathea docs search -- -detailed-exitcode`.

The documentation has three parts: the general part for everyone, the guide for admins (the people who operate the
network), and the guide for users (the people who use a device in the network).

## Start here

| Document | Content |
|----------|---------|
| [Getting started](getting-started.md) | A tutorial: one server node, two devices, a policy for a service. |
| [Concepts](concepts.md) | How Magrathea works, and the terms of this documentation. |
| [Installation](installation.md) | The requirements, the ways to run Magrathea, update, removal, shell completion. |
| [Frontends](frontends.md) | The command line, the TUI, the web GUI and the tray. |
| [Privacy](privacy.md) | Which data Magrathea sends, and to whom. |

## Guide for admins

You are an admin when you have the role `owner` or `admin` (or `approver`, `viewer` or `monitor` for some tasks).
Refer to [the admin guide](admin/README.md).

| Document | Content |
|----------|---------|
| [Server nodes](admin/server-nodes.md) | Make a network, add server nodes, voters, quorum, recovery, upgrades. |
| [Users and authentication](admin/users.md) | Users, roles, groups of users, the authentication methods, passkeys. |
| [Devices](admin/devices.md) | Profiles, join tokens, approvals, groups, suspend and revoke. |
| [Policy](admin/policy.md) | The policy language, server nodes in the policy, the staged rollout. |
| [Changes and audit](admin/changes.md) | Change sets, the review, risk classes, step-up, four-eyes, rollback, the audit log. |
| [The configuration as a document](admin/config.md) | `magrathea config export`, `plan`, `propose`: the network configuration in one YAML file; proposers for a CI job; managed scopes. |
| [Overlay DNS](admin/dns.md) | The names of the overlay zone and the admin records. |
| [Routing](admin/routing.md) | Subnet gateways and exit nodes, also on a server node. |
| [WireGuard bridges](admin/wireguard.md) | Devices with a standard WireGuard app through a bridge: ranges, gate, bridges, offers. |
| [Local hooks](admin/hooks.md) | Programs of the host admin that run at the events of the agent (connected, routes changed, …). |
| [Client settings](admin/client-settings.md) | Settings in layers, override rules, the posture report. |
| [Unmanaged devices](admin/unmanaged-clients.md) | Devices with a plain Nebula, for example Mobile Nebula. |
| [Monitoring](admin/monitoring.md) | Metrics, health, logs, `magrathea monitor`, OpenTelemetry. |
| [Backups](admin/backups.md) | The automatic encrypted backups to the spool folder, S3 and WebDAV; the owner rule and the waiting time. |
| [Webhooks](admin/webhooks.md) | The events of the network (approvals that wait, alerts) to a receiver of yours, for example a chat. |
| [Runbooks](admin/runbooks.md) | The steps for an incident: a lost or compromised device or node, the quorum, an old voter, the root key, the CA, the edge, the IdP, a full disk; the section of each alert. |
| [AI tools (MCP)](admin/mcp.md) | `magrathea mcp`: an AI tool reads the network and proposes changes. |
| [Documents](admin/consent.md) | Terms of use and announcements that the users accept; the gate of a required document. |
| [The debug mode](admin/debug.md) | A debugger reads the state and the logs of a device, with the consent of its user. |
| [Reports of the devices](admin/reports.md) | The reporting grant: the data that the devices send, its levels and settings. |
| [From a plain Nebula network](admin/migration.md) | Move a network that you made by hand with Nebula to Magrathea. |
| [The edge](admin/edge.md) | The public component of an organization: discovery, access requests, OIDC through the edge, SCIM. |
| [Services of a device](admin/services.md) | TCP ports of a Linux device in the overlay under an own name, address and groups: the identity, the proxy, the local backends. |
| [The identity of the caller](admin/service-identity.md) | The format of the identity that a backend on a unix socket gets from the proxy of a service; the Go package `pkg/serviceid`. |
| [The C library libmagrathea-serviceid](admin/service-identity-library.md) | Read and verify the identity of the caller in C, Python or another language: the installation, the rules of the process, the API, examples. |
| [Kubernetes Services](admin/kubernetes.md) | The Services of a Kubernetes cluster in the overlay: the cluster object, the operator, names, groups. |
| [Workload classes](admin/workloads.md) | Applications with Nebula inside, without root: the class, its profile and its tokens. |
| [The C library libmagrathea-embed](admin/workload-library.md) | Nebula and the client of a workload class in an application: the installation, the rules of the process, the API, examples. |
| [HTTPS for the web sites](admin/https.md) | Certificates of a private CA for the web sites of the overlay: the offline root, an intermediate for each cluster, cert-manager and a Gateway. |

## Guide for users

You are a user when you have a login in a network, or when you use a device that an admin added. Refer to
[the user guide](user/README.md).

| Document | Content |
|----------|---------|
| [Join a device](user/join.md) | Join a device (Linux, macOS, Windows) with a join file, `MGJ1:` text or a QR code. |
| [Your account](user/account.md) | The password, TOTP, recovery codes, passkeys, the login. |
| [Daily use](user/daily-use.md) | The status of your device, names, the exit node, your settings, a new device. |
| [Android](user/android.md) | The Android app. |
| [WireGuard peers](user/wireguard.md) | A phone or a computer with a standard WireGuard app: add, configure, renew, revoke. |
| [Services of your device](user/services.md) | Publish a port of your device for a time and an audience: stop, start, the pre-approval. |
| [Documents](user/documents.md) | The terms of use and the announcements of your network: show, accept, withdraw. |
| [Security and privacy](user/security.md) | What the join protects, what the admins can see and what they can not see. |
| [Messages and problems](user/problems.md) | What an error message means, and the next step: no server node, no agent, login, step-up, roles. |

## Versions and design documents

This documentation describes the code of the same git commit. For an older release, read `doc/` of its git tag (for
example `git show v0.34.0:doc/README.md`), or `magrathea docs` of its binary. The design and the decisions are in
the directories `plans/` and `adr/` of the repository.
