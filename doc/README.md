# Magrathea documentation

> Magrathea is early software without guarantees. Read the [status](../README.md#status) before you use it.

The binary has this documentation too:

- `magrathea docs` lists the pages, and `magrathea docs <page>` shows one (for example `magrathea docs admin/policy`).
- `magrathea docs -out <dir>` writes all pages as Markdown files.
- `magrathea docs search <words>` finds the sections that have all the words. `magrathea docs search -h` shows the
  options.

The documentation has three parts: the general part for everyone, the guide for admins (the people who operate the
network), and the guide for users (the people who use a device in the network).

## Start here

| Document | Content |
|----------|---------|
| [Getting started](getting-started.md) | A tutorial: one server node, two devices, a policy for a service. |
| [Concepts](concepts.md) | How Magrathea works, and the terms of this documentation. |
| [Installation](installation.md) | The requirements, the ways to run Magrathea, update, removal, shell completion. |
| [Installation on macOS](installation/macos.md) | A Mac as a device: install, join, keys and Time Machine, DNS, tray, Homebrew, update, removal. |
| [Installation on Windows](installation/windows.md) | A Windows computer as a device: install, services, security, DNS, tray, Scoop, update, removal. |
| [Installation on OpenBSD and FreeBSD](installation/bsd.md) | A device or a server node on OpenBSD or FreeBSD: install, keys, the procedures on a BSD node, update, removal. |
| [Frontends](frontends.md) | The command line, the TUI, the web GUI and the tray. |
| [The TUI](tui.md) | `magrathea tui`: the views, the keys, the actions and the command palette in a terminal. |
| [The web GUI](web-gui.md) | `magrathea gui`: the pages, the review, the updates and the protections of the web GUI. |
| [The tray](tray.md) | `magrathea tray`: the icon, the menu, the notifications and NetworkManager on Linux, macOS and Windows. |
| [Privacy](privacy.md) | Which data Magrathea sends, and to whom. |

## Guide for admins

You are an admin when you have the role `owner` or `admin` (or `approver`, `viewer` or `monitor` for some tasks).
Refer to [the admin guide](admin/README.md).

| Topic | Pages |
|-------|-------|
| The network and the server nodes | [Server nodes](admin/server-nodes.md), [The keys of a server node](admin/node-keys.md), [Backup and recovery of server nodes](admin/recovery.md), [Backups](admin/backups.md), [Monitoring](admin/monitoring.md), [Runbooks](admin/runbooks.md) ([server nodes](admin/runbooks-server-nodes.md), [certificates and login](admin/runbooks-certificates.md), [devices and users](admin/runbooks-devices.md), [backups, configuration and services](admin/runbooks-backups-and-services.md)), [Webhooks](admin/webhooks.md), [The edge](admin/edge.md), [From a plain Nebula network](admin/migration.md) |
| Users and devices | [Users and authentication](admin/users.md), [Devices](admin/devices.md), [The host of a device](admin/hosts.md), [Idle devices and network access](admin/network-access.md), [Client settings](admin/client-settings.md), [Unmanaged devices](admin/unmanaged-clients.md), [Gatekeepers](admin/gatekeepers.md), [WireGuard bridges](admin/wireguard.md), [Local hooks](admin/hooks.md) |
| Policy and changes | [Policy](admin/policy.md), [Topology and live paths](admin/topology.md), [Changes and audit](admin/changes.md), [The configuration as a document](admin/config.md), [AI tools (MCP)](admin/mcp.md) |
| Names and routing | [Overlay DNS](admin/dns.md), [Routing](admin/routing.md), [HTTPS for the web sites](admin/https.md) |
| Documents, debug and reports | [Documents](admin/consent.md), [Device grants and CA certificates](admin/device-grants.md), [Governance documents](admin/governance-documents.md), [The debug mode](admin/debug.md), [The local diagnostic capture](admin/capture.md), [Reports of the devices](admin/reports.md) |
| Services and applications | [Services of a device](admin/services.md), [The identity of the caller](admin/service-identity.md), [A row or the certificate](admin/service-identity-modes.md), [The format of the identity of the caller](admin/service-identity-format.md), [The C library libmagrathea-serviceid](admin/service-identity-library.md), [Workload classes](admin/workloads.md), [The C library libmagrathea-embed](admin/workload-library.md), [magrathea workload run](admin/workload-run.md) |
| Kubernetes | [Kubernetes Services](admin/kubernetes.md), [More names for a Kubernetes Service](admin/kubernetes-names.md), [The identity of the caller in Kubernetes](admin/kubernetes-caller-identity.md) |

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
