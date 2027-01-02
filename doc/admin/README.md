# Guide for admins

This guide is for the operators of a Magrathea network: the users with the role `owner` or `admin`, and for some
tasks `approver`, `viewer` or `monitor` (refer to [Concepts](../concepts.md#users-and-governance)). Each admin command
needs a session: `magrathea login` (refer to [Your account](../user/account.md)).

Most tasks are possible in the command line (`magrathea admin …`, `magrathea change …`), the TUI (`magrathea tui`)
and the web GUI (`magrathea gui`). These three frontends show a review before each change. MCP (`magrathea mcp`) gives
the same data to an AI tool and proposes changes; a person approves them ([AI tools](mcp.md)). Refer to
[Frontends](../frontends.md).

A duration flag (for example `-valid`, `-grace` or `-since`) accepts hours and minutes (`24h`, `90m`) or days (`30d`).

## Pages

### The network and the server nodes

- [Server nodes](server-nodes.md): make a network, add server nodes, voters, quorum, recovery, upgrades.
- [The keys of a server node](node-keys.md): the offline root key, the CA rotation, the key protection, entitlements.
- [Backup and recovery of server nodes](recovery.md): the manual backup, the restore, the loss of the quorum.
- [Backups](backups.md): the automatic encrypted backups to the spool folder, S3 and WebDAV, and the restore.
- [Monitoring](monitoring.md): metrics, health, logs, `magrathea monitor`, OpenTelemetry.
- [Runbooks](runbooks.md): the steps for an incident and for each alert.
  - [Runbooks: server nodes](runbooks-server-nodes.md): the quorum, the disk, the state machine, the key files.
  - [Runbooks: certificates and login](runbooks-certificates.md): the root key, the CA, the renewals, the edge, the IdP.
  - [Runbooks: devices and users](runbooks-devices.md): a lost or compromised device, a lost passkey, workload classes.
  - [Runbooks: backups, configuration and services](runbooks-backups-and-services.md): backups, approvals, services.
- [Webhooks](webhooks.md): the events of the network (approvals that wait, alerts) to your receiver, for example a
  chat.
- [The edge](edge.md): the public component of an organization: discovery, access requests, OIDC, SCIM.
- [From a plain Nebula network](migration.md): move a network that you made by hand with Nebula to Magrathea.

### Users and devices

- [Users and authentication](users.md): users, roles, groups of users, the authentication methods, passkeys.
- [Devices](devices.md): profiles, join tokens, approvals, groups, suspend and revoke.
- [The host of a device](hosts.md): who on a host can join it and use the agent; how each platform protects the
  device keys.
- [Idle devices and network access](network-access.md): the idle limit and the confirmation limit of devices.
- [Client settings](client-settings.md): settings in layers, override rules, the posture report.
- [Unmanaged devices](unmanaged-clients.md): devices with a plain Nebula, for example Mobile Nebula.
- [Gatekeepers](gatekeepers.md): a device management system restricts a device of its scope with a signed verdict.
- [WireGuard bridges](wireguard.md): devices with a standard WireGuard app through a bridge.
- [Local hooks](hooks.md): programs of the host admin that run at the events of the agent.

### Policy and changes

- [Policy](policy.md): the policy language, server nodes in the policy, the staged rollout.
- [Topology and live paths](topology.md): the intended topology, the path between two hosts, the live paths.
- [Changes and audit](changes.md): change sets, the review, risk classes, approvals, rollback, the audit log.
- [The configuration as a document](config.md): the network configuration as one YAML file: export, plan, propose;
  a CI job as a proposer.
- [AI tools (MCP)](mcp.md): an AI tool reads the network and proposes changes; you approve them.

### Names and routing

- [Overlay DNS](dns.md): the names of the overlay zone and the admin records.
- [Routing](routing.md): subnet gateways and exit nodes, also on a server node.
- [HTTPS for the web sites](https.md): certificates of a private CA for the web sites of the overlay.

### Documents, debug and reports

- [Documents](consent.md): terms of use and announcements that the users accept; the gate of a required document.
- [Device grants and CA certificates](device-grants.md): the carrier grant, the locked settings of a device, a CA
  certificate as an attachment.
- [Governance documents](governance-documents.md): the attestation of a role, the access review, break-glass, the
  approval of a device, the backup keys.
- [The debug mode](debug.md): a debugger reads the state and the logs of a device, with the consent of its user.
- [The local diagnostic capture](capture.md): the user records diagnostic data into a file; how to read the file.
- [Reports of the devices](reports.md): the reporting grant, the data that the devices send, and who reads it.

### Services and applications

- [Services of a device](services.md): TCP ports of a Linux device in the overlay under an own name, address and
  groups.
- [The identity of the caller](service-identity.md): the format of the identity that a backend on a unix socket gets
  from the proxy of a service.
- [The format of the identity of the caller](service-identity-format.md): the byte format of the PROXY header and
  the rules of a reader.
- [The C library libmagrathea-serviceid](service-identity-library.md): read and verify the identity of the caller in
  C, Python or another language with a C interface.
- [Workload classes](workloads.md): applications with Nebula inside, without root: the class, its profile and its
  tokens.
- [The C library libmagrathea-embed](workload-library.md): Nebula and the client of a workload class in the process
  of an application.
- [magrathea workload run](workload-run.md): an instance of a workload class for an executable or a script, with one
  process for each connection.

### Kubernetes

- [Kubernetes Services](kubernetes.md): the Services of a Kubernetes cluster in the overlay: the cluster object, the
  operator, names, groups.
- [More names for a Kubernetes Service](kubernetes-names.md): namespaces, `magrathea.io/hostnames`, wildcard names,
  the Gateway API.
- [The identity of the caller in Kubernetes](kubernetes-caller-identity.md): the PROXY protocol, the sidecar, the pod
  network, a test of a backend.

## Frequent tasks

`magrathea admin` without a command shows all admin commands and their flags.

### Users and groups

| Task | Command |
|------|---------|
| Add and invite a user. Bob joins with the token and runs `magrathea credential setup`. | `magrathea admin user create -login bob [-roles admin]`, then `magrathea admin token create -user bob -out bob.mgjoin` |
| Show the users, change roles | `magrathea admin user list`, `magrathea admin user roles bob approver viewer` |
| Disable a user. This suspends the devices of the user; `enable` makes them active again. | `magrathea admin user disable bob` |
| Put users into a group (the complete list). Each device of a member gets the group. | `magrathea admin group members admins alice bob`, `magrathea admin group list` |
| Make a group, set the groups of a device | `magrathea admin group create web`, `magrathea admin device groups web1 web` |
| Set the groups of a server node (the complete list). The groups go into its certificate. | `magrathea admin node groups n1 services`, `magrathea admin node list` |

### Devices

| Task | Command |
|------|---------|
| Make a token for another device of a user | `magrathea admin token create -user alice` |
| Show the devices. The pending and quarantined devices come first, the server nodes last. | `magrathea admin device list` |
| Suspend, activate or revoke a device | `magrathea admin device suspend\|activate\|revoke <name>` |
| Rename a device. The name of a server node is not available. | `magrathea admin device rename <name> <new name>` |
| Add a device with a plain Nebula, for example Mobile Nebula | `magrathea admin unmanaged gate 90d`, `magrathea admin unmanaged create -name simon -user alice -pubkey device.pub -out simon`, `magrathea admin unmanaged renew -out simon simon` |

### Network

| Task | Command |
|------|---------|
| Show the policy | `magrathea admin policy show` |
| Add names to the overlay zone (records A, AAAA, CNAME) | `magrathea admin dns record add -name gitlab -type A -value 10.87.0.30`, `magrathea admin dns record list`, `magrathea admin dns record remove gitlab` |
| Add routes to site networks through gateways | `magrathea admin route put -name office -cidr 192.168.2.0/24 -gateway gw1`, `magrathea admin route list`, `magrathea admin route remove office` |
| Offer exit nodes, select one on a device | `magrathea admin exit put -name eu-1 -device exit1`, `magrathea admin exit offer -group remote -mode optional -exits eu-1`, `magrathea exit use eu-1` |
| Set client settings for the network, a profile, a group or a device | `magrathea admin setting set -group remote dns.mode full`, `magrathea admin setting list -device laptop` |

### Changes and audit

The rules of the approvals are in [Changes and audit](changes.md#risk-classes-and-approvals).

| Task | Command |
|------|---------|
| Approve or reject the changes that wait for a second admin | `magrathea change list -proposed`, `magrathea change show <ID>`, `magrathea change approve <ID>` or `magrathea change reject <ID>` |
| Propose a change in conflict again at the current revision | `magrathea change rebase <ID>`, then `magrathea change approve <new ID>` |
| Break-glass: approve a high or critical change alone as an owner | `magrathea change approve -root-key /media/usb/magrathea-root.key <ID>` |
| Make the approvals of a risk class stronger | `magrathea admin approval set high -approvers 2`, `magrathea admin approval show`, `magrathea admin approval cancel` |
| Show the revisions, roll one back | `magrathea change list`, `magrathea change show <n>`, `magrathea change rollback <n>` |
| Show the audit log, set its retention | `magrathea admin audit list -since 24h`, `magrathea admin audit retention 730` |
