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

- [Server nodes](server-nodes.md): make a network, add server nodes, voters, quorum, recovery, upgrades.
- [Users and authentication](users.md): users, roles, groups of users, the authentication methods, passkeys.
- [Devices](devices.md): profiles, join tokens, approvals, groups, suspend and revoke.
- [Policy](policy.md): the policy language, server nodes in the policy, the staged rollout.
- [Changes and audit](changes.md): change sets, the review, risk classes, step-up, four-eyes, rollback, the audit.
- [The configuration as a document](config.md): `magrathea config export`, `plan`, `propose` and `status`, the
  network configuration in one file; proposers for a CI job; managed scopes.
- [Overlay DNS](dns.md): the names of the overlay zone and the admin records.
- [Routing](routing.md): subnet gateways and exit nodes, also on a server node.
- [WireGuard bridges](wireguard.md): devices with a standard WireGuard app through a bridge.
- [Services of a device](services.md): TCP ports of a Linux device in the overlay under an own name, address and
  groups.
- [The identity of the caller](service-identity.md): the format of the identity that a backend on a unix socket gets
  from the proxy of a service.
- [The C library libmagrathea-serviceid](service-identity-library.md): read and verify the identity of the caller in
  C, Python or another language with a C interface.
- [Workload classes](workloads.md): applications with Nebula inside, without root: the class, its profile and its
  tokens.
- [The C library libmagrathea-embed](workload-library.md): Nebula and the client of a workload class in the process
  of an application.
- [Local hooks](hooks.md): programs of the host admin that run at the events of the agent.
- [Client settings](client-settings.md): settings in layers, override rules, the posture report.
- [Unmanaged devices](unmanaged-clients.md): devices with a plain Nebula, for example Mobile Nebula.
- [Monitoring](monitoring.md): metrics, health, logs, `magrathea monitor`, OpenTelemetry.
- [Webhooks](webhooks.md): the events of the network (approvals that wait, alerts) to your receiver, for example a
  chat.
- [AI tools (MCP)](mcp.md): an AI tool reads the network and proposes changes; you approve them.
- [Documents](consent.md): terms of use and announcements that the users accept; the gate of a required document.
- [The debug mode](debug.md): a debugger reads the state and the logs of a device, with the consent of its user.
- [Reports of the devices](reports.md): the reporting grant, the data that the devices send, and who reads it.
- [From a plain Nebula network](migration.md): move a network that you made by hand with Nebula to Magrathea.
- [Kubernetes Services](kubernetes.md): the Services of a Kubernetes cluster in the overlay: the cluster object, the
  operator, names, groups.

## Frequent tasks

| Task | Command |
|------|---------|
| Make a group, set the groups of a device | `magrathea admin group create web`, `magrathea admin device groups web1 web` |
| Put users into a group (the complete list); each device of a member gets the group | `magrathea admin group members admins alice bob`, `magrathea admin group list` |
| Set the groups of a server node (the complete list); they go into its certificate | `magrathea admin node groups n1 services`, `magrathea admin node list` |
| Add and invite a user | `magrathea admin user create -login bob [-roles admin]`, then `magrathea admin token create -user bob -out bob.mgjoin`; Bob joins with it and runs `magrathea credential setup` |
| Show the users, change roles, disable a user (this suspends the devices of the user; `enable` makes them active again) | `magrathea admin user list`, `magrathea admin user roles bob approver viewer`, `magrathea admin user disable bob` |
| Token for another device of a user | `magrathea admin token create -user alice` |
| Show the devices (pending and quarantined first, with the verification code; the server nodes last) | `magrathea admin device list` |
| Suspend, activate or revoke a device | `magrathea admin device suspend\|activate\|revoke <name>` |
| Rename a device (a name of a server node is not free) | `magrathea admin device rename <name> <new name>` |
| Show the policy | `magrathea admin policy show` |
| Names in the overlay zone (admin records A, AAAA, CNAME) | `magrathea admin dns record add -name gitlab -type A -value 10.87.0.30`, `magrathea admin dns record list`, `magrathea admin dns record remove gitlab` |
| Routes to site networks through gateways | `magrathea admin route put -name office -cidr 192.168.2.0/24 -gateway gw1`, `magrathea admin route list`, `magrathea admin route remove office` |
| Exit nodes: offer them, select one on a device | `magrathea admin exit put -name eu-1 -device exit1`, `magrathea admin exit offer -group remote -mode optional -exits eu-1`, `magrathea exit use eu-1` |
| Client settings: set them for the network, a profile, a group or a device | `magrathea admin setting set -group remote dns.mode full`, `magrathea admin setting list -device laptop` |
| A device with a plain Nebula, for example Mobile Nebula | `magrathea admin unmanaged gate 90d`, `magrathea admin unmanaged create -name simon -user alice -pubkey device.pub -out simon`, `magrathea admin unmanaged renew -out simon simon` |
| Change sets that wait for a second admin (four-eyes) | `magrathea change list -proposed`, `magrathea change show <ID>`, `magrathea change approve <ID>` or `magrathea change reject <ID>` |
| A proposal in conflict (another change came first): propose it again at the current revision, then review and approve it | `magrathea change rebase <ID>`, then `magrathea change approve <new ID>` (the old one is withdrawn); or remove it: `magrathea change reject <ID>` |
| Break-glass: an owner approves a high or critical change alone when no second admin is available (all admins see an alert) | `magrathea change approve -root-key /media/usb/magrathea-root.key <ID>` (or `-root-detached`) |
| Make the approvals of a risk class stronger (more approvers, a passkey; [Changes](changes.md#approval-requirements)); a weaker setting waits (default 72 hours) | `magrathea admin approval set high -approvers 2`, `magrathea admin approval show`, `magrathea admin approval cancel` |
| Show the revisions, roll one back | `magrathea change list`, `magrathea change show <n>`, `magrathea change rollback <n>` |
| Show the audit log, set its retention | `magrathea admin audit list -since 24h`, `magrathea admin audit retention 730` |

`magrathea admin` without a command shows all admin commands and their flags.
