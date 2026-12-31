# Concepts

This page explains how Magrathea works and defines the terms of the other pages.

## The parts

A network has server nodes and devices. The diagram shows the processes on each host and how they connect:

```mermaid
flowchart LR
    subgraph S["Server node"]
        SV["magrathea server<br/>API, CA, Raft and SQLite state"]
        SN["magrathea nebula<br/>lighthouse"]
    end
    subgraph D["Each device"]
        A["magrathea agent<br/>renews, downloads the configuration"]
        DN["magrathea nebula<br/>data plane"]
    end
    A -->|"API: TLS, pins, signed requests"| SV
    A -->|"writes generations of the configuration"| DN
    DN -->|"Nebula: finds the other hosts"| SN
```

- **Network**: one Nebula overlay network with a name (for example `home`) and a DNS zone (`home.internal`).
- **Server node**: a host that runs `magrathea server`: the API, a CA, and a copy of the state. Its Nebula is a
  lighthouse, through which the devices find each other. A network has one or more server nodes (a Raft cluster).
- **Device**: a host in the network that runs the agent (`magrathea agent`) and Nebula (`magrathea nebula`), for
  example a laptop, a server or a phone. A device of a user belongs to that user; a service device belongs to a
  profile.
- Nebula and the Magrathea process are separate processes. Nebula starts from the last configuration on the disk
  (the last-known-good configuration). It does not need Magrathea to start or to operate.
- **Unmanaged device**: a host with a plain Nebula and without the agent, for example Mobile Nebula on a phone. Refer
  to [Unmanaged devices](admin/unmanaged-clients.md).

## Trust

- **Network fingerprint**: the hash that identifies the network. A device compares it at the join. Compare it with
  the fingerprint that `magrathea-server-init` showed (or that `magrathea admin node list` shows).
- **Offline root key** (optional, recommended): a key that confirms the server nodes of the network. Keep it offline
  (for example on a USB drive in a safe). You need it to add or remove server nodes, and for a break-glass approval.
  Without it, the fingerprint in the first invitation is the only trust anchor.
- **Signed changes**: each change of the network is a change set that the device of the admin signs. Each server
  node checks the signatures. Security does not depend on the client.

## Certificates

Each device has two certificates with the same key. The diagram shows what each certificate can reach.

```mermaid
flowchart LR
    K["Key of the device"]
    O["Operational certificate<br/>the groups of the device"]
    B["Bootstrap certificate<br/>only the group mg:bootstrap"]
    API["Server nodes<br/>the port of the Magrathea API"]
    H["Other hosts and ports<br/>the policy decides"]
    K --> O
    K --> B
    O --> API
    O --> H
    B --> API
    B -. "never: the policy can not select mg:bootstrap" .-x H
```

- The **operational** certificate has the groups of the device. The policy decides what it can reach.
- The **bootstrap** certificate can only reach the Magrathea API of the server nodes (default lifetime 90 days). The
  agent uses it when the operational certificate expired (for example, after a long time offline).
- **Outage budget B**: the time that the devices operate when no server node is reachable (default 24 hours). The
  certificate lifetime is 4/3 × (B + 2 min). The agent renews after approximately 1/4 of the lifetime.
- **Revocation**: all certificates of a revoked device go on the blocklist of all hosts. You can not roll back a
  revocation.

## Devices and enrollment

A device joins with a token, and the approval mode of the token gives its first state. The diagram shows the states
of a device and who changes them (an approver: the roles owner, admin and approver; an admin: owner and admin).

```mermaid
stateDiagram-v2
    state "active, restricted" as restricted
    [*] --> active: mode auto
    [*] --> restricted: mode auto-restricted
    [*] --> quarantined: mode holding
    [*] --> pending: mode approval
    restricted --> active: an approver promotes it
    restricted --> pending: end of the period (default 7 days)
    pending --> active: an approver approves
    quarantined --> active: an approver approves
    pending --> revoked: an admin rejects, or the pending expiry (default 30 days)
    quarantined --> revoked: an admin rejects, or the pending expiry
    active --> suspended: an admin suspends
    suspended --> active: an admin activates
    active --> revoked: an admin revokes
    suspended --> revoked: an admin revokes
    revoked --> [*]
```

- **Profile**: the settings of a group of service devices (the outage budget, the groups, the approval mode).
- **Join token**: an invitation for one or more devices, for a user or a profile. It comes as a join file
  (`.mgjoin`), as `MGJ1:` text, or as a QR code.
- **Approval mode** of a token: `auto`, `auto-restricted`, `holding` or `approval` (the first state is in the
  diagram). A restricted device has only the group `mg:new-device` (refer to
  [Restricted devices](admin/devices.md#restricted-devices)).
- **Waiting devices**: a quarantined or pending device has only the bootstrap certificate: it can reach only the API
  of the server nodes. `pending` is the usual wait for an approval, `quarantined` is for a device that an admin
  checks first (for example a service device of a profile). The frontends count both as waiting devices.
- **Reject, revoke, deny**: an admin *rejects* a waiting device, *revokes* an approved device, and *denies* an access
  request. A rejection and a revocation both end the device; it must join again. A revocation is final.
- **Verification code**: a code that the new device shows and the admin sees in the device list. Compare the two
  before you approve.

## Policy

- **Policy**: one for the network, with rules such as `allow from group:web to group:db tcp/5432`. It denies all
  other traffic. Magrathea compiles the Nebula firewall of each host from it. Refer to [Policy](admin/policy.md).
- **Groups**: names that the policy uses. A device gets the groups of its profile, its own groups, and the groups of
  its owner.

## Users and governance

Refer to [Changes and audit](admin/changes.md) for the details.

- **Roles**:
  - `owner`: all, also the roles of users.
  - `admin`: all except the roles.
  - `approver`: approve a new device of a user that has no groups; confirm a new OIDC device.
  - `viewer`: read.
  - `monitor`: only the telemetry of the server nodes.
  - `debugger`: the queries of the debug sessions that the users of devices turn on. Only an owner gives this role.

  A user without a role manages only the own devices.
- **Session**: `magrathea login` (password and TOTP code, a recovery code, or a passkey) starts a session for 12
  hours, for one device and one operating-system user.
- **Review**: before a change applies, Magrathea shows its effects and its **risk class**: low, medium, high or
  critical.
- **Step-up**: a change of the class medium or higher needs a login in the last 10 minutes.
- **Four-eyes**: when the network has two or more owners or admins, a change of the class high or critical also
  needs a second of them. Until the second one approves it, the change is a **proposal**. When the network has two
  or more owners, the backups and the owners themselves need a second **owner** (the **owner rule**; refer to
  [Changes and audit](admin/changes.md#risk-classes-and-approvals)).
- **Break-glass**: an owner approves a high or critical change alone with the offline root key, when no second admin
  is available. All admins see an alert.
- **Revision**: an applied change set. The revisions form a hash chain. To roll back a revision, apply a new change
  set.
- **Network document**: one YAML file with the policy, the groups, DNS, the routes, the settings and more, for
  example in git (`magrathea config export`, `plan`, `propose`). A **proposer** is a service identity for a CI job:
  it only proposes documents of its object types, and an owner or admin approves each one. A **managed** object type
  changes only through a document. Refer to [The network configuration as a document](admin/config.md).
- **Debug mode**: the user of a device lets a user with the role `debugger` read diagnostic data of the device, for
  a limited time. Refer to [The debug mode](admin/debug.md).

## Server nodes

- **Voter**: a server node that takes part in the decisions of the cluster (Raft). The **quorum** is more than half
  of the voters. Refer to [Server nodes](admin/server-nodes.md#voters).
- **Feature gate**: a new function operates only when all active server nodes have it. A **device feature** also
  needs the new agent on the devices. Refer to [Server nodes](admin/server-nodes.md#upgrade).

## Network services and access

- **Subnet gateway**: a device or a server node that makes a site network (for example the office LAN) reachable
  through the overlay. Refer to [Routing](admin/routing.md#subnet-gateways).
- **Exit node**: a device or a server node that sends the internet traffic of other devices. Refer to
  [Routing](admin/routing.md#exit-nodes).
- **Kill switch**: it blocks the traffic outside the tunnel. On Linux, it comes with an exit node
  ([Routing](admin/routing.md#exit-nodes)). On Android, it is a setting of the system
  ([Devices](admin/devices.md#the-kill-switch-of-android)).
- **IdP**: an OIDC identity provider of your organization. A user can log in and join with an account of the IdP.
  Refer to [Users](admin/users.md#identity-providers-oidc).
- **Edge**: the optional public web server of an organization, with the discovery, the join links, the redirect of
  the IdP and SCIM. It keeps no secret of a network. Refer to [The edge](admin/edge.md).
- **Kubernetes Service**: a Service of a Kubernetes cluster with the class `magrathea.io/lb` becomes a device of the
  overlay, through a proxy in the cluster. It gets a name, an address and groups; its groups are only destinations.
  Refer to [Kubernetes Services](admin/kubernetes.md).
- **Service of a device**: TCP ports of a Linux device in the overlay under an own name and address, with its own
  groups. An admin defines it, or the device publishes it inside an **offer** (a profile, or a group of users with
  the audience `own`: the other devices of the same user). Refer to [Services of a device](admin/services.md) and
  [Services of your device](user/services.md).
- **Invitation without a token**: a link or QR code that is not a secret. The device joins through the IdP or an
  access request. Refer to [Devices](admin/devices.md#invitations-without-a-token).
- **WireGuard bridge**: it runs on a Linux device or a server node, and it gives a device with a standard WireGuard
  client (a **peer**) access to the overlay. The peer has no software of Magrathea. Refer to
  [WireGuard bridges](admin/wireguard.md).
- **Workload class**: a group of instances of one application with Nebula in its process, through the library
  `libmagrathea-embed`. Each instance is a device of the class and only accepts connections. Refer to
  [Workload classes](admin/workloads.md).
