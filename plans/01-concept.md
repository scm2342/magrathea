# 01 – Concept

## Problem

Nebula is a good overlay network, but it has no management system.

- Admins sign certificates manually with `nebula-cert`. They copy keys and certificates to each host. They
  monitor the expiry dates manually.
- Each host has its firewall rules in its local `config.yml`. No central location shows which hosts can
  communicate.
- Onboarding of a new machine has many manual steps: make a key, sign it, copy the CA, the certificate and the
  lighthouse list, and write the configuration.
- Certificate rotation is difficult. Thus, most admins use certificates with a long lifetime. This makes
  revocation a problem.

## Goals

1. **Central management of certificates and policy.** Admins define users, devices, groups and policies in one
   location. Magrathea issues the certificates. It also makes the Nebula configuration for each host. This
   configuration includes the firewall rules, the lighthouses and the relays.
2. **Short-lived certificates with automatic renewal.** Clients request new certificates automatically. Thus,
   expiry is the primary method of revocation. Use the blocklist only for revocation that must occur immediately.
3. **Distributed operation without a single point of failure.** By default, Magrathea nodes run on the
   lighthouses. The admin can also run lighthouses without Magrathea, and nodes on other hosts. The nodes
   replicate their state. One reachable node is sufficient for certificate renewal. Refer to
   [08-resilience.md](08-resilience.md).
4. **Easy onboarding.** The user installs the client. Then the user joins with a QR code, a join file, a join
   link, a domain (`.well-known`) or an OIDC login. The admin sets the result for new devices: automatic approval
   with the permissions of the user, a holding zone, or manual approval.
5. **Network services.** Magrathea supplies DNS for the overlay, subnet gateways and exit nodes. The admin
   configures them. The user can override some settings in an advanced mode. Refer to
   [10-network-services-and-client-settings.md](10-network-services-and-client-settings.md).
6. **MCP server, change review and debug mode.** An embedded MCP server offers what the user can do. Changes
   from MCP are proposals. The user reviews them in a Magrathea UI. All changes make audited revisions. Clients
   can opt in to a debug mode. Refer to [11-mcp-changes-and-debugging.md](11-mcp-changes-and-debugging.md).
7. **Monitoring.** Prometheus, structured logs and OpenTelemetry. `magrathea monitor` shows the telemetry of all
   server nodes on the workstation of the admin. Refer to [12-monitoring.md](12-monitoring.md).
8. **Frontends in the binary:** a TUI, a local web GUI and an Android app. They use one Go client library. No
   central web service is necessary (ADR-0025). The client supports the same platforms as Nebula.
   The order of support is: Linux, then Android, then all other platforms (ADR-0013).

## Design priorities

Use this order for all design decisions:

1. **Security** and **resilience** (equal priority)
2. **Ease of use** (very close to priority 1)
3. All other properties (performance, number of functions, development speed)

Rules for conflicts:
- Resilience must not need a weaker security property. Example: each node has its own CA, so no node shares a CA
  key.
- If security and resilience conflict, the default is the secure option. The admin can select the resilient
  option explicitly, and the documentation tells the risk. Each conflict is in the relevant document.
- Security must not depend on the client (ADR-0014). Each security control is on a host that the client does
  not control.
- Ease of use must not decrease security or resilience. Instead, make the secure and resilient path the easy
  path. Examples: automatic renewal, QR join, invariants that the admin cannot break.

## Non-goals

- Magrathea does not replace the Nebula data plane. Magrathea configures Nebula and embeds it. It does not
  make a fork of Nebula. The exception (ADR-0107, plan 80): a generated copy of Nebula with our patches, until upstream
  has them.
- Magrathea is not an identity provider for other services: it does not issue tokens, and it is not an OIDC
  provider. It has a full local user store, and OIDC is optional (ADR-0026). It gives the identity of its users and
  devices to the applications in its overlay (ADR-0095, plan 64).
- Magrathea does not need a public web presence. The join link and `.well-known` are optional (ADR-0024).
- Magrathea is not a multi-tenant SaaS. It is self-hosted. The data model permits more than one Nebula network for
  each cluster. v1 manages one network.

## Domain model (first draft)

```
Network         one Nebula overlay (CIDRs, certificate version v1/v2, settings)
 ├─ CA          the CAs that the network trusts (one for each Magrathea node, refer to 02)
 ├─ Node        one Magrathea server instance (usually on a lighthouse)
 ├─ User        a person (local or OIDC subject) with roles and groups
 ├─ Device      a machine; its owner is a user or a "service" (servers, IoT)
 │    ├─ identity key   Nebula key pair with a long life; the device makes it; it never leaves the device
 │    ├─ IPs            Magrathea allocates them one time; they do not change during the life of the device
 │    ├─ groups         user groups + device groups + tags
 │    └─ state          pending | quarantined | active | suspended | revoked
 ├─ Group       a named set; it is in the `groups` field of the certificate
 ├─ Policy      rules: "from <selector> to <selector> allow <protocol/port>"
 ├─ Route       a CIDR behind gateway devices, or an exit node (0.0.0.0/0, ::/0)
 ├─ DNS zone    overlay zone with device records and admin records
 ├─ Setting     a client setting with a value for each layer and an override rule
 ├─ ChangeSet   typed operations with a base revision; state draft | proposed | approved | applied | …
 ├─ Revision    an applied change set; hash chain; author, approvers, origin
 ├─ Profile     a template for new devices (groups, outage budget, lighthouse/relay flags, unsafe_routes)
 └─ Enrollment  a join token, a join link or an OIDC rule, with its approval mode
```

**Main principle: the groups are in the certificate, and the policy is in the configuration.** Nebula applies
the firewall rules on each host. The rules use the groups in the certificate of the peer. Magrathea compiles the
central policy into the `firewall.inbound` and `firewall.outbound` sections of each host. A policy change gives
a new configuration. A change of group membership gives a new certificate. Short lifetimes make this easy.
