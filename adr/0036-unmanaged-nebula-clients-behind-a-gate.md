# ADR-0036: Unmanaged Nebula clients behind a gate

- Status: Accepted
- Date: 2026-11-26

## Context

Magrathea gives each device short-lived certificates, and its agent renews them automatically (01, ADR-0007).
Some devices can not run the agent now: phones before Phase 5 (Mobile Nebula), iOS, macOS and Windows before
Phase 8, routers. They can run a plain Nebula. A plain Nebula can not renew a certificate, and it gets no new
configuration (no blocklist, no new CAs, no policy changes).

## Decision

- Magrathea supports **unmanaged devices**: a device with a plain Nebula, a certificate with a long lifetime, and a
  configuration that the admin exports once.
- A **gate** of the network turns this on. It is off by default. To turn it on is a critical change. The gate has
  the maximum lifetime (at most 90 days).
- The default lifetime is 30 days. Each certificate of an unmanaged device is a high change with step-up.
- **Two ways** to make the key: the device makes it, and the admin gives Magrathea its public key (recommended);
  or the CLI of the admin makes it and writes a complete configuration file for the import into Mobile Nebula.
  The second way is a conflict of ease of use and security (ADR-0002): the private key leaves the device of the
  admin. The server nodes never make or see a private key.
- The UIs, MCP and the review mark unmanaged devices and show the end of their certificate.

## Consequences

- Phones and routers can join the network before their platform has an agent.
- Security of the other hosts does not change: they enforce the policy against the unmanaged device (ADR-0014),
  and its revocation is on their blocklist at once.
- An unmanaged device does not learn about revocations of other hosts: a revoked host that knows its underlay
  address can still open a tunnel to it, within the rules of its exported firewall. Its own firewall does not
  follow the policy. These are risks for the unmanaged device only.
- After a change of the server nodes (a new CA, a removed node), the admin exports the configuration again.
- The admin renews the certificates by hand (Magrathea warns before the end).

## Related ideas

- IDEA-0012 (a token flow for the public key): this decision makes it possible; the user then gives the public key
  without the admin.
- IDEA-0013 (renewal through a small helper on routers): this decision is the base.
- IDEA-0050 (WireGuard clients through a bridge): the same model for peers without Nebula: a gate, a maximum
  lifetime, the key that the device makes.
