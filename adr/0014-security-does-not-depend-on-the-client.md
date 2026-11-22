# ADR-0014: Security does not depend on the client

- Status: Accepted
- Date: 2026-11-22

## Context

A user can change the client, its configuration and its settings. A malicious client can ignore all settings
from Magrathea. Users can also override some settings (ADR-0017).

## Decision

Magrathea assumes that each client can be malicious. Each security control is at a location that the client
does not control:
- the certificate (groups, IPs, unsafe networks), signed by a node CA;
- the inbound firewall of the destination host or of the gateway;
- the blocklist on all other hosts;
- the checks on the server nodes.

Settings on the client (DNS, routes, outbound rules, locked settings) are protection or convenience for that
device only. They are never a security control for other hosts.

## Consequences

- User overrides are safe for the network. They can only make the device of the user less convenient or less
  protected.
- A "required" exit node and a locked setting are compliance settings, not security controls.
- Posture reports from the agent are only informational.
- Strict outbound firewall rules protect only the device itself.
- Refer to `plans/10-network-services-and-client-settings.md`.
