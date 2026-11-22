# ADR-0017: Client settings with user overrides in advanced mode

- Status: Accepted
- Date: 2026-11-22

## Context

Admins set the network settings (DNS, routes, exit nodes). Some users have a good reason to change a setting on
their device. Users without technical knowledge must not change settings by accident.

## Decision

- Settings have layers: network → profile/group → device → user override.
- The admin sets an override rule for each setting: `simple`, `advanced` or `locked`.
- Advanced mode is off by default. To turn it on, the user must confirm a warning.
- Certificates, the CA bundle, the blocklist, the lighthouses, the Magrathea endpoints and the inbound firewall
  are never overridable.
- The agent reports its effective settings (informational only).

## Consequences

- Users can fix local problems (for example, a DNS conflict) without the admin.
- Overrides do not decrease the security of the network (ADR-0014).
- The UI must show clearly when a device has custom settings.
- Refer to `plans/10-network-services-and-client-settings.md`.
