# IDEA-0042: Host settings at the installation, with a hash and an approval

- Status: New
- Date: 2026-12-10
- Related ADRs: ADR-0014 (security does not depend on the client: the hash is a statement of the device, not a
  control), ADR-0002 (a change of the host firewall can lock out the device; the secure default), ADR-0077 (consent
  documents and grants: a similar flow of a document, a review and an approval), ADR-0079 (the approvals of a risk
  class)

## Idea

An admin can give settings of the host to a device at the installation: for example firewall rules of the host
(nftables) and systemd settings (units to enable or disable, drop-in files). The settings are a script or a
declarative file in the network configuration (plan 43), for a profile or a group of devices.

- At the first start, the agent applies the settings and records the hash of the applied file.
- The agent reports the hash. The server nodes compare it with the hash of the approved file. A different hash
  (a local change) shows a warning in all frontends, and the admin can see the difference.
- A change of the settings is a change of the network configuration. It goes through the approvals (plan 50). The
  first settings of a profile can also need an approval of the admins.
- The device shows the settings to its user before it applies them (as a consent document of plan 47).

## Reason

Admins often need the same host settings on all devices of a group: a host firewall, a disabled service, a
setting of the time sync. Now they use other tools for this, or a script by hand. With the idea, the installation
gives a device that is complete and that agrees with an approved state. The hash shows local changes.

## Notes

- ADR-0014: the hash comes from the device. A compromised device can report the approved hash. The hash finds
  mistakes and changes by the user, not an attacker on the device. The documentation must say this.
- Risk: a script runs as root on each device of the group. A compromised admin account, or a compromised server
  node, could run code on all devices. Thus: a declarative format (only firewall rules and systemd settings) is
  safer than a script; the approval of a second admin, or of the root, for each change; the device shows the change
  before it applies it; and the user of a device can refuse the settings of a network.
- ADR-0002: a wrong firewall rule can stop the access to the device and to the overlay. The agent must keep its
  own rules (Nebula, the agent socket) and must roll back when the device can not reach the network after the
  change (as `nixos-rebuild test`).
- Platforms: Linux (nftables, systemd) first. macOS (pf, launchd), Android (no host settings) and Windows are
  different. The format must name the platform.
- NixOS: the host settings are in the configuration of the system. The agent must not change them; it can only
  report the hash.
- Open: is this a function of Magrathea, or of a configuration management tool (Ansible, NixOS) with the
  Magrathea groups as an inventory? The second option keeps Magrathea smaller.
