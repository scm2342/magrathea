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
- Two approvals are always necessary, for the first settings and for each change (the owner, 2026-12-10):
  - the admins of Magrathea: a change of the network configuration, through the approvals (plan 50);
  - the admin of the host (root on the machine): the agent shows the settings and their difference, and applies
    them only after a local confirmation as root (for example `sudo magrathea host-settings accept`). A user of the
    device without root can not accept them.
- The agent never applies settings that only one of the two approved.

## Reason

Admins often need the same host settings on all devices of a group: a host firewall, a disabled service, a
setting of the time sync. Now they use other tools for this, or a script by hand. With the idea, the installation
gives a device that is complete and that agrees with an approved state. The hash shows local changes.

## Notes

- ADR-0014: the hash comes from the device. A compromised device can report the approved hash. The hash finds
  mistakes and changes by the user, not an attacker on the device. The documentation must say this.
- Risk: a script runs as root on each device of the group. A compromised admin account, or a compromised server
  node, could run code on all devices. Thus: a declarative format (only firewall rules and systemd settings) is
  safer than a script; the approval of a second admin, or of the root, for each change. The approval of the host
  admin limits the risk: a compromised network alone can not change a host.
- ADR-0002: a wrong firewall rule can stop the access to the device and to the overlay. The agent must keep its
  own rules (Nebula, the agent socket) and must roll back when the device can not reach the network after the
  change (as `nixos-rebuild test`).
- Platforms: Linux (nftables, systemd) first. macOS (pf, launchd), Android (no host settings) and Windows are
  different. The format must name the platform.
- NixOS: the host settings are in the configuration of the system. The agent must not change them; it can only
  report the hash.
- Open: is this a function of Magrathea, or of a configuration management tool (Ansible, NixOS) with the
  Magrathea groups as an inventory? The second option keeps Magrathea smaller.
