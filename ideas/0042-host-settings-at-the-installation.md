# IDEA-0042: Local host settings with a reported hash, for transparency

- Status: New
- Date: 2026-12-10
- Related ADRs: ADR-0014 (security does not depend on the client: the hash is a statement of the device, not a
  control), ADR-0002 (a host firewall can lock out the device)

## Idea

The admin of a host (root on the machine) keeps settings of the host in local files: for example firewall rules
(nftables) and systemd drop-in files. Magrathea is not a code executor: the network never sends code or settings
to a host (the owner, 2026-12-10).

- Root puts the files on the machine and starts the agent with a flag that names them, for example
  `magrathea agent -host-files /etc/magrathea/host.d/firewall.nft,/etc/magrathea/host.d/units.conf`.
- The agent computes the hash of each file at the start and after each change, and reports the names and the
  hashes. The frontends show them for each device: the admins of the network see which settings a host has.
- The host applies the files, not Magrathea: a systemd unit, nftables, or the configuration of NixOS.
- No approval: the files are the decision of the host admin. The hash is only for transparency.

Options for later:

- A hook: when the settings must start after the overlay interface exists (for example rules for `nebula1`), the
  agent runs one local file after the start of Nebula, as the dispatcher of NetworkManager. Only a file that root
  owns, in a directory that root owns, and that the group and the others can not write. The network can not start,
  change or name the hook.
- An expected hash for a group: a device with another hash shows a warning. Only a warning, not a block.

## Reason

Admins of a network want to know the host settings of the devices (for example: has each server of the group a
host firewall?). Now they ask the host admins, or they use other tools. With the idea, the frontends show it, and
a local change is visible.

## Notes

- ADR-0014: the hash comes from the device. A compromised host can report any hash. The hash shows mistakes and
  changes by the host admin, not an attacker on the host. The documentation must say this.
- The flag (not a setting of the network) keeps the decision with root: only root can change the unit of the agent.
- The hook (option) runs as root. The checks of the owner and of the modes must include each parent directory.
  ADR-0002: a wrong firewall rule can stop the access to the overlay; the host admin is responsible, and the
  documentation must show a safe example (the rules of Nebula stay open).
- Privacy: the names of the files can tell about the host. The agent reports only the files of the flag.
- Related: IDEA-0043 (the firewall mode of a host), IDEA-0044 (local hooks; the hook option above).
- Platforms: Linux first; macOS (pf, launchd) is similar; Android has no host settings. NixOS: the files come from
  the configuration of the system; the module can give the flag.
