# IDEA-0068: A command that renews the credential key and the key files of a server node

- Status: New
- Date: 2026-12-26
- Related ADRs: ADR-0100 (the key files of a server node are encrypted at rest; old copies keep the old plain keys),
  ADR-0049, ADR-0078

## Idea

Add a command `magrathea admin credential-key rotate` that makes a new credential key of the network, seals all
records again to the new key, and gives the shares to the credential nodes. Add an option of
`magrathea admin node rotate-keys` (or a new command) that also makes a new `nebula.key` of the node (a new Nebula
certificate) and a new share key.

## Reason

After the upgrade to the encrypted key files (ADR-0100), old copies of a data directory (a disk, a VM snapshot, a
file backup) keep the plain credential key, the share key and `nebula.key`. The admin must make these keys useless.
At this time:

- A new credential key comes only when a credential node loses the setting (`admin node credentials <node> off`) or
  is removed. This needs two or more credential nodes, and the admin then sets the setting again.
- `admin node rotate-keys` makes only a new node key and a new vote key in the signer. It does not make a new
  `nebula.key` and no new share key.
- No command renews `nebula.key` of a server node. The only way is to remove the node and join it again.

## Notes

- The new credential key must seal all records again in one change of the state (the method of the rotation that
  exists when a credential node goes away).
- A network with one credential node can not use the method of today.
- The order matters (SR-2026-12-26b, S-574): a new credential key is sealed to the share keys of the credential
  nodes. Without a new share key first, an old copy with the old share key opens the new credential key from a later
  copy of the state. Thus the command makes the new share keys first, then the new credential key.
- The doc pages of the upgrade (`doc/admin/server-nodes.md`) tell the method of today.
