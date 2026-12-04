# ADR-0044: The offline root is made and used on the machine of the admin, and it can be rotated

- Status: Accepted
- Date: 2026-11-27

## Context

The security review of release 0.11.0 (finding F10, plan 30) showed: `server init` makes the offline root key on the
first server node, as the user of the internet-facing service. Each later use (break-glass, a new node) decrypts it
on a networked machine. The state machine refuses a change of the public key of the root: a leaked root can never be
replaced. ADR-0027 (item 2) and ADR-0035 rely on the root.

## Decision

- `magrathea root init` makes the root key (with a passphrase) on the machine of the admin; it is not a server node.
  `server init` gets only the public key (`-root-pub`).
- A detached flow signs: a command writes a request file (for example the manifest of a new node, or a break-glass
  approval); `magrathea root sign <request>` signs it on the machine with the root; the node or the CLI imports the
  signature. The root key never goes to a server node.
- **Rotation**: a new root public key in a manifest is valid when the old root signs the manifest and the new root
  signs it too. The state machine accepts it (a new rule, behind a feature gate).
- The old way (the root on the node) stays as an option for a lab (`server init -root-on-node`), with a warning.

## Consequences

- A compromised server node never has the root key. A leaked root can be replaced while the old root is still
  available; when the old root is lost too, the recovery of plan 08 applies.
- More steps for the admin at the start: the root on another machine, a request file for each use (ease of use is
  very close to security, ADR-0002; the README describes the steps).
- Plans 02, 08, 23, 30 and the README follow.

## Related ideas

- IDEA-0039 (2026-12-04): a bundle that the root signs before a server node exists; it needs a new ADR, because
  the approval would not contain the key of the node.
