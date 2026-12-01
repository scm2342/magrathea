# ADR-0058: The credential nodes in the manifest

- Status: Accepted
- Date: 2026-12-01

## Context

The edge (plan 32 §4.3) relays the OIDC callbacks, the back-channel logouts and the SCIM requests of a network to its
server nodes. Until release 0.25.1, the edge accepts the bundle, the poll and the answer of each node of the current
manifest. Only a credential node (plans/07) has the credential key and can use these requests. The state says which
nodes are credential nodes, and one node can write the state of its own requests only with the other nodes.
The edge does not read the state: it trusts only the manifest chain from the fingerprint.

S-10 (plan 30, finding 5 of the first assessment of 2026-12-01): one compromised node that is not a credential node
can poll the requests of the edge. It can not complete a login (the challenge is sealed to the credential key), but
it can read the SCIM requests (the data of the users) and drop the requests (a lost logout or deactivation).

ADR-0002: security first. ADR-0052 and ADR-0057: a decision about the trust of a node is in what the voters sign.

## Decision

- The cluster manifest has the credential nodes: `ManifestNode.credential`, and `Manifest.credential_roles` (the
  manifest has the marks). The voters sign it (or the offline root), as each manifest.
- The edge accepts the bundle, the poll and the answer only of a node with the mark, when the current manifest has
  `credential_roles`. A manifest without it (from before release 0.25.2) keeps the old rule: each node.
- The new operation 73 `SetCredentialNodes` (critical) has the complete list of the credential nodes and the next
  manifest. The first one turns `credential_roles` on; after it, it replaces `SetNodeCredentials` (operation 20),
  which the state machine refuses. `magrathea admin node credentials` makes the right operation; with an offline
  root, it needs the root key.
- `magrathea admin node credential-roles` (and the web GUI: Advanced, Cluster) writes the credential nodes of the
  state into the manifest: one time, after the update of all nodes to release 0.25.2. `admin node list` and all
  frontends warn until then. A new network has the marks from the start.
- The state machine keeps the marks equal to the state: a new voter (a credential node by default) has the mark in
  the manifest of `AddNode`; a restore (ADR-0046) marks only the new node. A rotation of a CA or of keys can not
  change `credential_roles`.
- The gate is the operation itself (`op/73`): the checks apply only when all nodes know it.

## Consequences

- A compromised node that is not a credential node can not use the edge of the network.
- A change of the credential nodes is a manifest change: the voters sign it, and with an offline root the admin
  signs it with the root key (until release 0.25.1, an admin changed it without the root).
- Until the admin runs `credential-roles`, the edge keeps the old rule.

## Related ideas

- IDEA-0025 (a majority of the credential nodes checks an OIDC login): the credential nodes in the manifest are a
  base for it.
