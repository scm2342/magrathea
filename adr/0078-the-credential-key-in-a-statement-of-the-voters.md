# ADR-0078: The credential key in a statement of the voters

- Status: Accepted
- Date: 2026-12-05

## Context

The frontends (the CLI, the TUI, the web GUI, MCP and the Android core) encrypt secrets to the credential key of the
network: the passwords, the TOTP seeds, the recovery codes, the passkeys, the client secrets of the IdPs, the
webhook secrets and the secrets of the backup targets. Only the credential nodes have the private key (plans/07).

The frontends take the public key from one server node (`AuthService.GetCredentialKey`) without a proof. A
compromised node that is not a credential node (A6 of plan 39) can give its own key. Then it reads each secret that
a frontend sends through it (S-157 of plan 30).

Question 391 put the key into the cluster manifest. But the credential nodes make a new key automatically after a
credential node goes (plans/07). In the manifest, each new key needs a new manifest, and with an offline root the
owner signs each one. The rotation then stops being automatic, and the agents, the edge and the signer get a new
manifest format.

## Decision

Question 395 (the owner, 2026-12-05): the voters sign a statement of the credential key, as the freshness statement
of the manifest (ADR-0043).

- **The state has the current key** (the column `networks.credential_pubkey`). A credential node records it once with
  the node command `RecordCredentialKey` (node command 58; only when the state has no key). `RotateCredentialKey`
  sets the new key, and the FSM refuses a rotation whose old key is not the current key (the gate
  `check/credential-key`).
- **The statement** (`CredentialKeyStatement`, purpose `credential-key`, the node keys of the voters): "the
  credential key of network N at manifest version V is K, at hour T". A voter signs it only for its own network, its
  newest manifest, an hour near its clock, the key of its state, and only when no new key is due. Each node keeps the
  newest valid statement (as the freshness statement) and gives it with `GetCredentialKey`.
- **The agent checks it**: the signatures of more than half of the voters of its newest manifest, the network, the
  manifest version (an older version of the agent: it gets the newer manifests first) and an age of at most 3 hours.
  The frontends get the key only from the agent (the call `GetCredentialKey` of the agent socket; the Android core
  through its agent), never directly from a node.
- **No fallback**: without a valid statement, a frontend does not send a secret. The message says why (the server
  nodes are older, or the voters did not sign a statement yet).

## Consequences

- A6: one node that is not a credential node can not give a false key. It needs more than half of the voters. A
  node that was a credential node had the old key: after the new key, the voters do not sign the old key for the new
  manifest version, and an old statement expires after 3 hours.
- **Stays:** a node can give an agent an old chain of manifests for some time (the freshness alert after 7 days,
  ADR-0043); in the 3 hours after the removal of a credential node, it can then give the old statement to an agent that
  does not have the new manifest. A network with one voter has no containment (as for the other controls).
- The rotation of the key stays automatic. The manifest format does not change.
- A frontend that is newer than the server nodes can not set secrets until the server nodes are updated and the gate
  is open.
- Plan 39 (A6) names the control.

## Related ideas

None.
