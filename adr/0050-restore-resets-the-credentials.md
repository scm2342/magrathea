# ADR-0050: A restore from a backup makes new credentials

- Status: Accepted
- Date: 2026-11-28

## Context

ADR-0046 decided the encrypted backup of the replicated state without the keys of the nodes. The state machine
encrypts the credential records (the password hashes, the TOTP seeds, the OIDC client secret) with the credential
key, which only the credential nodes have (plan 07). After the loss of all nodes, the credential key is lost too:
after a restore, nobody could log in. Question 165 decided it.

## Decision

- The backup does not have the credential key.
- The restore (`magrathea server recover -from-backup`, signed by the offline root) makes a new credential key on
  the new node, removes the old credential records, sets each local user to "invited", and makes a new owner
  invitation (as `server init`). Each user sets the credentials again; the devices keep their keys and their
  certificates.

## Consequences

- A stolen backup with a recipient key gives the state, but no password hash and no TOTP seed.
- After a restore, each user needs a new invitation or the setup of the credentials; the owner gets the first
  invitation from the restore.
- ADR-0046 stays; this ADR adds the handling of the credentials. Plans 07, 08 and 30 follow.

## Related ideas

None.
