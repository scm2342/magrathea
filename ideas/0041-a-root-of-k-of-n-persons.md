# IDEA-0041: A root of k of n persons

- Status: New
- Date: 2026-12-05
- Related ADRs: ADR-0044 (the offline root), ADR-0035 (break-glass), ADR-0079 (break-glass replaces the waiting time
  of a lowering of the approvals)

## Idea

No one person holds the whole offline root key. Two ways:

- **Shares of the key file** (Shamir, k of n): the holders join their shares on one offline machine to sign, then
  the machine forgets the key. Simple; the root key exists for a short time on one machine.
- **A root of several keys** (k of n signatures): each person has an own root key; the manifest names n keys and a
  threshold k; the nodes need k signatures for a root act. No machine ever has the whole root.

## Reason

The root signs server nodes, the restore and break-glass. With ADR-0079 it can also make the approval rules weak at
once. The owner wants the root not with one person (2026-12-05).

## Notes

The second way changes the manifest and the checks of the nodes, the signer and the edge; the first way changes only
`magrathea root`. Design it when its release is set.
