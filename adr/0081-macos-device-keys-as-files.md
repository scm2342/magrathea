# ADR-0081: The device keys of macOS as files until a signed binary

- Status: Accepted
- Date: 2026-12-07

## Context

ADR-0080 put the wrapping keys of the device keys of macOS into the system keychain. The test of level C (plan 51)
found that an update stops the device: macOS gives an item of the keychain only to the programs of its access list,
and it identifies a binary without a signature of Apple by the hash of its code. Each new version is thus another
program. `magrathea service` of the new version gets `errSecInteractionNotAllowed` (a daemon can not show the dialog),
and the device stays down. The levels A and B did not find it: they installed only once.

The agent examined these alternatives (question 407):

- Trust `/usr/bin/security` (a stable signature of Apple) in the access list, and write the items again at each
  update. Refused: the system keychain is open to each local user, and the access list is the only control. Each user
  could read the keys with `security find-generic-password -w`.
- The old binary gives the trust to the new binary at each update (delete the items and make them again). Possible,
  but it needs deprecated APIs (`SecAccessCreate`), tests on the Mac for each step, and each update depends on it.
- A signature with a Developer ID of Apple: the identity of the binary stays the same across versions. It needs an
  account of Apple and the notarization (ADR-0011); not in 0.39.

The keychain gave little protection: root can read it, and the key that opens the system keychain is a file of root
on the same disk (question 406).

## Decision

Question 407 (the owner, 2026-12-07):

- On macOS, the device keys are plain files, as on Alpine (ADR-0071): the signing key with the mode 0600, the Nebula
  key 0640 (the group `_magrathea`). The device reports `key_protection: none`.
- `magrathea service` refuses a state whose keys a test build with the keychain encrypted, with the commands that
  repair it (`uninstall -purge` with that build, a new join).
- The system keychain comes back when the binary of macOS has a signature with a Developer ID.
- This replaces the decision on the keys of ADR-0080. The tray of ADR-0080 stays.

## Consequences

- An update of Magrathea on a Mac (`sudo magrathea install` again) operates without a dialog.
- A copy of the state folder (for example a backup of it) or of the disk can use the keys until an admin revokes the
  device (attacker: a thief of the disk or of a copy of it; plan 39 §4). FileVault protects the disk of a Mac that
  is off. The documentation and the device lists say it (`keys: plain files`).
- `internal/keychain` stays in the repository for the signed binary; no command uses it.
- The levels B and C of plan 51 test an installation over a running one.

## Related ideas

- IDEA-0048 (a macOS app bundle with a signature of Apple): with a Developer ID, the device keys can go back
  to the system keychain.
- IDEA-0071 (a stable self-signed code signature): it could bring back the system keychain without a Developer ID;
  that needs a new ADR.
