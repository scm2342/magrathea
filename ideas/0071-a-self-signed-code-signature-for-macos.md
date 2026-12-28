# IDEA-0071: A stable self-signed code signature for macOS, for the system keychain

- Status: New
- Date: 2026-12-28
- Related ADRs: ADR-0081 (the device keys of macOS are files until a signed binary; this idea would replace the
  "Developer ID" condition with a self-signed certificate, thus it needs a new ADR)

## Idea

The release signs the macOS binary with a code-signing certificate of its own (self-signed, the same for each
release), for example with `rcodesign` in the Nix build. The access list of a keychain item can then name the
designated requirement of that certificate, not the hash of one binary. A new version with the same signature keeps
the access, and the device keys can go back into the system keychain without an account of Apple.

## Reason

ADR-0081 moved the device keys of macOS to files, because each new unsigned binary loses the access to its keychain
items. A Developer ID needs a paid account of Apple.

## Notes

- Test it first on the Mac of the owner: two updates in a row, with `magrathea service` as a daemon. The partition
  list of the keychain can still refuse the access.
- Gatekeeper still warns about a binary without a Developer ID.
- The gain is small: ADR-0081 says that root can read the system keychain, and the key that opens it is a file of root
  on the same disk. The files of the keys have the mode 0600.
- The private key of the signature is a new key of the release (the keys in `.env`, `release/README.md`).
- From the report of 2026-12-28 (question 624). Its iOS part (the steps of Mobile Nebula in
  `doc/admin/unmanaged-clients.md`) needs an iPhone of the owner; a native iOS client needs a paid account.
