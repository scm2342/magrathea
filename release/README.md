# Release key

`minisign.pub` is the public key of the release signatures (question 72). The owner makes the key pair offline
with `minisign -G` and a passphrase, keeps the secret key offline, and commits only `minisign.pub`. The agent
binary contains this public key for the self-update (question 18).

Release procedure (Phase 1, questions 71 and 73; no upload before the move to GitHub):

1. Set `VERSION` to the release version, commit, and tag the commit `v<VERSION>` (`git tag -s`).
2. `release-sign <path of the secret key> [tag]`: builds the release from the tree of the tag (not the working
   tree), copies the tarballs and `SHA256SUMS` to `dist/<tag>/`, signs all files with one password prompt, and
   verifies the signatures with `minisign.pub` of the tag and the checksums.
3. Android (from 0.10, plan 28): `release-sign-android <keystore> [tag]` builds the release APK from the tree of
   the tag, signs it with the APK signing key of the owner (a keystore, kept offline like the minisign key) and
   writes `dist/<tag>/magrathea-<VERSION>.apk` and its SHA-256. Then `minisign -S -s <key> -m dist/<tag>/*.apk`.
4. Set `VERSION` to the next version on `main` (the next minor version: `main` gets new functions).

Patch releases (for example, fixes from the exit test of a phase): make the branch `release-<major>.<minor>` from
the last tag of that version when the first fix is necessary (`git switch -c release-0.1 v0.1.1`). Each fix goes
to `main` and to the branch (`git cherry-pick`). On the branch, set `VERSION` to the patch version (`0.1.2`),
commit, tag and sign as above. Thus, a patch release does not contain unfinished functions of `main`.
