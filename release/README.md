# Release key

`minisign.pub` is the public key of the release signatures (question 72). The owner makes the key pair offline
with `minisign -G` and a passphrase, keeps the secret key offline, and commits only `minisign.pub`. The agent
binary contains this public key for the self-update (question 18).

Release procedure (Phase 1, questions 71 and 73; no upload before the move to GitHub):

1. Set `VERSION` to the release version, commit, and tag the commit `v<VERSION>`.
2. `release-sign <path of the secret key>`: builds `nix build .#release`, copies the tarballs and `SHA256SUMS`
   to `dist/v<VERSION>/`, signs each file and verifies the signatures with `minisign.pub`.
3. Set `VERSION` to the next version.
