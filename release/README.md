# Release key

`minisign.pub` is the public key of the release signatures (question 72). The owner makes the key pair offline
with `minisign -G` and a passphrase, keeps the secret key offline, and commits only `minisign.pub`. A self-update
of the agent with this key (question 18) is not built: the binaries do not contain the key, and an update is a
manual step of the admin (verify the signature first).

Release procedure (Phase 1, questions 71 and 73):

The devshell command `release` does steps 2 and 3. There are three offline keys:

| Key | Where | Made with |
|-----|-------|-----------|
| The release key (minisign) | the secret key of `minisign -G` (its first line: `untrusted comment: … secret key`) | `minisign -G` |
| The APK signing key (Android, plan 28) | a Java keystore (PKCS12) with the key `magrathea` | `release apk-key <file>` (once) |
| The key of the package repositories (GPG, question 375) | a GPG home directory (`GNUPGHOME`) on the offline medium; the public key is `release/repo-key.asc` | `gpg --quick-gen-key` (below, once) |

A lost APK key means a new app for the users (plan 09). Keep the keys offline, with a backup.

## The key of the package repositories

apt and dnf check a GPG signature of the metadata of the repositories (question 444); minisign can not make it. Make
the key once, in a GPG home directory on the offline medium:

```sh
export GNUPGHOME=/path/to/offline/gnupg      # a new directory, mode 0700
gpg --quick-gen-key "Magrathea package repositories" ed25519 sign never
gpg --armor --export "Magrathea package repositories" > release/repo-key.asc
gpg --show-keys release/repo-key.asc         # the fingerprint: write it below
```

Commit `release/repo-key.asc` and the fingerprint. GPG also writes a revocation certificate into
`$GNUPGHOME/openpgp-revocs.d/`: keep it with the backup. `release sign` signs with the secret key of
`release/repo-key.asc` of the tag in the GPG home directory that you give it as the third argument.

The fingerprint: `1CAB32E559C2EB5D6BD52AC7D17F31CCB6450A44`.

Write the fingerprint (the 40 hex characters of `gpg --show-keys`) also into `doc/installation.md` (the section of
the repositories), where the users compare it. `release sign` stops when the key of the tag is not exactly one key,
or when its fingerprint is not in both files.

## A lost or compromised key

When a secret key is lost, or another person can have it (a lost medium, a stolen backup, a leaked passphrase):

1. Stop the releases with the old key. Make a new key as above (`minisign -G`, `release apk-key`, or `gpg
   --quick-gen-key`). A compromised GPG key: import the revocation certificate of `openpgp-revocs.d/` and export
   the revoked key; publish it with the notice, so that a user who has the old key sees the revocation.
2. Commit the new public key (`release/minisign.pub` or `release/repo-key.asc`) and its fingerprint in this file
   and in `doc/installation.md` (for the APK key: the SHA-256 fingerprint of the certificate in the release notes).
3. Write a notice into `CHANGELOG.md` (the section of the next release) and into `SECURITY.md`: which key, from
   when it is not trusted, the new fingerprint, and what a user must do (download the new key from the repository
   and compare it; for the APK key: remove the app and install the new one, because Android refuses an update with
   another key).
4. Make a new release with the new key at once, so that the newest release has a valid signature.

1. `update-vulndb` (a new pinned copy of the Go vulnerability database and its date; commit `nix/vulndb.nix`: the
   condition of the accepted pin, plan 30, S-43; `release sign` refuses a database that is more than 30 days older than
   the tagged commit, E-03), then a full `check` passes on the release commit (`AGENTS.md`), and `check-bsd` (the
   levels A and B of OpenBSD and FreeBSD in their VMs, not in `check`, ADR-0087; S-380) and the levels A and B of
   Windows (`check-windows` and `windows-level-b`, with the ISO of the owner, not in `check`, plan 52; S-398), and
   `vm-test k8s-https` (the pinned images of cert-manager and Envoy Gateway, not in `check`, plan 59 §11.1) pass on it
   too: add their rows to the table "Tests outside check" of `plans/14-testing.md`. From release 1.0.0 on,
   also the long tests that are not in `check` (plan 30, M-03 and M-04): `fuzz-long` (about 8 hours with the default
   of 1h for each target) and `vm-test chaos`. Add a row for each run to the table "Runs of the long tests" of
   `plans/14-testing.md`. From release 1.0.0 on, `release sign` refuses a tag without a passed run of each of the
   two tests (the column "Result" starts with `passed`) for its release or for one of the two minor releases before
   it. Before 1.0 the runs are not part of a release, and `release sign` only warns (question 297, the owner on
   2026-12-06).
2. Set `VERSION` to the release version (if it is not; also `version` and `appVersion` of
   `contrib/helm/magrathea-edge/Chart.yaml` and `contrib/helm/magrathea-k8s/Chart.yaml`, the check `helm-version`),
   commit, and tag the commit `v<VERSION>` (`git tag -s`; the owner signs with gitsign, question 451).
3. `release sign <minisign secret key> <APK keystore> <GPG home> [tag]` (default `v<VERSION>`):
   - It checks first: the two key files and the GPG home directory with the secret key of `release/repo-key.asc` of
     the tag (a swapped or wrong file or directory stops with a message, before a build or a password prompt), the
     tag, `VERSION` of the tag, and `release/minisign.pub` of the tag.
   - It checks the record of the long tests in `plans/14-testing.md` of the tag (step 1; before 1.0 only a warning).
   - It verifies the signature of the tag with `git verify-tag` (release 0.31, D-08 of plan 30): an unsigned or
     lightweight tag, or a signature that is not valid, stops it. With gitsign (sigstore), `git verify-tag` checks
     the signature and the entry in the transparency log, but not who signed: check the identity in its output, or
     set `RELEASE_TAG_IDENTITY` (the identity of the certificate, for example your e-mail address) and
     `RELEASE_TAG_ISSUER` (the OIDC issuer) and the tool also runs `gitsign verify-tag` with them.
   - It builds the Linux tarballs, the images of the edge (from release 0.23.1, question 232) and of Kubernetes
     (from release 0.47) and the release APK from the tree of the tag (not the working tree).
   - It signs the APK with the APK key (the password of the keystore), and adds it to `SHA256SUMS`.
   - It adds the images as `magrathea-edge-image-<VERSION>.tar.gz` and `magrathea-k8s-image-<VERSION>.tar.gz` to
     `SHA256SUMS`.
   - It signs all files with minisign in one call (one password prompt). The trusted comment of each signature has
     the time, the tag and the commit of the tag (`timestamp:<seconds> tag:<tag> commit:<hash>`; S-260). It verifies
     each signature with `minisign.pub` of the tag, all checksums, and the tag and the commit in the comment.
   - From release 0.33 (plan 41 §2.5, P-14) the release also has the tarballs of the minimal build
     (`magrathea-agent-<VERSION>-linux-<arch>.tar.gz`, the binary `magrathea` with only the agent and the local
     commands) and its SBOM (`magrathea-agent-<VERSION>.cdx.json`); the tool stops when one of them is missing.
   - From release 0.35 (plan 42 step e) the release also has the Linux packages: deb and rpm of `magrathea` and
     `magrathea-agent`, and apk of `magrathea-agent` (Alpine), for amd64, arm64, armv7 and riscv64 (20 files); from
     release 0.37 also deb and rpm of `magrathea-server` and `magrathea-edge` (all architectures: 4 files, 24 in
     all). They have no signature of their own (question 307): they are in `SHA256SUMS` and get a `.minisig` as the
     other files.
     The tool stops when a package is missing or has no line in `SHA256SUMS` (the check `release-tool-rules`).
   - The release also has the tarballs of macOS (`magrathea-<VERSION>-darwin-<arch>.tar.gz` and
     `magrathea-agent-<VERSION>-darwin-<arch>.tar.gz`, arm64 and amd64; plan 51) and their SBOMs
     (`magrathea-<VERSION>-darwin.cdx.json`, `magrathea-agent-<VERSION>-darwin.cdx.json`; S-183), and the same for
     OpenBSD and FreeBSD (`openbsd` and `freebsd` instead of `darwin`; plan 57); the tool stops when one is missing.
     Windows (plan 52 step j): the zips `magrathea-<VERSION>-windows-amd64.zip` and `…-arm64.zip` (`magrathea.exe`,
     `wintun.dll` of its authors with its license, the documentation) and `magrathea-<VERSION>-windows.cdx.json`.
   - The C ABI library (plan 66 §10, ADR-0098): the tarballs `libmagrathea-serviceid-<VERSION>-linux-<arch>-gnu.tar.gz`
     (amd64 and arm64), the SBOM `libmagrathea-serviceid-<VERSION>.cdx.json`, and the packages
     `libmagrathea-serviceid0` and `libmagrathea-serviceid-dev` (deb), `libmagrathea-serviceid` and
     `libmagrathea-serviceid-devel` (rpm) for amd64 and arm64 (8 files; 32 packages in all). The tool stops when one is
     missing. The library of the workload classes (plan 73 §7): the tarballs
     `libmagrathea-embed-<VERSION>-linux-<arch>-gnu.tar.gz` (amd64 and arm64) and the SBOM
     `libmagrathea-embed-<VERSION>.cdx.json`; no packages. The check `cgo-only-in-the-library` unpacks each file of the
     release build and the images: only the two libraries have cgo, each only in its own files.
   - The result is in `dist/<tag>/`: the tarballs, the zips, the packages, the SBOMs (`magrathea-<VERSION>.cdx.json`,
     `magrathea-agent-<VERSION>.cdx.json`, the two of macOS, OpenBSD and FreeBSD each, the one of Windows, and the ones
     of the two C libraries), the
     images and the digests of their OCI layouts for ghcr.io (`magrathea-edge-image-<VERSION>.digest`, question 455;
     `magrathea-k8s-image-<VERSION>.digest`), `magrathea-<VERSION>.apk`, `SHA256SUMS`, and a `.minisig` for each
     file.
   - It also writes the Homebrew formula of step 6 to `dist/homebrew-<tag>/magrathea.rb` and the Scoop manifest of
     step 6 to `dist/scoop-<tag>/magrathea.json` (beside `dist/<tag>/`, not in it: step 5 uploads only signed files).
     `release sign` does not use the network for this.
   - It makes the package repositories (question 444; `nix build .#release-repo` of the tag: apt and dnf, with the
     deb and rpm packages of the release) in `dist/repo-<tag>/`, checks that each package is the file of
     `dist/<tag>/` (and that all are there), and signs their metadata with the GPG key of `release/repo-key.asc` of
     the tag (`magrathea-repo-sign` with the GPG home directory; gpg asks for the password in the terminal, without a
     pinentry program): `InRelease` and `Release.gpg` of apt, `repomd.xml.asc` of dnf. It verifies the signatures
     with the public key alone. A tag without `release/repo-key.asc` stops it before the build.
4. Push `main` and the tag. Set `VERSION` (and the Helm chart) to the next version on `main` (the next minor version:
   `main` gets new functions).
   Rotate the upgrade test to the new tag (plans/14): the flake input `magrathea-v<x>_<y>_<z>` with the URL of the
   remote, the file `nix/tests/upgrade-v<x>.<y>.<z>.nix` and the check in `nix/checks.nix`; the old input, file and
   check go (an input that another check uses stays: `device-services` needs the agent of v0.59.0). Then search `doc/`
   for the old version and the old test name: a page must name only what the present test covers
   (`TestVMTestsOfTheDocsExist` fails for a name that is gone). Then `nix flake lock` after the push of the tag (the
   input is `github:scm2342/magrathea/<tag>`; refer to plans/14).
   Rotate the frozen schemas of the store: `lastRelease` in `internal/store/release_test.go` (the tag and the number
   of the state and local migrations), the files `internal/store/testdata/<kind>_schema_<tag>.sql` from `git show
   <tag>:internal/store/testdata/<kind>_schema.sql`; the old files go.
5. The GitHub release (after the push of the tag; this step needs the network and `gh` with a login):

   ```sh
   release publish [tag]
   ```

   It verifies all files of `dist/<tag>/` again with `minisign.pub` of the tag and `SHA256SUMS` (a file without a
   valid signature stops it), and that the trusted comment of the signature of `SHA256SUMS` names the tag and its
   commit (a release of another commit or another tag stops it: run `release sign` again; S-260). It takes the
   section of the tag from `CHANGELOG.md` of the tag as the notes (`release notes [tag]` shows them; when the
   variable `RELEASE_NOTES` names a file, the section of the tag in this file: for a tag whose `CHANGELOG.md` has no
   section `## <version>`, without a new tag), and runs `gh
   release create` with `--verify-tag` and the title "Magrathea <VERSION>". Before it, the tool compares the tag on
   GitHub with the local signed tag (the object of the tag, `git ls-remote`): when GitHub has no tag, or another tag
   of the same name (another commit, or another tag object of the same commit), the tool stops (S-481).
   `RELEASE_GITHUB_REPO` selects another repository (default `scm2342/magrathea`). Each file has its `.minisig`
   beside it. The copy of `minisign.pub` is only for convenience: a user gets the key from a different source (the
   repository or the documentation) and compares it.
   Then it pushes the images to `ghcr.io/scm2342/magrathea-edge:<version>` (question 455) and
   `ghcr.io/scm2342/magrathea-k8s:<version>` (release 0.47, plan 56). Before the GitHub release it builds the OCI
   layout of each image of the tag (`nix build .#edge-image-oci`, `.#k8s-image-oci`, deterministic), checks that its
   digest is the signed `magrathea-<name>-image-<version>.digest`, and logs in to ghcr.io with `gh auth token`: a
   token without the scope `write:packages` stops the tool before the release (S-327; one time: `gh auth refresh -s
   write:packages`). After the release it copies the image with `skopeo copy --preserve-digests` and compares the
   digest of the registry with the signed one. A version tag that exists with the same digest stays (a second run);
   with another digest, the tool stops: it never changes a version tag, and it pushes no `latest`. It pushes only
   when the registry says that the tag does not exist (`manifest unknown` or `name unknown`); each other error of
   `skopeo inspect` stops it (S-328). The first push makes a private package: one time, in the settings of the
   package on GitHub, set the visibility to public (the label `org.opencontainers.image.source` links it to the
   repository).
   Then it verifies the signatures of `dist/repo-<tag>/` with `release/repo-key.asc` of the tag, and replaces the
   branch `gh-pages` of the repository with them (one commit without history: the repositories have only the newest
   release; `git push --force` over SSH). GitHub Pages serves the branch at `https://scm2342.github.io/magrathea/`
   (Settings → Pages: "Deploy from a branch", `gh-pages`, `/ (root)`).
   The subject of the commit of `gh-pages` names the tag. `release publish` stops when `gh-pages` has the
   repositories of a newer version: a patch release of an older branch does not replace them, and its users get the
   files of the GitHub release. `release publish -force-pages [tag]` replaces them all the same. When the push of
   `gh-pages` fails, run `release publish` again: it does not change a GitHub release that exists, and only pushes
   the repositories.
6. The Homebrew formula (plan 51): `release sign` wrote it to `dist/homebrew-<tag>/magrathea.rb`, with the URLs of
   the GitHub release of the tag. Commit it to the tap, the repository `scm2342/homebrew-magrathea` (question 444),
   as `Formula/magrathea.rb`, and push it. `release homebrew dist/<tag> [base URL]` writes it again to stdout, for
   example for another folder of the release files.
   The Scoop manifest (plan 52 step j): `release sign` wrote it to `dist/scoop-<tag>/magrathea.json`. Commit it to
   the Scoop bucket, the repository `scm2342/scoop-magrathea`, as `bucket/magrathea.json`, and push it.
   `release scoop dist/<tag> [base URL]` writes it again to stdout.
7. The images for the Helm charts (`doc/admin/edge.md`, `doc/admin/kubernetes.md`): step 5 pushed them to ghcr.io.
   They are also in `dist/<tag>/` as signed tarballs (the edge from release 0.23.1, the k8s image from release 0.47),
   with their signed digests. An organization with its own registry verifies one (`minisign -Vm
   magrathea-edge-image-<VERSION>.tar.gz -p minisign.pub`), then runs `docker load <
   magrathea-edge-image-<VERSION>.tar.gz` and pushes it. The first push of `magrathea-k8s` makes a private package:
   set it to public as the package of the edge.

**All steps in one command.** `release all [-yes] [-ask-passwords] [-commit <commit>] [tag]` does steps 2 to 6 for a
tag (default
`v<VERSION>`), in this order, and skips each step that is done already (a second run continues after a failure):

1. The signed tag (`git tag -s <tag> <commit> -F .cache/tag-<tag>.txt`; the default commit is `HEAD`). The message
   is the summary of the release; the agent of the release writes it into `.cache/tag-<tag>.txt`. The tool shows the
   commit and the message and asks first. `VERSION` of the commit must be the version of the tag, and `CHANGELOG.md`
   of the commit must have the section `## <version>` with text (step 5 uses it).
2. `release sign` with the keys of the configuration. Not when `dist/<tag>/SHA256SUMS.minisig` and the GPG
   signatures of `dist/repo-<tag>/` (`InRelease`, `Release.gpg`, `repomd.xml.asc`) exist: remove `dist/<tag>/` and
   `dist/repo-<tag>/` to sign again. `release sign` signs the repositories in a temporary directory and renames it
   to `dist/repo-<tag>/` only after the signature: after a failure (for example a wrong password of the GPG key), the
   next run signs again (S-482).
3. The push of the tag, and of `main` when `main` has the tag, to the remote `github` (after a question; the
   pre-push hook runs `check`). Not when the remote has the tag and `main` already. A tag of the same name on the
   remote must be the local tag (the same tag object); else the tool stops, as `git push` does.
4. `release publish`.
5. The Homebrew formula and the Scoop manifest: a clone of the tap and of the bucket in `.cache/`, one commit each,
   and the push after a question.

The configuration: `RELEASE_MINISIGN_KEY`, `RELEASE_APK_KEYSTORE` and `RELEASE_GPG_HOME` (the paths of the three
keys), `RELEASE_GIT_REMOTE` (default `github`) and `RELEASE_GITHUB_REPO` (default `scm2342/magrathea`). They come
from the environment, or from the file `.env` in the project root: copy `release/env.example` to `.env` (git ignores
it) and set the paths. The file has only paths and names, no passwords: the passwords of the keys stay prompts. The
tool reads `.env` itself and runs no code of it; each line with another name is an error (S-483). A variable that
is set in the environment wins. direnv exports the same names from `.env` into the devshell (`.envrc`), and no other
line: the values reach each tool of the devshell, thus never put a secret into `.env`.
Two options make the run unattended after its start:

- `-ask-passwords`: the tool asks for the passwords of the three keys (minisign, the APK keystore, the GPG key of
  `release/repo-key.asc`) before the first step and checks each one with a signature of a temporary file (the
  keystore: `keytool -list`). A wrong password stops the tool at once. Then `release sign` gets the passwords on
  stdin (`minisign`, `apksigner --ks-pass stdin`, `gpg --passphrase-fd`), not as questions. The passwords stay in
  variables of the tool: no file, no variable in the environment of a command, no argument of a command (`keytool`
  reads the password from a pipe). At each end of the tool (also after an error or Ctrl-C), the gpg-agent of
  `RELEASE_GPG_HOME` forgets the password (`gpgconf --kill gpg-agent`). The tool does not ask when `dist/<tag>/` is
  signed already. The signature of the tag (`git tag -s`, gitsign) and the credentials of `git push` and `gh` are not
  part of it.
- `-yes`: the tool answers yes to each of its questions (the tag, the push of `main` and the tag, the push to the tap
  and the bucket) and prints each question with the answer. The pre-push hook still runs `check`.

After `release all`, the next version on `main` (step 4) is a commit of the agent.

A reported vulnerability: the steps of `SECURITY.md` ("How a report is handled"); its fix follows the rules of the
classification of the security rounds (a patch release for a critical or high finding).

Patch releases (for example, fixes from the exit test of a phase): make the branch `release-<major>.<minor>` from
the last tag of that version when the first fix is necessary (`git switch -c release-0.1 v0.1.1`). Each fix goes
to `main` and to the branch (`git cherry-pick`). On the branch, set `VERSION` to the patch version (`0.1.2`),
commit, tag and sign as above. Thus, a patch release does not contain unfinished functions of `main`.
Run `release sign` from the devshell of the branch (`nix develop -c release sign …` in the worktree of the branch),
not of `main`: the tool checks the files of its own release (from 0.35 the packages, which a tag of 0.34 or older
does not have; S-129).
