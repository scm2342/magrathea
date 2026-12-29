# `release` in the devshell (release/README.md; questions 71 to 73, plan 28): one tool for the release of a tag.
#   release apk-key <keystore>                          make the APK signing key (once; keep it offline)
#   release sign <minisign secret key> <APK keystore> <GPG home> [tag]
#                                                       build the Linux release and the APK from the tag, sign all
#                                                       files, verify them: dist/<tag>/
#   release homebrew <dist/<tag>> [base URL]            the Homebrew formula of the macOS tarballs (plan 51)
#   release scoop <dist/<tag>> [base URL]               the Scoop manifest of the Windows zips (plan 52 step j)
#   release all [-yes] [-ask-passwords] [-commit <commit>] [tag]
#                                                       all steps: the tag, sign, the push, publish, Homebrew, Scoop
#   release notes [tag]                                 the section of the tag in CHANGELOG.md
#   release publish [tag]                               the GitHub release of dist/<tag>/, the images (edge, k8s) on
#                                                       ghcr.io, and the package repositories of dist/repo-<tag>/ on
#                                                       GitHub Pages (needs the network and gh)
# The devshell gives PRJ_ROOT; writeShellApplication gives minisign, keytool and the other tools.

usage() {
  cat >&2 <<'EOF'
usage:
  release apk-key <keystore>
      make the APK signing key (EC P-256, alias magrathea) in a new keystore; keep it offline, as the minisign key
  release sign <minisign secret key> <APK keystore> <GPG home> [tag, default v<VERSION>]
      build the release of the tag (Linux tarballs, the images edge and k8s and their digests, the Android APK), sign
      the APK with the APK key, sign all files with minisign (one password prompt), and verify all: dist/<tag>/
      (it also writes the Homebrew formula to dist/homebrew-<tag>/magrathea.rb and the Scoop manifest to
      dist/scoop-<tag>/magrathea.json), then the apt and dnf repositories
      of the packages, signed with the secret key of release/repo-key.asc in the GPG home directory (gpg asks for
      its password in the terminal): dist/repo-<tag>/. All checks of the three keys run before the build.
  release homebrew <dist/<tag>> [base URL]
      write the Homebrew formula magrathea.rb for the macOS tarballs of the release to stdout; the base URL is the
      folder of the files (default: the GitHub release of the tag, the name of the directory, for example
      https://github.com/scm2342/magrathea/releases/download/v0.39.0)
  release scoop <dist/<tag>> [base URL]
      write the Scoop manifest magrathea.json for the Windows zips of the release to stdout (the base URL as for
      release homebrew)
  release all [-yes] [-ask-passwords] [-commit <commit>] [tag, default v<VERSION>]
      all steps of a release in one command (release/README.md steps 2 to 6): the signed tag on the commit (default
      HEAD) with the message of .cache/tag-<tag>.txt, release sign, the push of main and the tag, release publish,
      and the Homebrew tap and the Scoop bucket. A step that is done already is skipped; the tag and each push need
      a yes in the terminal. -yes: the tool answers yes to each of these questions itself. -ask-passwords: the tool
      asks for the passwords of the three keys (minisign, the APK keystore, GPG) at the start, checks each one, and
      then signs without a question (the passwords stay in the memory of the tool: no file, no environment variable,
      no command line; at the end the gpg-agent of RELEASE_GPG_HOME forgets it; not when dist/<tag>/ is signed
      already). The signature of the tag (git tag -s) and the
      credentials of git and gh are not part of it. The keys: RELEASE_MINISIGN_KEY, RELEASE_APK_KEYSTORE, RELEASE_GPG_HOME from the
      environment or from .env in the project root (only these names, RELEASE_GIT_REMOTE and RELEASE_GITHUB_REPO:
      paths and names, no passwords; refer to release/env.example); RELEASE_GIT_REMOTE (default github).
  release notes [tag, default v<VERSION>]
      write the section of the tag in CHANGELOG.md (of the tag) to stdout, without its heading
  release publish [-force-pages] [tag, default v<VERSION>]
      verify the signed files of dist/<tag>/ again and that they are the release of the commit of the tag (the
      trusted comment of the signatures of release sign), then make the GitHub release of the tag with gh: the files,
      release/minisign.pub of the tag, and the notes of CHANGELOG.md (an existing release stays as it is); then the
      images go to ghcr.io/<owner>/magrathea-edge:<version> and magrathea-k8s:<version> with the signed digests
      (gh auth token needs the scope write:packages; an existing version tag must have the same digest); then the package repositories
      of dist/repo-<tag>/ replace the branch gh-pages (GitHub Pages; one commit, no history), but not when gh-pages
      has a newer version (-force-pages: also then). It needs the network, and the tag on
      GitHub (push it first). RELEASE_GITHUB_REPO selects another repository (default scm2342/magrathea).
EOF
  exit 2
}

die() {
  echo "release: $*" >&2
  exit 1 # cleanup runs
}

# forget_gpg_pass: after -ask-passwords, the gpg-agent of RELEASE_GPG_HOME forgets the password (S-584): it keeps it
# after the check and the signatures of the repositories, so the key could sign without a password after the tool.
forget_gpg_pass() {
  if [ -n "${pw_set:-}" ] && [ -n "${RELEASE_GPG_HOME:-}" ]; then
    GNUPGHOME=$RELEASE_GPG_HOME gpgconf --kill gpg-agent >/dev/null 2>&1 || true
  fi
}

# cleanup runs at each end of the tool: the good end, die, a command that fails (errexit) and Ctrl-C (S-616). Add a
# temporary file or folder to cleanup_files; a second trap would replace this one.
cleanup_files=()
cleanup() {
  forget_gpg_pass
  rm -rf -- "${cleanup_files[@]}"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# minisign_key: the file must be a minisign secret key (the first line of `minisign -G`).
minisign_key() {
  test -f "$1" || die "no file $1"
  head -n 1 "$1" | grep -q '^untrusted comment: .*secret key' ||
    die "$1 is not a minisign secret key (its first line is not \"untrusted comment: … secret key\")"
}

# apk_keystore: the file must be a Java keystore: PKCS12 (DER, first byte 0x30) or JKS (magic FEEDFEED). A
# minisign key here gives "toDerInputStream rejects tag type 117" in apksigner: 117 is the "u" of "untrusted".
# gpg_home: the GPG home directory (GNUPGHOME) of the key of the package repositories: a directory with the secret key
# of the public key (release/repo-key.asc of the tag). A tag in its place is the old order of the arguments.
gpg_home() {
  local dir=$1 pub=$2 fpr
  case "$dir" in
  v[0-9]*)
    die "$dir is a tag, not the GPG home directory" \
      "(the order is: release sign <minisign key> <APK keystore> <GPG home> [tag])"
    ;;
  esac
  [ -d "$dir" ] || die "$dir is not a directory: give the GPG home directory with the key of the package repositories"
  fpr=$(GNUPGHOME=$dir gpg --with-colons --import-options show-only --import <"$pub" 2>/dev/null |
    awk -F: '$1 == "fpr" { print $10; exit }')
  [ -n "$fpr" ] || die "$pub is not a GPG public key"
  GNUPGHOME=$dir gpg --batch --with-colons --list-secret-keys "$fpr" >/dev/null 2>&1 ||
    die "$dir has no secret key $fpr (the key of the package repositories, release/repo-key.asc)"
}

apk_keystore() {
  test -f "$1" || die "no file $1 (make the APK key with: release apk-key $1)"
  if head -n 1 "$1" | grep -q '^untrusted comment:'; then
    die "$1 is a minisign key, not the APK keystore (the order is: release sign <minisign key> <APK keystore> <GPG home>)"
  fi
  local magic
  magic=$(head -c 4 "$1" | od -An -tx1 | tr -d ' \n')
  case "$magic" in
  30*) ;;       # PKCS12
  feedfeed) ;;  # JKS
  *) die "$1 is not a Java keystore (PKCS12 or JKS); make the APK key with: release apk-key <file>" ;;
  esac
}

# verify_tag: the tag must be signed, and its signature valid (D-08, SR-2026-12-02): git verify-tag with the signing
# method of the git configuration (gpg, ssh, or x509 with gitsign). gitsign checks the signature and the entry in the
# transparency log, but not who signed: with RELEASE_TAG_IDENTITY and RELEASE_TAG_ISSUER, `gitsign verify-tag` also
# checks the identity and the OIDC issuer of the certificate.
verify_tag() {
  [ "$(git cat-file -t "refs/tags/$1")" = tag ] || die "$1 is not an annotated tag (git tag -s $1 <commit>)"
  git verify-tag "$1" || die "the signature of the tag $1 is missing or not valid (git tag -s; git verify-tag $1)"
  if [ -n "${RELEASE_TAG_IDENTITY:-}" ] || [ -n "${RELEASE_TAG_ISSUER:-}" ]; then
    [ -n "${RELEASE_TAG_IDENTITY:-}" ] && [ -n "${RELEASE_TAG_ISSUER:-}" ] ||
      die "set both RELEASE_TAG_IDENTITY and RELEASE_TAG_ISSUER, or none"
    command -v gitsign >/dev/null || die "RELEASE_TAG_IDENTITY needs gitsign in the PATH"
    gitsign verify-tag --certificate-identity="$RELEASE_TAG_IDENTITY" \
      --certificate-oidc-issuer="$RELEASE_TAG_ISSUER" "$1" ||
      die "the tag $1 is not signed by $RELEASE_TAG_IDENTITY ($RELEASE_TAG_ISSUER)"
  else
    echo "release: the signer of the tag is above; check it (or set RELEASE_TAG_IDENTITY and RELEASE_TAG_ISSUER)" >&2
  fi
}

# long_tests_recorded: the table "Runs of the long tests" of plans/14-testing.md in the tag has a passed run of
# fuzz-long and a passed run of vm-test chaos, each for the release or for one of the two minor releases before it
# (E-04 of SR-2026-12-02; S-65 of SR-2026-12-02b: both tests, and only the result "passed").
long_tests_recorded() {
  git show "$1:plans/14-testing.md" | long_tests_rule "$2" "plans/14-testing.md in $1"
}

# long_tests_rule: the rule on plans/14-testing.md from stdin; $1 the version (0.31.0), $2 the name for the message.
long_tests_rule() {
  local major minor table t newest
  major=${1#v}
  major=${major%%.*}
  minor=${1#*.}
  minor=${minor%%.*}
  table=$(sed -n '/^## Runs of the long tests/,/^## [^R]/p')
  for t in fuzz-long chaos; do
    newest=$(printf '%s\n' "$table" | awk -F'|' -v t="$t" -v M="$major" '
      $2 ~ /^ [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9] *$/ && index($5, t) && tolower($7) ~ /^ *passed/ {
        v = $3; gsub(/ /, "", v)
        if (v ~ ("^v" M "[.][0-9]+[.][0-9]+$")) { split(substr(v, 2), p, "."); print p[2] }
      }' | sort -n | tail -n 1)
    [ -n "$newest" ] && [ "$newest" -ge $((minor - 2)) ] ||
      die "$2 has no passed run of $t for v$major.$((minor - 2)) or newer (run fuzz-long and vm-test chaos, and add the rows: release/README.md step 1)"
  done
}

# long_tests_required: the long tests guard release sign from release 1.0.0 on (question 297); before it, a missing
# run is a warning, and the runs are only recorded.
long_tests_required() {
  local major=${1#v}
  [ "${major%%.*}" -ge 1 ]
}

# vulndb_recent: the pinned vulnerability database (nix/vulndb.nix of the tag, the line "# modified: <time>") is at
# most 30 days older than the tagged commit (E-03 of SR-2026-12-02b).
vulndb_recent() {
  git show "$1:nix/vulndb.nix" | vulndb_rule "$(git show -s --format=%cI "$1^{commit}")" "nix/vulndb.nix in $1"
}

# vulndb_rule: the rule on nix/vulndb.nix from stdin; $1 the time of the commit (ISO 8601), $2 the name for the message.
vulndb_rule() {
  local m age
  m=$(sed -n 's/^# modified: //p' | head -n 1)
  [ -n "$m" ] || die "$2 has no line '# modified:' (run update-vulndb: release/README.md step 1)"
  age=$((($(date -d "$1" +%s) - $(date -d "$m" +%s)) / 86400))
  [ "$age" -le 30 ] ||
    die "$2: the vulnerability database of $m is $age days older than the commit (run update-vulndb: release/README.md step 1)"
}

# github_repo: the repository of the GitHub releases.
github_repo() {
  echo "${RELEASE_GITHUB_REPO:-scm2342/magrathea}"
}

# notes_rule: the section "## <version>" of CHANGELOG.md from stdin, without its heading and without the blank lines
# at its start and end; $1 the version (v0.40.1 or 0.40.1), $2 the name for the message. A missing or empty section
# stops the tool.
notes_rule() {
  local v=${1#v} body
  # awk reads the input to the end: an exit after the section closes the pipe of git show of a large CHANGELOG.md, and
  # pipefail then stops the tool with exit 141 (SIGPIPE; the publish of v0.52.1).
  body=$(awk -v h="## $v" '$0 == h && !d { f = 1; next } f && /^## / { f = 0; d = 1 } f')
  body=$(printf '%s\n' "$body" | sed -e '/./,$!d')
  [ -n "$(printf '%s' "$body" | tr -d '[:space:]')" ] || die "$2 has no section \"## $v\" with text"
  printf '%s\n' "$body"
}

# dist_rule: the files of the release build in the directory $1 for the version $2 are complete. P-14 (plan 41 §2.5):
# each tarball of the full build has its tarball of the minimal build magrathea-agent, and both builds have their
# SBOM, and both have the tarballs and SBOMs of macOS (plan 51), OpenBSD and FreeBSD (plan 57) for amd64 and arm64.
# Plan 42 step e: the packages (§2.1: deb and rpm of both builds, apk of the minimal build, for amd64, arm64,
# armv7 and riscv64; release 0.37: deb and rpm of magrathea-server and magrathea-edge, for all architectures), the C
# ABI library (plan 66 §10: two tarballs, an SBOM, four packages for amd64 and arm64), and SHA256SUMS lists each file.
dist_rule() {
  local d=$1 v=$2 f a b ext want n
  for f in "$d"/magrathea-"$v"-linux-*.tar.gz; do
    [ -f "$f" ] || die "the release has no tarball magrathea-$v-linux-<arch>.tar.gz"
    a="$d/magrathea-agent-$v-${f##*/magrathea-"$v"-}"
    [ -f "$a" ] || die "the release has no ${a##*/} (the minimal build magrathea-agent)"
  done
  for b in magrathea magrathea-agent; do
    [ -f "$d/$b-$v.cdx.json" ] || die "the release has no SBOM $b-$v.cdx.json"
    # S-183: the SBOMs of the binaries of macOS, OpenBSD and FreeBSD (other modules). Plan 51 and plan 57: the
    # tarballs for amd64 and arm64 (the Homebrew tap installs both of macOS).
    for os in darwin openbsd freebsd; do
      [ -f "$d/$b-$v-$os.cdx.json" ] || die "the release has no SBOM $b-$v-$os.cdx.json"
      for a in amd64 arm64; do
        [ -f "$d/$b-$v-$os-$a.tar.gz" ] || die "the release has no tarball $b-$v-$os-$a.tar.gz"
      done
    done
  done
  # Plan 52 step j: the zips of Windows for amd64 and arm64 (the full build; Scoop installs them) and their SBOM.
  [ -f "$d/magrathea-$v-windows.cdx.json" ] || die "the release has no SBOM magrathea-$v-windows.cdx.json"
  for a in amd64 arm64; do
    [ -f "$d/magrathea-$v-windows-$a.zip" ] || die "the release has no zip magrathea-$v-windows-$a.zip"
  done
  # Plan 66 §10 (ADR-0098): the C ABI library for Linux with glibc, amd64 and arm64: its tarballs, its SBOM, and
  # its packages (deb libmagrathea-serviceid0 and libmagrathea-serviceid-dev, rpm libmagrathea-serviceid and
  # libmagrathea-serviceid-devel).
  [ -f "$d/libmagrathea-serviceid-$v.cdx.json" ] || die "the release has no SBOM libmagrathea-serviceid-$v.cdx.json"
  for a in amd64 arm64; do
    [ -f "$d/libmagrathea-serviceid-$v-linux-$a-gnu.tar.gz" ] ||
      die "the release has no tarball libmagrathea-serviceid-$v-linux-$a-gnu.tar.gz"
    for f in "libmagrathea-serviceid0_${v}_$a.deb" "libmagrathea-serviceid-dev_${v}_$a.deb"; do
      [ -f "$d/$f" ] || die "the release has no package $f"
    done
  done
  # Plan 73 §7: libmagrathea-embed, its tarballs and its SBOM (no packages).
  [ -f "$d/libmagrathea-embed-$v.cdx.json" ] || die "the release has no SBOM libmagrathea-embed-$v.cdx.json"
  for a in amd64 arm64; do
    [ -f "$d/libmagrathea-embed-$v-linux-$a-gnu.tar.gz" ] ||
      die "the release has no tarball libmagrathea-embed-$v-linux-$a-gnu.tar.gz"
  done
  for want in deb:14 rpm:14 apk:4; do
    ext=${want%%:*}
    n=$(find "$d" -maxdepth 1 -name "*.$ext" | wc -l)
    [ "$n" -eq "${want#*:}" ] || die "the release has $n packages *.$ext, not ${want#*:} (plan 42 §2.1)"
  done
  for f in "$d"/*.tar.gz "$d"/*.zip "$d"/*.cdx.json "$d"/*.deb "$d"/*.rpm "$d"/*.apk; do
    grep -q "  ${f##*/}\$" "$d/SHA256SUMS" || die "SHA256SUMS has no line for ${f##*/}"
  done
}

# S-260 (SR-2026-12-10): the release of dist/<tag>/ is the release of the commit of the tag. release sign puts the tag
# and the commit into the trusted comment of each signature (minisign signs it with the file); SHA256SUMS has the
# checksums of all files, so its signature binds all of them.
publish_rule() {
  local d=$1 pub=$2 tag=$3 commit=$4 comment
  comment=$(minisign -V -Q -p "$pub" -m "$d/SHA256SUMS") || die "$d/SHA256SUMS has no valid signature"
  case " $comment " in
  *" tag:$tag commit:$commit "*) ;;
  *) die "$d is not the signed release of $tag at the commit $commit (the trusted comment: $comment); run release sign again" ;;
  esac
}

# Question 444: the package repositories have the packages of the signed release, and only them: each deb and rpm
# of dist/repo-<tag>/ is equal to the file of dist/<tag>/ (minisign signed it), and each deb and rpm of the release
# is in the repositories.
repo_rule() {
  local r=$1 d=$2 f n m ext
  if [ ! -d "$r/apt/pool/main" ] || [ ! -d "$r/rpm" ]; then
    die "$r is not a package repository (nix/repo.nix)"
  fi
  for f in "$r"/apt/pool/main/* "$r"/rpm/*.rpm; do
    [ -f "$f" ] || continue
    cmp -s "$f" "$d/${f##*/}" || die "${f##*/} of the repositories is not the file of the release in $d"
  done
  for ext in deb rpm; do
    n=$(find "$d" -maxdepth 1 -name "*.$ext" | wc -l)
    m=$(find "$r/apt/pool/main" "$r/rpm" -maxdepth 1 -name "*.$ext" | wc -l)
    [ "$n" -eq "$m" ] || die "the repositories have $m packages *.$ext, the release has $n"
  done
}

# repo_key_rule (S-270, SR-2026-12-12): the fingerprint of the GPG key of the repositories (one key) is in
# release/README.md and in doc/installation.md of the tag, so that a user can compare it before apt or dnf trusts
# the key. repo_key_rule <key> <README> <doc>.
repo_key_rule() {
  local key=$1 readme=$2 doc=$3 fpr n
  n=$(gpg --with-colons --import-options show-only --import <"$key" 2>/dev/null | grep -c '^pub:' || true)
  [ "$n" -eq 1 ] || die "$key has $n keys, not one"
  fpr=$(gpg --with-colons --import-options show-only --import <"$key" 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }')
  [ -n "$fpr" ] || die "$key is not a GPG public key"
  grep -qF "$fpr" "$readme" || die "release/README.md does not have the fingerprint $fpr of release/repo-key.asc"
  grep -qF "$fpr" "$doc" || die "doc/installation.md does not have the fingerprint $fpr of release/repo-key.asc"
}

# pages_version <remote>: the tag of the repositories on the branch gh-pages of the remote (the subject of its commit),
# empty without the branch. The fetch goes into a temporary repository: a fetch with --depth into the repository of
# the maintainer makes it shallow, and Nix then refuses its flake. S-293: a remote that does not answer, or a branch
# without a tag in its subject, stops the tool (else the order check of S-277 passes).
pages_version() {
  local tmp rc=0 v
  git ls-remote --exit-code --heads "$1" gh-pages >/dev/null || rc=$?
  case $rc in
    0) ;;
    2) return 0 ;; # the remote answered: no branch gh-pages
    *) die "can not read the branch gh-pages of $1 (git ls-remote: exit code $rc)" ;;
  esac
  tmp=$(mktemp -d)
  git init -q --bare "$tmp"
  git -C "$tmp" fetch -q --depth 1 "$1" gh-pages || { rm -rf "$tmp"; die "can not fetch the branch gh-pages of $1"; }
  v=$(git -C "$tmp" log -1 --format=%s FETCH_HEAD | sed -n 's/^The package repositories of //p')
  rm -rf "$tmp"
  [ -n "$v" ] || die "the branch gh-pages of $1 names no tag (the subject of its last commit)"
  printf '%s\n' "$v"
}

# pages_order_rule (S-277): the repositories on GitHub Pages do not go back to an older version (a patch release of
# an older branch after a newer release). pages_order_rule <new tag> <published tag, empty: none>.
pages_order_rule() {
  local new=${1#v} old=${2#v}
  [ -z "$old" ] && return 0
  [ "$new" = "$old" ] && return 0
  [ "$(printf '%s\n%s\n' "$old" "$new" | sort -V | tail -n 1)" = "$new" ] ||
    die "GitHub Pages has the repositories of v$old, newer than v$new (release publish -force-pages $1 replaces them)"
}

# remote_tag_rule <remote> <tag> (S-481): prints "absent" when the remote has no tag of the name, and "same" when the
# tag on the remote is the object of the local signed tag. Another tag of the same name on the remote (another commit,
# or another tag object of the same commit) or a remote that does not answer stops the tool: `git push` refuses such
# a tag too, and the signed files must not become the release of another tag.
remote_tag_rule() {
  local remote=$1 tag=$2 mine theirs out rc=0
  mine=$(git rev-parse -q --verify "refs/tags/$tag") || die "no tag $tag"
  out=$(git ls-remote --exit-code "$remote" "refs/tags/$tag") || rc=$?
  case $rc in
  0) ;;
  2)
    echo absent
    return 0
    ;;
  *) die "can not read the tags of $remote" ;;
  esac
  theirs=$(awk -v r="refs/tags/$tag" '$2 == r { print $1 }' <<<"$out")
  if [ -z "$theirs" ]; then
    echo absent
    return 0
  fi
  [ "$theirs" = "$mine" ] ||
    die "$remote has another tag $tag ($theirs, the local tag is $mine): compare them; do not publish on it"
  echo same
}

cmd_apk_key() {
  [ $# -eq 1 ] || usage
  ks=$1
  [ -e "$ks" ] && die "$ks exists; the tool does not overwrite a signing key"
  # A lost key means a new app for the users (plan 09): keep the keystore offline, with a backup.
  keytool -genkeypair -keystore "$ks" -storetype PKCS12 -alias magrathea -keyalg EC -groupname secp256r1 \
    -validity 10000 -dname "CN=Magrathea"
  echo
  echo "The certificate of the APK key (record its SHA-256 fingerprint):"
  keytool -list -v -keystore "$ks" -alias magrathea | grep -E 'SHA256:|Owner:|Valid'
}

cmd_sign() {
  [ $# -ge 3 ] && [ $# -le 4 ] || usage
  key=$1 ks=$2 gh=$3
  cd "$PRJ_ROOT"
  case "$gh" in v[0-9]*) gpg_home "$gh" /dev/null ;; esac
  gh=$(realpath -m "$gh")
  tag=${4:-v$(cat VERSION)}
  v=${tag#v}
  # All checks first: a wrong file or tag stops before the build and before a password prompt.
  minisign_key "$key"
  apk_keystore "$ks"
  git rev-parse -q --verify "refs/tags/$tag" >/dev/null || die "no tag $tag (git tag -s $tag <commit>)"
  verify_tag "$tag"
  if long_tests_required "$v"; then
    long_tests_recorded "$tag" "$v"
  elif ! (long_tests_recorded "$tag" "$v"); then
    echo "release: warning: no record of the long tests (optional before release 1.0, question 297)" >&2
  fi
  vulndb_recent "$tag"
  [ "$(git show "$tag:VERSION")" = "$v" ] || die "VERSION in $tag is not $v"
  pub=$(mktemp)
  cleanup_files+=("$pub")
  git show "$tag:release/minisign.pub" >"$pub" || die "$tag has no release/minisign.pub (question 72)"
  repokey=$(mktemp)
  cleanup_files+=("$repokey" "$repokey.readme" "$repokey.doc")
  git show "$tag:release/repo-key.asc" >"$repokey" 2>/dev/null ||
    die "$tag has no release/repo-key.asc (the GPG key of the package repositories, release/README.md)"
  if ! git show "$tag:release/README.md" >"$repokey.readme" || ! git show "$tag:doc/installation.md" >"$repokey.doc"; then
    die "$tag has no release/README.md or doc/installation.md"
  fi
  repo_key_rule "$repokey" "$repokey.readme" "$repokey.doc"
  rm -f "$repokey.readme" "$repokey.doc"
  gpg_home "$gh" "$repokey"

  echo "release: build $tag from the tree of the tag (not the working tree)"
  rel=$(nix build --no-link --print-out-paths "git+file://$PRJ_ROOT?ref=refs/tags/$tag#release")
  apk=$(nix build --no-link --print-out-paths "git+file://$PRJ_ROOT?ref=refs/tags/$tag#android-release")
  repo=$(nix build --no-link --print-out-paths "git+file://$PRJ_ROOT?ref=refs/tags/$tag#release-repo")
  bt="$(nix build --no-link --print-out-paths "$PRJ_ROOT#android-sdk")/libexec/android-sdk/build-tools/37.0.0"

  out="dist/$tag"
  rm -rf "$out" && mkdir -p "$out"
  cp "$rel"/* "$out/" && chmod u+w "$out"/*
  # All of them get a minisign signature below.
  dist_rule "$out" "$v"

  echo "release: sign the APK with the APK key (the password of the keystore)"
  local kp=()
  [ -z "$pw_set" ] || kp=(--ks-pass stdin)
  with_pw "$pw_apk" "$bt/apksigner" sign --ks "$ks" "${kp[@]}" --out "$out/magrathea-$v.apk" "$apk/magrathea-$v-unsigned.apk"
  rm -f "$out/magrathea-$v.apk.idsig"
  "$bt/apksigner" verify --print-certs "$out/magrathea-$v.apk" | grep -E 'SHA-256|DN'
  (cd "$out" && sha256sum "magrathea-$v.apk" >>SHA256SUMS)
  # The images of the edge and of the Kubernetes operator (release 0.47, plan 56): the tarball, and the digest of
  # the image on ghcr.io (question 455: the OCI layout of the tag; release publish pushes it).
  local name img oci
  for name in $images; do
    img=$(nix build --no-link --print-out-paths "git+file://$PRJ_ROOT?ref=refs/tags/$tag#$name-image")
    oci=$(nix build --no-link --print-out-paths "git+file://$PRJ_ROOT?ref=refs/tags/$tag#$name-image-oci")
    cp "$img" "$out/magrathea-$name-image-$v.tar.gz" && chmod u+w "$out/magrathea-$name-image-$v.tar.gz"
    (cd "$out" && sha256sum "magrathea-$name-image-$v.tar.gz" >>SHA256SUMS)
    image_rule "$oci" "$oci/digest" "$v"
    cp "$oci/digest" "$out/magrathea-$name-image-$v.digest" && chmod u+w "$out/magrathea-$name-image-$v.digest"
    (cd "$out" && sha256sum "magrathea-$name-image-$v.digest" >>SHA256SUMS)
  done

  echo "release: sign all files with minisign (the password of the minisign key)"
  with_pw "$pw_minisign" minisign -S -s "$key" -t "timestamp:$(date +%s) tag:$tag commit:$(git rev-parse "$tag^{commit}")" \
    -m "$out"/*.tar.gz "$out"/*.zip "$out"/*.cdx.json "$out"/*.deb "$out"/*.rpm "$out"/*.apk "$out"/*.digest \
    "$out/SHA256SUMS"
  # (*.tar.gz includes the images; *.apk includes the Android app and the packages of Alpine)

  echo "release: verify"
  for f in "$out"/*.tar.gz "$out"/*.zip "$out"/*.cdx.json "$out"/*.deb "$out"/*.rpm "$out"/*.apk "$out"/*.digest \
    "$out/SHA256SUMS"; do
    minisign -V -q -p "$pub" -m "$f"
  done
  (cd "$out" && sha256sum -c --quiet SHA256SUMS)
  publish_rule "$out" "$pub" "$tag" "$(git rev-parse "$tag^{commit}")"
  echo "release: signed and verified: $out"
  ls -1 "$out"
  # The formula of the tap: beside dist/<tag>/, not in it (release publish uploads only signed files).
  mkdir -p "dist/homebrew-$tag"
  cmd_homebrew "$out" >"dist/homebrew-$tag/magrathea.rb"
  echo "release: the Homebrew formula: dist/homebrew-$tag/magrathea.rb (commit it to the tap as Formula/magrathea.rb)"
  mkdir -p "dist/scoop-$tag"
  cmd_scoop "$out" >"dist/scoop-$tag/magrathea.json"
  echo "release: the Scoop manifest: dist/scoop-$tag/magrathea.json (commit it to the bucket as bucket/magrathea.json)"

  # Question 444: the apt and dnf repositories of the packages, signed with the GPG key (beside dist/<tag>/).
  echo "release: sign the package repositories (the password of the GPG key)"
  # S-482: in a temporary directory, renamed at the end: dist/repo-<tag> exists only with its signatures, so that
  # release all signs again after a failure (a wrong password).
  rdir="dist/repo-$tag"
  local rtmp="dist/.repo-$tag.tmp"
  rm -rf "$rdir" "$rtmp" && cp -r "$repo" "$rtmp" && chmod -R u+w "$rtmp"
  repo_rule "$rtmp" "$out"
  if [ -n "$pw_set" ]; then
    GNUPGHOME=$gh MAGRATHEA_REPO_SIGN_PASSPHRASE_STDIN=1 magrathea-repo-sign "$rtmp" "$repokey" <<<"$pw_gpg"
  else
    GNUPGHOME=$gh GPG_TTY=$(tty 2>/dev/null || true) magrathea-repo-sign "$rtmp" "$repokey"
  fi
  mv "$rtmp" "$rdir"
}

# signed_rule <tag> (S-482): the release of the tag is signed already when dist/<tag>/ has the minisign signature of
# SHA256SUMS and dist/repo-<tag>/ has the GPG signatures of the repositories (the last products of release sign).
signed_rule() {
  local tag=$1 r="dist/repo-$1" f
  for f in "dist/$tag/SHA256SUMS.minisig" "$r/apt/dists/stable/InRelease" "$r/apt/dists/stable/Release.gpg" \
    "$r/rpm/repodata/repomd.xml.asc"; do
    [ -f "$f" ] || return 1
  done
}

# publish_notes: the notes of the GitHub release of the tag $1: the section of the version in the file RELEASE_NOTES
# when it is set (for a tag with a wrong section, without a new tag), else in CHANGELOG.md of the tag.
publish_notes() {
  if [ -n "${RELEASE_NOTES:-}" ]; then
    notes_rule "$1" "the file $RELEASE_NOTES" <"$RELEASE_NOTES"
  else
    git show "$1:CHANGELOG.md" | notes_rule "$1" "CHANGELOG.md in $1"
  fi
}

cmd_notes() {
  [ $# -le 1 ] || usage
  cd "$PRJ_ROOT"
  local tag=${1:-v$(cat VERSION)}
  git rev-parse -q --verify "refs/tags/$tag" >/dev/null || die "no tag $tag"
  git show "$tag:CHANGELOG.md" | notes_rule "$tag" "CHANGELOG.md in $tag"
}

# cmd_publish: the GitHub release (release/README.md step 5). The only step that needs the network: release sign
# stays offline. It verifies the files again, so that only the signed files of the tag go up.
cmd_publish() {
  local force=""
  if [ "${1:-}" = -force-pages ]; then
    force=1
    shift
  fi
  [ $# -le 1 ] || usage
  cd "$PRJ_ROOT"
  tag=${1:-v$(cat VERSION)}
  local v=${tag#v} out="dist/$tag" f
  command -v gh >/dev/null || die "no gh in the PATH (run release from the devshell)"
  git rev-parse -q --verify "refs/tags/$tag" >/dev/null || die "no tag $tag"
  [ -f "$out/SHA256SUMS.minisig" ] || die "$out has no signed release (release sign <minisign key> <APK keystore> <GPG home> $tag)"
  pubdir=$(mktemp -d)
  cleanup_files+=("$pubdir")
  git show "$tag:release/minisign.pub" >"$pubdir/minisign.pub" || die "$tag has no release/minisign.pub"
  echo "release: verify $out with release/minisign.pub of $tag"
  for f in "$out"/*; do
    case "$f" in *.minisig) continue ;; esac
    minisign -V -q -p "$pubdir/minisign.pub" -m "$f" || die "$f has no valid signature (only signed files go up)"
  done
  (cd "$out" && sha256sum -c --quiet SHA256SUMS)
  publish_rule "$out" "$pubdir/minisign.pub" "$tag" "$(git rev-parse "$tag^{commit}")"
  publish_notes "$tag" >"$pubdir/notes.md"
  rdir="dist/repo-$tag"
  [ -f "$rdir/apt/dists/stable/InRelease" ] || die "$rdir has no signed repositories (release sign … $tag)"
  git show "$tag:release/repo-key.asc" >"$pubdir/repo-key.asc" || die "$tag has no release/repo-key.asc"
  echo "release: verify the package repositories with release/repo-key.asc of $tag"
  repo_verify "$rdir" "$pubdir/repo-key.asc"
  repo_rule "$rdir" "$out"
  # S-481: the tag on GitHub is the local signed tag (--verify-tag of gh only checks that a tag of the name exists).
  local state
  state=$(remote_tag_rule "git@github.com:$(github_repo).git" "$tag")
  [ "$state" = same ] || die "GitHub has no tag $tag (push it first)"
  # S-277: the repositories on GitHub Pages do not go back to an older version (the subject of the commit of gh-pages).
  local published
  published=$(pages_version "git@github.com:$(github_repo).git")
  [ -n "$force" ] || pages_order_rule "$tag" "$published"
  # S-327: the image, its rule and the login to the registry before the GitHub release: a token without
  # write:packages stops here, not after a public release without an image.
  local name
  for name in $images; do image_prepare "$tag" "$out" "$name"; done
  echo "release: the GitHub release $tag of $(github_repo)"
  # S-277: a second run after a failed push of gh-pages: the release exists; only the repositories follow.
  # A draft is the rest of an interrupted gh release create (the files are uploaded before the release becomes
  # public): it is not the release, so the tool removes it (not the tag) and makes the release again.
  local draft
  draft=$(gh release view "$tag" --repo "$(github_repo)" --json isDraft --jq .isDraft 2>/dev/null || true)
  if [ "$draft" = true ]; then
    echo "release: the GitHub release $tag is a draft of an interrupted run: removed, made again"
    gh release delete "$tag" --repo "$(github_repo)" --yes
  fi
  if [ "$draft" = false ]; then
    echo "release: the GitHub release $tag exists; not changed (only the package repositories follow)"
  else
    gh release create "$tag" "$out"/* "$pubdir/minisign.pub" --repo "$(github_repo)" --verify-tag \
      --title "Magrathea $v" --notes-file "$pubdir/notes.md"
  fi
  for name in $images; do image_push "$name"; done
  # The repositories replace the branch gh-pages: one commit without a parent, so that the old packages do not stay
  # in its history. The files are in the index of a temporary file, not in the working tree.
  echo "release: the package repositories of $tag on the branch gh-pages of $(github_repo)"
  touch "$rdir/.nojekyll"
  local idx tree commit
  idx=$(mktemp -u)
  (cd "$rdir" && GIT_DIR="$(git -C "$PRJ_ROOT" rev-parse --absolute-git-dir)" GIT_WORK_TREE=. GIT_INDEX_FILE="$idx" \
    git add -A -f .)
  tree=$(GIT_INDEX_FILE="$idx" git write-tree)
  rm -f "$idx"
  commit=$(git commit-tree "$tree" -m "The package repositories of $tag")
  git push --force "git@github.com:$(github_repo).git" "$commit:refs/heads/gh-pages"
}

# image_rule (question 455): the OCI layout of the edge image has the digest of the file (one line sha256:<hex>), the
# digest is the SHA-256 of its manifest, and the image has the label that links it to the repository on ghcr.io.
# image_rule <edge-image-oci> <digest file> <version>.
image_rule() {
  local oci=$1 file=$2 v=$3 want got
  want=$(cat "$file")
  printf '%s\n' "$want" | grep -qxE 'sha256:[0-9a-f]{64}' || die "$file is not one digest sha256:<hex>"
  [ "$(cat "$oci/digest")" = "$want" ] || die "the image $oci has the digest $(cat "$oci/digest"), not $want of $file"
  got="sha256:$(skopeo --insecure-policy inspect --raw "oci:$oci/oci:$v" | sha256sum | cut -d' ' -f1)"
  [ "$got" = "$want" ] || die "the manifest of $oci has the digest $got, not $want"
  skopeo --insecure-policy inspect --config "oci:$oci/oci:$v" |
    grep -q '"org.opencontainers.image.source": "https://github.com/' ||
    die "the image $oci has no label org.opencontainers.image.source"
}

# The images of the release (ghcr.io/<owner>/magrathea-<name>): the edge, and the Kubernetes operator and proxy
# (release 0.47, plan 56).
images="edge k8s"
declare -A img_oci img_ref img_want

# image_prepare (question 455, S-327): an image of the tag (edge or k8s), its rule against the signed digest, and the
# login to ghcr.io. It sets img_oci, img_ref, img_want of the name and auth for image_push.
image_prepare() {
  local tag=$1 out=$2 name=$3 v=${1#v}
  img_ref[$name]="ghcr.io/$(github_repo | cut -d/ -f1)/magrathea-$name:$v"
  img_oci[$name]=$(nix build --no-link --print-out-paths "git+file://$PRJ_ROOT?ref=refs/tags/$tag#$name-image-oci")
  image_rule "${img_oci[$name]}" "$out/magrathea-$name-image-$v.digest" "$v"
  img_want[$name]=$(cat "$out/magrathea-$name-image-$v.digest")
  auth="$pubdir/auth.json"
  gh auth token | skopeo login --authfile "$auth" -u "$(gh api user -q .login)" --password-stdin ghcr.io >/dev/null
}

# absent_rule (S-328): the error of skopeo inspect says that the tag does not exist (manifest unknown, or name unknown
# for a new package). Each other error (the login, the network, a rate limit) stops the push: the control "a version
# tag does not change" must not fail open.
absent_rule() {
  printf '%s\n' "$1" | grep -qiE 'manifest unknown|name unknown' ||
    die "skopeo inspect failed, and not because the tag does not exist: ${1:-no error text}"
}

# image_push <name> (question 455): an image of the tag to ghcr.io with the digest that release sign signed (after
# image_prepare). A version tag that exists must have the same digest (a second run after a failure); the tool never
# changes it.
image_push() {
  local name=$1 got ref want oci
  ref=${img_ref[$name]} want=${img_want[$name]} oci=${img_oci[$name]}
  if got=$(skopeo inspect --authfile "$auth" --format '{{.Digest}}' "docker://$ref" 2>"$pubdir/inspect.err"); then
    [ "$got" = "$want" ] || die "$ref exists with the digest $got, not the signed $want (a version tag does not change)"
    echo "release: $ref exists with the signed digest; not changed"
    return 0
  fi
  absent_rule "$(cat "$pubdir/inspect.err")"
  echo "release: the image $name to $ref ($want)"
  skopeo copy --authfile "$auth" --preserve-digests "oci:$oci/oci:${ref##*:}" "docker://$ref"
  got=$(skopeo inspect --authfile "$auth" --format '{{.Digest}}' "docker://$ref")
  [ "$got" = "$want" ] || die "$ref has the digest $got after the push, not the signed $want"
}

# repo_verify: the signatures of the repositories verify with the public key alone.
repo_verify() {
  local r=$1 key=$2 kr
  kr=$(mktemp)
  gpg --dearmor <"$key" >"$kr"
  gpgv --keyring "$kr" "$r/apt/dists/stable/InRelease" 2>/dev/null || die "$r: InRelease does not verify"
  gpgv --keyring "$kr" "$r/apt/dists/stable/Release.gpg" "$r/apt/dists/stable/Release" 2>/dev/null ||
    die "$r: Release.gpg does not verify"
  gpgv --keyring "$kr" "$r/rpm/repodata/repomd.xml.asc" "$r/rpm/repodata/repomd.xml" 2>/dev/null ||
    die "$r: repomd.xml.asc does not verify"
  cmp -s "$key" "$r/magrathea-repo.asc" || die "$r/magrathea-repo.asc is not release/repo-key.asc of the tag"
  rm -f "$kr"
}

# cmd_scoop: the manifest of the Scoop bucket (plan 52 step j): the zip of each architecture with its SHA-256 of
# SHA256SUMS. Scoop puts magrathea.exe into the PATH of the user; `magrathea install` (elevated) copies it to
# %ProgramFiles%\Magrathea with wintun.dll and registers the services.
cmd_scoop() {
  [ $# -ge 1 ] && [ $# -le 2 ] || usage
  local d=${1%/} base v a sum
  base=${2:-https://github.com/$(github_repo)/releases/download/${d##*/}}
  base=${base%/}
  v=$(find "$d" -maxdepth 1 -name 'magrathea-[0-9]*-windows-amd64.zip' | sed -E 's|.*/magrathea-(.*)-windows-amd64[.]zip|\1|')
  [ -n "$v" ] || die "$d has no zip magrathea-<version>-windows-amd64.zip"
  local -A sums
  for a in amd64 arm64; do
    sum=$(awk -v f="magrathea-$v-windows-$a.zip" '$2 == f { print $1 }' "$d/SHA256SUMS")
    [ -n "$sum" ] || die "SHA256SUMS has no line for magrathea-$v-windows-$a.zip"
    sums[$a]=$sum
  done
  jq -n --arg v "$v" --arg base "$base" --arg amd64 "${sums[amd64]}" --arg arm64 "${sums[arm64]}" '{
    version: $v,
    description: "Management for Nebula overlay networks: the agent, the CLI, the TUI, the web GUI and the tray",
    homepage: "https://github.com/scm2342/magrathea",
    license: "MIT|Apache-2.0",
    architecture: {
      "64bit": {url: "\($base)/magrathea-\($v)-windows-amd64.zip", hash: $amd64,
        extract_dir: "magrathea-\($v)-windows-amd64"},
      arm64: {url: "\($base)/magrathea-\($v)-windows-arm64.zip", hash: $arm64,
        extract_dir: "magrathea-\($v)-windows-arm64"}
    },
    bin: "magrathea.exe",
    notes: ["The device services run from a copy in %ProgramFiles%\\Magrathea. In a terminal as administrator run:",
      "& \"$(scoop prefix magrathea)\\magrathea.exe\" install",
      "Run it again after each scoop update (the full path: magrathea alone finds the installed copy first).",
      "Then join the network: magrathea join <invitation>"]
  }'
}

# cmd_homebrew: the formula of the tap (plan 51 §2): the tarball of each architecture with its SHA-256 of
# SHA256SUMS. Homebrew does not need a signed binary; the Go linker signs darwin/arm64 ad hoc.
cmd_homebrew() {
  [ $# -ge 1 ] && [ $# -le 2 ] || usage
  local d=${1%/} base v a sum sum_arm64="" sum_amd64=""
  base=${2:-https://github.com/$(github_repo)/releases/download/${d##*/}}
  base=${base%/}
  v=$(find "$d" -maxdepth 1 -name 'magrathea-[0-9]*-darwin-arm64.tar.gz' | sed -E 's|.*/magrathea-(.*)-darwin-arm64[.]tar[.]gz|\1|')
  [ -n "$v" ] || die "$d has no tarball magrathea-<version>-darwin-arm64.tar.gz"
  for a in arm64 amd64; do
    sum=$(awk -v f="magrathea-$v-darwin-$a.tar.gz" '$2 == f { print $1 }' "$d/SHA256SUMS")
    [ -n "$sum" ] || die "SHA256SUMS has no line for magrathea-$v-darwin-$a.tar.gz"
    if [ "$a" = arm64 ]; then sum_arm64=$sum; else sum_amd64=$sum; fi
  done
  cat <<FORMULA
# The formula of the Homebrew tap of Magrathea (release homebrew; plan 51).
class Magrathea < Formula
  desc "Management for Nebula overlay networks: the agent, the CLI, the TUI and the web GUI"
  homepage "https://github.com/scm2342/magrathea"
  version "$v"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    on_arm do
      url "$base/magrathea-$v-darwin-arm64.tar.gz"
      sha256 "$sum_arm64"
    end
    on_intel do
      url "$base/magrathea-$v-darwin-amd64.tar.gz"
      sha256 "$sum_amd64"
    end
  end

  def install
    bin.install "magrathea"
    doc.install "README.md", "doc"
  end

  def caveats
    <<~TEXT
      The device service runs as root from a copy of the binary in /Library/Magrathea/bin:
        sudo magrathea install
      After each brew upgrade, run it again. Then join the network: magrathea join <invitation>
    TEXT
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/magrathea version")
  end
end
FORMULA
}

# load_env <file>: the variables of the release configuration from a file in the format of .env (KEY=value, one in
# each line; quotes around the value are removed). Only the names of env_names (paths and names; S-483: no passwords,
# they stay prompts); each other line is an error. The file is not run as shell code. A variable that is set already
# (for example by direnv) stays. No file: nothing. .envrc takes the same names.
env_names=" RELEASE_MINISIGN_KEY RELEASE_APK_KEYSTORE RELEASE_GPG_HOME RELEASE_GIT_REMOTE RELEASE_GITHUB_REPO "
load_env() {
  local f=$1 line key val
  [ -f "$f" ] || return 0
  while IFS= read -r line || [ -n "$line" ]; do
    line=${line%$'\r'}
    case "$line" in '' | '#'*) continue ;; esac
    line=${line#export }
    key=${line%%=*}
    val=${line#*=}
    [ "$key" != "$line" ] || die "$f: not KEY=value: $line"
    case "$env_names" in
    *" $key "*) ;;
    *) die "$f: not a variable of the release configuration: $key (only paths and names; release/env.example)" ;;
    esac
    case "$val" in \"*\") val=${val#\"} val=${val%\"} ;; \'*\') val=${val#\'} val=${val%\'} ;; esac
    if [ -z "${!key+x}" ]; then
      export "$key=$val"
    fi
  done <"$f"
}

# The options of release all: -yes (yes_all) and -ask-passwords (pw_set and the passwords; only in variables of this
# shell, not exported).
yes_all=
pw_set=
pw_minisign=
pw_apk=
pw_gpg=

# confirm <question>: yes only with the answer y or yes from the terminal, or with -yes.
confirm() {
  local a
  if [ -n "$yes_all" ]; then
    echo "$1 [y/N] yes (-yes)"
    return 0
  fi
  printf '%s [y/N] ' "$1" >/dev/tty
  read -r a </dev/tty || return 1
  case "$a" in y | Y | yes) return 0 ;; *) return 1 ;; esac
}

# with_pw <password> <command…>: with -ask-passwords, the command gets the password as the first line of stdin; else
# it asks in the terminal.
with_pw() {
  local pw=$1
  shift
  if [ -n "$pw_set" ]; then
    "$@" <<<"$pw"
  else
    "$@"
  fi
}

# minisign_pass <secret key>: the password on stdin opens the minisign key (a signature of a temporary file).
minisign_pass() {
  local d rc=0
  d=$(mktemp -d)
  echo test >"$d/f"
  minisign -S -s "$1" -m "$d/f" -x "$d/f.minisig" >/dev/null 2>&1 || rc=1
  rm -rf "$d"
  return "$rc"
}

# gpg_pass <GPG home> <public key>: the password on stdin opens the secret key of the public key (a signature of a
# temporary file; gpg-agent can keep the password for the signatures of the repositories).
gpg_pass() {
  local d fpr rc=0
  fpr=$(gpg --with-colons --import-options show-only --import <"$2" 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }')
  [ -n "$fpr" ] || return 1
  d=$(mktemp -d)
  echo test >"$d/f"
  GNUPGHOME=$1 gpg --batch --pinentry-mode loopback --passphrase-fd 0 --local-user "$fpr!" --detach-sign \
    --output "$d/f.sig" "$d/f" >/dev/null 2>&1 || rc=1
  rm -rf "$d"
  return "$rc"
}

# apk_pass <keystore>: the password on stdin opens the keystore (keytool -list; S-584: the password through a pipe
# on descriptor 3, not in the environment or the arguments of keytool).
apk_pass() {
  local pw
  IFS= read -r pw || return 1
  keytool -list -keystore "$1" -storepass:file /dev/fd/3 3< <(printf '%s\n' "$pw") >/dev/null 2>&1
}

# ask_passwords: -ask-passwords of release all: the three passwords from the terminal, each one checked at once.
ask_passwords() {
  local p
  read_pw() {
    printf '%s: ' "$1" >/dev/tty
    IFS= read -rs p </dev/tty || die "no password"
    echo >/dev/tty
  }
  read_pw "release: the password of the minisign key $RELEASE_MINISIGN_KEY"
  minisign_pass "$RELEASE_MINISIGN_KEY" <<<"$p" || die "the password of the minisign key is wrong"
  pw_minisign=$p
  read_pw "release: the password of the APK keystore $RELEASE_APK_KEYSTORE"
  apk_pass "$RELEASE_APK_KEYSTORE" <<<"$p" || die "the password of the APK keystore is wrong"
  pw_apk=$p
  read_pw "release: the password of the GPG key of release/repo-key.asc in $RELEASE_GPG_HOME"
  gpg_pass "$RELEASE_GPG_HOME" "$PRJ_ROOT/release/repo-key.asc" <<<"$p" || die "the password of the GPG key is wrong"
  pw_gpg=$p
  p=
  pw_set=1
  echo "release: the three passwords are correct"
}

# update_tap <repository> <file> <path in the repository> <tag>: commit the file to the repository (the Homebrew tap,
# the Scoop bucket) and push it after a question. Nothing when the file is the same.
update_tap() {
  local repo=$1 file=$2 path=$3 tag=$4 dir
  test -f "$file" || die "no file $file (release sign writes it)"
  dir=$(mktemp -d "$PRJ_ROOT/.cache/release-tap.XXXXXX")
  git clone -q --depth 1 "git@github.com:$repo.git" "$dir" || { rm -rf "$dir"; die "can not clone $repo"; }
  mkdir -p "$dir/$(dirname "$path")"
  cp "$file" "$dir/$path"
  if git -C "$dir" diff --quiet -- "$path" && git -C "$dir" ls-files --error-unmatch "$path" >/dev/null 2>&1; then
    echo "release: $repo has the file of $tag already"
  else
    git -C "$dir" add -- "$path"
    git -C "$dir" commit -q -m "magrathea ${tag#v}" -- "$path"
    if confirm "release: push $path of $tag to $repo?"; then
      git -C "$dir" push -q origin HEAD
      echo "release: $repo has the file of $tag"
    else
      echo "release: not pushed to $repo" >&2
    fi
  fi
  rm -rf "$dir"
}

# cmd_all: all steps of release/README.md (2 to 6) in one command; each step that is done already is skipped, and
# each push needs a yes. The keys come from the environment or from .env (load_env).
cmd_all() {
  local commit=HEAD ask=
  while [ $# -gt 0 ]; do
    case "$1" in
    -commit)
      [ $# -ge 2 ] || usage
      commit=$2
      shift 2
      ;;
    -yes)
      yes_all=1
      shift
      ;;
    -ask-passwords)
      ask=1
      shift
      ;;
    -*) usage ;;
    *) break ;;
    esac
  done
  [ $# -le 1 ] || usage
  cd "$PRJ_ROOT"
  load_env "$PRJ_ROOT/.env"
  local tag=${1:-v$(cat VERSION)} remote=${RELEASE_GIT_REMOTE:-github} msg owner
  [ -n "${RELEASE_MINISIGN_KEY:-}" ] && [ -n "${RELEASE_APK_KEYSTORE:-}" ] && [ -n "${RELEASE_GPG_HOME:-}" ] ||
    die "set RELEASE_MINISIGN_KEY, RELEASE_APK_KEYSTORE and RELEASE_GPG_HOME (in .env; refer to release/env.example)"
  # -ask-passwords: all passwords before the first step, so that the rest runs without a question.
  if [ -n "$ask" ] && ! signed_rule "$tag"; then
    ask_passwords
  fi
  # 1. The signed tag with the message of .cache/tag-<tag>.txt.
  if git rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
    echo "release: the tag $tag exists ($(git rev-parse --short "$tag^{commit}"))"
  else
    msg=.cache/tag-$tag.txt
    test -s "$msg" || die "no tag $tag and no message $msg (the summary of the release)"
    [ "$(git cat-file -t "$commit" 2>/dev/null)" = commit ] || die "no commit $commit"
    [ "$(git show "$commit:VERSION")" = "${tag#v}" ] || die "VERSION of $commit is not ${tag#v}"
    # release publish needs the section "## <version>" of the tag: check it before the tag.
    git show "$commit:CHANGELOG.md" | notes_rule "$tag" "CHANGELOG.md in $commit" >/dev/null
    git log -1 --format='release: the commit %h %s' "$commit"
    sed 's/^/  | /' "$msg"
    confirm "release: tag $tag on $(git rev-parse --short "$commit") with this message?" || die "no tag"
    git tag -s "$tag" "$commit" -F "$msg"
  fi
  verify_tag "$tag"
  # 2. The signed files.
  if signed_rule "$tag"; then
    echo "release: dist/$tag is signed already (remove dist/$tag and dist/repo-$tag to sign again)"
  else
    cmd_sign "$RELEASE_MINISIGN_KEY" "$RELEASE_APK_KEYSTORE" "$RELEASE_GPG_HOME" "$tag"
  fi
  # 3. The push of the tag, and of main when main has the tag.
  local refs=("$tag")
  if git merge-base --is-ancestor "$tag" main 2>/dev/null; then
    refs=(main "$tag")
  fi
  # S-481: a tag of the same name on the remote must be the local tag.
  local state
  state=$(remote_tag_rule "$remote" "$tag")
  if [ "$state" = same ] &&
    { [ "${refs[0]}" != main ] || [ "$(git ls-remote "$remote" refs/heads/main | cut -f1)" = "$(git rev-parse main)" ]; }; then
    echo "release: $remote has ${refs[*]} already"
  elif confirm "release: push ${refs[*]} to $remote (the pre-push hook runs check)?"; then
    git push "$remote" "${refs[@]}"
  else
    die "not pushed: the next steps need the tag on GitHub"
  fi
  # 4. The GitHub release, the images and the package repositories.
  cmd_publish "$tag"
  # 5. The Homebrew tap and the Scoop bucket.
  owner=$(github_repo)
  owner=${owner%%/*}
  update_tap "$owner/homebrew-magrathea" "dist/homebrew-$tag/magrathea.rb" Formula/magrathea.rb "$tag"
  update_tap "$owner/scoop-magrathea" "dist/scoop-$tag/magrathea.json" bucket/magrathea.json "$tag"
  echo "release: $tag is done. Next on main: VERSION, the Helm charts and the upgrade test (release/README.md step 4)"
}

[ $# -ge 1 ] || usage
sub=$1
shift
case "$sub" in
apk-key) cmd_apk_key "$@" ;;
all) cmd_all "$@" ;;
# The reader of .env (the check release-tool-rules): check-env <file> prints the RELEASE_* variables that it sets.
check-env)
  [ $# -eq 1 ] || usage
  load_env "$1"
  env | grep '^RELEASE_' | sort || true
  ;;
# The rule of the long tests on a file (the check release-tool-rules): check-long-tests <file> <version>.
# The rule of the vulnerability database on a file (the check release-tool-rules): check-vulndb <file> <commit time>.
check-vulndb)
  [ $# -eq 2 ] || usage
  file=$1
  vulndb_rule "$2" "the file $file" <"$file"
  ;;
# Whether the long tests guard the release of a version (the check release-tool-rules): long-tests-required <version>.
long-tests-required)
  [ $# -eq 1 ] || usage
  long_tests_required "$1"
  ;;
# The rule of the files of the release build (the check release-tool-rules): check-dist <dir> <version>.
check-dist)
  [ $# -eq 2 ] || usage
  dist_rule "$1" "$2"
  ;;
# The rule of the release notes on a file (the check release-tool-rules): check-notes <file> <version>.
check-notes)
  [ $# -eq 2 ] || usage
  notes_rule "$2" "the file $1" <"$1"
  ;;
# The notes of release publish (the check release-tool-rules): check-publish-notes <tag>.
check-publish-notes)
  [ $# -eq 1 ] || usage
  publish_notes "$1"
  ;;
# The rule of S-260 (the check release-tool-rules): check-publish <dir> <public key> <tag> <commit>.
check-publish)
  [ $# -eq 4 ] || usage
  publish_rule "$@"
  ;;
# The rule of the image (question 455; the check release-tool-rules): check-image <edge-image-oci> <digest> <version>.
# The end of the tool after -ask-passwords (S-616; the check release-tool-rules): check-cleanup fail|int.
check-cleanup)
  [ $# -eq 1 ] || usage
  pw_set=1
  [ "$1" = fail ] || kill -INT $$
  false
  ;;
check-gpg-home)
  [ $# -eq 2 ] || usage
  gpg_home "$@"
  ;;
check-image)
  [ $# -eq 3 ] || usage
  image_rule "$@"
  ;;
# The rule of S-328 (the check release-tool-rules): check-absent <error text of skopeo inspect>.
check-absent)
  [ $# -eq 1 ] || usage
  absent_rule "$1"
  ;;
# The rule of S-270 (the check release-tool-rules): check-repo-key <key> <README> <doc>.
check-repo-key)
  [ $# -eq 3 ] || usage
  repo_key_rule "$@"
  ;;
# The rule of S-482 (the check release-tool-rules): check-signed <tag> (in the directory of dist/).
check-signed)
  [ $# -eq 1 ] || usage
  signed_rule "$1"
  ;;
# The rule of S-481 (the check release-tool-rules): check-remote-tag <remote> <tag>.
check-remote-tag)
  [ $# -eq 2 ] || usage
  remote_tag_rule "$@"
  ;;
# The rule of S-277 (the check release-tool-rules): check-pages-order <new tag> <published tag>.
check-pages-order)
  [ $# -eq 2 ] || usage
  pages_order_rule "$@"
  ;;
# The version on GitHub Pages (the check release-tool-rules): pages-version <remote>.
pages-version)
  [ $# -eq 1 ] || usage
  pages_version "$@"
  ;;
# The rule of the package repositories (the check release-tool-rules): check-repo <repositories> <release dir>.
check-repo)
  [ $# -eq 2 ] || usage
  repo_rule "$1" "$2"
  ;;
check-long-tests)
  [ $# -eq 2 ] || usage
  file=$1
  long_tests_rule "$2" "the table of $file" <"$file"
  ;;
# The checks of the passwords of -ask-passwords and the answer of -yes (the check release-tool-rules; the password on
# stdin): check-minisign-pass <key>, check-gpg-pass <GPG home> <public key>, check-apk-pass <keystore>,
# check-confirm [-yes] <question>.
check-minisign-pass)
  [ $# -eq 1 ] || usage
  minisign_pass "$1"
  ;;
check-gpg-pass)
  [ $# -eq 2 ] || usage
  gpg_pass "$@"
  ;;
check-apk-pass)
  [ $# -eq 1 ] || usage
  apk_pass "$1"
  ;;
check-confirm)
  if [ "${1:-}" = -yes ]; then
    yes_all=1
    shift
  fi
  [ $# -eq 1 ] || usage
  confirm "$1"
  ;;
sign) cmd_sign "$@" ;;
homebrew) cmd_homebrew "$@" ;;
scoop) cmd_scoop "$@" ;;
notes) cmd_notes "$@" ;;
publish) cmd_publish "$@" ;;
*) usage ;;
esac
