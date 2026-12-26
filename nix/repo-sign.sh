# magrathea-repo-sign <repository directory> <public key (ASCII armor)>: sign the metadata of the package repositories
# of nix/repo.nix with the secret key of the public key (question 375; gpg finds it in the keyring of GNUPGHOME and
# asks for the password in the terminal: the pinentry mode loopback, so that no pinentry program is necessary), verify
# the signatures with the public key alone (gpgv), and put the public key into the repositories as magrathea-repo.asc.
# `release sign` runs it; the tests run it with a test key.
# MAGRATHEA_REPO_SIGN_PASSPHRASE_STDIN=1 (`release all -ask-passwords`): the password is the first line of stdin, not a
# question in the terminal.

[ $# -eq 2 ] || {
  echo "usage: magrathea-repo-sign <repository directory> <public key>" >&2
  exit 2
}
dir=$1 pub=$2
die() {
  echo "magrathea-repo-sign: $*" >&2
  exit 1
}
[ -f "$dir/apt/dists/stable/Release" ] || die "$dir has no apt/dists/stable/Release (nix/repo.nix)"
[ -f "$dir/rpm/repodata/repomd.xml" ] || die "$dir has no rpm/repodata/repomd.xml (nix/repo.nix)"
fpr=$(gpg --with-colons --import-options show-only --import <"$pub" 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }')
[ -n "$fpr" ] || die "$pub is not a GPG public key"
n=$(gpg --with-colons --import-options show-only --import <"$pub" 2>/dev/null | grep -c '^pub:')
[ "$n" -eq 1 ] || die "$pub has $n keys, not one"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
gpg --dearmor <"$pub" >"$tmp/key.gpg"

rel="$dir/apt/dists/stable/Release"
rm -f "$rel.gpg" "$dir/apt/dists/stable/InRelease" "$dir/rpm/repodata/repomd.xml.asc"
if [ "${MAGRATHEA_REPO_SIGN_PASSPHRASE_STDIN:-}" = 1 ]; then
  IFS= read -r pass || die "no password on stdin"
  # The password goes to gpg through a file descriptor, not through the command line.
  sign() { gpg --batch --pinentry-mode loopback --passphrase-fd 3 "$@" 3<<<"$pass"; }
else
  sign() { gpg --pinentry-mode loopback "$@"; }
fi
echo "magrathea-repo-sign: sign with the key $fpr"
sign --local-user "$fpr!" --armor --detach-sign --output "$rel.gpg" "$rel"
sign --local-user "$fpr!" --clearsign --output "$dir/apt/dists/stable/InRelease" "$rel"
sign --local-user "$fpr!" --armor --detach-sign --output "$dir/rpm/repodata/repomd.xml.asc" "$dir/rpm/repodata/repomd.xml"

# The verification with the public key alone: a wrong secret key (another key of the keyring) stops here.
gpgv --keyring "$tmp/key.gpg" "$rel.gpg" "$rel" 2>/dev/null || die "Release.gpg does not verify with $pub"
gpgv --keyring "$tmp/key.gpg" "$dir/apt/dists/stable/InRelease" 2>/dev/null || die "InRelease does not verify with $pub"
gpgv --keyring "$tmp/key.gpg" "$dir/rpm/repodata/repomd.xml.asc" "$dir/rpm/repodata/repomd.xml" 2>/dev/null ||
  die "repomd.xml.asc does not verify with $pub"
cp "$pub" "$dir/magrathea-repo.asc"
chmod 0644 "$dir/magrathea-repo.asc" "$rel.gpg" "$dir/apt/dists/stable/InRelease" "$dir/rpm/repodata/repomd.xml.asc"
echo "magrathea-repo-sign: signed and verified: $dir"
