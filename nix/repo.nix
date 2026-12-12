# The package repositories of a release (question 444, plan 09): static apt and dnf repositories from the deb and rpm
# packages of a directory (the release, or the packages of a test). Unsigned: `release sign` signs the metadata with
# the offline GPG key of question 375 (nix/repo-sign.sh). The layout:
#   apt/pool/main/*.deb, apt/dists/stable/main/binary-<arch>/Packages(.gz), apt/dists/stable/Release
#   rpm/*.rpm, rpm/repodata/
# Only the packages of one release: the repositories have no history.
{
  lib,
  runCommand,
  dpkg,
  createrepo_c,
  gzip,
}:
{
  # The directories with the packages (*.deb, *.rpm); other files are ignored.
  sources,
  # The time of the release commit (seconds since 1970): the field Date of the apt Release file (S-271: two releases
  # of one day differ, and apt refuses an older Release after a newer one) and the times of the dnf metadata (S-278:
  # the same metadata in each build of the tag).
  time,
  name ? "magrathea-repo",
}:
runCommand name
  {
    nativeBuildInputs = [
      dpkg
      createrepo_c
      gzip
    ];
  }
  ''
    mkdir -p $out/apt/pool/main $out/rpm
    for d in ${lib.escapeShellArgs sources}; do
      for f in "$d"/*.deb; do [ -e "$f" ] && cp "$f" $out/apt/pool/main/; done
      for f in "$d"/*.rpm; do [ -e "$f" ] && cp "$f" $out/rpm/; done
    done
    chmod 0644 $out/apt/pool/main/* $out/rpm/*
    touch -d @${toString time} $out/apt/pool/main/* $out/rpm/*
    ls $out/apt/pool/main/*.deb >/dev/null && ls $out/rpm/*.rpm >/dev/null

    # apt: one component main, the suite stable; a Packages file for each architecture (with the packages "all").
    cd $out/apt
    archs=$(for f in pool/main/*.deb; do dpkg-deb -f "$f" Architecture; done | grep -vx all | sort -u | tr '\n' ' ')
    [ -n "$archs" ] || { echo "no package with an architecture"; exit 1; }
    for a in $archs; do
      b=dists/stable/main/binary-$a
      mkdir -p $b
      dpkg-scanpackages --multiversion --arch "$a" pool /dev/null > $b/Packages 2> scan.log || { cat scan.log; exit 1; }
      rm scan.log
      grep -q '^Package: ' $b/Packages || { echo "no package for $a"; exit 1; }
      gzip -9n -k $b/Packages
    done
    {
      echo "Origin: Magrathea"
      echo "Label: Magrathea"
      echo "Suite: stable"
      echo "Codename: stable"
      echo "Date: $(date -u -R -d @${toString time})"
      echo "Architectures: $archs" | sed 's/ $//'
      echo "Components: main"
      echo "Description: The packages of Magrathea (https://github.com/scm2342/magrathea)"
      echo "SHA256:"
      (cd dists/stable && for f in main/binary-*/Packages main/binary-*/Packages.gz; do
        echo " $(sha256sum "$f" | cut -d' ' -f1) $(stat -c %s "$f") $f"
      done)
    } > dists/stable/Release

    # dnf: the metadata in rpm/repodata (repomd.xml has the checksums of the other files, and they of the packages).
    createrepo_c --quiet --no-database --revision ${toString time} --set-timestamp-to-revision $out/rpm
    test -f $out/rpm/repodata/repomd.xml
  ''
