#!/bin/sh
# link-nebula.sh <patched source> <link>: go.mod replaces Nebula with ./third_party/nebula, a link to the patched source
# (ADR-0040; git ignores it). The devshell runs this at each start; nix/checks.nix has its test (S-604).
# A real folder stops the link: "ln -sfn" would put it into the folder, and the builds would use the old copy. The copy
# of android/build-core.sh has a mark and goes away; another folder stays, with a warning.
set -eu
src=$1 link=$2
if [ -d "$link" ] && [ ! -L "$link" ]; then
  if [ ! -e "$link/.magrathea-copy" ]; then
    echo "warning: $link is a folder that the devshell did not make: the Go builds use it, not the pinned Nebula" >&2
    echo "warning: move it away and start the devshell again" >&2
    exit 0
  fi
  rm -rf "$link"
fi
ln -sfn "$src" "$link"
