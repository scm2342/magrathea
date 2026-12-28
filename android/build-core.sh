#!/bin/sh
# Builds the Go core (mobile/) as an .aar without Nix (F-Droid, plan 09): Go 1.27.5 or later, the Android SDK
# (ANDROID_HOME) with the NDK (ANDROID_NDK_HOME), patch(1), and the network for the Go modules. The output is
# android/app/libs/magrathea-core.aar; the Gradle build of the app uses it when the property magrathea.aar is not
# set. Nix builds the same: nix build .#android-aar.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
version=${MAGRATHEA_VERSION:-$(cat VERSION)}
bin=$(mktemp -d)
trap 'rm -rf "$bin"' EXIT
# go.mod replaces Nebula with ./third_party/nebula: the upstream release with the Magrathea patches (ADR-0040).
# Without Nix, get the module, check its hash (third_party/nebula.sum: go mod tidy removes the lines of a replaced
# module from go.sum) and apply the patches. Needs patch(1).
if [ ! -e third_party/nebula ]; then
  # Outside the module (its replace directory does not exist yet); then compare the hash with nebula.sum.
  info=$(cd "$bin" && GOFLAGS= go mod download -json github.com/slackhq/nebula@v1.12.0)
  field() { printf '%s\n' "$info" | sed -n "s/^[[:space:]]*\"$1\": \"\(.*\)\",\{0,1\}$/\1/p"; }
  nebula_dir=$(field Dir)
  grep -qxF "github.com/slackhq/nebula v1.12.0 $(field Sum)" third_party/nebula.sum ||
    { echo "Nebula: the hash is not the one in third_party/nebula.sum" >&2; exit 1; }
  cp -R "$nebula_dir" third_party/nebula
  chmod -R u+w third_party/nebula
  for p in third_party/patches/nebula/*.patch; do
    patch -d third_party/nebula -p1 --no-backup-if-mismatch < "$p"
  done
  # The devshell replaces a copy with this mark by its link (nix/link-nebula.sh).
  touch third_party/nebula/.magrathea-copy
fi
# gomobile and gobind are tools of go.mod: the pinned version.
go build -o "$bin/" golang.org/x/mobile/cmd/gomobile golang.org/x/mobile/cmd/gobind
mkdir -p android/app/libs
PATH="$bin:$PATH" gomobile bind -target=android/arm64,android/arm,android/amd64 -androidapi 33 \
  -javapkg io.github.scm2342.magrathea -ldflags "-s -w -X github.com/scm2342/magrathea/mobile.Version=$version" \
  -o android/app/libs/magrathea-core.aar ./mobile
echo "android/app/libs/magrathea-core.aar ($version)"
