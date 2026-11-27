#!/bin/sh
# Builds the Go core (mobile/) as an .aar without Nix (F-Droid, plan 09): Go 1.27.4 or later, the Android SDK
# (ANDROID_HOME) with the NDK (ANDROID_NDK_HOME), and the network for the Go modules. The output is
# android/app/libs/magrathea-core.aar; the Gradle build of the app uses it when the property magrathea.aar is not
# set. Nix builds the same: nix build .#android-aar.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
version=${MAGRATHEA_VERSION:-$(cat VERSION)}
bin=$(mktemp -d)
trap 'rm -rf "$bin"' EXIT
# gomobile and gobind are tools of go.mod: the pinned version.
go build -o "$bin/" golang.org/x/mobile/cmd/gomobile golang.org/x/mobile/cmd/gobind
mkdir -p android/app/libs
PATH="$bin:$PATH" gomobile bind -target=android/arm64,android/arm,android/amd64 -androidapi 33 \
  -javapkg io.github.scm2342.magrathea -ldflags "-s -w -X github.com/scm2342/magrathea/mobile.Version=$version" \
  -o android/app/libs/magrathea-core.aar ./mobile
echo "android/app/libs/magrathea-core.aar ($version)"
