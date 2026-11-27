{ ... }:
{
  perSystem =
    { pkgs, config, ... }:
    {
      devshells.default = {
        # Not "magrathea": devshell puts an entry point with this name into PATH, and it would hide the magrathea
        # binary of the system (`magrathea login` ran the login of util-linux).
        name = "magrathea-dev";
        packages = with pkgs; [
          go_1_27
          gopls
          gotools
          golangci-lint
          buf
          protoc-gen-go
          protoc-gen-connect-go
          config.packages.nebula
          minisign
        ];
        # Go caches in the project (.cache/, ignored by git). Thus, Go also operates in a sandbox (for example,
        # nono) that does not permit writes to ~/.cache or reads from /tmp.
        env = [
          {
            name = "CGO_ENABLED";
            value = "0";
          }
          {
            name = "GOTOOLCHAIN";
            value = "local";
          }
          {
            name = "GOCACHE";
            eval = "$PRJ_ROOT/.cache/go-build";
          }
          {
            name = "GOPATH"; # the checksum database cache (pkg/sumdb) and `go install`
            eval = "$PRJ_ROOT/.cache/go";
          }
          {
            name = "GOMODCACHE";
            eval = "$PRJ_ROOT/.cache/go-mod";
          }
          {
            name = "GOTMPDIR";
            eval = "$PRJ_ROOT/.cache/go-tmp";
          }
          {
            name = "TMPDIR";
            eval = "$PRJ_ROOT/.cache/tmp";
          }
          {
            name = "BUF_CACHE_DIR";
            eval = "$PRJ_ROOT/.cache/buf";
          }
        ];
        devshell.startup.go-cache-dirs.text = ''
          mkdir -p "$PRJ_ROOT/.cache/go-build" "$PRJ_ROOT/.cache/go-mod" "$PRJ_ROOT/.cache/go-tmp" "$PRJ_ROOT/.cache/tmp"
        '';
        # go.mod replaces Nebula with ./third_party/nebula: a link to the patched source (ADR-0040; git ignores it).
        devshell.startup.nebula-src.text = ''
          ln -sfn ${config.packages.nebula.src} "$PRJ_ROOT/third_party/nebula"
        '';
        commands = [
          {
            name = "check";
            help = "run all checks, also the VM tests (ADR-0032)";
            command = "nix flake check -L \"$@\"";
          }
          {
            name = "gen-proto";
            help = "generate Go and Connect code from proto/ into gen/";
            command = ''
              cd "$PRJ_ROOT/proto" && rm -rf ../gen && buf generate
            '';
          }
          {
            name = "update-vendor-hash";
            help = "recompute vendorHash in nix/magrathea.nix after a change of go.mod or go.sum";
            command = ''
              f="$PRJ_ROOT/nix/magrathea.nix"
              sed -i 's|  vendorHash = "sha256-[^"]*";|  vendorHash = lib.fakeHash;|' "$f"
              # nix build fails on purpose (hash mismatch); with pipefail, accept that.
              h=$({ nix build "$PRJ_ROOT#magrathea" --no-link 2>&1 || true; } | grep -oE 'got: +sha256-[A-Za-z0-9+/=]+' | awk '{print $2}' || true)
              if [ -z "$h" ]; then echo "no new hash found; is the file in git (git add)?"; exit 1; fi
              sed -i "s|  vendorHash = lib.fakeHash;|  vendorHash = \"$h\";|" "$f"
              echo "vendorHash = $h"
            '';
          }
          {
            name = "install-hooks";
            help = "install the pre-push hook that runs all checks (ADR-0034)";
            command = ''
              ln -sf ../../nix/git-hooks/pre-push "$(git rev-parse --git-path hooks)/pre-push"
              echo "pre-push hook installed"
            '';
          }
          {
            name = "release-sign";
            help = "build and sign a release from its tag: release-sign <minisign secret key> [tag] (questions 71-73)";
            command = ''
              set -euo pipefail
              key="''${1:?usage: release-sign <minisign secret key> [tag, default v<VERSION>]}"
              cd "$PRJ_ROOT"
              tag="''${2:-v$(cat VERSION)}"
              v="''${tag#v}"
              git rev-parse -q --verify "refs/tags/$tag" >/dev/null || { echo "no tag $tag"; exit 1; }
              test "$(git show "$tag:VERSION")" = "$v" || { echo "VERSION in $tag is not $v"; exit 1; }
              pub=$(mktemp)
              trap 'rm -f "$pub"' EXIT
              git show "$tag:release/minisign.pub" > "$pub" || { echo "$tag has no release/minisign.pub (question 72)"; exit 1; }
              # The tree of the tag, not the working tree.
              nix build "git+file://$PRJ_ROOT?ref=refs/tags/$tag#release" -o result-release
              rm -rf "dist/$tag" && mkdir -p "dist/$tag" && cp result-release/* "dist/$tag/" && chmod u+w "dist/$tag"/*
              # One call for all files: one password prompt. The default trusted comment has the time and the file name.
              minisign -S -s "$key" -m "dist/$tag"/*
              for f in "dist/$tag"/*.tar.gz "dist/$tag/SHA256SUMS"; do
                minisign -V -q -p "$pub" -m "$f"
              done
              (cd "dist/$tag" && sha256sum -c --quiet SHA256SUMS)
              echo "signed and verified: dist/$tag"
            '';
          }
          {
            name = "release-sign-android";
            help = "sign the release APK of a tag: release-sign-android <keystore> [tag] (plan 28; after release-sign)";
            command = ''
              set -euo pipefail
              ks="''${1:?usage: release-sign-android <keystore of the APK signing key> [tag, default v<VERSION>]}"
              export PATH=${pkgs.jdk17_headless}/bin:$PATH # apksigner is a Java program
              cd "$PRJ_ROOT"
              tag="''${2:-v$(cat VERSION)}"
              v="''${tag#v}"
              git rev-parse -q --verify "refs/tags/$tag" >/dev/null || { echo "no tag $tag"; exit 1; }
              # The tree of the tag, not the working tree; the SDK of the flake for apksigner.
              apk=$(nix build --no-link --print-out-paths "git+file://$PRJ_ROOT?ref=refs/tags/$tag#android-release")
              bt="$(nix build --no-link --print-out-paths "$PRJ_ROOT#android-sdk")/libexec/android-sdk/build-tools/37.0.0"
              mkdir -p "dist/$tag"
              out="dist/$tag/magrathea-$v.apk"
              "$bt/apksigner" sign --ks "$ks" --out "$out" "$apk/magrathea-$v-unsigned.apk"
              "$bt/apksigner" verify --print-certs "$out"
              (cd "dist/$tag" && sha256sum "magrathea-$v.apk" > "magrathea-$v.apk.sha256")
              echo "signed and verified: $out (sign it with minisign too: minisign -S -s <key> -m $out)"
            '';
          }
          {
            name = "vm-test";
            help = "run one VM test: vm-test <name> [--rebuild]";
            command = ''
              test="$1"; shift
              nix build -L ".#checks.$(nix eval --impure --raw --expr builtins.currentSystem).$test" "$@"
            '';
          }
        ];
      };
    };
}
