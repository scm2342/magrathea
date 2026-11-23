{ ... }:
{
  perSystem =
    { pkgs, config, ... }:
    {
      devshells.default = {
        name = "magrathea";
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
            help = "build and sign a release: release-sign <minisign secret key> (questions 71-73)";
            command = ''
              set -euo pipefail
              key="''${1:?usage: release-sign <minisign secret key>}"
              cd "$PRJ_ROOT"
              v=$(cat VERSION)
              test -z "$(git status --porcelain)" || { echo "the working tree is not clean"; exit 1; }
              test "$(git describe --exact-match --tags HEAD 2>/dev/null || true)" = "v$v" || { echo "HEAD has no tag v$v"; exit 1; }
              test -s release/minisign.pub || { echo "release/minisign.pub is missing (question 72)"; exit 1; }
              nix build .#release -o result-release
              rm -rf "dist/v$v" && mkdir -p "dist/v$v" && cp result-release/* "dist/v$v/" && chmod u+w "dist/v$v"/*
              for f in "dist/v$v"/*; do
                minisign -S -s "$key" -t "magrathea v$v $(basename "$f")" -m "$f"
                minisign -V -q -p release/minisign.pub -m "$f"
              done
              echo "signed: dist/v$v"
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
