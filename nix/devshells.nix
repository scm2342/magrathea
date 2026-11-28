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
            name = "check-remote";
            help = "run all checks on nixbuild.net (a remote store; your SSH key; paid by CPU time)";
            # Evaluation here, all builds there (also the VM tests: kvm, nixos-test). Nix connects as the user, not
            # as the daemon: ~/.ssh/config must have the key for eu.nixbuild.net (plans/14). The checks give no
            # output, so nothing comes back.
            command = ''
              store=''${MAGRATHEA_REMOTE_STORE:-ssh-ng://eu.nixbuild.net}
              echo "check-remote: the builds run on $store"
              nix flake check -L --eval-store auto --store "$store" "$@"
            '';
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
            help = "recompute vendorHash (nix/magrathea.nix) and the hash of the Android Go modules after a change of go.mod or go.sum";
            command = ''
              f="$PRJ_ROOT/nix/magrathea.nix"
              sed -i 's|  vendorHash = "sha256-[^"]*";|  vendorHash = lib.fakeHash;|' "$f"
              # nix build fails on purpose (hash mismatch); with pipefail, accept that.
              h=$({ nix build "$PRJ_ROOT#magrathea" --no-link 2>&1 || true; } | grep -oE 'got: +sha256-[A-Za-z0-9+/=]+' | awk '{print $2}' || true)
              if [ -z "$h" ]; then echo "no new hash found; is the file in git (git add)?"; exit 1; fi
              sed -i "s|  vendorHash = lib.fakeHash;|  vendorHash = \"$h\";|" "$f"
              echo "vendorHash = $h"
              # The Go modules of the Android core (gomobile, nix/android.nix): a fixed-output derivation too.
              a="$PRJ_ROOT/nix/android.nix"
              sed -i 's|outputHash = "sha256-[^"]*"; # mobile-gomodcache|outputHash = lib.fakeHash; # mobile-gomodcache|' "$a"
              h=$({ nix build "$PRJ_ROOT#android-aar" --no-link 2>&1 || true; } | grep -oE 'got: +sha256-[A-Za-z0-9+/=]+' | head -1 | awk '{print $2}' || true)
              if [ -z "$h" ]; then echo "no new hash of the Android Go modules found"; exit 1; fi
              sed -i "s|outputHash = lib.fakeHash; # mobile-gomodcache|outputHash = \"$h\"; # mobile-gomodcache|" "$a"
              echo "mobile-gomodcache = $h"
            '';
          }
          {
            name = "update-vulndb";
            help = "pin the current Go vulnerability database for the check govulncheck (nix/vulndb.nix)";
            command = ''
              f="$PRJ_ROOT/nix/vulndb.nix"
              h=$(nix-prefetch-url --type sha256 https://vuln.go.dev/vulndb.zip 2>/dev/null | tail -1)
              h=$(nix hash convert --hash-algo sha256 --to sri "$h")
              sed -i "s|  hash = \"sha256-[^\"]*\";|  hash = \"$h\";|" "$f"
              echo "vulndb hash = $h"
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
            name = "release";
            help = "the release of a tag: release apk-key <keystore> | release sign <minisign key> <APK keystore> [tag] (release/README.md)";
            package = pkgs.writeShellApplication {
              name = "release";
              runtimeInputs = [
                pkgs.minisign
                pkgs.jdk17_headless # keytool, and apksigner is a Java program
                pkgs.git
                pkgs.coreutils
                pkgs.gnugrep
              ];
              text = builtins.readFile ./release-tool.sh;
            };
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
