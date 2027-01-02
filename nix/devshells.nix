{ ... }:
{
  perSystem =
    { pkgs, config, ... }:
    let
      # nix flake check with a log file and a status file in .cache/check/ (nix/check-log.py): the readable log on
      # the terminal and in .cache/check/<time>.log, the progress in .cache/check/status.txt (check-status).
      checkLogged = pkgs.writeShellScript "check-logged" ''
        set -o pipefail
        d="$PRJ_ROOT/.cache/check"
        mkdir -p "$d"
        log="$d/$(date +%Y%m%d-%H%M%S).log"
        ln -sfn "$log" "$d/latest.log"
        nix flake check -L --log-format internal-json "$@" 2>&1 |
          ${pkgs.python3}/bin/python3 ${./check-log.py} "$log" "$d/status.txt"
        rc=$?
        echo "exit code: $rc" >> "$d/status.txt"
        exit "$rc"
      '';
      # Indirect GC roots for the Windows ISO and the test image in .cache/windows/ (plan 52 §5.1): the GC of the
      # host deletes store paths without a root, and the owner must add the ISO again by hand.
      windowsRoots = pkgs.writeShellScript "windows-roots" ''
        d="$PRJ_ROOT/.cache/windows"
        mkdir -p "$d"
        nix build --out-link "$d/iso.gcroot" ".#legacyPackages.x86_64-linux.windowsTests.iso" || exit 1
        if [ "''${1-}" = image ]; then
          nix build -L --out-link "$d/image.gcroot" ".#legacyPackages.x86_64-linux.windowsTests.image" || exit 1
        fi
      '';
    in
    {
      devshells.default = {
        # Not "magrathea": devshell puts an entry point with this name into PATH, and it would hide the magrathea
        # binary of the system (`magrathea login` ran the login of util-linux).
        name = "magrathea-dev";
        packages = with pkgs; [
          goMagrathea
          gopls
          gotools
          golangci-lint
          # govulncheck with the current database (the fast checks of GitHub, S-174; `check` uses the pinned copy).
          (govulncheck.override { buildGoLatestModule = buildGoModule.override { go = goMagrathea; }; })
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
          sh ${./link-nebula.sh} ${config.packages.nebula.src} "$PRJ_ROOT/third_party/nebula"
        '';
        commands = [
          {
            name = "check";
            help = "run all checks, also the VM tests (ADR-0032); at most $MAGRATHEA_CHECK_JOBS (4) builds at once; all failures in one run; check-status shows the progress";
            # Not more builds at once: with the default of the host (20 on the machine of the maintainer), the VM
            # tests got too little CPU, and the browser of the VM test gui timed out.
            command = ''
              # --keep-going: one run shows all failures (without it, nix stops the other builds at the first failure).
              ${checkLogged} --max-jobs "''${MAGRATHEA_CHECK_JOBS:-4}" --keep-going "$@"
            '';
          }
          {
            name = "check-remote";
            help = "run all checks on a remote store (default nixbuild.net, MAGRATHEA_REMOTE_STORE; your SSH key); check-status shows the progress";
            # Evaluation here, all builds there (also the VM tests: kvm, nixos-test). Nix connects as the user, not
            # as the daemon: ~/.ssh/config must have the key of the store (plans/14). The checks give no output, so
            # nothing comes back. nix/check-remote.sh: nix build of each check, then each output must be in the store.
            command = ''
              ${config.legacyPackages.checkRemote}/bin/check-remote "$@"
            '';
          }
          {
            name = "fuzz-long";
            help = "run each fuzz target for a long time (default 1h each; fuzz-long 4h): not in check, every few releases (M-03)";
            # Plan 30, M-03 (question 207): check runs only short fuzz runs. A crash input goes into testdata/fuzz of
            # its package: commit it with the fix (it is then a normal test case). The log is in .cache/fuzz/.
            # E-07 (SR-2026-12-02b): after each target, the 50 smallest inputs of its corpus (the cache of go) go into
            # testdata/fuzz/<target>/ of its package: commit them, so that go-test runs them as test cases.
            # The check fuzz-targets compares the list with the fuzz targets of the repository.
            command = ''
              set -o pipefail # the result of go test, not of tee
              d=''${1:-1h}
              mkdir -p "$PRJ_ROOT/.cache/fuzz"
              log="$PRJ_ROOT/.cache/fuzz/$(date +%Y%m%d-%H%M%S).log"
              cd "$PRJ_ROOT"
              failed=""
              for t in "internal/fsm FuzzApply" "internal/fsm FuzzApplyEntry" "internal/raftnode FuzzRestore" \
                "internal/policy FuzzParse" "internal/manifest FuzzAppend" "internal/joindesc FuzzBase45" \
                "internal/sign FuzzParseRequestHeader" "internal/sign FuzzVerify" "internal/joindesc FuzzParse" \
                "internal/nodejoin FuzzParse" "internal/rootsign FuzzParseRequest" "internal/identity FuzzParse" \
                "internal/zone FuzzParse" "internal/gateway FuzzParse" "internal/nebulacfg FuzzParse" \
                "internal/backup FuzzBackupFileHeader" "internal/fsm FuzzDocumentText" \
                "internal/netdoc FuzzNetworkDocument" "internal/k8stoken FuzzVerify" \
                "internal/wgconf FuzzFile" \
                "internal/cacert FuzzParse" "pkg/serviceid FuzzReadHeader" "pkg/serviceid/signed FuzzVerify" \
                "internal/reports FuzzCheck" "internal/admin FuzzParseDuration" \
                "internal/callertable FuzzFromCert" "internal/server FuzzIdentityOracle" \
                "internal/fsm FuzzGatekeeperBatch" "pkg/deviceproof FuzzVerifyProof" \
                "pkg/serviceid/signed FuzzVerifyHost"; do
                set -- $t
                echo "fuzz-long: $2 ($1) for $d" | tee -a "$log"
                if ! go test -run XXX -fuzz "^$2\$" -fuzztime "$d" "./$1" 2>&1 | tee -a "$log"; then
                  failed="$failed $2"
                fi
                corpus="$(go env GOCACHE)/fuzz/github.com/scm2342/magrathea/$1/$2"
                if [ -d "$corpus" ]; then
                  mkdir -p "$1/testdata/fuzz/$2"
                  n=0
                  for f in $(ls -S -r "$corpus" | head -n 50); do
                    [ -e "$1/testdata/fuzz/$2/$f" ] || { cp "$corpus/$f" "$1/testdata/fuzz/$2/$f"; n=$((n + 1)); }
                  done
                  echo "fuzz-long: $2: $n new inputs in $1/testdata/fuzz/$2 (commit them)" | tee -a "$log"
                fi
              done
              if [ -n "$failed" ]; then
                echo "fuzz-long: failed:$failed (the log: $log)"
                exit 1
              fi
              echo "fuzz-long: all targets passed (the log: $log)"
            '';
          }
          {
            name = "check-status";
            help = "the progress of the running or last check (watch -n 10 check-status)";
            command = ''
              cat "$PRJ_ROOT/.cache/check/status.txt" 2>/dev/null || echo "check-status: no check ran yet"
            '';
          }
          {
            name = "gui-gallery";
            help = "screenshots of all pages of the web GUI with example data, and checks of the layout (nix/gallery.nix): gui-gallery [dark]; the output in .cache/gui-gallery[-dark]";
            command = ''
              v=gui-gallery; [ "''${1:-}" = dark ] && v=gui-gallery-dark
              nix build -L "$PRJ_ROOT#$v" -o "$PRJ_ROOT/.cache/$v" && \
                echo "$v: $(grep -c . "$PRJ_ROOT/.cache/$v/index.txt") screens, $(grep -c . "$PRJ_ROOT/.cache/$v/findings.txt") findings in .cache/$v"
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
            help = "recompute vendorHash (nix/magrathea.nix), the hash of the Android Go modules and of the check go-mod-tidy, and the notices, after a change of go.mod or go.sum";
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
              old=$(grep -o 'outputHash = "sha256-[^"]*"; # mobile-gomodcache' "$a")
              sed -i 's|outputHash = "sha256-[^"]*"; # mobile-gomodcache|outputHash = lib.fakeHash; # mobile-gomodcache|' "$a"
              h=$({ nix build "$PRJ_ROOT#android-aar" --no-link 2>&1 || true; } | grep -oE 'got: +sha256-[A-Za-z0-9+/=]+' | head -1 | awk '{print $2}' || true)
              if [ -z "$h" ]; then
                sed -i "s|outputHash = lib.fakeHash; # mobile-gomodcache|$old|" "$a" # the old hash again
                echo "no new hash of the Android Go modules found (nix build .#android-aar shows why; are new files in git?)"
                exit 1
              fi
              sed -i "s|outputHash = lib.fakeHash; # mobile-gomodcache|outputHash = \"$h\"; # mobile-gomodcache|" "$a"
              echo "mobile-gomodcache = $h"
              # The Go modules of the check go-mod-tidy (nix/checks.nix).
              c="$PRJ_ROOT/nix/checks.nix"
              sed -i 's|outputHash = "sha256-[^"]*"; # tidy-gomodcache|outputHash = lib.fakeHash; # tidy-gomodcache|' "$c"
              h=$({ nix build "$PRJ_ROOT#checks.x86_64-linux.go-mod-tidy" --no-link 2>&1 || true; } | grep -oE 'got: +sha256-[A-Za-z0-9+/=]+' | head -1 | awk '{print $2}' || true)
              if [ -z "$h" ]; then echo "no new hash of the Go modules of go-mod-tidy found"; exit 1; fi
              sed -i "s|outputHash = lib.fakeHash; # tidy-gomodcache|outputHash = \"$h\"; # tidy-gomodcache|" "$c"
              echo "tidy-gomodcache = $h"
              # The notices of the other licenses follow the modules (the check notices-up-to-date).
              update-notices
            '';
          }
          {
            name = "update-notices";
            help = "write internal/notices/notices.txt: the licenses of the Go modules in the binaries (also part of update-vendor-hash)";
            command = ''
              cd "$PRJ_ROOT" && go run ./internal/notices/gen && echo "internal/notices/notices.txt written"
            '';
          }
          {
            name = "update-vulndb";
            help = "pin the current Go vulnerability database for the check govulncheck (nix/vulndb.nix)";
            command = ''
              f="$PRJ_ROOT/nix/vulndb.nix"
              out=$(nix-prefetch-url --print-path --type sha256 https://vuln.go.dev/vulndb.zip 2>/dev/null | tail -2)
              h=$(nix hash convert --hash-algo sha256 --to sri "$(echo "$out" | head -1)")
              # E-03: the date of the database (index/db.json), for release sign.
              m=$(${pkgs.unzip}/bin/unzip -p "$(echo "$out" | tail -1)" index/db.json | ${pkgs.jq}/bin/jq -r .modified)
              sed -i "s|  hash = \"sha256-[^\"]*\";|  hash = \"$h\";|; s|^# modified: .*|# modified: $m|" "$f"
              echo "vulndb hash = $h, modified = $m"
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
            help = "the release of a tag: release all [-yes] [-ask-passwords] [-commit <c>] [tag] (all steps, keys from .env) | release apk-key <keystore> | release sign <minisign key> <APK keystore> <GPG home> [tag] | release publish [tag] (release/README.md)";
            package = pkgs.writeShellApplication {
              name = "release";
              runtimeInputs = [
                pkgs.minisign
                config.packages.repo-sign # the package repositories (question 444)
                pkgs.gnupg
                pkgs.diffutils
                pkgs.findutils
                pkgs.gh # release publish
                pkgs.jq # release scoop
                pkgs.skopeo # release sign and publish: the image of the edge on ghcr.io (question 455)
                pkgs.jdk17_headless # keytool, and apksigner is a Java program
                pkgs.git
                pkgs.coreutils
                pkgs.gnugrep
                pkgs.gnused
                pkgs.gawk
              ];
              text = builtins.readFile ./release-tool.sh;
            };
          }
          {
            name = "vm-test";
            help = "run one VM test: vm-test <name> [--rebuild] (also the long tests that are not in check: chaos)";
            command = ''
              test="$1"; shift
              sys=$(nix eval --impure --raw --expr builtins.currentSystem)
              attr=".#checks.$sys.$test"
              if [ "$(nix eval ".#checks.$sys" --apply "c: c ? \"$test\"")" != true ]; then
                attr=".#legacyPackages.$sys.slowChecks.$test" # plan 30, M-04: not part of check
                if [ "$(nix eval ".#legacyPackages.$sys.spikes" --apply "c: c ? \"$test\"")" = true ]; then
                  attr=".#legacyPackages.$sys.spikes.$test" # plan 32: the spikes of Phase 7
                fi
              fi
              nix build -L "$attr" "$@"
            '';
          }
          {
            name = "check-darwin";
            help = "the unit tests on the Mac (plan 51, level A): the check go-test for aarch64-darwin through the remote builder (not in check)";
            command = ''
              # Question 387: the Nix daemon has the remote builder of aarch64-darwin (nix.conf); the agent has no SSH key.
              if ! nix config show builders 2>/dev/null | grep -q aarch64-darwin &&
                ! grep -qs aarch64-darwin /etc/nix/machines; then
                echo "check-darwin: no remote builder for aarch64-darwin (nix.conf builders or /etc/nix/machines)" >&2
                exit 1
              fi
              nix build -L --no-link ".#checks.aarch64-darwin.go-test" "$@"
            '';
          }
          {
            name = "check-bsd";
            help = "the tests of OpenBSD and FreeBSD in their VMs (plan 57 §7, KVM): level A and level B (device, server node); check-bsd [openbsd|freebsd] (not in check)";
            command = ''
              systems=''${1:-openbsd freebsd}
              targets=()
              for os in $systems; do
                case $os in
                openbsd | freebsd) ;;
                *) echo "check-bsd: no system $os (openbsd or freebsd)" >&2; exit 2 ;;
                esac
                targets+=(".#legacyPackages.x86_64-linux.bsdTests.$os" ".#legacyPackages.x86_64-linux.bsdLevelB.$os"
                  ".#legacyPackages.x86_64-linux.bsdLevelBServer.$os")
              done
              nix build -L --no-link "''${targets[@]}"
            '';
          }
          {
            name = "check-windows";
            help = "level A of Windows: the Go tests of all packages in the Windows VM (plan 52 §5.2, KVM; the image first: about 11 minutes); not in check";
            command = ''
              ${windowsRoots} image || exit 1
              nix build -L --no-link ".#legacyPackages.x86_64-linux.windowsTests.runs.level-a"
            '';
          }
          {
            name = "windows-level-b";
            help = "level B of Windows: a server node, the laptop of the owner and the Windows VM in a NixOS test (plan 52 §5.2, KVM, about 8 GB of memory); not in check";
            command = ''
              ${windowsRoots} image || exit 1
              nix build -L --no-link ".#legacyPackages.x86_64-linux.windowsTests.levelB"
            '';
          }
          {
            name = "windows-level-c";
            help = "level C of Windows: the guided test on the desktop of the Windows VM in a window (plan 52 §5.2, KVM, a person; the VM joins your network); the report in .cache/windows-test/ (not in check)";
            command = ''
              ${windowsRoots} image || exit 1
              img=$(nix build --no-link --print-out-paths ".#legacyPackages.x86_64-linux.windowsTests.image") || exit 1
              WINDOWS_IMAGE=$img WIN_DISPLAY=gtk WIN_QEMU_EXTRA="-device usb-tablet,bus=xhci.0" \
                nix run ".#legacyPackages.x86_64-linux.windowsTests.runner" -- level-c
            '';
          }
          {
            name = "windows-image";
            help = "the fallback of windowsTests.image outside the Nix sandbox (plan 52 §5.1, KVM, about 15 minutes; WINDOWS_SHOTS=1: screenshots): .cache/windows/image (not in check)";
            command = ''
              ${windowsRoots} || exit 1
              nix run ".#legacyPackages.x86_64-linux.windowsTests.installer" -- "$@"
            '';
          }
          {
            name = "windows-run";
            help = "the fallback of windowsTests.runs.<test> outside the Nix sandbox (plan 52 §5.2, KVM): windows-run <test>, for example spike, on the image of windows-image; the output in .cache/windows-test/ (not in check)";
            command = ''
              nix run ".#legacyPackages.x86_64-linux.windowsTests.runner" -- "$@"
            '';
          }
          {
            name = "darwin-level-b";
            help = "the integration test on the Mac as root (plan 51, level B): build darwin-level-b there, run it through the test account (MAGRATHEA_DARWIN_HOST)";
            command = ''
              # Question 390: the key of the test account in ~/.cache/magrathea/level-b-key; its forced command runs
              # only a store path of darwin-level-b (nix/darwin/forced-command.sh).
              host=''${MAGRATHEA_DARWIN_HOST:?set MAGRATHEA_DARWIN_HOST=<account>@<mac>}
              key="$HOME/.cache/magrathea/level-b-key"
              [ -r "$key" ] || { echo "darwin-level-b: no key $key" >&2; exit 1; }
              out=$(nix build --no-link --print-out-paths ".#packages.aarch64-darwin.darwin-level-b") || exit 1
              mkdir -p "$PRJ_ROOT/.cache/darwin-test"
              report="$PRJ_ROOT/.cache/darwin-test/level-b-$(date -u +%Y%m%dT%H%M%SZ).txt"
              ssh -i "$key" -o IdentitiesOnly=yes "$host" "$out/bin/darwin-level-b" | tee "$report"
              rc=''${PIPESTATUS[0]}
              echo "the report: $report"
              exit "$rc"
            '';
          }
          {
            name = "darwin-level-c";
            help = "the guided test in the desktop session of the Mac (plan 51, level C): build darwin-level-c there, print the command for the owner";
            command = ''
              # Question 389: the owner runs the script on the Mac as the own user; the remote builder leaves the build
              # in the store of the Mac.
              out=$(nix build --no-link --print-out-paths ".#packages.aarch64-darwin.darwin-level-c") || exit 1
              echo "On the Mac, in Terminal, as your own user (not root):"
              echo "  $out/bin/darwin-level-c"
              echo "If the path is not on the Mac: nix copy --to ssh-ng://<the builder of the Mac> $out"
              echo "Then copy the report (~/magrathea-level-c-*.txt) to $PRJ_ROOT/.cache/darwin-test/."
            '';
          }
        ];
      };
    };
}
