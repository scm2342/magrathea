{ lib, inputs, ... }:
{
  perSystem =
    {
      pkgs,
      config,
      inputs',
      ...
    }:
    {
      # Long tests that are not part of check (plan 30, M-04, question 207): the release procedure runs them every few
      # releases (vm-test chaos).
      legacyPackages.slowChecks = {
        chaos = pkgs.testers.runNixOSTest (
          import ./tests/chaos.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Release 0.51 (plan 59 §9): HTTPS with cert-manager and Envoy Gateway from pinned images and the recipe of
        # doc/admin/https.md. Not in check: the images come from external registries (about 570 MB), and the VM is
        # large. vm-test k8s-https runs it.
        k8s-https = pkgs.testers.runNixOSTest (
          import ./tests/k8s-https.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
            k8sImage = config.legacyPackages.testImages.k8s;
            chart = ../contrib/helm/magrathea-k8s;
            images = config.legacyPackages.k8sHttpsImages;
            certManager = pkgs.fetchurl {
              url = "https://github.com/cert-manager/cert-manager/releases/download/v1.22.0/cert-manager.yaml";
              hash = "sha256-MZiNQLgJ4qBzk8P7y5VGAbwmL7UOLGv7OU+Kz1ejSP0=";
            };
            envoyGateway = pkgs.fetchurl {
              url = "https://github.com/envoyproxy/gateway/releases/download/v1.10.1/install.yaml";
              hash = "sha256-/uKY9LUK7PHmGjVsqJ3376ErB+iX7R4ahvV+n74P+3A=";
            };
          }
        );
      };
      # The pinned images of the VM test k8s-https (plan 59 §9): cert-manager 1.22.0 and Envoy Gateway 1.10.1 with the
      # Envoy image of that release. The names are the names of the manifests, so that k3s uses the imported images.
      legacyPackages.k8sHttpsImages =
        let
          pull =
            name: tag: digest: hash:
            pkgs.dockerTools.pullImage {
              imageName = name;
              imageDigest = digest;
              finalImageName = name;
              finalImageTag = tag;
              inherit hash;
              os = "linux";
              arch = "amd64";
            };
        in
        {
          cert-manager-controller =
            pull "quay.io/jetstack/cert-manager-controller" "v1.22.0"
              "sha256:cf1702d844d598bb53e8a4dd4effe4f841b3794859283f82fb8f450dd0e46802"
              "sha256-VQ/IPqTYKRvt36NUlLZ1w6cdXht2R6O6P54MlmA7+Zw=";
          cert-manager-webhook =
            pull "quay.io/jetstack/cert-manager-webhook" "v1.22.0"
              "sha256:22153db422d5069ee492b77d62891e4b8b9ab9dd11f18eaee0ff24d4af89ee5b"
              "sha256-u6JW2gHtAxaaT7rgy8l4oYIHg1SUpVKFIwXiYkXYw88=";
          cert-manager-cainjector =
            pull "quay.io/jetstack/cert-manager-cainjector" "v1.22.0"
              "sha256:bdadc8b553f396f148ad62586b573f8faf47a1e4fc4891114374e1ac387aa7ca"
              "sha256-cyYTl30sCmplEZzoKLKAGoWT2YR0finhJ7z6rmQ3cgg=";
          envoy-gateway =
            pull "docker.io/envoyproxy/gateway" "v1.10.1"
              "sha256:2a44052a88f02ae07e693543b19f88a8b800e6487433b9ec63d3eefff05cf9fd"
              "sha256-GXBYVd/4Lie2nqMvG1/6JKwEJkhxuHrIejVYrzbPDxE=";
          envoy =
            pull "docker.io/envoyproxy/envoy" "distroless-v1.40.2"
              "sha256:09ca6f2140a61ad8df11779a4a30d52b48433d444466328494f9188c9c35eded"
              "sha256-R7emy1PI19/Xsci1H48KKoljNG/BY7tWyeAbATdi7HU=";
        };
      # The devshell command check-remote (nix/check-remote.sh; `nix` comes from the PATH of the caller).
      legacyPackages.checkRemote = pkgs.writeShellApplication {
        name = "check-remote";
        runtimeInputs = [
          pkgs.coreutils
          pkgs.jq
          pkgs.python3
        ];
        text = ''
          CHECK_LOG=${./check-log.py}
          CHECK_SYSTEM=${pkgs.stdenv.hostPlatform.system}
        ''
        + builtins.readFile ./check-remote.sh;
      };
      # Spikes that are not part of check (plan 32: S7-3, vm-test spike-keycloak).
      legacyPackages.spikes = {
        spike-keycloak = pkgs.testers.runNixOSTest ./tests/spike-keycloak.nix;
        # IDEA-0050: standard WireGuard clients through a bridge into the overlay.
        spike-wireguard = pkgs.testers.runNixOSTest (
          import ./tests/spike-wireguard.nix { inherit (config.packages) nebula; }
        );
        # Plan 60 step a (§5.1): do the TLS clients enforce the limits of a root CA (plans/spikes/ca-trust.md)?
        spike-ca-trust = pkgs.testers.runNixOSTest (import ./tests/spike-ca-trust.nix { inherit pkgs; });
        # The same on macOS (aarch64-darwin, the remote builder of check-darwin).
        spike-ca-trust-darwin = import ./tests/spike-ca-trust-darwin.nix { inherit pkgs; };
        # Plan 66 §9 (question 575): the C ABI library on musl, in the image of Alpine (dlopen from C and from Python).
        spike-musl =
          let
            musl = pkgs.pkgsCross.musl64;
            # The names of Alpine: the libc is libc.musl-x86_64.so.1, the interpreter /lib/ld-musl-x86_64.so.1.
            alpine = f: ''
              patchelf --remove-rpath ${f}
              for n in $(patchelf --print-needed ${f}); do
                case $n in libc.so | libpthread.so*) patchelf --replace-needed $n libc.musl-x86_64.so.1 ${f} ;; esac
              done
            '';
            serviceidLib = pkgs.runCommand "libmagrathea-serviceid-alpine" { nativeBuildInputs = [ pkgs.patchelf ]; } ''
              mkdir -p $out/lib
              cp ${config.legacyPackages.serviceidLibMusl}/lib/libmagrathea-serviceid.so.0 $out/lib/
              chmod u+w $out/lib/libmagrathea-serviceid.so.0
              ${alpine "$out/lib/libmagrathea-serviceid.so.0"}
              patchelf --print-needed $out/lib/libmagrathea-serviceid.so.0
            '';
            abiTest = musl.stdenv.mkDerivation {
              name = "serviceid-abi-test-musl";
              dontUnpack = true;
              nativeBuildInputs = [ pkgs.patchelf ];
              dontPatchELF = true;
              dontStrip = true;
              buildPhase = ''
                $CC -std=gnu11 -Wall -Wextra -Werror -O1 -g -I${config.legacyPackages.serviceidLibMusl}/include \
                  ${../cmd/libmagrathea-serviceid/testdata/abi_test.c} -L${config.legacyPackages.serviceidLibMusl}/lib \
                  -lmagrathea-serviceid -lpthread -o abi_test
              '';
              installPhase = ''
                install -D -m 0755 abi_test $out/bin/abi_test
                install -D -m 0644 ${../cmd/libmagrathea-serviceid/testdata/abi_test.py} $out/share/abi_test.py
              '';
              postFixup = ''
                patchelf --set-interpreter /lib/ld-musl-x86_64.so.1 $out/bin/abi_test
                ${alpine "$out/bin/abi_test"}
                patchelf --print-interpreter --print-needed $out/bin/abi_test
              '';
            };
          in
          pkgs.testers.runNixOSTest (
            import ./tests/spike-musl.nix {
              foreign = import ./tests/lib/foreign.nix { inherit pkgs; };
              inherit serviceidLib abiTest;
              serviceid = config.packages.magrathea-serviceid;
            }
          );
      };
      # VM tests need Linux and KVM. The Nix daemon runs them (ADR-0032).
      checks =
        let
          # Phase 8a (plan 42 §2.5, ADR-0071): the packages on the image of a distribution (nested QEMU in a node).
          pkgFiles = rec {
            foreign = import ./tests/lib/foreign.nix { inherit pkgs; };
            version = pkgs.lib.fileContents ../VERSION;
            # The directory of the package of a build: the first build has "~dev", the second (an update) "~dev2".
            pkgOf =
              format: name: bin: v:
              pkgs.callPackage ./linuxpkg.nix {
                inherit name format;
                bin = bin.override { version = "${version}-dev"; };
                # IDEA-0056 (plan 14): a stub README.md, as the binary of the VM tests has no documentation.
                readme = pkgs.writeText "README.md" "# Magrathea\n\nA package of the VM tests.\n";
                # apk has no "~": a development build is _pre1 (dev) or _pre2 (dev2), before the release.
                version =
                  if format == "apk" then
                    "${version}_pre${if v == "dev" then "1" else "2"}"
                  else
                    "${version}~${v}";
              };
          };
          pkgServerTest =
            name: image: format: selinux: deps:
            pkgs.testers.runNixOSTest (
              import ./tests/pkg-server.nix {
                magratheaModule = ./module.nix;
                magrathea = config.packages.magrathea-nodocs;
                inherit (pkgFiles) foreign;
                inherit name image format selinux deps;
                pkg = {
                  magrathea = pkgFiles.pkgOf format "magrathea" config.packages.magrathea-nodocs "dev";
                  server = pkgFiles.pkgOf format "magrathea-server" config.packages.magrathea-nodocs "dev";
                  update = pkgFiles.pkgOf format "magrathea" config.packages.magrathea-nodocs "dev2";
                  serverUpdate = pkgFiles.pkgOf format "magrathea-server" config.packages.magrathea-nodocs "dev2";
                };
              }
            );
          # Question 444 (release 0.42): a package repository of this build (amd64 and the packages of the roles), signed
          # with a test key as release sign does it; wrong-key.asc is another key for the tests of the refusal.
          repoTest = rec {
            sources = pkgs.lib.concatMap (f: [
              (pkgFiles.pkgOf f "magrathea" config.packages.magrathea-nodocs "dev")
              (pkgFiles.pkgOf f "magrathea-agent" config.packages.magrathea-agent-nodocs "dev")
              (pkgFiles.pkgOf f "magrathea-server" config.packages.magrathea-nodocs "dev")
            ]) [ "deb" "rpm" ]
            # Plan 66 step (h): the packages of the C library (deb and rpm).
            ++ [ config.legacyPackages.serviceidPackages ];
            unsigned = pkgs.callPackage ./repo.nix { } {
              inherit sources;
              time = 1797078245;
              name = "magrathea-test-repo-unsigned";
            };
            # S-278: a second build (another name) must have the same metadata.
            again = pkgs.callPackage ./repo.nix { } {
              inherit sources;
              time = 1797078245;
              name = "magrathea-test-repo-again";
            };
            signed =
              pkgs.runCommand "magrathea-test-repo"
                {
                  nativeBuildInputs = [
                    pkgs.gnupg
                    config.packages.repo-sign
                  ];
                }
                ''
                  export GNUPGHOME=$TMPDIR/gnupg
                  mkdir -m 0700 $GNUPGHOME
                  gpg --batch --passphrase "" --quick-gen-key "Magrathea test repository" ed25519 sign never
                  gpg --armor --export > key.asc
                  GNUPGHOME=$TMPDIR/other && mkdir -m 0700 $GNUPGHOME
                  gpg --batch --passphrase "" --quick-gen-key "Another key" ed25519 sign never
                  gpg --armor --export > wrong-key.asc
                  export GNUPGHOME=$TMPDIR/gnupg
                  cp -r ${unsigned} $out && chmod -R u+w $out
                  magrathea-repo-sign $out key.asc
                  cp wrong-key.asc $out/wrong-key.asc
                  # S-269: the repositories as an attacker who can write gh-pages serves them: signed with another
                  # key, and that key as magrathea-repo.asc.
                  export GNUPGHOME=$TMPDIR/other
                  cp -r ${unsigned} $out/forged && chmod -R u+w $out/forged
                  magrathea-repo-sign $out/forged wrong-key.asc
                '';
          };
          pkgTest =
            name: image: format: selinux: deps:
            pkgs.testers.runNixOSTest (
              import ./tests/pkg.nix {
                magratheaModule = ./module.nix;
                magrathea = config.packages.magrathea-nodocs;
                inherit (pkgFiles) foreign;
                inherit name image format selinux deps;
                serviceidPackages = config.legacyPackages.serviceidPackages;
                serviceidTarball = config.packages.release.serviceidTarballs.amd64;
                serviceid = config.packages.magrathea-serviceid;
                abiTest = ../cmd/libmagrathea-serviceid/testdata/abi_test.py;
                pkg = {
                  magrathea = pkgFiles.pkgOf format "magrathea" config.packages.magrathea-nodocs "dev";
                  agent = pkgFiles.pkgOf format "magrathea-agent" config.packages.magrathea-agent-nodocs "dev";
                  update = pkgFiles.pkgOf format "magrathea" config.packages.magrathea-nodocs "dev2";
                };
              }
            );
        in
        {
        # S-41 (SR-2026-12-02): the module evaluates with both firewall backends when the agent opens the Nebula
        # port (the nftables firewall refuses extraCommands). An evaluation only: the paths of the systems.
        module-firewalls = pkgs.writeText "magrathea-module-firewalls" (
          lib.concatMapStringsSep "\n" (
            nft:
            builtins.unsafeDiscardStringContext
              (inputs.nixpkgs.lib.nixosSystem {
                inherit (pkgs.stdenv.hostPlatform) system;
                modules = [
                  ./module.nix
                  {
                    services.magrathea.package = config.packages.magrathea-nodocs;
                    services.magrathea.agent.enable = true;
                    services.magrathea.agent.nebulaPort = 4243;
                    services.magrathea.agent.openFirewall = [ "192.168.1.0/24" ];
                    networking.nftables.enable = nft;
                    boot.loader.grub.enable = false;
                    fileSystems."/" = { device = "/dev/null"; fsType = "ext4"; };
                    system.stateVersion = "25.11";
                  }
                ];
              }).config.system.build.toplevel.outPath
          ) [ false true ]
        );
        # D-07 (SR-2026-12-02, plan 38): go.mod and go.sum are tidy (`go mod tidy -diff`). The Go modules of the whole
        # module graph come from a fixed-output derivation (update-vendor-hash updates its hash); the check runs offline.
        go-mod-tidy =
          let
            m = config.packages.magrathea;
            env = ''
              export HOME=$TMPDIR GOTOOLCHAIN=local GOFLAGS=-modcacherw
              ${m.postPatch}
            '';
            modules = pkgs.stdenv.mkDerivation {
              name = "magrathea-tidy-gomodcache";
              src = m.fullSrc;
              nativeBuildInputs = [
                m.go
                pkgs.cacert
              ];
              buildPhase = env + ''
                export GOMODCACHE=$out
                go mod tidy
                rm -rf $out/cache/vcs
              '';
              dontInstall = true;
              dontFixup = true;
              outputHashMode = "recursive";
              outputHashAlgo = "sha256";
              # The devshell command update-vendor-hash updates this hash too (after a change of go.mod or go.sum).
              outputHash = "sha256-IMpIdhyn6n2xprwVYhdqwoUhMZgNfDFIusagvFnm278="; # tidy-gomodcache
            };
          in
          pkgs.runCommand "magrathea-go-mod-tidy" { nativeBuildInputs = [ m.go ]; } (
            ''
              mkdir src && cp -r ${m.fullSrc}/. src && chmod -R u+w src && cd src # Go ignores a go.mod in $TMPDIR
            ''
            + env
            + ''
              export GOMODCACHE=${modules} GOPROXY=off GOFLAGS=-mod=mod
              go mod tidy -diff || { echo "go.mod or go.sum is not tidy: run go mod tidy"; exit 1; }
              touch $out
            ''
          );
        # Plan 52 §5.2: level C of Windows runs only with a person (windows-level-c). Its scripts must at least parse:
        # the guided PowerShell script and the script of the host (a placeholder for the binary).
        windows-level-c-scripts =
          let
            host = pkgs.callPackage ./windows/level-c.nix { magratheaWindows = "/magrathea-windows"; };
          in
          pkgs.runCommand "windows-level-c-scripts" { nativeBuildInputs = [ pkgs.powershell ]; } ''
            export HOME=$TMPDIR DOTNET_CLI_TELEMETRY_OPTOUT=1 POWERSHELL_TELEMETRY_OPTOUT=1
            bash -n ${host}
            pwsh -NoProfile -NonInteractive -Command '
              $e = $null
              [System.Management.Automation.Language.Parser]::ParseFile("${./windows/level-c.ps1}", [ref]$null, [ref]$e) | Out-Null
              if ($e) { $e | ForEach-Object { "$($_.Extent.StartLineNumber): $($_.Message)" }; exit 1 }
              "level-c.ps1 parses"'
            touch $out
          '';
        # IDEA-0056 (plan 14): the VM tests use the build without the documentation. It must have the same commands,
        # flags and version as the full build: only magrathea docs and the documentation of magrathea mcp differ.
        nodocs-same-commands =
          let
            full = config.packages.magrathea;
            nodocs = config.packages.magrathea-nodocs;
          in
          pkgs.runCommand "magrathea-nodocs-same-commands" { } ''
            for b in full:${full} nodocs:${nodocs}; do
              d=''${b%%:*}; mkdir $d
              ''${b#*:}/bin/magrathea -h > $d/help 2>&1
              ''${b#*:}/bin/magrathea version > $d/version 2>&1
              ''${b#*:}/bin/magrathea completion bash > $d/completion 2>&1
            done
            diff -ru full nodocs
            ${nodocs}/bin/magrathea docs | grep -q 'README.md'
            touch $out
          '';
        # The notices of the other licenses (internal/notices, `magrathea licenses`): the file agrees with the modules of
        # the vendor directory of the build. After a change of go.mod: update-notices (update-vendor-hash runs it).
        notices-up-to-date =
          let
            m = config.packages.magrathea;
          in
          pkgs.runCommand "magrathea-notices-up-to-date" { nativeBuildInputs = [ m.go ]; } ''
            mkdir src && cp -r ${m.fullSrc}/. src && chmod -R u+w src && cd src
            ${m.postPatch}
            ln -s ${m.goModules} vendor
            export HOME=$TMPDIR GOTOOLCHAIN=local GOFLAGS=-mod=vendor GOCACHE=$TMPDIR/go-cache
            go run ./internal/notices/gen -o $TMPDIR/notices.txt
            if ! diff -u internal/notices/notices.txt $TMPDIR/notices.txt > $TMPDIR/diff; then
              head -n 60 $TMPDIR/diff
              echo "internal/notices/notices.txt does not agree with the modules: run update-notices"
              exit 1
            fi
            touch $out
          '';
        # S-32 (SR-2026-12-02): the Helm chart of the edge selects the image of this release (its appVersion is VERSION).
        helm-version =
          let
            version = lib.fileContents ../VERSION;
            chart = builtins.readFile ../contrib/helm/magrathea-edge/Chart.yaml;
            k8s = builtins.readFile ../contrib/helm/magrathea-k8s/Chart.yaml;
          in
          assert lib.assertMsg (lib.hasInfix "\nversion: ${version}\n" chart && lib.hasInfix "\nappVersion: \"${version}\"" chart)
            "contrib/helm/magrathea-edge/Chart.yaml: version and appVersion must be ${version} (VERSION)";
          assert lib.assertMsg (lib.hasInfix "\nversion: ${version}\n" k8s && lib.hasInfix "\nappVersion: \"${version}\"" k8s)
            "contrib/helm/magrathea-k8s/Chart.yaml: version and appVersion must be ${version} (VERSION)";
          pkgs.writeText "magrathea-helm-version" version;
        # S-44 (SR-2026-12-02): a statement "tested on a phone" of the documentation has its row in the table "Tests
        # outside check" of plans/14 (the release of the statement as the tag, and a phone).
        tested-records =
          let
            files = lib.filter (f: lib.hasSuffix ".md" (toString f)) (lib.filesystem.listFilesRecursive ../doc) ++ [
              ../README.md
            ];
            claims = lib.concatMap (
              f:
              lib.concatMap (
                line:
                let
                  m = builtins.match ".*([Tt]ested on an Android phone [(]release|tested on a phone, release) ([0-9][0-9.]*[0-9]).*" line;
                in
                lib.optional (m != null) {
                  file = baseNameOf (toString f);
                  version = builtins.elemAt m 1;
                }
              ) (lib.splitString "\n" (builtins.readFile f))
            ) files;
            rows = lib.filter (l: lib.hasPrefix "| 20" l && lib.hasInfix "phone" l) (
              lib.splitString "\n" (builtins.readFile ../plans/14-testing.md)
            );
            missing = lib.filter (c: !lib.any (r: lib.hasInfix "v${c.version}" r) rows) claims;
          in
          assert lib.assertMsg (missing == [ ])
            "plans/14 (Tests outside check) has no row for: ${lib.concatMapStringsSep ", " (c: "${c.file} (release ${c.version})") missing}";
          pkgs.writeText "magrathea-tested-records" (toString (lib.length claims));
        # All Go unit tests of the main module, with the vendored dependencies of the package build.
        go-test = config.packages.magrathea.overrideAttrs (old: {
          pname = "magrathea-go-test";
          src = old.passthru.fullSrc; # with mobile/ and the documentation
          doCheck = true;
          checkPhase = ''
            runHook preCheck
            go vet ./...
            # The minimal build magrathea-agent (plan 41 §2.5, P-14): the tag only changes cmd/magrathea.
            go vet -tags magrathea_agent ./cmd/magrathea
            # Plan 51: the code and the tests of macOS compile (the tests run on the Mac: check-darwin).
            GOOS=darwin GOARCH=arm64 go vet ./...
            GOOS=darwin GOARCH=arm64 go vet -tags magrathea_agent ./cmd/magrathea
            # Plan 57 step a: the code and the tests of OpenBSD and FreeBSD compile (the tests run in their VMs: check-bsd).
            for os in openbsd freebsd; do
              GOOS=$os GOARCH=amd64 go vet ./...
              GOOS=$os GOARCH=amd64 go vet -tags magrathea_agent ./cmd/magrathea
            done
            # Plan 52 step a: the code and the tests of Windows compile (mobile/ is the core of Android only).
            GOOS=windows GOARCH=amd64 go vet $(go list ./... | grep -v '/mobile$')
            GOOS=windows GOARCH=amd64 go vet -tags magrathea_agent ./cmd/magrathea
            go test -tags magrathea_agent ./cmd/magrathea
            # The build of the VM tests (plan 14, IDEA-0056): the stub page of the build tag magrathea_nodocs.
            go vet -tags magrathea_nodocs . ./internal/userdocs ./internal/mcp ./cmd/magrathea
            # The names of the checks, also of the slow ones (vm-test k8s-https), for the test that compares the VM tests of
            # doc/ with them (internal/userdocs). Only Linux has the VM tests: on the Mac, the test skips.
            ${lib.optionalString pkgs.stdenv.hostPlatform.isLinux ''
              export MAGRATHEA_NIX_CHECKS="${toString (builtins.attrNames (config.checks // config.legacyPackages.slowChecks))}"
            ''}
            # internal/admin runs about 6 minutes alone; the VM tests of check run at the same time. At most 4 packages at
            # once (-p 4): with one package for each core next to the VM tests, the Raft tests starved and failed on time.
            go test -p 4 -timeout 30m ./...
            # Plan 66 §10, ADR-0098: the C ABI library is the only package with cgo (besides mobile/): its own run,
            # because the build sets CGO_ENABLED=0 (the package has the build tag cgo). The C compiler of stdenv.
            # Only on Linux (the build tag linux): on the Mac (check-darwin), go refuses a package without files.
            if [ "$(go env GOOS)" = linux ]; then
              CGO_ENABLED=1 go vet ./cmd/libmagrathea-serviceid ./cmd/libmagrathea-embed
              CGO_ENABLED=1 go test ./cmd/libmagrathea-serviceid ./cmd/libmagrathea-embed
            fi
            runHook postCheck
          '';
          installPhase = "touch $out";
        });
        # golangci-lint (plan 30): the standard linters, with the configuration .golangci.yml.
        golangci-lint = config.packages.magrathea.overrideAttrs (old: {
          pname = "magrathea-golangci-lint";
          src = old.passthru.fullSrc; # with mobile/ and the documentation
          nativeBuildInputs = (old.nativeBuildInputs or [ ]) ++ [ pkgs.golangci-lint ];
          doCheck = true;
          checkPhase = ''
            runHook preCheck
            cp ${../.golangci.yml} .golangci.yml
            export HOME=$TMPDIR GOLANGCI_LINT_CACHE=$TMPDIR/golangci-lint
            golangci-lint run ./...
            golangci-lint run --build-tags magrathea_agent ./cmd/magrathea # the minimal build (P-14)
            # Plan 66 §10, plan 73 §7: the packages with cgo.
            CGO_ENABLED=1 golangci-lint run ./cmd/libmagrathea-serviceid ./cmd/libmagrathea-embed
            runHook postCheck
          '';
          installPhase = "touch $out";
        });
        # govulncheck (plan 30) with the pinned vulnerability database (nix/vulndb.nix): the called functions of
        # the dependencies and of the standard library of the Go of the build.
        govulncheck = config.packages.magrathea.overrideAttrs (old: {
          pname = "magrathea-govulncheck";
          src = old.passthru.fullSrc; # with mobile/ and the documentation
          nativeBuildInputs = (old.nativeBuildInputs or [ ]) ++ [
            # Built with the Go of the module (the source packages of govulncheck must know its Go version).
            (pkgs.govulncheck.override { buildGoLatestModule = pkgs.buildGoModule.override { go = pkgs.goMagrathea; }; })
            pkgs.unzip
          ];
          doCheck = true;
          checkPhase = ''
            runHook preCheck
            mkdir -p $TMPDIR/vulndb && unzip -q ${pkgs.callPackage ./vulndb.nix { }} -d $TMPDIR/vulndb
            echo "the vulnerability database of: $(cat $TMPDIR/vulndb/index/db.json)" # E-03
            export HOME=$TMPDIR
            govulncheck -db file://$TMPDIR/vulndb ./...
            govulncheck -db file://$TMPDIR/vulndb -tags magrathea_agent ./cmd/magrathea # the minimal build (P-14)
            # S-543: the cgo package of the C ABI library (./... leaves it out: CGO_ENABLED=0). The C compiler of stdenv.
            CGO_ENABLED=1 govulncheck -db file://$TMPDIR/vulndb ./cmd/libmagrathea-serviceid ./cmd/libmagrathea-embed
            # S-183: the code of macOS (other files and modules than Linux).
            GOOS=darwin govulncheck -db file://$TMPDIR/vulndb ./cmd/magrathea
            GOOS=darwin govulncheck -db file://$TMPDIR/vulndb -tags magrathea_agent ./cmd/magrathea
            # Plan 57: the code of OpenBSD and FreeBSD (the files of their build tags and of Nebula).
            for os in openbsd freebsd; do
              GOOS=$os govulncheck -db file://$TMPDIR/vulndb ./cmd/magrathea
              GOOS=$os govulncheck -db file://$TMPDIR/vulndb -tags magrathea_agent ./cmd/magrathea
            done
            # Plan 52: the code of Windows (wintun, the files of its build tags and of Nebula).
            GOOS=windows govulncheck -db file://$TMPDIR/vulndb ./cmd/magrathea
            GOOS=windows govulncheck -db file://$TMPDIR/vulndb -tags magrathea_agent ./cmd/magrathea
            runHook postCheck
          '';
          installPhase = "touch $out";
        });
        # A short run of the fuzz targets (plan 30): the commands of the state machine and the snapshot restore. The
        # seeds also run in go-test. Two workers: the other checks run at the same time.
        fuzz = config.packages.magrathea.overrideAttrs (old: {
          pname = "magrathea-fuzz";
          src = old.passthru.fullSrc; # with mobile/ and the documentation
          doCheck = true;
          checkPhase = ''
            runHook preCheck
            # -fuzzminimizetime: with the default (60 s), a short run uses all its time for the first new inputs.
            go test -run XXX -parallel 2 -fuzz "^FuzzApply$" -fuzztime 30s -fuzzminimizetime 10x ./internal/fsm
            go test -run XXX -parallel 2 -fuzz FuzzApplyEntry -fuzztime 15s -fuzzminimizetime 10x ./internal/fsm
            go test -run XXX -parallel 2 -fuzz "^FuzzRestore$" -fuzztime 30s -fuzzminimizetime 10x ./internal/raftnode
            # E-04 (SR-2026-12-02): the parsers of the texts that another person gives (a join, a node request, a root
            # request).
            go test -run XXX -parallel 2 -fuzz "^FuzzParse$" -fuzztime 10s -fuzzminimizetime 10x ./internal/joindesc
            go test -run XXX -parallel 2 -fuzz "^FuzzParse$" -fuzztime 10s -fuzzminimizetime 10x ./internal/nodejoin
            go test -run XXX -parallel 2 -fuzz "^FuzzParseRequest$" -fuzztime 10s -fuzzminimizetime 10x ./internal/rootsign
            # E-07 (SR-2026-12-02b): the targets that ran only their seeds, and the parsers of the identity rules and
            # of the files of the device (dns.json, routing.json, the Nebula configuration of a server).
            go test -run XXX -parallel 2 -fuzz "^FuzzParse$" -fuzztime 5s -fuzzminimizetime 10x ./internal/policy
            go test -run XXX -parallel 2 -fuzz "^FuzzAppend$" -fuzztime 5s -fuzzminimizetime 10x ./internal/manifest
            go test -run XXX -parallel 2 -fuzz "^FuzzBase45$" -fuzztime 5s -fuzzminimizetime 10x ./internal/joindesc
            go test -run XXX -parallel 2 -fuzz "^FuzzParseRequestHeader$" -fuzztime 5s -fuzzminimizetime 10x ./internal/sign
            go test -run XXX -parallel 2 -fuzz "^FuzzVerify$" -fuzztime 5s -fuzzminimizetime 10x ./internal/sign
            # Plan 44 §3.7: the parser of a backup file (the operator of a target can change a file).
            go test -run XXX -parallel 2 -fuzz "^FuzzBackupFileHeader$" -fuzztime 5s -fuzzminimizetime 10x ./internal/backup
            # E-03 (SR-2026-12-05b): the text of a document (plan 47).
            go test -run XXX -parallel 2 -fuzz "^FuzzDocumentText$" -fuzztime 5s -fuzzminimizetime 10x ./internal/fsm
            # Plan 43 §11: the network document (the server nodes parse the documents of proposers).
            go test -run XXX -parallel 2 -fuzz "^FuzzNetworkDocument$" -fuzztime 5s -fuzzminimizetime 10x ./internal/netdoc
            # Plan 56 §5.2: the ServiceAccount tokens of a Kubernetes cluster (an unauthenticated input of a node).
            go test -run XXX -parallel 2 -fuzz "^FuzzVerify$" -fuzztime 5s -fuzzminimizetime 10x ./internal/k8stoken
            # Plan 58 §4: the wg-quick file of a WireGuard peer (wg-quick runs keys such as PostUp as root).
            go test -run XXX -parallel 2 -fuzz "^FuzzFile$" -fuzztime 5s -fuzzminimizetime 10x ./internal/wgconf
            # Plan 60 §3.3: the reader of a CA certificate (an admin gives it; each node and each agent reads it).
            go test -run XXX -parallel 2 -fuzz "^FuzzParse$" -fuzztime 5s -fuzzminimizetime 10x ./internal/cacert
            # Plan 64 §8: the reader of the identity of the caller (a backend reads it from the proxy of a service).
            go test -run XXX -parallel 2 -fuzz "^FuzzReadHeader$" -fuzztime 5s -fuzzminimizetime 10x ./pkg/serviceid
            # Plan 66 §5: the verifier of the signed identity (a backend on a TCP port reads it from each pod).
            go test -run XXX -parallel 2 -fuzz "^FuzzVerify$" -fuzztime 5s -fuzzminimizetime 10x ./pkg/serviceid/signed
            # Plan 65 §10: the check of a report of a device (an input of a client).
            go test -run XXX -parallel 2 -fuzz "^FuzzCheck$" -fuzztime 5s -fuzzminimizetime 10x ./internal/reports
            # S-568: the reader of the durations and limits of the frontends (an input of an admin or an MCP client).
            go test -run XXX -parallel 2 -fuzz "^FuzzParseDuration$" -fuzztime 5s -fuzzminimizetime 10x ./internal/admin
            # Plan 77 §4.1: the identity of the caller from the certificate of the tunnel (a differential check with the
            # table of today).
            go test -run XXX -parallel 2 -fuzz "^FuzzFromCert$" -fuzztime 10s -fuzzminimizetime 10x ./internal/callertable
            # E-06 (SR-2027-01-02): the batch of a gatekeeper, the proof of a device ID (another system verifies it),
            # and the signed identity for a backend on the host of the proxy.
            go test -run XXX -parallel 2 -fuzz "^FuzzGatekeeperBatch$" -fuzztime 5s -fuzzminimizetime 10x ./internal/fsm
            go test -run XXX -parallel 2 -fuzz "^FuzzVerifyProof$" -fuzztime 5s -fuzzminimizetime 10x ./pkg/deviceproof
            go test -run XXX -parallel 2 -fuzz "^FuzzVerifyHost$" -fuzztime 5s -fuzzminimizetime 10x ./pkg/serviceid/signed
            for p in identity zone gateway nebulacfg; do
              go test -run XXX -parallel 2 -fuzz "^FuzzParse$" -fuzztime 5s -fuzzminimizetime 10x ./internal/$p
            done
            runHook postCheck
          '';
          installPhase = "touch $out";
        });
        # E-06 (SR-2027-01-02): each fuzz target of the repository is in the list of fuzz-long (nix/devshells.nix).
        fuzz-targets = pkgs.runCommand "fuzz-targets" { src = config.packages.magrathea.passthru.fullSrc; } ''
          grep -rno '^func Fuzz[A-Za-z0-9_]*(' --include='*_test.go' $src |
            sed -E "s|^$src/(.*)/[^/]*:[0-9]+:func (Fuzz[A-Za-z0-9_]*)\($|\1 \2|" | sort > targets
          n=$(wc -l < targets)
          [ "$n" -ge 30 ] || { echo "only $n fuzz targets found"; exit 1; }
          bad=""
          while read -r t; do
            grep -qF "\"$t\"" ${./devshells.nix} || { echo "not in the list of fuzz-long: $t"; bad=1; }
          done < targets
          [ -z "$bad" ] || exit 1
          echo "$n fuzz targets, all in the list of fuzz-long"
          touch $out
        '';
        # No tracked file is in a directory .cache (the caches of the devshell): the source of the flake has only the
        # files that git tracks.
        no-tracked-cache = pkgs.runCommand "no-tracked-cache" { } ''
          found=$(find ${inputs.self} -name .cache)
          if [ -n "$found" ]; then
            echo "a tracked path has the component .cache: $found"
            exit 1
          fi
          touch $out
        '';
        gen-up-to-date =
          pkgs.runCommand "gen-up-to-date"
            {
              nativeBuildInputs = [
                pkgs.buf
                pkgs.protoc-gen-go
                pkgs.protoc-gen-connect-go
              ];
            }
            ''
              cp -r ${../proto} proto && chmod -R u+w proto
              (cd proto && HOME=$TMPDIR buf generate)
              diff -r ${../gen} gen || { echo "gen/ is not up to date: run gen-proto"; exit 1; }
              touch $out
            '';
        # The vendor directory of the build has the patched Nebula. It is a fixed-output derivation: when a patch
        # changes and vendorHash stays, a store that has the old output uses it without a build, and the binaries do
        # not have the patch (v0.53.0 did not have the patch 0002). Each file of the vendored Nebula must be equal to
        # the file of the patched source; else run update-vendor-hash.
        vendor-nebula-patched =
          let
            m = config.packages.magrathea;
          in
          pkgs.runCommand "magrathea-vendor-nebula-patched" { } ''
            vendored=${m.goModules}/github.com/slackhq/nebula
            test -d "$vendored"
            n=0
            while IFS= read -r f; do
              n=$((n + 1))
              if ! cmp -s "$vendored/$f" "${config.packages.nebula.src}/$f"; then
                diff -u "${config.packages.nebula.src}/$f" "$vendored/$f" | head -n 20 || true
                echo "the vendored Nebula differs from the patched source in $f: run update-vendor-hash"
                exit 1
              fi
            done < <(cd "$vendored" && find . -type f -name '*.go')
            test "$n" -gt 0
            echo "vendored Nebula: $n files equal to the patched source"
            touch $out
          '';
        # The patches of Nebula (third_party/patches/nebula, ADR-0040) apply to the pinned release, and their tests and
        # the firewall tests of Nebula pass.
        nebula-patches = config.packages.nebula.overrideAttrs {
          pname = "nebula-patches";
          subPackages = [ "." ];
          doCheck = true;
          checkPhase = ''
            runHook preCheck
            go test -count=1 -run 'ConntrackDenied|Firewall|Conntrack' .
            go test -count=1 -v -run 'AcceptedKeepalive|TestService$' ./service
            runHook postCheck
          '';
          installPhase = "touch $out";
        };
        # F46 of plan 30: for each patch, at least one of the tests that it adds must fail on the unpatched upstream
        # release (the tests must compile there; some tests of a patch guard behavior that must not change, and
        # pass there). When a new Nebula release fixes the bug, all tests of the patch pass and this check fails:
        # remove the patch (third_party/README.md).
        nebula-patches-needed =
          let
            patchFiles = lib.filesystem.listFilesRecursive ../third_party/patches/nebula;
            testsOnly = map (
              p:
              pkgs.runCommand "tests-of-${baseNameOf p}" { nativeBuildInputs = [ pkgs.patchutils ]; } ''
                filterdiff -i '*_test.go' ${p} > $out
              ''
            ) patchFiles;
          in
          config.packages.nebula.overrideAttrs {
            pname = "nebula-patches-needed";
            src = pkgs.applyPatches {
              name = "nebula-upstream-with-the-tests-of-the-patches";
              src = config.packages.nebula.upstream;
              patches = testsOnly;
            };
            subPackages = [ "." ];
            doCheck = true;
            checkPhase = ''
              runHook preCheck
              for p in ${lib.concatStringsSep " " patchFiles}; do
                patch=$(basename "$p")
                patch=''${patch#*-} # without the hash of the store path
                # The packages of the test files of the patch (the root: ".").
                pkgs=$(grep -h '^+++ b/.*_test\.go' "$p" | sed -e 's|^+++ b/||' -e 's|[[:space:]].*||' |
                  sed -e 's|/[^/]*$||' -e 's|^[^/]*\.go$|.|' -e 's|^\([^.]\)|./\1|' | sort -u)
                test -n "$pkgs"
                go test -count=1 -run '^$' $pkgs # the tests of the patch compile on the upstream release
                names=$(grep -h '^+func Test' "$p" | sed 's/^+func \(Test[A-Za-z0-9_]*\).*/\1/')
                test -n "$names"
                failing=""
                for n in $names; do
                  if ! go test -count=1 -run "^$n\$" $pkgs > /dev/null 2>&1; then
                    failing="$failing $n"
                  fi
                done
                if [ -z "$failing" ]; then
                  echo "$patch: each of its tests passes on the unpatched Nebula ${config.packages.nebula.version}:"
                  echo "upstream fixed the bug; remove the patch (third_party/README.md)"
                  exit 1
                fi
                echo "$patch: still necessary; these tests fail on the unpatched Nebula:$failing"
              done
              runHook postCheck
            '';
            installPhase = "touch $out";
          };
        # The Helm chart of the edge (release 0.22): lint, and a render with example values.
        helm-lint = pkgs.runCommand "helm-lint" { nativeBuildInputs = [ pkgs.kubernetes-helm ]; } ''
          export HOME=$TMPDIR
          cp -r ${../contrib/helm/magrathea-edge} chart
          chmod -R u+w chart
          cat > values.yaml <<'EOF'
          image: { repository: registry.example.org/magrathea-edge, unpinned: true }
          config:
            hosts: [ { name: join.example.org } ]
            networks: [ { host: join.example.org, network: prod, fingerprint: "00", listed: true } ]
            proxy: { trusted: [ 10.0.0.0/8 ] }
          ingress: { enabled: true, className: nginx }
          EOF
          helm lint --strict -f values.yaml chart
          helm template test -f values.yaml chart > out.yaml
          grep -q 'mode: proxy' out.yaml
          grep -q 'listen: :8080' out.yaml
          grep -q 'replicas: 1' out.yaml
          grep -q 'kind: NetworkPolicy' out.yaml
          grep -q 'egress: \[\]' out.yaml
          # The HTTPRoute instead of the Ingress; both: an error.
          helm template test -f values.yaml --set ingress.enabled=false --set httpRoute.enabled=true \
            --set 'httpRoute.parentRefs[0].name=public' chart > route.yaml
          grep -q 'kind: HTTPRoute' route.yaml
          grep -q 'request: "90s"' route.yaml
          if grep -q 'kind: Ingress' route.yaml; then echo "an Ingress with the HTTPRoute"; exit 1; fi
          if helm template test -f values.yaml --set httpRoute.enabled=true --set 'httpRoute.parentRefs[0].name=public' \
            chart > /dev/null 2>&1; then echo "the chart renders an Ingress and an HTTPRoute"; exit 1; fi
          helm lint --strict -f values.yaml --set ingress.enabled=false --set httpRoute.enabled=true \
            --set 'httpRoute.parentRefs[0].name=public' chart
          # Question 455: the default image is the image of the release on ghcr.io; a digest pins it; a wrong digest
          # and an empty repository are errors.
          # S-319: without a digest the chart renders only with image.unpinned=true.
          grep -v '^image:' values.yaml > noimage.yaml
          if helm template test -f noimage.yaml chart > /dev/null 2>&1; then
            echo "the chart renders an image without a digest"; exit 1
          fi
          helm template test -f noimage.yaml --set image.unpinned=true chart |
            grep -q 'image: "ghcr.io/scm2342/magrathea-edge:[0-9]' || { echo "the default image is not on ghcr.io"; exit 1; }
          d=sha256:$(printf '%064d' 7)
          helm lint --strict -f noimage.yaml --set image.digest=$d chart
          helm template test -f noimage.yaml --set image.digest=$d chart | grep -q "image: \"ghcr.io/scm2342/magrathea-edge@$d\"" ||
            { echo "the digest does not pin the image"; exit 1; }
          if helm template test -f noimage.yaml --set image.digest=sha256:abc chart > /dev/null 2>&1; then
            echo "the chart renders a wrong digest"; exit 1
          fi
          if helm template test -f values.yaml --set image.repository= chart > /dev/null 2>&1; then
            echo "the chart renders without an image"; exit 1
          fi
          # ADR-0064 (release 0.31): one replica has no peers; two replicas have the headless Service, the Secret,
          # the peer rules of the NetworkPolicy, the PDB, the peers of the configuration.
          for k in 'kind: Secret' 'clusterIP: None' 'kind: PodDisruptionBudget' 'peers:' 'podAntiAffinity'; do
            if grep -q "$k" out.yaml; then echo "one replica with $k"; exit 1; fi
          done
          helm lint --strict -f values.yaml --set replicaCount=2 chart
          helm template test -f values.yaml --set replicaCount=2 chart > two.yaml
          for k in 'replicas: 2' 'kind: Secret' 'clusterIP: None' 'kind: PodDisruptionBudget' 'key_file: /etc/magrathea-peer/key' \
            'addresses: test-peers.default.svc.cluster.local' 'port: 8444' 'podAntiAffinity' 'type: RollingUpdate'; do
            grep -q "$k" two.yaml || { echo "two replicas without $k"; exit 1; }
          done
          if grep -q 'egress: \[\]' two.yaml; then echo "two replicas without egress to the peers"; exit 1; fi
          # S-67: DNS only to the CoreDNS of the cluster; S-62: a Secret of the admin, and then no Secret of the chart.
          grep -q 'k8s-app: kube-dns' two.yaml || { echo "two replicas: DNS egress to each address"; exit 1; }
          helm template test -f values.yaml --set replicaCount=2 --set peers.existingSecret=my-peer-key chart > own.yaml
          grep -q 'secretName: my-peer-key' own.yaml || { echo "existingSecret is not used"; exit 1; }
          if grep -q 'kind: Secret' own.yaml; then echo "a Secret of the chart with existingSecret"; exit 1; fi
          # cert-manager (release 0.31): the annotation of the issuer on the Ingress.
          helm template test -f values.yaml --set certManager.issuer=letsencrypt chart | grep -q 'cert-manager.io/cluster-issuer: "letsencrypt"'
          helm template test -f values.yaml --set certManager.issuer=le --set certManager.kind=Issuer chart | grep -q 'cert-manager.io/issuer: "le"'
          # Release 0.47 (plan 56 §10): the chart of the Kubernetes operator.
          cp -r ${../contrib/helm/magrathea-k8s} k8s
          chmod -R u+w k8s
          cat > k8s.yaml <<'EOF'
          magrathea:
            network:
              id: net_01J
              fingerprint: "abababababababababababababababababababababababababababababababab"
              endpoints: [ "https://192.0.2.1:4433" ]
              pins: [ "abababababababababababababababababababababababababababababababab" ]
            cluster: k8c_01J
            audience: "magrathea:net_01J"
          EOF
          d=sha256:$(printf '%064d' 7)
          helm lint --strict -f k8s.yaml --set image.digest=$d k8s
          helm template t -n magrathea-system -f k8s.yaml --set image.digest=$d k8s > k8s-out.yaml
          for k in 'image: "ghcr.io/scm2342/magrathea-k8s@'$d'"' 'args: \["k8s", "operator"' 'audience: "magrathea:net_01J"' \
            'expirationSeconds: 600' 'readOnlyRootFilesystem: true' 'runAsNonRoot: true' 'kind: ClusterRole$' \
            'name: system:service-account-issuer-discovery' 'cluster: "k8c_01J"' 'resources: \[services/status\]\|- services/status' \
            'policyTypes: \[Ingress\]' 'name: magrathea-operator' 'magrathea-identity'; do
            grep -q "$k" k8s-out.yaml || { echo "the k8s chart without $k"; exit 1; }
          done
          # S-523 (SR-2026-12-25): the operator removes the ConfigMap magrathea-identity: delete only on this name.
          awk '/^  - apiGroups:/ { if (r) printf "%s", b; b = ""; r = 0 } /^[^ ]/ { if (r) printf "%s", b; b = ""; r = 0 }
            { b = b $0 "\n" } /- magrathea-identity$/ { r = 1 } END { if (r) printf "%s", b }' k8s-out.yaml > cm-rule.txt
          cat cm-rule.txt
          for k in '- configmaps$' '- delete$' '- get$' '- patch$' '- update$'; do
            grep -q -- "$k" cm-rule.txt || { echo "the rule of the ConfigMap magrathea-identity without $k"; exit 1; }
          done
          [ "$(grep -c -- '- delete$' k8s-out.yaml)" = 1 ] || { echo "delete outside the rule of magrathea-identity"; exit 1; }
          # The proxies use the image of the operator; memory: no rights of Secrets.
          grep -q 'image: "ghcr.io/scm2342/magrathea-k8s@'$d'"' k8s-out.yaml
          if grep -q 'resources: \[secrets\]' k8s-out.yaml; then echo "keys memory with rights of Secrets"; exit 1; fi
          # S-346, S-354 (SR-2026-12-15): no EndpointSlices with keys memory (only Services with a selector).
          if grep -q 'endpointslices' k8s-out.yaml; then echo "keys memory with rights of EndpointSlices"; exit 1; fi
          helm template t -n magrathea-system -f k8s.yaml --set image.digest=$d --set 'namespaces={tools}' k8s > k8s-ns.yaml
          if grep -q 'namespace: default' k8s-ns.yaml; then echo "keys memory with a Role in default"; exit 1; fi
          helm template t -n magrathea-system -f k8s.yaml --set image.digest=$d --set proxyKeys=secret \
            --set 'namespaces={tools,web}' k8s > k8s-secret.yaml
          for k in 'resources: \[secrets\]' 'rolebindings' 'namespace: tools' 'namespace: web' 'namespace: default'; do
            grep -q "$k" k8s-secret.yaml || { echo "the k8s chart (secret, namespaces) without $k"; exit 1; }
          done
          if grep -q '^kind: ClusterRole$' k8s-secret.yaml; then echo "namespaces with a ClusterRole"; exit 1; fi
          # S-354: in default only the Role of the EndpointSlices (the API server), not the Role of the Services.
          if grep -B1 'namespace: default' k8s-secret.yaml | grep -q -- '-services$'; then
            echo "keys secret with the Role of the Services in default"; exit 1
          fi
          grep -B1 'namespace: default' k8s-secret.yaml | grep -q -- '-endpoints$' || { echo "no Role of the EndpointSlices"; exit 1; }
          # The errors: no digest, a wrong digest, no values of the network, another audience, another key mode.
          for bad in "" "--set image.digest=sha256:abc" "--set image.digest=$d --set magrathea.cluster=" \
            "--set image.digest=$d --set magrathea.audience=other" "--set image.digest=$d --set proxyKeys=disk"; do
            if helm template t -f k8s.yaml $bad k8s > /dev/null 2>&1; then echo "the k8s chart renders with: $bad"; exit 1; fi
          done
          helm template t -f k8s.yaml --set image.unpinned=true k8s | grep -q 'image: "ghcr.io/scm2342/magrathea-k8s:[0-9]'
          # Plan 59 §3.4: the Gateway API only with gatewayAPI.enabled (read only, the Events of the routes).
          for k in 'gateway.networking.k8s.io' 'httproutes' '\- events$\|resources: \[events\]' 'gatewayclasses'; do
            if grep -q "$k" k8s-out.yaml; then echo "the k8s chart without gatewayAPI.enabled has $k"; exit 1; fi
          done
          grep -q 'api: false' k8s-out.yaml || { echo "the configuration without gateway.api false"; exit 1; }
          helm lint --strict -f k8s.yaml --set image.digest=$d --set gatewayAPI.enabled=true k8s
          helm template t -n magrathea-system -f k8s.yaml --set image.digest=$d --set gatewayAPI.enabled=true k8s > k8s-gw.yaml
          for k in 'api: true' 'name_label: "gateway.envoyproxy.io/owning-gateway-name"' '- httproutes' '- grpcroutes' \
            '- tlsroutes' 'resources: \[gatewayclasses\]' '- events'; do
            grep -q -- "$k" k8s-gw.yaml || { echo "the k8s chart with gatewayAPI.enabled without $k"; exit 1; }
          done
          # The rules of the Gateway API (from the group to the next rule) have only get, list and watch.
          awk '/gateway.networking.k8s.io/ { r = 1; next } /apiGroups/ { r = 0 } r' k8s-gw.yaml > gw-rules.txt
          grep -q 'watch' gw-rules.txt || { echo "no rules of the Gateway API"; exit 1; }
          if grep -q 'create\|update\|patch\|delete' gw-rules.txt; then
            echo "the k8s chart can change objects of the Gateway API"; cat gw-rules.txt; exit 1
          fi
          touch $out
        '';
        # check-status (nix/check-log.py): nix sends the stop of a build late (when the builds that need it are done), so
        # the count of the running builds comes from the progress of nix, and the list has only that many: the last ones.
        check-log-rules = pkgs.runCommand "check-log-rules" { } ''
          ev() { printf '@nix %s\n' "$1"; }
          {
            ev '{"action":"start","id":1,"type":104}'
            for i in 10 11 12 13 14 15 16 17; do
              ev "{\"action\":\"start\",\"id\":$i,\"type\":105,\"fields\":[\"/nix/store/00000000000000000000000000000000-b$i.drv\"]}"
            done
            ev '{"action":"result","id":1,"type":105,"fields":[2,20,6,0]}'
            sleep 2 # the status while the check runs; at the end no build runs
          } | ${pkgs.python3}/bin/python3 ${./check-log.py} log status >/dev/null &
          sleep 1
          cat status
          grep -q '^builds: 6 running' status || { echo "not the running builds of nix"; exit 1; }
          n=$(grep -c '  b1[0-9]$' status)
          [ "$n" -eq 6 ] || { echo "$n builds in the list, not 6"; exit 1; }
          if grep -qE '  b1[01]$' status; then echo "the oldest builds in the list"; exit 1; fi
          wait
          grep -q '^builds: 0 running' status || { echo "builds run after the end"; exit 1; }
          touch $out
        '';
        # check-remote (nix/check-remote.sh) with a stub of nix: a failed remote build fails the command; success needs
        # each output of the checks in the remote store (nix flake check with --store built nothing there and passed).
        check-remote-rules = pkgs.runCommand "check-remote-rules" { } ''
          mkdir bin
          cat > bin/nix <<'EOF'
          #!${pkgs.runtimeShell}
          ev() { printf '@nix %s\n' "$1" >&2; }
          a=/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
          case "$1" in
            eval) echo "{\"a\":\"$a-a\",\"b\":\"$a-b\"}" ;;
            copy) echo "$*" > "$TMPDIR/copy" ;; # the derivations before the build
            *)
              echo "$*" > "$TMPDIR/args"
              case $(cat "$TMPDIR/scenario") in
                fail)
                  ev "{\"action\":\"start\",\"id\":7,\"type\":105,\"text\":\"building '$a-b.drv' on 'ssh-ng://test'\",\"fields\":[\"$a-b.drv\",\"\",1,1]}"
                  ev "{\"action\":\"msg\",\"level\":0,\"msg\":\"error: builder for '$a-b.drv' failed with exit code 1\"}"
                  exit 1 ;;
                nothing) ;; # the old check-remote (nix flake check) printed "all checks passed!" here
                ok)
                  for i in 1 2; do
                    ev "{\"action\":\"start\",\"id\":$i,\"type\":105,\"text\":\"building '$a-$i.drv' on 'ssh-ng://test'\",\"fields\":[\"$a-$i.drv\",\"\",1,1]}"
                    ev "{\"action\":\"stop\",\"id\":$i}"
                  done ;;
              esac ;;
          esac
          EOF
          cat > bin/nix-store <<'EOF'
          #!${pkgs.runtimeShell}
          # --check-validity --print-invalid: the outputs that the store does not have.
          [ "$(cat "$TMPDIR/scenario")" = ok ] || for p in "$@"; do case "$p" in /nix/store/*) echo "$p" ;; esac; done
          EOF
          chmod +x bin/*
          export PATH=$PWD/bin:$PATH PRJ_ROOT=$PWD MAGRATHEA_REMOTE_STORE=ssh-ng://test
          run() {
            echo "$1" > "$TMPDIR/scenario"
            rc=0
            ${config.legacyPackages.checkRemote}/bin/check-remote > out 2>&1 || rc=$?
            echo "== $1: exit $rc"; cat out; cat .cache/check/status.txt
          }
          run fail
          [ "$rc" -ne 0 ] || { echo "a failed remote build passed"; exit 1; }
          grep -q '^exit code: 1$' .cache/check/status.txt || { echo "no exit code in the status"; exit 1; }
          grep -q '^  aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-b$\|^  b$' .cache/check/status.txt || { echo "no failed build in the status"; exit 1; }
          run nothing
          [ "$rc" -ne 0 ] || { echo "passed without the outputs in the remote store"; exit 1; }
          if grep -q 'each output is in the store' out; then echo "success text without the outputs in the remote store"; exit 1; fi
          grep -q "$(printf '%s' /nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-a)" out || { echo "the missing outputs are not named"; exit 1; }
          run ok
          [ "$rc" -eq 0 ] || { echo "the remote builds passed, the command failed"; exit 1; }
          grep -q 'check-remote: 2 checks; each output is in the store ssh-ng://test' out || { echo "no success text"; exit 1; }
          grep -q '^builds: 0 running, 2 finished, 0 failed' .cache/check/status.txt || { echo "not 2 remote builds"; exit 1; }
          grep -q -- '--store ssh-ng://test' "$TMPDIR/args" || { echo "not the remote store"; exit 1; }
          grep -q -- "--derivation --to ssh-ng://test $(printf '%s' /nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa)-a" "$TMPDIR/copy" ||
            { echo "the derivations are not copied to the remote store"; exit 1; }
          grep -q '\.#checks\.${pkgs.stdenv.hostPlatform.system}\.a .*\.#checks\.${pkgs.stdenv.hostPlatform.system}\.b' "$TMPDIR/args" ||
            { echo "not each check as an attribute"; exit 1; }
          touch $out
        '';
        # The Maven lock of the Android app has only files that do not change upstream: no indexes of a repository
        # (group-index.xml, master-index.xml, maven-metadata.xml) and no snapshot (the Play SDK index of lint). A pinned
        # index gets a new hash when Google publishes a new version: the build fails on a store without the old file.
        android-deps-immutable = pkgs.runCommand "android-deps-immutable" { nativeBuildInputs = [ pkgs.jq ]; } ''
          bad=$(jq -r 'to_entries[] | select(.key | startswith("https://")) | .key as $r | .value | to_entries[]
            | select(.key | test("(^|/)(group-index|master-index|maven-metadata)$|/snapshot$|-SNAPSHOT"))
            | "\($r)/\(.key)"' ${./android-deps.json})
          if [ -n "$bad" ]; then
            echo "nix/android-deps.json pins files that change upstream:"
            echo "$bad"
            exit 1
          fi
          touch $out
        '';
        # S-65 (SR-2026-12-02b): the rule of the long tests of `release sign` (both tests, only "passed", the last two
        # minor releases); E-03: the date of the vulnerability database.
        release-tool-rules =
          let
            tool = pkgs.writeShellApplication {
              name = "release";
              runtimeInputs = [
                pkgs.coreutils
                pkgs.gnugrep
                pkgs.gnused
                pkgs.gawk
                pkgs.minisign
                pkgs.gnupg
                pkgs.diffutils
                pkgs.findutils
                pkgs.skopeo
                pkgs.jq
              ];
              text = builtins.readFile ./release-tool.sh;
            };
          in
          pkgs.runCommand "release-tool-rules" { nativeBuildInputs = [ pkgs.gnupg pkgs.gawk pkgs.git ]; } ''
            table() {
              printf '## Runs of the long tests\n\n| Date | Version | Commit | Test | Duration | Result |\n|---|---|---|---|---|---|\n'
              printf '%s\n' "$@"
              printf '\n## Records\n'
            }
            ok() { table "$@" > t.md; ${tool}/bin/release check-long-tests t.md 0.31.0 || { echo "refused: $*"; exit 1; }; }
            no() { table "$@" > t.md; if ${tool}/bin/release check-long-tests t.md 0.31.0 2>/dev/null; then echo "accepted: $*"; exit 1; fi; }
            f='| 2026-12-03 | v0.31.0 | abc1234 | fuzz-long | 1h | passed |'
            c='| 2026-12-03 | v0.31.0 | abc1234 | vm-test chaos | 40 min | passed |'
            ok "$f" "$c"
            ok '| 2026-11-30 | v0.29.0 | abc1234 | fuzz-long | 1h | passed |' "$c"
            no "$f"
            no "$c"
            no '| 2026-12-03 | v0.31.0 | abc1234 | fuzz-long | 2 s | failed: FuzzParse |' "$c"
            no '| 2026-11-30 | v0.28.0 | abc1234 | fuzz-long | 1h | passed |' "$c"
            no
            # Question 297: the long tests guard release sign from 1.0.0 on; before it they are only recorded.
            if ${tool}/bin/release long-tests-required 0.33.0; then echo "required before 1.0"; exit 1; fi
            ${tool}/bin/release long-tests-required 1.0.0 || { echo "not required for 1.0.0"; exit 1; }
            ${tool}/bin/release long-tests-required v1.2.3 || { echo "not required for v1.2.3"; exit 1; }
            # E-03: the date of the vulnerability database, at most 30 days before the commit.
            printf '# modified: 2026-11-24T15:56:00Z\n' > v.nix
            ${tool}/bin/release check-vulndb v.nix 2026-12-20T10:00:00+01:00 || { echo "refused a recent database"; exit 1; }
            if ${tool}/bin/release check-vulndb v.nix 2027-01-10T10:00:00+01:00 2>/dev/null; then echo "accepted an old database"; exit 1; fi
            printf '{ fetchurl }: fetchurl { }\n' > none.nix
            if ${tool}/bin/release check-vulndb none.nix 2026-12-20T10:00:00+01:00 2>/dev/null; then echo "accepted no date"; exit 1; fi
            # Plan 42 step e: the release build is complete (the tarballs, the SBOMs, the packages, SHA256SUMS) ...
            ${tool}/bin/release check-dist ${config.packages.release} ${pkgs.lib.fileContents ../VERSION}
            # ... and the rule refuses a missing package and a package without its line in SHA256SUMS.
            cp -r ${config.packages.release} d && chmod -R u+w d
            rm d/$(cd d && ls *.apk | head -n 1)
            if ${tool}/bin/release check-dist d ${pkgs.lib.fileContents ../VERSION} 2>/dev/null; then echo "accepted a missing apk"; exit 1; fi
            # Question 455: the OCI layout of the edge image has the digest of its manifest and the label source; the
            # rule refuses another digest; a copy with --preserve-digests (as the push to ghcr.io) keeps the digest.
            v=${pkgs.lib.fileContents ../VERSION}
            oci=${config.packages.edge-image-oci}
            ${tool}/bin/release check-image $oci $oci/digest $v
            printf 'sha256:%064d\n' 0 > bad.digest
            if ${tool}/bin/release check-image $oci bad.digest $v 2>/dev/null; then echo "accepted another digest"; exit 1; fi
            printf 'sha256:abc\n' > short.digest
            if ${tool}/bin/release check-image $oci short.digest $v 2>/dev/null; then echo "accepted a short digest"; exit 1; fi
            HOME=$TMPDIR ${pkgs.skopeo}/bin/skopeo --insecure-policy --tmpdir $TMPDIR copy --preserve-digests \
              oci:$oci/oci:$v oci:copy:$v
            got="sha256:$(${pkgs.skopeo}/bin/skopeo --insecure-policy inspect --raw oci:copy:$v | sha256sum | cut -d' ' -f1)"
            [ "$got" = "$(cat $oci/digest)" ] || { echo "the copy has the digest $got"; exit 1; }
            # S-328 (SR-2026-12-14): only "manifest unknown" or "name unknown" of the registry is a tag that does not
            # exist; each other error of skopeo inspect stops the push.
            ${tool}/bin/release check-absent 'reading manifest 0.46.0 in ghcr.io/a/b: manifest unknown'
            ${tool}/bin/release check-absent 'initializing source docker://ghcr.io/a/b:1: name unknown: repository'
            for e in 'unauthorized: authentication required' 'dial tcp: connection refused' 'toomanyrequests' ""; do
              if ${tool}/bin/release check-absent "$e" 2>/dev/null; then echo "a push after the error '$e'"; exit 1; fi
            done
            # S-616: the gpg-agent of RELEASE_GPG_HOME stops at each end of the tool after -ask-passwords.
            export RELEASE_GPG_HOME=$TMPDIR/agent
            mkdir -m 700 $RELEASE_GPG_HOME
            agent() { GNUPGHOME=$RELEASE_GPG_HOME gpg-connect-agent --no-autostart 'GETINFO pid' /bye 2>&1 | grep -q '^OK'; }
            for how in fail int; do
              GNUPGHOME=$RELEASE_GPG_HOME gpgconf --launch gpg-agent
              agent || { echo "no gpg-agent for the test"; exit 1; }
              if ${tool}/bin/release check-cleanup $how; then echo "check-cleanup $how: no error"; exit 1; fi
              if agent; then echo "the gpg-agent runs after the end of the tool ($how)"; exit 1; fi
            done
            unset RELEASE_GPG_HOME
            # S-327: release publish checks the image and logs in to the registry before the GitHub release.
            awk '/^cmd_publish\(\)/ { p = 1 } p && /image_prepare / && !i { i = NR } p && /gh release create/ { c = NR }
              p && /^}/ { exit } END { if (!i || !c || i > c) { print "image_prepare is not before gh release create"; exit 1 } }' \
              ${./release-tool.sh}
            # Plan 51: the Homebrew formula names both tarballs of macOS with their SHA-256, and is valid Ruby.
            ${tool}/bin/release homebrew ${config.packages.release} https://example.org/v1 > magrathea.rb
            ${pkgs.ruby}/bin/ruby -c magrathea.rb
            for a in arm64 amd64; do
              f=$(cd ${config.packages.release} && ls magrathea-[0-9]*-darwin-$a.tar.gz)
              grep -q "url \"https://example.org/v1/$f\"" magrathea.rb || { echo "no url of $f"; exit 1; }
              s=$(sha256sum ${config.packages.release}/$f | cut -d' ' -f1)
              grep -q "sha256 \"$s\"" magrathea.rb || { echo "no sha256 of $f"; exit 1; }
            done
            # Plan 52 step j: the Scoop manifest names both zips of Windows with their SHA-256.
            ${tool}/bin/release scoop ${config.packages.release} https://example.org/v1 > scoop.json
            for a in amd64 arm64; do
              f=$(cd ${config.packages.release} && ls magrathea-[0-9]*-windows-$a.zip)
              k=$a
              [ "$a" = amd64 ] && k=64bit
              s=$(sha256sum ${config.packages.release}/$f | cut -d' ' -f1)
              ${pkgs.jq}/bin/jq -e --arg k "$k" --arg u "https://example.org/v1/$f" --arg h "$s" \
                '.architecture[$k].url == $u and .architecture[$k].hash == $h and .bin == "magrathea.exe"' scoop.json \
                > /dev/null || { echo "scoop: no url or hash of $f"; cat scoop.json; exit 1; }
            done
            # Each zip has magrathea.exe and wintun.dll of its architecture.
            for a in amd64 arm64; do
              ${pkgs.unzip}/bin/unzip -l ${config.packages.release}/magrathea-[0-9]*-windows-$a.zip > zip.txt
              grep -qE "/magrathea.exe$" zip.txt && grep -qE "/dist/windows/wintun/bin/$a/wintun.dll$" zip.txt ||
                { echo "zip $a:"; cat zip.txt; exit 1; }
            done
            # Without a base URL: the folder of the release of the tag on GitHub (the name of the directory is the tag).
            cp -r ${config.packages.release} v9.9.9 && chmod -R u+w v9.9.9
            ${tool}/bin/release homebrew v9.9.9 > default.rb
            grep -q 'url "https://github.com/scm2342/magrathea/releases/download/v9.9.9/magrathea-' default.rb ||
              { echo "no default URL: $(grep url default.rb)"; exit 1; }
            rm -r v9.9.9
            # release notes: the section of the version in CHANGELOG.md, without its heading; refused when missing or empty.
            printf '# Changelog\n\nintro\n\n## 1.2.4\n\n- new\n\n## 1.2.3\n\n- old line\n- more\n\n## 1.2.2\n\n- older\n' > c.md
            ${tool}/bin/release check-notes c.md v1.2.3 > n.md
            { grep -qx -- '- old line' n.md && grep -qx -- '- more' n.md; } || { echo "notes: $(cat n.md)"; exit 1; }
            if grep -qE -- 'new|older|^## |^$' n.md; then echo "notes of other sections or blank lines: $(cat n.md)"; exit 1; fi
            if ${tool}/bin/release check-notes c.md v1.2.5 2>/dev/null; then echo "notes of a missing version"; exit 1; fi
            printf '## 1.2.3\n\n## 1.2.2\n\n- x\n' > e.md
            if ${tool}/bin/release check-notes e.md 1.2.3 2>/dev/null; then echo "accepted empty notes"; exit 1; fi
            # v0.53.0: release publish stopped with exit 141 (SIGPIPE): the rule closed the pipe of git show of a large
            # CHANGELOG.md after the section. The rule reads its input to the end.
            git init -q big
            { cat c.md; for i in $(seq 4000); do printf '## 0.0.%d\n\n- an old line of a large changelog\n\n' $i; done; } \
              > big/CHANGELOG.md
            git -C big -c user.name=t -c user.email=t@t add CHANGELOG.md
            git -C big -c user.name=t -c user.email=t@t commit -q -m c
            (set -o pipefail; git -C big show HEAD:CHANGELOG.md | ${tool}/bin/release check-notes /dev/stdin v1.2.3 > /dev/null) ||
              { echo "the notes of a large changelog through a pipe: exit $?"; exit 1; }
            # v0.52.0: the tag had the heading "## Unreleased (0.52.0)", and release publish stopped after the push.
            # release all checks the notes of the commit before the tag ...
            awk '/^cmd_all\(\)/ { p = 1 } p && /notes_rule / && !n { n = NR } p && /git tag -s/ { t = NR }
              p && /^}/ { exit } END { if (!n || !t || n > t) { print "no notes_rule before git tag -s"; exit 1 } }' \
              ${./release-tool.sh}
            # ... and release publish takes the notes from the file RELEASE_NOTES when it is set, else from the tag.
            git init -q r && cp c.md r/CHANGELOG.md
            sed -i 's/^## 1.2.3$/## Unreleased (1.2.3)/' r/CHANGELOG.md
            git -C r -c user.name=t -c user.email=t@t add CHANGELOG.md
            git -C r -c user.name=t -c user.email=t@t commit -q -m c && git -C r tag v1.2.3
            if (cd r && ${tool}/bin/release check-publish-notes v1.2.3 2>/dev/null); then echo "notes from the tag without a section"; exit 1; fi
            (cd r && RELEASE_NOTES=../c.md ${tool}/bin/release check-publish-notes v1.2.3) > p.md
            grep -qx -- '- old line' p.md || { echo "notes of RELEASE_NOTES: $(cat p.md)"; exit 1; }
            rm -r d && cp -r ${config.packages.release} d && chmod -R u+w d
            rm d/magrathea-agent-*-darwin-arm64.tar.gz
            if ${tool}/bin/release check-dist d ${pkgs.lib.fileContents ../VERSION} 2>/dev/null; then echo "accepted no macOS tarball"; exit 1; fi
            # S-183: the SBOM of macOS names the modules of the macOS build only.
            rm -r d && cp -r ${config.packages.release} d && chmod -R u+w d
            grep -q '"github.com/ebitengine/purego"' d/magrathea-*-darwin.cdx.json || { echo "no purego in the macOS SBOM"; exit 1; }
            rm d/magrathea-agent-*-darwin.cdx.json
            if ${tool}/bin/release check-dist d ${pkgs.lib.fileContents ../VERSION} 2>/dev/null; then echo "accepted no macOS SBOM"; exit 1; fi
            # Plan 57: the tarballs and the SBOMs of OpenBSD and FreeBSD.
            rm -r d && cp -r ${config.packages.release} d && chmod -R u+w d
            rm d/magrathea-[0-9]*-openbsd-arm64.tar.gz
            if ${tool}/bin/release check-dist d ${pkgs.lib.fileContents ../VERSION} 2>/dev/null; then echo "accepted no OpenBSD tarball"; exit 1; fi
            rm -r d && cp -r ${config.packages.release} d && chmod -R u+w d
            rm d/magrathea-agent-*-freebsd.cdx.json
            if ${tool}/bin/release check-dist d ${pkgs.lib.fileContents ../VERSION} 2>/dev/null; then echo "accepted no FreeBSD SBOM"; exit 1; fi
            # Plan 52 step j: the zips and the SBOM of Windows.
            rm -r d && cp -r ${config.packages.release} d && chmod -R u+w d
            rm d/magrathea-[0-9]*-windows-arm64.zip
            if ${tool}/bin/release check-dist d ${pkgs.lib.fileContents ../VERSION} 2>/dev/null; then echo "accepted no Windows zip"; exit 1; fi
            # Plan 66 §10: the tarballs, the SBOM and the packages of the C ABI library.
            rm -r d && cp -r ${config.packages.release} d && chmod -R u+w d
            rm d/libmagrathea-serviceid-*-linux-arm64-gnu.tar.gz
            if ${tool}/bin/release check-dist d ${pkgs.lib.fileContents ../VERSION} 2>/dev/null; then echo "accepted no tarball of the C library"; exit 1; fi
            rm -r d && cp -r ${config.packages.release} d && chmod -R u+w d
            rm d/libmagrathea-serviceid-dev_*_amd64.deb
            if ${tool}/bin/release check-dist d ${pkgs.lib.fileContents ../VERSION} 2>/dev/null; then echo "accepted no package of the C library"; exit 1; fi
            rm -r d && cp -r ${config.packages.release} d && chmod -R u+w d
            rm d/libmagrathea-serviceid-*.cdx.json
            if ${tool}/bin/release check-dist d ${pkgs.lib.fileContents ../VERSION} 2>/dev/null; then echo "accepted no SBOM of the C library"; exit 1; fi
            # Plan 73 §7: the tarballs and the SBOM of libmagrathea-embed.
            rm -r d && cp -r ${config.packages.release} d && chmod -R u+w d
            rm d/libmagrathea-embed-*-linux-amd64-gnu.tar.gz
            if ${tool}/bin/release check-dist d ${pkgs.lib.fileContents ../VERSION} 2>/dev/null; then echo "accepted no tarball of libmagrathea-embed"; exit 1; fi
            rm -r d && cp -r ${config.packages.release} d && chmod -R u+w d
            rm d/libmagrathea-embed-*.cdx.json
            if ${tool}/bin/release check-dist d ${pkgs.lib.fileContents ../VERSION} 2>/dev/null; then echo "accepted no SBOM of libmagrathea-embed"; exit 1; fi
            rm -r d && cp -r ${config.packages.release} d && chmod -R u+w d
            sed -i '/windows-amd64[.]zip$/d' d/SHA256SUMS
            if ${tool}/bin/release check-dist d ${pkgs.lib.fileContents ../VERSION} 2>/dev/null; then echo "accepted a zip without checksum"; exit 1; fi
            rm -r d && cp -r ${config.packages.release} d && chmod -R u+w d
            sed -i '/[.]rpm$/d' d/SHA256SUMS
            if ${tool}/bin/release check-dist d ${pkgs.lib.fileContents ../VERSION} 2>/dev/null; then echo "accepted no checksum"; exit 1; fi
            # S-260: release publish uploads only the signed release of the commit of the tag: the trusted comment of
            # the signature of SHA256SUMS names the tag and the commit.
            ${pkgs.minisign}/bin/minisign -G -W -p k.pub -s k.key >/dev/null
            mkdir p && echo x > p/SHA256SUMS
            good=0123456789abcdef0123456789abcdef01234567 other=89abcdef0123456789abcdef0123456789abcdef
            pubrule() { ${tool}/bin/release check-publish p k.pub v1.2.3 "$1"; }
            ${pkgs.minisign}/bin/minisign -S -W -s k.key -t "timestamp:1 tag:v1.2.3 commit:$good" -m p/SHA256SUMS >/dev/null
            pubrule $good || { echo "refused the release of the commit"; exit 1; }
            if pubrule $other 2>/dev/null; then echo "accepted the release of another commit"; exit 1; fi
            ${pkgs.minisign}/bin/minisign -S -W -s k.key -t "timestamp:1 tag:v1.2.4 commit:$good" -m p/SHA256SUMS >/dev/null
            if pubrule $good 2>/dev/null; then echo "accepted the release of another tag"; exit 1; fi
            ${pkgs.minisign}/bin/minisign -S -W -s k.key -m p/SHA256SUMS >/dev/null
            if pubrule $good 2>/dev/null; then echo "accepted a signature without the commit"; exit 1; fi
            # Question 444: the repositories have exactly the packages of the release.
            mkdir -p rel r/apt/pool/main r/rpm
            echo deb > rel/a_1_amd64.deb && echo rpm > rel/a-1.x86_64.rpm
            cp rel/a_1_amd64.deb r/apt/pool/main/ && cp rel/a-1.x86_64.rpm r/rpm/
            ${tool}/bin/release check-repo r rel || { echo "refused the packages of the release"; exit 1; }
            echo other > r/rpm/a-1.x86_64.rpm
            if ${tool}/bin/release check-repo r rel 2>/dev/null; then echo "accepted another package"; exit 1; fi
            cp rel/a-1.x86_64.rpm r/rpm/ && echo deb2 > rel/b_1_amd64.deb
            if ${tool}/bin/release check-repo r rel 2>/dev/null; then echo "accepted a missing package"; exit 1; fi
            # S-270: release sign stops unless release/README.md and doc/installation.md have the fingerprint of the key.
            export GNUPGHOME=$TMPDIR/g && mkdir -m 0700 $GNUPGHOME
            gpg --batch --passphrase "" --quick-gen-key "Test repository" ed25519 sign never 2>/dev/null
            gpg --armor --export "Test repository" > key.asc
            fpr=$(gpg --with-colons --import-options show-only --import < key.asc | awk -F: '$1 == "fpr" { print $10; exit }')
            printf 'The fingerprint: %s
' "$fpr" > readme.md && printf 'Compare: %s
' "$fpr" > doc.md
            echo "The fingerprint: not made yet." > old.md
            ${tool}/bin/release check-repo-key key.asc readme.md doc.md || { echo "refused the fingerprint"; exit 1; }
            if ${tool}/bin/release check-repo-key key.asc old.md doc.md 2>/dev/null; then echo "accepted a README without it"; exit 1; fi
            if ${tool}/bin/release check-repo-key key.asc readme.md old.md 2>/dev/null; then echo "accepted a doc without it"; exit 1; fi
            # release sign takes the GPG home directory as an argument, as the other keys: it must hold the secret key
            # of release/repo-key.asc; a tag, a file or a directory without the key stops it before the build.
            ${tool}/bin/release check-gpg-home $GNUPGHOME key.asc || { echo "refused the GPG home"; exit 1; }
            mkdir -m 0700 $TMPDIR/empty
            for h in $TMPDIR/empty key.asc v0.46.0 $TMPDIR/none; do
              if ${tool}/bin/release check-gpg-home $h key.asc 2>/dev/null; then echo "accepted the GPG home $h"; exit 1; fi
            done
            # S-277: the repositories on GitHub Pages do not go back to an older version.
            ${tool}/bin/release check-pages-order v0.43.0 v0.42.1 || { echo "refused a newer version"; exit 1; }
            ${tool}/bin/release check-pages-order v0.42.1 "" || { echo "refused the first publication"; exit 1; }
            ${tool}/bin/release check-pages-order v0.42.0 v0.42.0 || { echo "refused the same version again"; exit 1; }
            ${tool}/bin/release check-pages-order v0.10.0 v0.9.5 || { echo "refused 0.10 after 0.9 (not numeric)"; exit 1; }
            if ${tool}/bin/release check-pages-order v0.42.1 v0.43.0 2>/dev/null; then echo "accepted an older version"; exit 1; fi
            # The version on GitHub Pages: the fetch of gh-pages does not make the repository of the maintainer
            # shallow (Nix refuses the flake of a shallow repository).
            export HOME=$PWD GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.org GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.org
            git init -q --bare remote.git
            git init -q pages && touch pages/.nojekyll && git -C pages add .nojekyll
            git -C pages commit -q -m "The package repositories of v0.42.1"
            git -C pages push -q "file://$PWD/remote.git" HEAD:refs/heads/gh-pages
            git init -q work && touch work/a && git -C work add a && git -C work commit -q -m a
            v=$(cd work && ${tool}/bin/release pages-version "file://$PWD/../remote.git")
            [ "$v" = v0.42.1 ] || { echo "the version on Pages: '$v'"; exit 1; }
            [ "$(git -C work rev-parse --is-shallow-repository)" = false ] || { echo "the fetch made the repository shallow"; exit 1; }
            [ -z "$(cd work && ${tool}/bin/release pages-version "file://$PWD/../pages")" ] || { echo "a version without gh-pages"; exit 1; }
            # S-293: a remote that does not answer is not "no gh-pages" (else the order check passes).
            if (cd work && ${tool}/bin/release pages-version "file://$PWD/../does-not-exist" 2>/dev/null); then
              echo "a failed fetch gave a version"; exit 1
            fi
            # S-481 (SR-2026-12-22): release all and release publish take a tag on the remote only when it is the object
            # of the local signed tag; another tag of the same name (other commit, or other tag object) stops them.
            r="file://$PWD/remote.git"
            rtag() { (cd work && ${tool}/bin/release check-remote-tag "$r" v9.9.9); }
            if rtag 2>/dev/null; then echo "check-remote-tag without a local tag"; exit 1; fi
            git -C work tag -a -m "v9.9.9" v9.9.9
            [ "$(rtag)" = absent ] || { echo "check-remote-tag before the push: '$(rtag)'"; exit 1; }
            git -C work push -q "$r" v9.9.9
            [ "$(rtag)" = same ] || { echo "check-remote-tag after the push: '$(rtag)'"; exit 1; }
            git -C work tag -d v9.9.9 >/dev/null && git -C work tag -a -m "another v9.9.9" v9.9.9
            if rtag 2>/dev/null; then echo "accepted another tag object of the same commit"; exit 1; fi
            touch work/b && git -C work add b && git -C work commit -q -m b
            git -C work tag -f -a -m "v9.9.9" v9.9.9 >/dev/null
            if rtag 2>/dev/null; then echo "accepted the remote tag of another commit"; exit 1; fi
            if (cd work && ${tool}/bin/release check-remote-tag "file://$PWD/../does-not-exist" v9.9.9 2>/dev/null); then
              echo "accepted a remote that does not answer"; exit 1
            fi
            # S-482 (SR-2026-12-22): "signed already" in release all needs the last products of release sign: the
            # minisign signature and the GPG signatures of the repositories. After a failed GPG signature the step
            # runs again; release sign signs the repositories in a temporary directory and renames it at the end.
            mkdir -p s/dist/v1.2.3 s/dist/repo-v1.2.3/apt/dists/stable s/dist/repo-v1.2.3/rpm/repodata
            signed() { (cd s && ${tool}/bin/release check-signed v1.2.3); }
            if signed 2>/dev/null; then echo "signed without SHA256SUMS.minisig"; exit 1; fi
            touch s/dist/v1.2.3/SHA256SUMS.minisig
            if signed 2>/dev/null; then echo "signed without the signatures of the repositories"; exit 1; fi
            touch s/dist/repo-v1.2.3/apt/dists/stable/InRelease s/dist/repo-v1.2.3/apt/dists/stable/Release.gpg
            if signed 2>/dev/null; then echo "signed without repomd.xml.asc"; exit 1; fi
            touch s/dist/repo-v1.2.3/rpm/repodata/repomd.xml.asc
            signed || { echo "refused a complete signed release"; exit 1; }
            awk '/^cmd_all\(\)/ { p = 1 } p && /signed_rule / { r = 1 } p && /^}/ { exit } END { if (!r) { print "cmd_all: no signed_rule"; exit 1 } }' \
              ${./release-tool.sh}
            awk '/^cmd_sign\(\)/ { p = 1 } p && /magrathea-repo-sign "\$rtmp"/ { s = NR } p && /mv "\$rtmp" "\$rdir"/ { m = NR }
              p && /^}/ { exit } END { if (!s || !m || s > m) { print "cmd_sign: the repositories are not signed in a temporary directory"; exit 1 } }' \
              ${./release-tool.sh}
            # cmd_all and cmd_publish use the rule before the push and before gh release create.
            awk '/^cmd_all\(\)/ { p = 1 } p && /remote_tag_rule / && !r { r = NR } p && /git push "\$remote"/ { g = NR }
              p && /^}/ { exit } END { if (!r || !g || r > g) { print "cmd_all: no remote_tag_rule before the push"; exit 1 } }' \
              ${./release-tool.sh}
            awk '/^cmd_publish\(\)/ { p = 1 } p && /remote_tag_rule / && !r { r = NR } p && /gh release create/ { c = NR }
              p && /^}/ { exit } END { if (!r || !c || r > c) { print "cmd_publish: no remote_tag_rule before the release"; exit 1 } }' \
              ${./release-tool.sh}
            # release all: the reader of .env takes only RELEASE_* lines, removes quotes, keeps a set variable, and
            # runs no shell code of the file.
            printf '%s\n' '# keys' 'RELEASE_MINISIGN_KEY="/k/minisign.key"' "export RELEASE_GPG_HOME='/k/gnupg'" \
              'RELEASE_APK_KEYSTORE=/k/$(touch pwned)apk.p12' "" > e.env
            got=$(RELEASE_GPG_HOME=/set/gnupg ${tool}/bin/release check-env e.env)
            want=$(printf '%s\n' 'RELEASE_APK_KEYSTORE=/k/$(touch pwned)apk.p12' 'RELEASE_GPG_HOME=/set/gnupg' \
              'RELEASE_MINISIGN_KEY=/k/minisign.key')
            [ "$got" = "$want" ] || { echo "check-env: got '$got'"; exit 1; }
            [ ! -e pwned ] || { echo "check-env ran code of the file"; exit 1; }
            printf 'PATH=/evil\n' > bad.env
            if ${tool}/bin/release check-env bad.env 2>/dev/null; then echo "check-env took PATH"; exit 1; fi
            [ -z "$(${tool}/bin/release check-env does-not-exist.env)" ] || { echo "check-env without a file"; exit 1; }
            # S-483 (SR-2026-12-22): .env has only the paths and names of the release configuration, no passwords: the
            # reader takes only the known names. .envrc does not export each line of .env (no dotenv of direnv): it
            # takes the same names, so that PATH, LD_PRELOAD or a password in .env do not reach the devshell.
            printf 'RELEASE_GPG_PASSPHRASE=secret\n' > pass.env
            if ${tool}/bin/release check-env pass.env 2>/dev/null; then echo "check-env took a password"; exit 1; fi
            printf 'RELEASE_GITHUB_REPO=a/b\nRELEASE_GIT_REMOTE=origin\n' > names.env
            ${tool}/bin/release check-env names.env > names.out || { echo "check-env refused the names"; exit 1; }
            grep -qx RELEASE_GITHUB_REPO=a/b names.out && grep -qx RELEASE_GIT_REMOTE=origin names.out ||
              { echo "check-env names: $(cat names.out)"; exit 1; }
            mkdir rc && cp ${../.envrc} rc/.envrc
            if grep -v '^ *#' rc/.envrc | grep -q dotenv; then echo ".envrc loads .env with dotenv"; exit 1; fi
            printf '%s\n' 'PATH=/evil' 'LD_PRELOAD=/x.so' 'RELEASE_GPG_PASSPHRASE=secret' 'RELEASE_GPG_HOME="/k/gnupg"' \
              'export RELEASE_GIT_REMOTE=origin' 'RELEASE_MINISIGN_KEY' > rc/.env
            (cd rc && bash -c 'use() { :; }; watch_file() { :; }; source .envrc; env') > rc.out
            grep -qx RELEASE_GPG_HOME=/k/gnupg rc.out && grep -qx RELEASE_GIT_REMOTE=origin rc.out ||
              { echo ".envrc did not take the names: $(grep RELEASE_ rc.out)"; exit 1; }
            if grep -qE '^(LD_PRELOAD=|PATH=/evil$|RELEASE_GPG_PASSPHRASE=|RELEASE_MINISIGN_KEY=)' rc.out; then
              echo ".envrc took other lines: $(grep -E 'LD_PRELOAD|evil|RELEASE_' rc.out)"; exit 1
            fi
            # release all -ask-passwords: a wrong password stops at the start; the right one opens each key; the
            # repositories get their signatures with the password on stdin. A wrong password first: gpg-agent keeps
            # a right one.
            printf 'pw\npw\n' | ${pkgs.minisign}/bin/minisign -G -p ms.pub -s ms.key -f >/dev/null
            if echo wrong | ${tool}/bin/release check-minisign-pass ms.key; then echo "minisign: a wrong password"; exit 1; fi
            echo pw | ${tool}/bin/release check-minisign-pass ms.key || { echo "minisign: the right password"; exit 1; }
            export GNUPGHOME=$TMPDIR/pass && mkdir -m 0700 $GNUPGHOME
            gpg --batch --passphrase secret --quick-gen-key "A key with a password" ed25519 sign never
            gpg --armor --export > pass.asc
            if echo wrong | ${tool}/bin/release check-gpg-pass $GNUPGHOME pass.asc; then echo "gpg: a wrong password"; exit 1; fi
            echo secret | ${tool}/bin/release check-gpg-pass $GNUPGHOME pass.asc || { echo "gpg: the right password"; exit 1; }
            # S-584: keytool gets the password of the keystore from a file (a pipe), not in its environment.
            mkdir kt
            printf '%s\n' '#!${pkgs.runtimeShell}' 'env | grep -q MAGRATHEA_KS_PASS && exit 3' \
              'prev=; f=; for a in "$@"; do [ "$prev" = -storepass:file ] && f=$a; prev=$a; done' \
              '[ -n "$f" ] && [ "$(cat "$f")" = pw ]' > kt/keytool
            chmod +x kt/keytool
            if echo wrong | PATH=$PWD/kt:$PATH ${tool}/bin/release check-apk-pass ks.jks; then echo "keytool: a wrong password"; exit 1; fi
            echo pw | PATH=$PWD/kt:$PATH ${tool}/bin/release check-apk-pass ks.jks || { echo "keytool: the right password"; exit 1; }
            mkdir -p r/apt/dists/stable r/rpm/repodata
            echo release > r/apt/dists/stable/Release && echo '<repomd/>' > r/rpm/repodata/repomd.xml
            echo secret | MAGRATHEA_REPO_SIGN_PASSPHRASE_STDIN=1 ${config.packages.repo-sign}/bin/magrathea-repo-sign r pass.asc
            [ -s r/apt/dists/stable/InRelease ] && [ -s r/rpm/repodata/repomd.xml.asc ] ||
              { echo "repo-sign: no signatures with the password on stdin"; exit 1; }
            # -yes answers each question; without it, no terminal is no.
            ${tool}/bin/release check-confirm -yes "push?" | grep -qx 'push? \[y/N\] yes (-yes)' ||
              { echo "confirm: -yes did not answer yes"; exit 1; }
            if ${tool}/bin/release check-confirm "push?" </dev/null 2>/dev/null; then echo "confirm: yes without a terminal"; exit 1; fi
            touch $out
          '';
        # Plan 42 step e: the desktop files and the AppStream metadata of the package magrathea (the files of the
        # package, after the build put in the version and the date), as a software center reads them.
        desktop-files =
          pkgs.runCommand "desktop-files"
            {
              nativeBuildInputs = [
                pkgs.appstream
                pkgs.desktop-file-utils
                pkgs.dpkg
              ];
            }
            ''
              for d in ${config.packages.linux-packages} ${config.packages.release}; do
                rm -rf x && mkdir x
                dpkg-deb -x $(ls $d/magrathea_*.deb | head -n 1) x
                desktop-file-validate x/usr/share/applications/io.github.scm2342.magrathea.desktop
                desktop-file-validate x/etc/xdg/autostart/magrathea-tray.desktop
                appstreamcli validate --no-net --pedantic x/usr/share/metainfo/io.github.scm2342.magrathea.metainfo.xml
                grep -H '<release ' x/usr/share/metainfo/io.github.scm2342.magrathea.metainfo.xml
                test -s x/usr/share/icons/hicolor/scalable/apps/io.github.scm2342.magrathea.svg
              done
              # The release has the version of VERSION, the type stable and a date.
              grep -q '<release version="${pkgs.lib.fileContents ../VERSION}" date="[0-9]\{4\}-[0-9][0-9]-[0-9][0-9]" type="stable"/>' \
                x/usr/share/metainfo/io.github.scm2342.magrathea.metainfo.xml
              touch $out
            '';
        buf-lint = pkgs.runCommand "buf-lint" { nativeBuildInputs = [ pkgs.buf ]; } ''
          cp -r ${../proto} proto && chmod -R u+w proto && cd proto
          HOME=$TMPDIR buf lint
          HOME=$TMPDIR buf build -o /dev/null
          touch $out
        '';
        # The diagrams of the documentation (AGENTS.md, "User documentation"; question 613): mermaid-cli with headless
        # Chromium renders each Mermaid block of doc/ and README.md; a failure names the file and the line. The source
        # is only the documentation, so the cache answers after other changes. The Go test TestMermaidRules checks the
        # format rules. The self-test: a known bad block must fail, a known good block must render.
        # S-604: the devshell replaces a copy of android/build-core.sh by its link and does not touch another folder.
        link-nebula = pkgs.runCommand "link-nebula" { } ''
          grep -q 'touch third_party/nebula/.magrathea-copy' ${../android/build-core.sh}
          link() { sh ${./link-nebula.sh} "$PWD/new" "$PWD/nebula" 2> err; }
          mkdir new old && ln -s old nebula
          link && [ "$(readlink nebula)" = "$PWD/new" ] && [ ! -s err ] || { echo "an older link: not replaced"; exit 1; }
          rm nebula && mkdir -p nebula/sub && touch nebula/.magrathea-copy
          link && [ "$(readlink nebula)" = "$PWD/new" ] && [ ! -s err ] || { echo "a copy with the mark: not replaced"; exit 1; }
          rm nebula && mkdir nebula && touch nebula/own-file
          link && [ ! -L nebula ] && [ -e nebula/own-file ] && [ ! -e nebula/new ] && grep -q warning err ||
            { echo "another folder: changed, or no warning"; ls -la nebula; cat err; exit 1; }
          touch $out
        '';

        doc-diagrams =
          pkgs.runCommand "doc-diagrams"
            {
              src = lib.fileset.toSource {
                root = ../.;
                fileset = lib.fileset.unions [
                  ../doc
                  ../README.md
                ];
              };
              nativeBuildInputs = [
                pkgs.mermaid-cli
                pkgs.python3
              ];
            }
            ''
              export HOME=$TMPDIR
              export FONTCONFIG_FILE=${
                pkgs.makeFontsConf {
                  fontDirectories = [
                    pkgs.dejavu_fonts
                    pkgs.liberation_ttf
                  ];
                }
              }
              echo '{"args": ["--no-sandbox", "--disable-gpu"]}' > puppeteer.json
              render() { mmdc -q -p puppeteer.json -i "$1" -o "$2" > render.log 2>&1; }
              # The self-test of the extractor and of the renderer.
              mkdir -p self/doc
              printf '# Good\n\n```mermaid\nflowchart LR\n    A["a"] --> B["b"]\n```\n' > self/doc/good.md
              printf '# Bad\n\n```mermaid\nsequenceDiagram\n    A->>: no target\n    alt\n```\n' > self/doc/bad.md
              printf '# Open\n\n```mermaid\nflowchart LR\n    A --> B\n' > self/doc/open.md
              if python3 -I ${./doc-diagrams.py} self self-out; then
                echo "self-test: the extractor accepted an unclosed block"; exit 1
              fi
              grep -q '^001 doc/bad.md:3$' self-out/index.txt || { cat self-out/index.txt; exit 1; }
              grep -q '^002 doc/good.md:3$' self-out/index.txt || { cat self-out/index.txt; exit 1; }
              if render self-out/001.mmd self-out/001.svg; then
                echo "self-test: a bad block rendered"; cat render.log; exit 1
              fi
              render self-out/002.mmd self-out/002.svg || { echo "self-test: a good block failed"; cat render.log; exit 1; }
              grep -q '<svg' self-out/002.svg || { echo "self-test: no SVG"; exit 1; }
              # The blocks of the documentation.
              python3 -I ${./doc-diagrams.py} $src blocks
              failed=0
              while read -r n where; do
                if render blocks/$n.mmd blocks/$n.svg && grep -q '<svg' blocks/$n.svg; then
                  echo "ok $where"
                else
                  echo "FAIL $where: the Mermaid block does not render"; head -n 6 render.log | sed 's/^/  /'; failed=1
                fi
              done < blocks/index.txt
              [ $failed -eq 0 ] || exit 1
              mkdir -p $out && cp blocks/*.svg $out/ 2>/dev/null || true
              cp blocks/index.txt $out/
            '';
      }
      // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        netns-smoke = pkgs.testers.runNixOSTest (
          import ./tests/netns-smoke.nix { inherit (config.packages) nebula; }
        );
        spike-two-certs = pkgs.testers.runNixOSTest (
          import ./tests/spike-two-certs.nix { inherit (config.packages) nebula; }
        );
        spike-pki-reload = pkgs.testers.runNixOSTest (
          import ./tests/spike-pki-reload.nix { inherit (config.packages) nebula; }
        );
        # Phase 1 step 1: the same test with Nebula embedded in `magrathea nebula`.
        embedded-pki-reload = pkgs.testers.runNixOSTest (
          import ./tests/spike-pki-reload.nix {
            inherit (config.packages) nebula;
            daemon = "${config.packages.magrathea-nodocs}/bin/magrathea nebula";
            name = "embedded-pki-reload";
          }
        );
        # Release 0.4: systemd-resolved with a per-link server on the Nebula interface (plans/21).
        spike-resolved = pkgs.testers.runNixOSTest (
          import ./tests/spike-resolved.nix { inherit (config.packages) nebula; }
        );
        spike-routing = pkgs.testers.runNixOSTest (
          import ./tests/spike-routing.nix { inherit (config.packages) nebula; }
        );
        spike-v1v2 = pkgs.testers.runNixOSTest (
          import ./tests/spike-v1v2.nix { inherit (config.packages) nebula; }
        );
        # Phase 1 step 7e: init, join, renew, revoke with the NixOS module.
        e2e-basic = pkgs.testers.runNixOSTest (
          import ./tests/e2e-basic.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Release 0.6 step 0.6i1: three server nodes; join, partition 2/1, loss of 2 of 3 voters (plans/08, plans/23).
        cluster = pkgs.testers.runNixOSTest (
          import ./tests/cluster.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Release 0.15 (plan 31, question 171): the declarative join on NixOS.
        declarative-join = pkgs.testers.runNixOSTest (
          import ./tests/declarative-join.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Release 0.15 (plan 31, question 169): a route network that is also the network of a local interface.
        local-route = pkgs.testers.runNixOSTest (
          import ./tests/local-route.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Release 0.15 (plan 31): one host is the gateway of a route to its uplink network and an exit node.
        gateway-exit = pkgs.testers.runNixOSTest (
          import ./tests/gateway-exit.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Release 0.29 (plan 37, ADR-0061): magrathea tray with a fake desktop on the session bus.
        tray = pkgs.testers.runNixOSTest (
          import ./tests/tray.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Release 0.36 (plan 42 §3.3, ADR-0072): the NetworkManager VPN plugin and the profile of the tray.
        nm-plugin = pkgs.testers.runNixOSTest (
          import ./tests/nm-plugin.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Release 0.28 (plan 36, ADR-0060): direct paths first; two clients behind their firewall in one LAN.
        direct-paths = pkgs.testers.runNixOSTest (
          import ./tests/direct-paths.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Release 0.58 (plan 73 step f): an application with libmagrathea-embed as an instance of a workload class.
        # Release 0.60 (plan 78 §6): magrathea workload run of the minimal build on the same host.
        embed = pkgs.testers.runNixOSTest (
          import ./tests/embed.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
            magratheaAgent = config.packages.magrathea-agent-nodocs;
            embedLib = config.packages.libmagrathea-embed;
            libraryPage = ../doc/admin/workload-library.md;
            runPage = ../doc/admin/workload-run.md;
          }
        );
        # Release 0.15 (ADR-0051): relays on the server nodes that the admin selects.
        relay = pkgs.testers.runNixOSTest (
          import ./tests/relay.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Release 0.14 (ADR-0046, ADR-0050): the restore of a lost network from an encrypted backup.
        restore = pkgs.testers.runNixOSTest (
          import ./tests/restore.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Release 0.7 (plans/24): subnet gateways (NAT, the site block, -site-connections).
        routing = pkgs.testers.runNixOSTest (
          import ./tests/routing.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Release 0.8 (plans/24): client settings (locked, advanced, the DNS mode full, the posture report).
        # Release 0.31 (plan 38 §2.4, §2.6, ADR-0064): the Helm chart of the edge on k3s with two replicas.
        edge-k3s = pkgs.testers.runNixOSTest (
          import ./tests/edge-k3s.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
            edgeImage = config.legacyPackages.testImages.edge;
            chart = ../contrib/helm/magrathea-edge;
          }
        );
        # Release 0.47 (plan 56 §12): Kubernetes Services in the overlay (k3s, the operator, a proxy).
        # Release 0.54 (plan 66 step h): the identity of the caller (the sidecar, the library, the probe).
        k8s-services = pkgs.testers.runNixOSTest (
          import ./tests/k8s-services.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
            k8sImage = config.legacyPackages.testImages.k8s;
            chart = ../contrib/helm/magrathea-k8s;
            serviceidLib = config.packages.libmagrathea-serviceid;
            kubernetesPage = ../doc/admin/kubernetes-caller-identity.md;
            libraryPage = ../doc/admin/service-identity-library.md;
          }
        );
        # Release 0.51 (plan 59 §9): the names of a Service from the Gateway API (the CRDs of Gateway API 1.7.0).
        k8s-names = pkgs.testers.runNixOSTest (
          import ./tests/k8s-names.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
            k8sImage = config.legacyPackages.testImages.k8s;
            chart = ../contrib/helm/magrathea-k8s;
            gatewayCRDs = pkgs.fetchurl {
              url = "https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml";
              hash = "sha256-TiYCxMvhr7w5TYb0rGUi4aUmOwETO7oeQKbRpUnnU6E=";
            };
          }
        );
        # Release 0.31 (ADR-0062): the device keys encrypted with wrapping keys in systemd credentials (TPM and host).
        # Release 0.33 (ADR-0066): the switch "connected / disconnected" of the user.
        switch = pkgs.testers.runNixOSTest (
          import ./tests/switch.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Release 0.33 (plan 41 §2.5, ADR-0067): the minimal build magrathea-agent on a device.
        agent-minimal = pkgs.testers.runNixOSTest (
          import ./tests/agent-minimal.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
            magratheaAgent = config.packages.magrathea-agent-nodocs;
          }
        );
        # Release 0.33 (plan 41 §2.3, ADR-0068): the webhook of the network to an HTTPS receiver.
        # Phase 8a (plan 42 §2.5, ADR-0071): the deb packages on the image of Debian 13 (nested QEMU in a node).
        pkg-debian = pkgTest "pkg-debian" pkgFiles.foreign.images.debian13 "deb" false [ ];
        pkg-ubuntu = pkgTest "pkg-ubuntu" pkgFiles.foreign.images.ubuntu2404 "deb" false [ ];
        pkg-alpine = pkgs.testers.runNixOSTest (
          import ./tests/pkg-alpine.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
            inherit (pkgFiles) foreign;
            pkg = {
              agent = pkgFiles.pkgOf "apk" "magrathea-agent" config.packages.magrathea-agent-nodocs "dev";
              update = pkgFiles.pkgOf "apk" "magrathea-agent" config.packages.magrathea-agent-nodocs "dev2";
            };
          }
        );
        pkg-fedora =
          pkgTest "pkg-fedora" pkgFiles.foreign.images.fedora43 "rpm" true
            pkgFiles.foreign.extraPackages.fedora43;
        # Question 444 (release 0.42): the signed package repositories; apt on Debian 13, dnf on Fedora 43.
        pkg-repo-debian = pkgs.testers.runNixOSTest (
          import ./tests/pkg-repo.nix {
            inherit (pkgFiles) foreign;
            name = "pkg-repo-debian";
            image = pkgFiles.foreign.images.debian13;
            format = "deb";
            repo = repoTest.signed;
          }
        );
        pkg-repo-fedora = pkgs.testers.runNixOSTest (
          import ./tests/pkg-repo.nix {
            inherit (pkgFiles) foreign;
            name = "pkg-repo-fedora";
            image = pkgFiles.foreign.images.fedora43;
            format = "rpm";
            repo = repoTest.signed;
            deps = pkgFiles.foreign.extraPackages.fedora43;
          }
        );
        # The rules of magrathea-repo-sign: the signatures verify with the public key alone; a changed Release does not
        # verify; a keyring without the secret key of the public key, and a file with two keys, are refused.
        repo-sign-rules =
          pkgs.runCommand "repo-sign-rules"
            {
              nativeBuildInputs = [
                pkgs.gnupg
                config.packages.repo-sign
              ];
            }
            ''
              r=${repoTest.signed}
              gpg --dearmor < $r/magrathea-repo.asc > key.gpg
              gpgv --keyring ./key.gpg $r/apt/dists/stable/InRelease
              gpgv --keyring ./key.gpg $r/apt/dists/stable/Release.gpg $r/apt/dists/stable/Release
              gpgv --keyring ./key.gpg $r/rpm/repodata/repomd.xml.asc $r/rpm/repodata/repomd.xml
              # Each Packages file of the Release has its checksum, and each package of Packages is in the pool.
              (cd $r/apt/dists/stable && awk '/^SHA256:/ { s = 1; next } s && NF == 3 { print $1 "  " $3 }' Release |
                sha256sum -c --quiet)
              grep -h '^Filename: ' $r/apt/dists/stable/main/binary-*/Packages | while read -r _ f; do
                test -f "$r/apt/$f" || { echo "no $f"; exit 1; }
              done
              grep -q '^Package: magrathea-server$' $r/apt/dists/stable/main/binary-amd64/Packages
              # A changed Release does not verify.
              cp $r/apt/dists/stable/Release Release && chmod u+w Release && echo "X-Changed: yes" >> Release
              if gpgv --keyring ./key.gpg $r/apt/dists/stable/Release.gpg Release 2>/dev/null; then
                echo "a changed Release verified"; exit 1
              fi
              # The secret key of the public key is not in the keyring: refused.
              export GNUPGHOME=$TMPDIR/g && mkdir -m 0700 $GNUPGHOME
              gpg --batch --passphrase "" --quick-gen-key "Other" ed25519 sign never
              cp -r ${repoTest.unsigned} repo && chmod -R u+w repo
              if magrathea-repo-sign repo $r/magrathea-repo.asc 2>err.txt; then echo "signed without the key"; exit 1; fi
              cat err.txt
              # A file with two keys: refused.
              gpg --armor --export > two.asc && cat $r/wrong-key.asc >> two.asc
              gpg --import $r/wrong-key.asc 2>/dev/null
              if magrathea-repo-sign repo two.asc 2>err.txt; then echo "accepted two keys"; exit 1; fi
              grep -q "not one" err.txt
              # S-271: the Date of the Release is the time of the commit, not the day.
              grep -qx 'Date: Sat, 12 Dec 2026 12:24:05 +0000' ${repoTest.unsigned}/apt/dists/stable/Release ||
                { grep '^Date' ${repoTest.unsigned}/apt/dists/stable/Release; echo "not the time of the commit"; exit 1; }
              # S-278: a second build of the same packages has the same metadata (also of dnf).
              diff -r ${repoTest.unsigned} ${repoTest.again} || { echo "two builds differ"; exit 1; }
              touch $out
            '';
        # Release 0.37 (plan 42 step h): the package magrathea-server on the images (the server node in the guest).
        pkg-server-debian = pkgServerTest "pkg-server-debian" pkgFiles.foreign.images.debian13 "deb" false [ ];
        pkg-server-ubuntu = pkgServerTest "pkg-server-ubuntu" pkgFiles.foreign.images.ubuntu2404 "deb" false [ ];
        pkg-server-fedora =
          pkgServerTest "pkg-server-fedora" pkgFiles.foreign.images.fedora43 "rpm" true
            pkgFiles.foreign.extraPackages.fedora43;
        # Release 0.37 (plan 42 step i): the package magrathea-edge on the image of Fedora 43 (SELinux enforcing).
        pkg-edge = pkgs.testers.runNixOSTest (
          import ./tests/pkg-edge.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
            inherit (pkgFiles) foreign;
            image = pkgFiles.foreign.images.fedora43;
            format = "rpm";
            deps = pkgFiles.foreign.extraPackages.fedora43;
            pkg = {
              magrathea = pkgFiles.pkgOf "rpm" "magrathea" config.packages.magrathea-nodocs "dev";
              edge = pkgFiles.pkgOf "rpm" "magrathea-edge" config.packages.magrathea-nodocs "dev";
              update = pkgFiles.pkgOf "rpm" "magrathea" config.packages.magrathea-nodocs "dev2";
              edgeUpdate = pkgFiles.pkgOf "rpm" "magrathea-edge" config.packages.magrathea-nodocs "dev2";
            };
          }
        );
        webhook = pkgs.testers.runNixOSTest (
          import ./tests/webhook.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Release 0.37 (plan 44, ADR-0074): the automatic backups to the spool, S3 (versitygw) and WebDAV.
        backup-targets = pkgs.testers.runNixOSTest (
          import ./tests/backup-targets.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Release 0.33 (plan 41 §2.2): "Forget network": the self-revocation, the deletion, the declarative join.
        forget = pkgs.testers.runNixOSTest (
          import ./tests/forget.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Release 0.33 (ADR-0069): polkit decides the agent socket calls of the users outside the groups.
        polkit = pkgs.testers.runNixOSTest (
          import ./tests/polkit.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        device-keys = pkgs.testers.runNixOSTest (
          import ./tests/device-keys.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Release 0.56 (ADR-0100, plan 69 §3): the keys of the server process encrypted with wrapping keys.
        server-keys = pkgs.testers.runNixOSTest (
          import ./tests/server-keys.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        settings = pkgs.testers.runNixOSTest (
          import ./tests/settings.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Release 0.9 (plans/25): unmanaged Nebula clients (the plain Nebula of nixpkgs, both ways).
        unmanaged = pkgs.testers.runNixOSTest (
          import ./tests/unmanaged.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Release 0.50 (plan 58): the WireGuard bridge on a device and on a server node.
        wireguard = pkgs.testers.runNixOSTest (
          import ./tests/wireguard.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Release 0.51 (plan 61, ADR-0093): the services of devices (a service of an admin, an offer to a profile,
        # the request of the host, the approval).
        device-services = pkgs.testers.runNixOSTest (
          import ./tests/device-services.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
            # Plan 77 step g: a host with the agent of 0.59, the last one without the capability
            # device/service-identity-cert. When the upgrade test goes to v0.60.0, this input stays for this test.
            oldModule = "${inputs.magrathea-v0_59_0}/nix/module.nix";
            oldMagrathea = inputs'.magrathea-v0_59_0.packages.magrathea;
            serviceid = config.packages.magrathea-serviceid;
            # Plan 69 §7a (question 614): a Go backend with serviceid.FileListener on a socket of systemd. A module of
            # its own with only pkg/serviceid (the standard library only): no vendor directory.
            filelistenerBackend =
              pkgs.runCommand "serviceid-filelistener-backend" { nativeBuildInputs = [ pkgs.goMagrathea ]; }
                ''
                  export HOME=$TMPDIR GOCACHE=$TMPDIR/cache GOPATH=$TMPDIR/gopath GOFLAGS=-mod=mod GOPROXY=off
                  export GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0
                  mkdir -p m/magrathea/pkg/serviceid && cd m
                  find ${../pkg/serviceid} -maxdepth 1 -name '*.go' ! -name '*_test.go' \
                    -exec cp {} magrathea/pkg/serviceid/ \;
                  printf 'module github.com/scm2342/magrathea\n\ngo 1.27\n' > magrathea/go.mod
                  cp ${./tests/testdata/serviceid-filelistener/main.go} main.go
                  printf '%s\n' 'module filelistener' 'go 1.27' 'require github.com/scm2342/magrathea v0.0.0' \
                    'replace github.com/scm2342/magrathea => ./magrathea' > go.mod
                  go build -trimpath -o $out/bin/serviceid-filelistener .
                '';
          }
        );
        # Release 0.57 (plan 71, ADR-0101): the signed identity of the caller for a TCP backend, also in containers.
        signed-identity = pkgs.testers.runNixOSTest (
          import ./tests/signed-identity.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
            serviceid = config.packages.magrathea-serviceid;
            signedBackend = config.packages.magrathea-serviceid.overrideAttrs (old: {
              pname = "signed-backend";
              subPackages = [ "cmd/signed-backend" ];
              postPatch = old.postPatch + ''
                mkdir cmd/signed-backend
                cp ${./tests/testdata/signed-backend/main.go} cmd/signed-backend/main.go
              '';
              doCheck = false;
            });
          }
        );
        # Release 0.9.5 (plan 27): a server node as a gateway and as an exit node, behind a gate.
        node-routing = pkgs.testers.runNixOSTest (
          import ./tests/node-routing.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Phase 1 step 9f: the integration harness (namespaces in one VM, reachability matrix).
        netns-matrix = pkgs.testers.runNixOSTest (
          import ./tests/netns-matrix.nix { magrathea = config.packages.magrathea-nodocs; }
        );
        # Phase 1 step 9i: the release build (all Linux targets of plans/09 stage 1 build at each check).
        release = config.packages.release;
        # Plan 51: the script of level B passes shellcheck (it runs only on the Mac: darwin-level-b).
        darwin-level-b = config.packages.darwin-level-b;
        darwin-level-c = config.packages.darwin-level-c;
        # The installation without the NixOS module (contrib/, doc/installation.md).
        plain-systemd = pkgs.testers.runNixOSTest (
          import ./tests/plain-systemd.nix { magrathea = config.packages.magrathea-nodocs; }
        );
        # The tutorial doc/getting-started.md: one server node, two clients, a policy for a service.
        getting-started = pkgs.testers.runNixOSTest (
          import ./tests/getting-started.nix { magrathea = config.packages.magrathea-nodocs; }
        );
        # The upgrade of a v0.59.0 network (the binary and the module of the tag) to the current release (plans/14).
        upgrade-v0_59_0 = pkgs.testers.runNixOSTest (
          import ./tests/upgrade-v0.59.0.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
            oldModule = "${inputs.magrathea-v0_59_0}/nix/module.nix";
            oldMagrathea = inputs'.magrathea-v0_59_0.packages.magrathea;
            # Plan 66 step (h): the chart and the image of the operator of both releases.
            k8sImage = config.legacyPackages.testImages.k8s;
            oldK8sImage = inputs'.magrathea-v0_59_0.legacyPackages.testImages.k8s;
            chart = ../contrib/helm/magrathea-k8s;
            oldChart = "${inputs.magrathea-v0_59_0}/contrib/helm/magrathea-k8s";
          }
        );
        # Release 0.17 (plans/29): the debug mode: a session of the device, the queries of a debugger.
        debug-mode = pkgs.testers.runNixOSTest (
          import ./tests/debug-mode.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Release 0.35 (plan 47, ADR-0077): the documents, the gate with mg:restricted, the acceptance.
        consent = pkgs.testers.runNixOSTest (
          import ./tests/consent.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Release 0.60 (plan 79, ADR-0105): an external gatekeeper: the verdicts, the brake, the mode required, the proof.
        gatekeeper = pkgs.testers.runNixOSTest (
          import ./tests/gatekeeper.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
            gatekeeperRaw = config.packages.magrathea-nodocs.overrideAttrs (old: {
              pname = "gatekeeper-raw";
              subPackages = [ "cmd/gatekeeper-raw" ];
              postPatch = old.postPatch + ''
                mkdir cmd/gatekeeper-raw
                cp ${./tests/testdata/gatekeeper-raw/main.go} cmd/gatekeeper-raw/main.go
              '';
              postInstall = "";
            });
          }
        );
        # Release 0.53 (plan 65, ADR-0096): the required reporting grant, the reports, a read and its notification.
        reports = pkgs.testers.runNixOSTest (
          import ./tests/reports.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Release 0.17 (plans/29): the mode auto-restricted and the promotion.
        auto-restricted = pkgs.testers.runNixOSTest (
          import ./tests/auto-restricted.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Release 0.16 (question 175): a token address in the IP pool lease of a node, in a /24.
        token-address = pkgs.testers.runNixOSTest (
          import ./tests/token-address.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Release 0.2: governance with two admins (plans/19).
        governance = pkgs.testers.runNixOSTest (
          import ./tests/governance.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Release 0.40: the network document, a proposer of a CI job, managed scopes (plan 43 §11).
        config = pkgs.testers.runNixOSTest (
          import ./tests/config.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Release 0.5: the MCP server through stdio (plans/22).
        # The one VM test with the full build (plan 14, IDEA-0056): it reads the documentation of the binary
        # (read_documentation). All other VM tests use magrathea-nodocs.
        mcp = pkgs.testers.runNixOSTest (
          import ./tests/mcp.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea;
          }
        );
        # Release 0.22: the edge with the TLS mode acme (Pebble), the discovery and an access request (plan 32 §12).
        edge = pkgs.testers.runNixOSTest (
          import ./tests/edge.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Release 0.4: the overlay DNS with systemd-resolved (plans/21).
        dns = pkgs.testers.runNixOSTest (
          import ./tests/dns.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Release 0.3: the TUI in tmux (plans/20).
        tui = pkgs.testers.runNixOSTest (
          import ./tests/tui.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Release 0.11: the local web GUI in a real browser (plans/29).
        gui = pkgs.testers.runNixOSTest (
          import ./tests/gui.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Release 0.21 (plan 32, step e): OIDC with Keycloak: the IdP, the rules, the enrollment, the lapse.
        oidc = pkgs.testers.runNixOSTest (
          import ./tests/oidc.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Phase 1 step 10: the end-user mode without systemd units (questions 74-76).
        up-mode = pkgs.testers.runNixOSTest (
          import ./tests/up-mode.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        # Phase 1 step 9h: the resilience tests for one node (plans/08, plans/14).
        resilience-single = pkgs.testers.runNixOSTest (
          import ./tests/resilience-single.nix {
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
          }
        );
        spike-readopt = pkgs.testers.runNixOSTest (
          import ./tests/spike-readopt.nix {
            inherit (config.packages) nebula;
            agent = config.packages.spike-readopt;
          }
        );
      }
      # Plan 66 §9 and §10, ADR-0098: the C ABI library.
      // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux (import ./serviceid-lib-checks.nix { inherit pkgs config; });
    };
}
