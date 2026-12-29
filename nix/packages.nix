{ self, ... }:
{
  perSystem =
    { pkgs, config, ... }:
    let
      version = pkgs.lib.fileContents ../VERSION;
      # Level B of the BSDs (plan 57 §7): a NixOS test with the BSD VM in the node "host" and its binary (amd64).
      bsdLevelB =
        os: file:
        pkgs.testers.runNixOSTest (
          import file {
            inherit os;
            magratheaModule = ./module.nix;
            magrathea = config.packages.magrathea-nodocs;
            bsdMagrathea = config.packages.magrathea-nodocs.overrideAttrs (old: {
              pname = "magrathea-${os}-amd64";
              env = old.env // {
                GOOS = os;
                GOARCH = "amd64";
              };
              doCheck = false;
              postInstall = "";
            });
            image = config.legacyPackages.bsdImages.${os};
          }
        );
      # An image of the release: the binary of the version, the command, the user 65532, the labels for ghcr.io.
      image =
        {
          name,
          cmd,
          ports,
          description,
          # The images of the VM tests have the build without the documentation (plan 14, IDEA-0056).
          docs ? true,
          # Plan 66 §6: the binary magrathea-serviceid in the image (/bin/magrathea-serviceid).
          withServiceid ? false,
        }:
        let
          bin = config.packages.magrathea.override { inherit version docs; };
        in
        pkgs.dockerTools.buildLayeredImage {
          inherit name;
          tag = version;
          contents = [ bin ] ++ pkgs.lib.optional withServiceid (serviceid version);
          config = {
            Entrypoint = [ "${bin}/bin/magrathea" ];
            Cmd = cmd;
            User = "65532:65532";
            ExposedPorts = pkgs.lib.genAttrs ports (_: { });
            # Question 455: ghcr.io links the package to the repository through the label source.
            Labels = {
              "org.opencontainers.image.source" = "https://github.com/scm2342/magrathea";
              "org.opencontainers.image.version" = version;
              "org.opencontainers.image.licenses" = "MIT OR Apache-2.0";
              "org.opencontainers.image.description" = description;
            };
          };
        };
      imageOCI =
        short: img:
        pkgs.runCommand "magrathea-${short}-oci-${version}" { nativeBuildInputs = [ pkgs.skopeo ]; } ''
          export HOME=$TMPDIR
          mkdir -p $out
          skopeo --insecure-policy --tmpdir "$TMPDIR" copy --dest-compress --dest-compress-format gzip \
            docker-archive:${img} oci:$out/oci:${version}
          echo "sha256:$(skopeo --insecure-policy inspect --raw oci:$out/oci:${version} | sha256sum | cut -d' ' -f1)" \
            > $out/digest
          cat $out/digest
        '';
      # Plan 66 §6: the binary magrathea-serviceid (the verifying sidecar of a backend, probe, testheader). It has only
      # the standard library, protobuf and the packages of the signed header (its test TestDeps). The image
      # magrathea-k8s has it next to magrathea (one signed digest).
      serviceid =
        v:
        (config.packages.magrathea.override {
          version = v;
          docs = false;
        }).overrideAttrs
          (old: {
            pname = "magrathea-serviceid";
            subPackages = [ "cmd/magrathea-serviceid" ];
            postInstall = "";
            meta = old.meta // {
              description = "The verifying sidecar of the identity of the caller (Magrathea)";
              mainProgram = "magrathea-serviceid";
            };
          });
      # Plan 66 §9, ADR-0098: the C ABI library with the C compiler cc for goarch (nix/serviceid-lib.nix). The Go of the
      # library has no patches of nixpkgs that put paths of /nix/store into the standard library.
      serviceidLibWith =
        cc: goarch:
        {
          version ? "${pkgs.lib.fileContents ../VERSION}-dev",
          workDir ? "source",
          library ? "serviceid",
        }:
        pkgs.callPackage ./serviceid-lib.nix {
          inherit (config.packages) magrathea;
          buildGoModule = pkgs.buildGoModule.override {
            go = pkgs.goMagrathea.overrideAttrs (old: {
              patches = pkgs.lib.filter (
                p: !pkgs.lib.any (n: pkgs.lib.hasInfix n (toString p)) [ "iana-etc" "mailcap" "tzdata" ]
              ) old.patches;
            });
          };
          inherit
            cc
            goarch
            version
            workDir
            library
            ;
        };
      # The C compiler of a Go architecture: the native one, else the cross compiler of pkgsCross.
      libCcOf =
        goarch:
        let
          h = pkgs.stdenv.hostPlatform;
          native = h.isLinux && h.isGnu && (if goarch == "amd64" then h.isx86_64 else h.isAarch64);
          cross = if goarch == "amd64" then pkgs.pkgsCross.gnu64 else pkgs.pkgsCross.aarch64-multiplatform;
        in
        (if native then pkgs else cross).stdenv.cc;
      # The arguments of the images (refer to packages.edge-image).
      edgeImage = {
        name = "magrathea-edge";
        cmd = [
          "edge"
          "-config"
          "/etc/magrathea/edge.yaml"
        ];
        ports = [ "8080/tcp" ];
        description = "The edge of Magrathea (doc/admin/edge.md)";
      };
      k8sImage = {
        name = "magrathea-k8s";
        cmd = [
          "k8s"
          "operator"
          "-config"
          "/etc/magrathea/operator.yaml"
        ];
        ports = [ "8081/tcp" ];
        description = "The Kubernetes operator and proxy of Magrathea (doc/admin/kubernetes.md)";
        withServiceid = true;
      };
    in
    {
      # Pinned Nebula (refer to plans/spikes/README.md). The Go module uses the same version.
      # Nebula 1.12 needs Go >= 1.27.3. The devshell uses the same Go.
      packages.nebula = pkgs.callPackage ./nebula.nix {
        buildGoModule = pkgs.buildGoModule.override { go = pkgs.goMagrathea; };
      };
      # Version (question 73): VERSION is the next release; the tag v<VERSION> marks it. Development builds are
      # <VERSION>-dev, without the commit, so that a change of the plans does not build the VM tests again.
      packages.magrathea = pkgs.callPackage ./magrathea.nix {
        buildGoModule = pkgs.buildGoModule.override { go = pkgs.goMagrathea; };
        inherit (config.packages) nebula;
        version = "${pkgs.lib.fileContents ../VERSION}-dev";
      };
      # The build of the VM tests (plan 14, IDEA-0056): without the user documentation (one stub page) and without
      # README.md and doc/ in its source. Thus a change of the documentation does not build the VM tests again. Only the
      # VM test mcp (read_documentation) uses the full build.
      packages.magrathea-nodocs = config.packages.magrathea.override { docs = false; };
      # The minimal build (release 0.33, plan 41 §2.5): the agent and the local commands of a device.
      packages.magrathea-agent = config.packages.magrathea.override { minimal = true; };
      packages.magrathea-agent-nodocs = config.packages.magrathea-nodocs.override { minimal = true; };
      packages.magrathea-serviceid = serviceid "${pkgs.lib.fileContents ../VERSION}-dev";
      # Plan 66 §9, ADR-0098: the C ABI library libmagrathea-serviceid.so.0 for amd64 and arm64 with glibc (the cross
      # compilers of pkgsCross on another system). serviceidLib.<arch> takes the version and the name of the build
      # directory (the check of reproducibility).
      legacyPackages.serviceidLib = pkgs.lib.genAttrs [ "amd64" "arm64" ] (
        goarch: serviceidLibWith (libCcOf goarch) goarch
      );
      # Plan 73 §7: libmagrathea-embed.so.0, the same build (embedLib.<arch> takes the same arguments).
      legacyPackages.embedLib = pkgs.lib.genAttrs [ "amd64" "arm64" ] (
        goarch: args: serviceidLibWith (libCcOf goarch) goarch (args // { library = "embed"; })
      );
      # The spike of plan 66 §9 (nix/tests/spike-musl.nix): the library for musl on amd64. Not in the release.
      legacyPackages.serviceidLibMusl = serviceidLibWith pkgs.pkgsCross.musl64.stdenv.cc "amd64" { };
      # The deb and rpm packages of the library of this system (a development build: "~dev").
      legacyPackages.serviceidPackages =
        let
          l = config.packages.libmagrathea-serviceid;
          v = pkgs.lib.fileContents ../VERSION;
        in
        pkgs.symlinkJoin {
          name = "libmagrathea-serviceid-packages-${v}";
          paths =
            pkgs.lib.concatMap
              (
                format:
                map (
                  kind:
                  pkgs.callPackage ./serviceid-pkg.nix {
                    inherit format kind;
                    serviceidLib = l;
                    version = "${v}~dev";
                    libVersion = "${v}-dev";
                    glibc = l.glibcBaseline;
                  }
                ) [ "lib" "dev" ]
              )
              [ "deb" "rpm" ];
        };
      packages.libmagrathea-serviceid =
        config.legacyPackages.serviceidLib.${if pkgs.stdenv.hostPlatform.isAarch64 then "arm64" else "amd64"}
          { };
      packages.libmagrathea-embed =
        config.legacyPackages.embedLib.${if pkgs.stdenv.hostPlatform.isAarch64 then "arm64" else "amd64"} { };
      packages.release = pkgs.callPackage ./release.nix {
        inherit (config.packages) magrathea;
        version = pkgs.lib.fileContents ../VERSION;
        linuxpkg = args: pkgs.callPackage ./linuxpkg.nix args;
        inherit (config.legacyPackages) serviceidLib embedLib;
        serviceidPkg = args: pkgs.callPackage ./serviceid-pkg.nix args;
        wintun = pkgs.callPackage ./windows/wintun.nix { };
        # The date of the commit (the tag in release sign): the release in the AppStream metadata.
        date =
          let
            d = self.lastModifiedDate or "19700101000000";
          in
          "${builtins.substring 0 4 d}-${builtins.substring 4 2 d}-${builtins.substring 6 2 d}";
      };
      # The package repositories of the release (question 444): unsigned; `release sign` signs them
      # (magrathea-repo-sign) and `release publish` puts them on GitHub Pages.
      packages.release-repo = pkgs.callPackage ./repo.nix { } {
        sources = [ config.packages.release ];
        time = self.lastModified or 0; # the time of the commit of the tag
        name = "magrathea-release-repo";
      };
      packages.repo-sign = pkgs.writeShellApplication {
        name = "magrathea-repo-sign";
        runtimeInputs = [
          pkgs.gnupg
          pkgs.coreutils
          pkgs.gawk
          pkgs.gnugrep
        ];
        text = builtins.readFile ./repo-sign.sh;
      };
      # The Linux packages of a device (plan 42, ADR-0071): deb and rpm with nfpm; the version of a development build has
      # "~dev" (it sorts before the release).
      packages.linux-packages =
        let
          version = pkgs.lib.fileContents ../VERSION;
          pkg =
            format: name: bin:
            pkgs.callPackage ./linuxpkg.nix {
              inherit name format;
              bin = bin.override { version = "${version}-dev"; };
              version = "${version}~dev";
            };
        in
        pkgs.symlinkJoin {
          name = "magrathea-linux-packages-${version}";
          paths =
            pkgs.lib.concatMap (f: [
              (pkg f "magrathea" config.packages.magrathea)
              (pkg f "magrathea-agent" config.packages.magrathea-agent)
            ]) [ "deb" "rpm" ]
            # Alpine: only the minimal build (question 302); apk has no "~" in a version.
            ++ [
              (pkgs.callPackage ./linuxpkg.nix {
                name = "magrathea-agent";
                format = "apk";
                bin = config.packages.magrathea-agent.override { version = "${version}-dev"; };
                version = "${version}_pre1";
              })
            ];
        };
      packages.default = config.packages.magrathea;
      # The presentation (docs/presentation/build.sh): not a package of the flake, so that `check` does not build it.
      legacyPackages.presentation = pkgs.callPackage ./presentation.nix { };
      # Plan 57 §7, ADR-0087: the test images of OpenBSD and FreeBSD (KVM; not in check until the levels are stable).
      legacyPackages.bsdImages = {
        openbsd = pkgs.callPackage ./bsd/openbsd-image.nix { };
        freebsd = pkgs.callPackage ./bsd/freebsd-image.nix { };
      };
      # Level A (plan 57 §7): the Go tests of all packages in a VM of each system (check-bsd).
      legacyPackages.bsdTests = pkgs.lib.genAttrs [ "openbsd" "freebsd" ] (
        os:
        pkgs.callPackage ./bsd/level-a.nix {
          inherit os;
          magrathea = config.packages.magrathea;
          image = config.legacyPackages.bsdImages.${os};
        }
      );
      # Level B (plan 57 §7, steps k and l): the BSD as a device and a gateway (bsdLevelB), and as a server node
      # (bsdLevelBServer), in a network of NixOS VMs (check-bsd).
      legacyPackages.bsdLevelB = pkgs.lib.genAttrs [ "openbsd" "freebsd" ] (os: bsdLevelB os ./bsd/level-b.nix);
      legacyPackages.bsdLevelBServer = pkgs.lib.genAttrs [ "openbsd" "freebsd" ] (
        os: bsdLevelB os ./bsd/level-b-server.nix
      );
      # Plan 52 §5.1, ADR-0082: the Windows test image from the ISO of the owner and the runs of the image (KVM; local
      # only, not in check), for example windowsTests.runs.spike. windows-image and windows-run are the fallback.
      legacyPackages.windowsTests = pkgs.callPackage ./windows {
        magrathea = config.packages.magrathea;
        # The binary for Windows (amd64), without the tests (they run in the VM: level A).
        magratheaWindows = config.packages.magrathea.overrideAttrs (old: {
          pname = "magrathea-windows-amd64";
          env = old.env // {
            GOOS = "windows";
            GOARCH = "amd64";
          };
          doCheck = false;
          postInstall = "";
        });
      };
      # Plan 51, level B (question 390): the integration test on the Mac, built through its remote builder; the
      # forced command of the test account runs it as root (nix/darwin/forced-command.sh). It builds on Linux too
      # (the check of shellcheck); it runs only on macOS.
      packages.darwin-level-b = pkgs.writeShellApplication {
        name = "darwin-level-b";
        runtimeInputs = [
          config.packages.magrathea-nodocs # plan 14, IDEA-0056
          pkgs.oath-toolkit
          pkgs.curl
        ];
        # Each step reports PASS or FAIL and the test continues: no errexit.
        bashOptions = [
          "nounset"
          "pipefail"
        ];
        text = builtins.readFile ./darwin/level-b.sh;
      };
      # Plan 51, level C (question 389): the guided test in the desktop session of the owner on the Mac; the owner runs
      # it as the own user (the devshell command darwin-level-c gives the path).
      packages.darwin-level-c = pkgs.writeShellApplication {
        name = "darwin-level-c";
        runtimeInputs = [ config.packages.magrathea-nodocs ]; # plan 14, IDEA-0056
        # Each step reports PASS or FAIL and the test continues: no errexit.
        bashOptions = [
          "nounset"
          "pipefail"
        ];
        text = builtins.readFile ./darwin/level-c.sh;
      };
      # The images for the Helm charts: only the binary; a user without a name (65532). The release has them as
      # tarballs and on ghcr.io (question 455). The binary has the version of VERSION (as the release tarballs), not
      # <VERSION>-dev.
      # - edge (release 0.22, plan 32 §12.5; contrib/helm/magrathea-edge);
      # - k8s (release 0.47, plan 56 §9.1; contrib/helm/magrathea-k8s): the operator and the proxies.
      packages.edge-image = image edgeImage;
      packages.k8s-image = image k8sImage;
      # The same images for the VM tests, with the build without the documentation (plan 14, IDEA-0056).
      legacyPackages.testImages = {
        edge = image (edgeImage // { docs = false; });
        k8s = image (k8sImage // { docs = false; });
      };
      # Question 455: the image as an OCI layout with gzip layers, for ghcr.io. The build is deterministic, thus the
      # digest of its manifest is known before the push: release sign signs it (magrathea-<name>-image-<version>.digest),
      # and release publish pushes the layout with --preserve-digests and compares the digest of the registry.
      packages.edge-image-oci = imageOCI "edge" config.packages.edge-image;
      packages.k8s-image-oci = imageOCI "k8s" config.packages.k8s-image;
      packages.spike-readopt =
        (pkgs.callPackage ./spikes.nix {
          buildGoModule = pkgs.buildGoModule.override { go = pkgs.goMagrathea; };
        }).readopt;
    };
}
