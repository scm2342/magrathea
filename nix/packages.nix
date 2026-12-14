{ self, ... }:
{
  perSystem =
    { pkgs, config, ... }:
    {
      # Pinned Nebula (refer to plans/spikes/README.md). The Go module uses the same version.
      # Nebula 1.12 needs Go >= 1.27.3. The devshell uses the same Go.
      packages.nebula = pkgs.callPackage ./nebula.nix {
        buildGoModule = pkgs.buildGoModule.override { go = pkgs.go_1_27; };
      };
      # Version (question 73): VERSION is the next release; the tag v<VERSION> marks it. Development builds are
      # <VERSION>-dev, without the commit, so that a change of the plans does not build the VM tests again.
      packages.magrathea = pkgs.callPackage ./magrathea.nix {
        buildGoModule = pkgs.buildGoModule.override { go = pkgs.go_1_27; };
        inherit (config.packages) nebula;
        version = "${pkgs.lib.fileContents ../VERSION}-dev";
      };
      # The minimal build (release 0.33, plan 41 §2.5): the agent and the local commands of a device.
      packages.magrathea-agent = config.packages.magrathea.override { minimal = true; };
      packages.release = pkgs.callPackage ./release.nix {
        inherit (config.packages) magrathea;
        version = pkgs.lib.fileContents ../VERSION;
        linuxpkg = args: pkgs.callPackage ./linuxpkg.nix args;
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
      # Plan 51, level B (question 390): the integration test on the Mac, built through its remote builder; the
      # forced command of the test account runs it as root (nix/darwin/forced-command.sh). It builds on Linux too
      # (the check of shellcheck); it runs only on macOS.
      packages.darwin-level-b = pkgs.writeShellApplication {
        name = "darwin-level-b";
        runtimeInputs = [
          config.packages.magrathea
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
        runtimeInputs = [ config.packages.magrathea ];
        # Each step reports PASS or FAIL and the test continues: no errexit.
        bashOptions = [
          "nounset"
          "pipefail"
        ];
        text = builtins.readFile ./darwin/level-c.sh;
      };
      # The image of the edge for the Helm chart (release 0.22, plan 32 §12.5; contrib/helm/magrathea-edge): only the
      # binary; a user without a name (65532). The release has it as a tarball and on ghcr.io (question 455).
      # The binary has the version of VERSION (as the release tarballs), not <VERSION>-dev.
      packages.edge-image =
        let
          version = pkgs.lib.fileContents ../VERSION;
          bin = config.packages.magrathea.override { inherit version; };
        in
        pkgs.dockerTools.buildLayeredImage {
        name = "magrathea-edge";
        tag = version;
        contents = [ bin ];
        config = {
          Entrypoint = [ "${bin}/bin/magrathea" ];
          Cmd = [
            "edge"
            "-config"
            "/etc/magrathea/edge.yaml"
          ];
          User = "65532:65532";
          ExposedPorts."8080/tcp" = { };
          # Question 455: ghcr.io links the package to the repository through the label source.
          Labels = {
            "org.opencontainers.image.source" = "https://github.com/scm2342/magrathea";
            "org.opencontainers.image.version" = version;
            "org.opencontainers.image.licenses" = "MIT OR Apache-2.0";
            "org.opencontainers.image.description" = "The edge of Magrathea (doc/admin/edge.md)";
          };
        };
      };
      # Question 455: the image as an OCI layout with gzip layers, for ghcr.io. The build is deterministic, thus the
      # digest of its manifest is known before the push: release sign signs it (magrathea-edge-image-<version>.digest),
      # and release publish pushes the layout with --preserve-digests and compares the digest of the registry.
      packages.edge-image-oci =
        let
          version = pkgs.lib.fileContents ../VERSION;
        in
        pkgs.runCommand "magrathea-edge-oci-${version}" { nativeBuildInputs = [ pkgs.skopeo ]; } ''
          export HOME=$TMPDIR
          mkdir -p $out
          skopeo --insecure-policy --tmpdir "$TMPDIR" copy --dest-compress --dest-compress-format gzip \
            docker-archive:${config.packages.edge-image} oci:$out/oci:${version}
          echo "sha256:$(skopeo --insecure-policy inspect --raw oci:$out/oci:${version} | sha256sum | cut -d' ' -f1)" \
            > $out/digest
          cat $out/digest
        '';
      packages.spike-readopt =
        (pkgs.callPackage ./spikes.nix {
          buildGoModule = pkgs.buildGoModule.override { go = pkgs.go_1_27; };
        }).readopt;
    };
}
