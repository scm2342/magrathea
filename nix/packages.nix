{ ... }:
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
      packages.release = pkgs.callPackage ./release.nix {
        inherit (config.packages) magrathea;
        version = pkgs.lib.fileContents ../VERSION;
      };
      packages.default = config.packages.magrathea;
      packages.spike-readopt =
        (pkgs.callPackage ./spikes.nix {
          buildGoModule = pkgs.buildGoModule.override { go = pkgs.go_1_27; };
        }).readopt;
    };
}
