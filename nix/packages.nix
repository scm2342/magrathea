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
      packages.magrathea = pkgs.callPackage ./magrathea.nix {
        buildGoModule = pkgs.buildGoModule.override { go = pkgs.go_1_27; };
      };
      packages.default = config.packages.magrathea;
      packages.spike-readopt =
        (pkgs.callPackage ./spikes.nix {
          buildGoModule = pkgs.buildGoModule.override { go = pkgs.go_1_27; };
        }).readopt;
    };
}
