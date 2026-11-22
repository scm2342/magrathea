# The NixOS module of Magrathea as a flake output (plans/09). The package defaults to the package of this flake.
{ self, ... }:
{
  flake.nixosModules.magrathea =
    { lib, pkgs, ... }:
    {
      imports = [ ./module.nix ];
      services.magrathea.package = lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.magrathea;
    };
}
