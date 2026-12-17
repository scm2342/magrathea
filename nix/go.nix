# The Go of Magrathea (goMagrathea): go.mod needs 1.27.5 (the security fixes of 2026-12-11), and nixos-26.11 has
# 1.27.4. The source and its hash are those of nixos-26.05 (the patches of nixpkgs are the same). A new attribute,
# not go_1_27: the other packages of nixpkgs keep their Go and come from the binary cache. When nixos-26.11 has
# 1.27.5 or newer, goMagrathea is go_1_27.
#
# This import is the pkgs of all perSystem modules. Unfree: only the Windows ISO of the owner (plan 52 §5.1;
# requireFile marks each file as unfree); the Android SDK has its own import (nix/android.nix).
{ inputs, ... }:
{
  perSystem =
    { system, ... }:
    {
      _module.args.pkgs = import inputs.nixpkgs {
        inherit system;
        config.allowUnfreePredicate =
          pkg: inputs.nixpkgs.lib.getName pkg == "Windows11_Client_x64_en-us_26300_9457.iso";
        overlays = [
          (final: prev: {
            goMagrathea =
              if prev.lib.versionAtLeast prev.go_1_27.version "1.27.5" then
                prev.go_1_27
              else
                prev.go_1_27.overrideAttrs (old: {
                  version = "1.27.5";
                  src = final.fetchurl {
                    url = "https://go.dev/dl/go1.27.5.src.tar.gz";
                    hash = "sha256-cri6xmlmaxpycG8HA7q/iTbzFhg6/UzcR5rbKlmzR3k=";
                  };
                });
          })
        ];
      };
    };
}
