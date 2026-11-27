{
  description = "Magrathea – management for Nebula overlay networks";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";
    flake-parts.url = "github:hercules-ci/flake-parts";
    devshell.url = "github:numtide/devshell";
    devshell.inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs =
    inputs@{ flake-parts, ... }:
    flake-parts.lib.mkFlake { inherit inputs; } {
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
        "x86_64-darwin"
      ];
      imports = [
        inputs.devshell.flakeModule
        ./nix/packages.nix
        ./nix/devshells.nix
        ./nix/checks.nix
        ./nix/nixos.nix
        ./nix/monitoring.nix
        ./nix/android.nix
      ];
    };
}
