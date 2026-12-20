{
  description = "Magrathea – management for Nebula overlay networks";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
    flake-parts.url = "github:hercules-ci/flake-parts";
    devshell.url = "github:numtide/devshell";
    devshell.inputs.nixpkgs.follows = "nixpkgs";
    # The last release, for the VM test upgrade-v0.51.0 (plans/14): its binary and its NixOS module, with its own
    # lock (no follows: the old release builds as it was released). The tag of the public repository (S-175: no
    # SSH key for the lock, and Renovate can fetch it); the narHash of the lock pins it.
    magrathea-v0_51_0.url = "github:scm2342/magrathea/v0.51.0";
    # The old release has the release before it as an input (for its own upgrade test): not needed here, so the
    # chain of releases does not grow in the lock.
    magrathea-v0_51_0.inputs.magrathea-v0_50_0.follows = "";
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
        ./nix/go.nix
        ./nix/packages.nix
        ./nix/devshells.nix
        ./nix/checks.nix
        ./nix/nixos.nix
        ./nix/monitoring.nix
        ./nix/android.nix
        ./nix/gallery.nix
      ];
    };
}
