{
  description = "Magrathea – management for Nebula overlay networks";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";
    flake-parts.url = "github:hercules-ci/flake-parts";
    devshell.url = "github:numtide/devshell";
    devshell.inputs.nixpkgs.follows = "nixpkgs";
    # The last release, for the VM test upgrade-v0.34.0 (plans/14): its binary and its NixOS module, with its own
    # lock (no follows: the old release builds as it was released). The tag on the remote of the project; the
    # narHash of the lock pins it (Nix uses the store path without a fetch; agents have no SSH key).
    magrathea-v0_34_0.url = "git+ssh://gitea@gitea.sven.cc/scm/magrathea.git?ref=refs/tags/v0.34.0";
    # The old release has the release before it as an input (for its own upgrade test): not needed here, so the
    # chain of releases does not grow in the lock.
    magrathea-v0_34_0.inputs.magrathea-v0_33_2.follows = "";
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
        ./nix/gallery.nix
      ];
    };
}
