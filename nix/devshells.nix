{ ... }:
{
  perSystem =
    { pkgs, config, ... }:
    {
      devshells.default = {
        name = "magrathea";
        packages = with pkgs; [
          go_1_27
          gopls
          gotools
          golangci-lint
          config.packages.nebula
        ];
        env = [
          {
            name = "CGO_ENABLED";
            value = "0";
          }
        ];
        commands = [
          {
            name = "check";
            help = "run all checks, also the VM tests (ADR-0032)";
            command = "nix flake check -L \"$@\"";
          }
          {
            name = "install-hooks";
            help = "install the pre-push hook that runs all checks (ADR-0034)";
            command = ''
              ln -sf ../../nix/git-hooks/pre-push "$(git rev-parse --git-path hooks)/pre-push"
              echo "pre-push hook installed"
            '';
          }
          {
            name = "vm-test";
            help = "run one VM test: vm-test <name> [--rebuild]";
            command = ''
              test="$1"; shift
              nix build -L ".#checks.$(nix eval --impure --raw --expr builtins.currentSystem).$test" "$@"
            '';
          }
        ];
      };
    };
}
