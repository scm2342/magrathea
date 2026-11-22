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
          buf
          config.packages.nebula
        ];
        # Go caches in the project (.cache/, ignored by git). Thus, Go also operates in a sandbox (for example,
        # nono) that does not permit writes to ~/.cache or reads from /tmp.
        env = [
          {
            name = "CGO_ENABLED";
            value = "0";
          }
          {
            name = "GOTOOLCHAIN";
            value = "local";
          }
          {
            name = "GOCACHE";
            eval = "$PRJ_ROOT/.cache/go-build";
          }
          {
            name = "GOMODCACHE";
            eval = "$PRJ_ROOT/.cache/go-mod";
          }
          {
            name = "GOTMPDIR";
            eval = "$PRJ_ROOT/.cache/go-tmp";
          }
          {
            name = "BUF_CACHE_DIR";
            eval = "$PRJ_ROOT/.cache/buf";
          }
        ];
        devshell.startup.go-cache-dirs.text = ''
          mkdir -p "$PRJ_ROOT/.cache/go-build" "$PRJ_ROOT/.cache/go-mod" "$PRJ_ROOT/.cache/go-tmp"
        '';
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
