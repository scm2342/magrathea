# The fallback of the Windows tests outside the Nix sandbox (plan 52 §5): the devshell commands windows-image
# (install.sh: the image in .cache/windows/image) and windows-run <test> (run.sh with a test of tests: the output in
# .cache/windows-test/<test>-<time>). Both need /dev/kvm and run one VM; the QEMU monitor is available for a diagnosis.
{
  lib,
  writeShellApplication,
  util-linux,
  qemu_kvm,
  swtpm,
  cdrkit,
  socat,
  gdb,
  openssh,
  coreutils,
  gnugrep,
  common,
  tests,
}:
let
  inputs = [
    qemu_kvm
    swtpm
    cdrkit
    socat
    gdb
    openssh
    coreutils
    gnugrep
    util-linux
  ];
in
{
  installer = writeShellApplication {
    name = "windows-image";
    runtimeInputs = inputs;
    text = ''
      root=''${PRJ_ROOT:-$PWD}
      dir=$root/.cache/windows/image
      work=$root/.cache/windows/work-$(date +%Y%m%d-%H%M%S)
      mkdir -p "$work"
      cd "$work"
      ${common.installEnv}
      # WINDOWS_SHOTS=1: a screenshot each minute in the work directory (to find the cause of a failed installation).
      if [ "''${WINDOWS_SHOTS:-}" = 1 ]; then export SHOTS=$work/shots; fi
      echo "windows-image: the work directory $work (the log: install.log)"
      if ! bash ${./install.sh} "$work/image" 2>&1 | tee install.log; then
        echo "windows-image: the installation failed (the work directory stays: $work)" >&2
        exit 1
      fi
      # The new image replaces the old one; the work directory keeps only the logs.
      rm -f disk.raw
      if [ -e "$dir" ] || [ -L "$dir" ]; then mv "$dir" "$dir.old"; fi
      mv "$work/image" "$dir"
      rm -rf "$dir.old"
      echo "windows-image: the image is in $dir"
    '';
  };

  runner = writeShellApplication {
    name = "windows-run";
    runtimeInputs = inputs;
    text = ''
      test=''${1:-}
      case "$test" in
      ${lib.concatStrings (lib.mapAttrsToList (n: s: "${n}) script=${s} ;;\n") tests)}
      *)
        echo "windows-run: no test '$test' (${lib.concatStringsSep ", " (lib.attrNames tests)})" >&2
        exit 2
        ;;
      esac
      root=''${PRJ_ROOT:-$PWD}
      image=''${WINDOWS_IMAGE:-$root/.cache/windows/image}
      if [ ! -f "$image/windows.qcow2" ]; then
        echo "windows-run: no image in $image (run windows-image)" >&2
        exit 1
      fi
      out=$root/.cache/windows-test/$test-$(date +%Y%m%d-%H%M%S)
      mkdir -p "$out/work"
      cd "$out/work"
      export CPU=${lib.escapeShellArg common.cpu} PCORES=${./pcores.sh}
      bash ${./run.sh} "$image" "$out" "$script" 2>&1 | tee "$out/run.log"
      status=$(cat "$out/status" 2>/dev/null || echo failed)
      rm -f disk.qcow2
      echo "windows-run: $test $status (the output: $out)"
      [ "$status" = passed ]
    '';
  };
}
