# The Windows test image as a derivation (plan 52 §5.1, ADR-0082): install.sh in the Nix sandbox (about 11 to 17
# minutes; the log shows the boots, the steps of setup.ps1 and the size of the disk).
#
# The image contains Windows: it stays in the local store (allowSubstitutes = false) and is not in checks
# (check-remote sends the checks to nixbuild.net).
{
  lib,
  runCommand,
  qemu_kvm,
  swtpm,
  cdrkit,
  socat,
  util-linux,
  gdb,
  common,
  # debug: a screenshot of the VM each minute in $out/shots, QEMU under gdb (the backtrace of a crash), QEMU stops after
  # 10 minutes without a change of the disk (STALL), and the build
  # does not fail (only to find the cause of a failed installation; the output is not a test image).
  debug ? false,
}:
runCommand "windows-11-amd64-test-image${lib.optionalString debug "-debug"}"
  {
    requiredSystemFeatures = [ "kvm" ];
    allowSubstitutes = false;
    preferLocalBuild = true;
    nativeBuildInputs = [
      qemu_kvm
      swtpm
      cdrkit
      socat
      util-linux
    ]
    ++ lib.optional debug gdb;
    NIX_DEBUG_INFO_DIRS = lib.optionalString debug "${qemu_kvm.debug}/lib/debug";
  }
  ''
    ${common.installEnv}
    ${lib.optionalString debug "export SHOTS=$out/shots GDB=1 STALL=10"}
    bash ${./install.sh} $out ${lib.optionalString debug "|| { mkdir -p $out; cp serial.log $out/; }"}
  ''
