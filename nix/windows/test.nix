# A test of the Windows test image as a derivation (plan 52 §5.2, ADR-0082): run.sh with the image of the store and a
# test script of tests. The build fails when the test does not report "passed"; $out has the logs of the run.
#
# The image contains Windows: the runs stay in the local store (allowSubstitutes = false) and are not in checks.
{
  lib,
  runCommand,
  qemu_kvm,
  swtpm,
  cdrkit,
  socat,
  openssh,
  util-linux,
  common,
  image,
  name,
  script,
}:
runCommand "windows-test-${name}"
  {
    requiredSystemFeatures = [ "kvm" ];
    allowSubstitutes = false;
    preferLocalBuild = true;
    nativeBuildInputs = [
      qemu_kvm
      swtpm
      cdrkit
      socat
      openssh
      util-linux
    ];
  }
  ''
    export HOME=$TMPDIR CPU=${lib.escapeShellArg common.cpu} PCORES=${./pcores.sh}
    bash ${./run.sh} ${image} $out ${script}
    status=$(cat $out/status 2>/dev/null || echo failed)
    echo "windows-test ${name}: $status"
    [ "$status" = passed ]
  ''
