# The FreeBSD test image (plan 57 §7, ADR-0087; the spike bsd-vm): the official cloud-init image of the release,
# unpacked. No installation: nuageinit reads the cidata seed of the test at the first boot (the SSH key for root,
# PermitRootLogin prohibit-password, and the commands of the test). A new image needs a new instance-id in the seed.
{
  runCommand,
  fetchurl,
  xz,
}:
let
  version = "15.2";
  name = "FreeBSD-${version}-RELEASE-amd64-BASIC-CLOUDINIT-ufs.qcow2";
  image = fetchurl {
    url = "https://download.freebsd.org/releases/VM-IMAGES/${version}-RELEASE/amd64/Latest/${name}.xz";
    # CHECKSUM.SHA256 of the release.
    sha256 = "e07479cac65f61f44623b3251aeae53223887e0fc2347d84ed190f01e9d1425b";
  };
in
runCommand "freebsd-${version}-amd64-test-image"
  {
    nativeBuildInputs = [ xz ];
    passthru = { inherit version; };
  }
  ''
    mkdir -p $out
    xz -dc ${image} > $out/freebsd.qcow2
  ''
