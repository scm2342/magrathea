# The magrathea binary (plans/04, plans/09). Static, without cgo.
{
  lib,
  buildGoModule,
  version ? "dev",
}:
buildGoModule {
  pname = "magrathea";
  inherit version;
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../go.mod
      ../go.sum
      ../cmd
      ../gen
      ../internal
    ];
  };
  vendorHash = "sha256-aCSIGFsE4jLg2YnBFICFYzF+2MV0Amb52c/i2VYzvAo=";
  subPackages = [ "cmd/magrathea" ];
  env.CGO_ENABLED = 0;
  ldflags = [
    "-s"
    "-w"
    "-X main.Version=${version}"
  ];
  meta = {
    description = "Management for Nebula overlay networks";
    license = with lib.licenses; [
      mit
      asl20
    ];
    mainProgram = "magrathea";
  };
}
