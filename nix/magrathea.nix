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
      ../contrib
      ../mobile # the Go core of the Android app: in the vendor directory and in the check go-test
    ];
  };
  vendorHash = "sha256-zCKitYLRUkg9TcU266J2Ope1HSfyFPGolDnx77oU9Pc=";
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
