# Throwaway programs for the Phase 0 spikes. They are not part of Magrathea.
{
  lib,
  buildGoModule,
}:
{
  readopt = buildGoModule {
    pname = "spike-readopt";
    version = "0";
    src = lib.fileset.toSource {
      root = ../.;
      fileset = lib.fileset.unions [
        ../go.mod
        ../spikes/readopt
      ];
    };
    vendorHash = null;
    subPackages = [ "spikes/readopt" ];
    env.CGO_ENABLED = 0;
  };
}
