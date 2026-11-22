# Throwaway programs for the Phase 0 spikes. They are not part of Magrathea.
{
  lib,
  buildGoModule,
}:
{
  readopt = buildGoModule {
    pname = "spike-readopt";
    version = "0";
    src = ../spikes/readopt;
    vendorHash = null;
    env.CGO_ENABLED = 0;
  };
}
