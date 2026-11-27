# Nebula, pinned, with the Magrathea patches (third_party/README.md, ADR-0040). `src` is the upstream release with
# the patches in third_party/patches/nebula. The same source is the Go module of `magrathea nebula` and of the
# Android core: go.mod replaces Nebula with ./third_party/nebula, a link to `nebula.src` that the devshell and the
# builds make (git ignores it). Change the version only together with go.mod and plans/spikes/README.md.
{
  lib,
  buildGoModule,
  fetchFromGitHub,
  applyPatches,
}:
buildGoModule (finalAttrs: {
  pname = "nebula";
  version = "1.12.0";

  src = applyPatches {
    name = "nebula-${finalAttrs.version}-magrathea-src";
    src = finalAttrs.passthru.upstream;
    patches = lib.filesystem.listFilesRecursive ../third_party/patches/nebula;
  };

  vendorHash = "sha256-tmNpGNjMY5PtJO/DU+eoZy2Miqu2VzBTiHKThVCDVZs=";

  subPackages = [
    "cmd/nebula"
    "cmd/nebula-cert"
  ];
  ldflags = [ "-X main.Build=${finalAttrs.version}" ];
  env.CGO_ENABLED = 0;
  # Upstream runs its tests in its own CI. Our spikes test the behavior that we use; the check nebula-patches runs
  # the tests of the patches.
  doCheck = false;

  passthru.upstream = fetchFromGitHub {
    owner = "slackhq";
    repo = "nebula";
    rev = "v${finalAttrs.version}";
    hash = "sha256-N50vOtzp1ZikqCkVoS2MRMCY2otg8QHAvVJwfgCbyRI=";
  };

  meta = {
    description = "Scalable overlay networking tool (pinned and patched for Magrathea)";
    homepage = "https://github.com/slackhq/nebula";
    license = lib.licenses.mit;
    mainProgram = "nebula";
  };
})
