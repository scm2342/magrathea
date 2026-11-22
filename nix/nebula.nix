# Nebula, pinned. Change the version only together with go.mod and plans/spikes/README.md.
{
  lib,
  buildGoModule,
  fetchFromGitHub,
}:
buildGoModule rec {
  pname = "nebula";
  version = "1.12.0";

  src = fetchFromGitHub {
    owner = "slackhq";
    repo = "nebula";
    rev = "v${version}";
    hash = "sha256-N50vOtzp1ZikqCkVoS2MRMCY2otg8QHAvVJwfgCbyRI=";
  };

  vendorHash = "sha256-tmNpGNjMY5PtJO/DU+eoZy2Miqu2VzBTiHKThVCDVZs=";

  subPackages = [
    "cmd/nebula"
    "cmd/nebula-cert"
  ];
  ldflags = [ "-X main.Build=${version}" ];
  env.CGO_ENABLED = 0;
  # Upstream runs its tests in its own CI. Our spikes test the behavior that we use.
  doCheck = false;

  meta = {
    description = "Scalable overlay networking tool (pinned for Magrathea)";
    homepage = "https://github.com/slackhq/nebula";
    license = lib.licenses.mit;
    mainProgram = "nebula";
  };
}
