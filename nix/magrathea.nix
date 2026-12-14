# The magrathea binary (plans/04, plans/09). Static, without cgo.
{
  lib,
  stdenv,
  buildGoModule,
  installShellFiles,
  nebula,
  version ? "dev",
  # The minimal build magrathea-agent (release 0.33, plan 41 §2.5, ADR-0067): the build tag magrathea_agent. The
  # binary keeps the name magrathea (the units and magrathea install call it so).
  minimal ? false,
}:
buildGoModule {
  pname = if minimal then "magrathea-agent" else "magrathea";
  tags = lib.optional minimal "magrathea_agent";
  inherit version;
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../go.mod
      ../go.sum
      ../VERSION # the parity tests of the frontends (cmd/magrathea/parity_test.go)
      ../docs.go # the user documentation in the binary (plans/22)
      ../README.md
      ../doc
      ../cmd
      ../gen
      ../internal
      ../contrib
      ../mobile # the Go core of the Android app: in the vendor directory and in the check go-test
    ];
  };
  # go.mod replaces Nebula with ./third_party/nebula: the upstream release with the Magrathea patches (ADR-0040).
  # buildGoModule uses postPatch for the vendor directory too.
  postPatch = ''
    mkdir -p third_party && ln -s ${nebula.src} third_party/nebula
  '';
  vendorHash = "sha256-b1+WDK1tL40aShGVLMjjJowHLEksJL3ypYq3nlyts8g=";
  # One name for the vendor directory of all variants (the version, the minimal build, the cross builds of the
  # release): its store path then depends only on vendorHash, and Nix downloads the Go modules once, not once for
  # each of the about 30 builds of the release (the runner of GitHub had no free disk space for them).
  overrideModAttrs = _: _: { name = "magrathea-go-modules"; };
  subPackages = [ "cmd/magrathea" ];
  env.CGO_ENABLED = 0;
  ldflags = [
    "-s"
    "-w"
    "-X main.Version=${version}"
  ];
  # Shell completion (plans/13): the scripts from the binary; not in a cross build (the binary does not run here).
  nativeBuildInputs = [ installShellFiles ];
  postInstall = lib.optionalString (!minimal && stdenv.buildPlatform.canExecute stdenv.hostPlatform) ''
    installShellCompletion --cmd magrathea \
      --bash <($out/bin/magrathea completion bash) \
      --zsh <($out/bin/magrathea completion zsh) \
      --fish <($out/bin/magrathea completion fish)
  '';
  meta = {
    description = "Management for Nebula overlay networks";
    license = with lib.licenses; [
      mit
      asl20
    ];
    mainProgram = "magrathea";
  };
}
