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
  # The user documentation in the binary (plans/22). Without it (plan 14, IDEA-0056): the build tag magrathea_nodocs,
  # one stub page, and a source without README.md and doc/. The VM tests use this build, so that a change of the
  # documentation does not build them again. The release and the packages use the full build.
  docs ? true,
}:
let
  # The files of the binary.
  binaryFiles = [
    ../go.mod
    ../go.sum
    ../docs.go # the user documentation in the binary (plans/22)
    ../docs_nodocs.go # the stub page of the build tag magrathea_nodocs
    ../cmd
    ../gen
    ../internal
    ../pkg # the public Go packages (pkg/serviceid)
    ../contrib
  ]
  ++ lib.optionals docs [
    ../README.md
    ../doc
  ];
  # The source of the vendor directory and of the Go checks (go-test, golangci-lint, govulncheck, go-mod-tidy, the
  # notices): all Go packages of the module, also mobile/ (the Go core of the Android app; cmd/magrathea does not
  # import it) and the documentation (the tests of internal/userdocs read it).
  fullSrc = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions (
      binaryFiles
      ++ [
        ../README.md
        ../doc
        ../mobile
      ]
    );
  };
in
buildGoModule {
  pname =
    (if minimal then "magrathea-agent" else "magrathea") + lib.optionalString (!docs) "-nodocs";
  tags = lib.optional minimal "magrathea_agent" ++ lib.optional (!docs) "magrathea_nodocs";
  inherit version;
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions binaryFiles;
  };
  # go.mod replaces Nebula with ./third_party/nebula: the upstream release with the Magrathea patches (ADR-0040).
  # buildGoModule uses postPatch for the vendor directory too.
  postPatch = ''
    mkdir -p third_party && ln -s ${nebula.src} third_party/nebula
  '';
  vendorHash = "sha256-oFApH3K64i9EYhtdNlf+FB8JBea5xOzv5e68qJmLH+g=";
  # One name for the vendor directory of all variants (the version, the minimal build, the cross builds of the
  # release): its store path then depends only on vendorHash, and Nix downloads the Go modules once, not once for
  # each of the about 30 builds of the release (the runner of GitHub had no free disk space for them).
  # The tests of cmd/magrathea read doc/ (for example the parity of the frontends). The build without the
  # documentation does not run them: the check go-test runs them, also with the tag magrathea_agent.
  doCheck = docs;
  # The vendor directory comes from the full source: `go mod vendor` takes the packages of mobile/ too. It is a
  # fixed-output derivation: a change of doc/ or mobile/ changes its derivation, but not its output, and thus not the
  # output of the binary.
  overrideModAttrs = _: _: {
    name = "magrathea-go-modules";
    src = fullSrc;
  };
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
  passthru = { inherit fullSrc; };
  meta = {
    description = "Management for Nebula overlay networks";
    license = with lib.licenses; [
      mit
      asl20
    ];
    mainProgram = "magrathea";
  };
}
