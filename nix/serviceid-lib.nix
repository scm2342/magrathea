# The C ABI libraries libmagrathea-serviceid.so.0 (plan 66 §9 and §10) and libmagrathea-embed.so.0 (plan 73 §7)
# (ADR-0098): the only Go builds of the release with cgo (-buildmode=c-shared), with the C toolchain of the pinned
# nixpkgs. Linux with glibc, amd64 and arm64 (the cross compiler of pkgsCross). The ELF file has the soname, the
# version script (only the functions of the header), no RUNPATH, no build ID and no path of the build.
{
  lib,
  # The package magrathea (buildGoModule): its source and its vendor directory.
  magrathea,
  # buildGoModule with the Go of magrathea without the patches of nixpkgs that write paths of /nix/store into the
  # standard library (the time zones, /etc/protocols, /etc/mime.types): the library has no path of /nix/store.
  buildGoModule,
  # The C compiler of the target (stdenv.cc of pkgs or of pkgsCross).
  cc,
  goarch,
  version,
  # The name of the build directory: the check of reproducibility builds with another name and compares the bytes.
  workDir ? "source",
  # The library: serviceid or embed (cmd/libmagrathea-<library>).
  library ? "serviceid",
}:
let
  name = "libmagrathea-${library}";
  so = "${name}.so.0";
  dir = "cmd/${name}";
  descriptions = {
    serviceid = "The C ABI library of Magrathea: read and verify the identity of the caller";
    embed = "The C ABI library of Magrathea: Nebula and the client of a workload class in an application";
  };
  native = cc.targetPrefix == "";
  # musl: only the spike of plan 66 §9 (nix/tests/spike-musl.nix).
  musl = lib.hasInfix "musl" cc.targetPrefix;
in
(magrathea.override {
  inherit buildGoModule version;
  docs = false;
}).overrideAttrs
  (old: {
    pname = "${name}-linux-${goarch}" + lib.optionalString musl "-musl";
    nativeBuildInputs = old.nativeBuildInputs ++ lib.optional (!native) cc;
    env = old.env // {
      CGO_ENABLED = "1";
      GOOS = "linux";
      GOARCH = goarch;
      # No debug information of the C part (the paths of the build), no RUNPATH of the cc wrapper and of stdenv.
      # The tags netgo and osusergo: the resolver and the user lookup of Go, no libresolv.
      CGO_CFLAGS = "-O2";
      "NIX_DONT_SET_RPATH_${cc.suffixSalt}" = "1";
      NIX_NO_SELF_RPATH = "1";
    };
    postUnpack = lib.optionalString (workDir != "source") ''
      mv "$sourceRoot" ${workDir}
      sourceRoot=${workDir}
    '';
    doCheck = false;
    buildPhase = ''
      runHook preBuild
      # The setup hooks of stdenv set CC to the native compiler: the compiler of the target here.
      export CC=${cc.targetPrefix}cc
      go build -buildmode=c-shared -trimpath -tags netgo,osusergo -o ${so} \
        -ldflags "-s -w -buildid= ${
          lib.optionalString (library == "embed") "-X main.Version=${version}"
        } -extldflags '-Wl,-soname,${so} -Wl,--version-script=$PWD/${dir}/${name}.map -Wl,--build-id=none -Wl,-z,relro,-z,now'" \
        ./${dir}
      runHook postBuild
    '';
    installPhase = ''
      runHook preInstall
      install -D -m 0755 ${so} $out/lib/${so}
      ln -s ${so} $out/lib/${name}.so
      install -D -m 0644 ${dir}/magrathea_${library}.h $out/include/magrathea_${library}.h
      install -D -m 0644 ${dir}/${name}.pc.in $out/share/${name}.pc.in
      # The notices: the Go modules (internal/notices) and the C runtime of the toolchain.
      cat internal/notices/notices.txt ${dir}/c-runtime-notices.txt > $out/share/THIRD_PARTY_NOTICES
      runHook postInstall
    '';
    # The fixup of Nix must not change the file (patchelf, strip of another binutils): the build gives it as it is.
    dontPatchELF = true;
    dontStrip = true;
    postInstall = "";
    passthru = (old.passthru or { }) // {
      inherit goarch library;
      # The highest GLIBC_ version of the library (the check serviceid-lib; the packages and the documentation).
      glibcBaseline = "2.34";
      # The C toolchain (the SBOM of the release): GCC (crtbeginS.o, crtendS.o, libgcc in the file), the GNU C Library
      # (crti.o, crtn.o, libc_nonshared.a in the file) and binutils (the linker).
      gccVersion = cc.cc.version;
      glibcVersion = cc.libc.version;
      binutilsVersion = cc.bintools.bintools.version;
    };
    meta = removeAttrs old.meta [ "mainProgram" ] // {
      description = descriptions.${library};
    };
  })
