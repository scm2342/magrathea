# The release build of Phase 1 step 9i (plans/09, questions 71 and 73): static Linux tarballs for all targets of
# stage 1 and SHA256SUMS. `release sign` (devshell, release/README.md) signs them with minisign; there is no upload yet.
{
  lib,
  runCommand,
  magrathea,
  version,
}:
let
  # plans/09 stage 1. The mips family has no `magrathea server` (no SQLite, spike cross-sqlite).
  targets = [
    { name = "amd64"; goarch = "amd64"; }
    { name = "arm64"; goarch = "arm64"; }
    { name = "386"; goarch = "386"; }
    { name = "armv6"; goarch = "arm"; goarm = "6"; }
    { name = "armv7"; goarch = "arm"; goarm = "7"; }
    { name = "riscv64"; goarch = "riscv64"; }
    { name = "ppc64le"; goarch = "ppc64le"; }
    { name = "mips"; goarch = "mips"; gomips = "softfloat"; }
    { name = "mipsle"; goarch = "mipsle"; gomips = "softfloat"; }
    { name = "mips64"; goarch = "mips64"; gomips = "softfloat"; }
    { name = "mips64le"; goarch = "mips64le"; gomips = "softfloat"; }
  ];
  base = magrathea.override { inherit version; };
  build =
    t:
    base.overrideAttrs (old: {
      pname = "magrathea-linux-${t.name}";
      env =
        old.env
        // {
          GOOS = "linux";
          GOARCH = t.goarch;
        }
        // lib.optionalAttrs (t ? goarm) { GOARM = t.goarm; }
        // lib.optionalAttrs (t ? gomips) (
          if lib.hasPrefix "mips64" t.goarch then { GOMIPS64 = t.gomips; } else { GOMIPS = t.gomips; }
        );
      doCheck = false;
      # No shell completion: the binary of another architecture does not run here (the tarball has no share/).
      postInstall = "";
    });
  name = t: "magrathea-${version}-linux-${t.name}";
in
runCommand "magrathea-release-${version}" { } ''
  mkdir -p $out work
  ${lib.concatMapStrings (t: ''
    d=work/${name t}
    mkdir -p $d
    # A cross build puts the binary into bin/linux_<arch>/.
    install -m 0755 $(find ${build t}/bin -type f -name magrathea) $d/magrathea
    cp ${../README.md} $d/README.md
    cp -r ${../doc} $d/doc
    chmod -R u+w $d/doc
    cp -r ${../contrib} $d/contrib
    chmod -R u+w $d/contrib
    cp ${../LICENSE-MIT} $d/LICENSE-MIT
    cp ${../LICENSE-APACHE} $d/LICENSE-APACHE
    chmod 0644 $d/LICENSE-* $d/README.md
    find $d/doc -type d -exec chmod 0755 {} + -o -type f -exec chmod 0644 {} +
    # Reproducible: sorted names, fixed times and owners, gzip without a name and time.
    tar -C work --sort=name --mtime=@1 --owner=0 --group=0 --numeric-owner -cf - ${name t} | gzip -9n > $out/${name t}.tar.gz
  '') targets}
  # The amd64 binary reports the release version.
  v=$(work/${name (builtins.head targets)}/magrathea version)
  echo "$v"
  case "$v" in "magrathea ${version} "*) ;; *) echo "wrong version: $v"; exit 1 ;; esac
  (cd $out && sha256sum *.tar.gz > SHA256SUMS)
''
