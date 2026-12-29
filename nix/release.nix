# The release build of Phase 1 step 9i (plans/09, questions 71 and 73): static Linux tarballs for all targets of
# stage 1, the macOS tarballs for amd64 and arm64 (plan 51; the Homebrew tap installs them), the tarballs of OpenBSD
# and FreeBSD for amd64 and arm64 (plan 57), the zips of Windows for amd64 and arm64 (plan 52 step j), the Linux packages
# (plan 42 step e: deb and rpm of both builds, apk of the minimal build) and SHA256SUMS.
# `release sign` (devshell, release/README.md) signs them with minisign; there is no upload yet.
{
  lib,
  runCommand,
  go,
  jq,
  zip,
  unzip,
  # wintun of its authors (nix/windows/wintun.nix): the DLL in each zip of Windows.
  wintun,
  magrathea,
  version,
  # nix/linuxpkg.nix (callPackage) and the date of the release commit (YYYY-MM-DD, the AppStream metadata).
  linuxpkg,
  date,
  # Plan 66 §10, ADR-0098: the C ABI library (legacyPackages.serviceidLib: an attribute for each architecture) and
  # nix/serviceid-pkg.nix (callPackage) for its deb and rpm packages.
  serviceidLib,
  serviceidPkg,
  # Plan 73 §7: libmagrathea-embed (legacyPackages.embedLib): only its tarballs and its SBOM, no packages.
  embedLib,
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
  # The minimal build magrathea-agent (release 0.33, plan 41 §2.5, ADR-0067, P-14): its own tarballs and SBOM.
  baseAgent = magrathea.override {
    inherit version;
    minimal = true;
  };
  buildFor =
    goos: b: prefix: t:
    b.overrideAttrs (old: {
      pname = "${prefix}-${goos}-${t.name}";
      env =
        old.env
        // {
          GOOS = goos;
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
  build = buildFor "linux" base "magrathea";
  buildAgent = buildFor "linux" baseAgent "magrathea-agent";
  # Plan 51 (release 0.39): macOS, both builds; no cgo (ADR-0004).
  darwinTargets = [
    { name = "amd64"; goarch = "amd64"; }
    { name = "arm64"; goarch = "arm64"; }
  ];
  buildDarwin = buildFor "darwin" base "magrathea";
  buildDarwinAgent = buildFor "darwin" baseAgent "magrathea-agent";
  nameDarwin = t: "magrathea-${version}-darwin-${t.name}";
  nameDarwinAgent = t: "magrathea-agent-${version}-darwin-${t.name}";
  # Plan 57 (release 0.48): OpenBSD and FreeBSD, both builds, amd64 and arm64 (the targets of the SQLite of the server
  # node); no files of systemd (magrathea install writes the rc.d scripts).
  bsdSystems = [ "openbsd" "freebsd" ];
  bsdTargets = darwinTargets;
  nameOS = os: t: "magrathea-${version}-${os}-${t.name}";
  nameOSAgent = os: t: "magrathea-agent-${version}-${os}-${t.name}";
  bsdTarballs = lib.concatMapStrings (
    os:
    lib.concatMapStrings (
      t:
      tarballWith false (nameOS os t) (buildFor os base "magrathea" t)
      + tarballWith false (nameOSAgent os t) (buildFor os baseAgent "magrathea-agent" t)
    ) bsdTargets
  ) bsdSystems;
  # The SBOMs of the BSDs: their binaries have other files and modules than Linux (as S-183 for macOS).
  bsdSBOMs = lib.concatMapStrings (
    os:
    sbomTo "magrathea" "magrathea-${version}-${os}.cdx.json" "work/${nameOS os (builtins.head bsdTargets)}/magrathea"
    + sbomTo "magrathea-agent" "magrathea-agent-${version}-${os}.cdx.json"
      "work/${nameOSAgent os (builtins.head bsdTargets)}/magrathea"
  ) bsdSystems;
  # Plan 52 step j (release 0.49): Windows, the full build, amd64 and arm64: a zip with magrathea.exe, wintun.dll
  # where Nebula loads it (dist\windows\wintun\bin\<arch>\) with the license of wintun, the documentation and the
  # licenses. Reproducible: sorted names, fixed times, no extra attributes.
  windowsTargets = darwinTargets;
  # The version of wintun from the name of its zip (wintun-<version>.zip), for the SBOM (S-395).
  wintunVersion = builtins.head (builtins.match "wintun-(.*)[.]zip" wintun.name);
  nameWindows = t: "magrathea-${version}-windows-${t.name}";
  windowsZip = t: let n = nameWindows t; in ''
    d=work/${n}
    mkdir -p $d/dist/windows/wintun/bin/${t.name}
    install -m 0755 $(find ${buildFor "windows" base "magrathea" t}/bin -type f -name magrathea.exe) $d/magrathea.exe
    install -m 0644 wintun/bin/${t.name}/wintun.dll $d/dist/windows/wintun/bin/${t.name}/wintun.dll
    install -m 0644 wintun/LICENSE.txt $d/dist/windows/wintun/LICENSE.txt
    cp ${../README.md} $d/README.md
    cp -r ${../doc} $d/doc
    chmod -R u+w $d/doc
    cp ${../LICENSE-MIT} $d/LICENSE-MIT
    cp ${../LICENSE-APACHE} $d/LICENSE-APACHE
    cp ${../internal/notices/notices.txt} $d/THIRD_PARTY_NOTICES
    chmod 0644 $d/LICENSE-* $d/THIRD_PARTY_NOTICES $d/README.md
    find $d/doc -type d -exec chmod 0755 {} + -o -type f -exec chmod 0644 {} +
    find $d -exec env TZ=UTC touch -h -d '1980-01-01 00:00:00' {} +
    (cd work && find ${n} | LC_ALL=C sort | TZ=UTC zip -X -q -9 -@ $out/${n}.zip)
    unzip -l $out/${n}.zip | grep -q " ${n}/dist/windows/wintun/bin/${t.name}/wintun.dll$" ||
      { echo "no wintun.dll in ${n}.zip"; exit 1; }
  '';
  # Plan 42 §2.1: the packages for these targets; nfpm names the architecture of each format.
  packageArch = {
    amd64 = "amd64";
    arm64 = "arm64";
    armv7 = "arm7";
    riscv64 = "riscv64";
  };
  packageTargets = lib.filter (t: packageArch ? ${t.name}) targets;
  linuxPackages = lib.concatMap (
    t:
    let
      pkg =
        format: pname: bin:
        linuxpkg {
          inherit format version date;
          name = pname;
          bin = bin t;
          arch = packageArch.${t.name};
          releaseType = "stable";
        };
    in
    [
      (pkg "deb" "magrathea" build)
      (pkg "deb" "magrathea-agent" buildAgent)
      (pkg "rpm" "magrathea" build)
      (pkg "rpm" "magrathea-agent" buildAgent)
      (pkg "apk" "magrathea-agent" buildAgent)
    ]
  ) packageTargets
  # Release 0.37 (plan 42 steps h and i): the packages of a server node and of the edge, without a binary (all, noarch).
  ++ lib.concatMap (
    format:
    map (
      pname:
      linuxpkg {
        inherit format version date;
        name = pname;
        bin = build (lib.head packageTargets);
        releaseType = "stable";
      }
    ) [ "magrathea-server" "magrathea-edge" ]
  ) [ "deb" "rpm" ];
  # Plan 66 §10 (ADR-0098): the C ABI library for Linux with glibc, amd64 and arm64: a tarball for each target (the
  # library, the header, the pkg-config file for /usr/local, the documentation page, the licenses and the notices with
  # the C runtime), one SBOM, and the deb and rpm packages (the library and its development package).
  libTargets = [ "amd64" "arm64" ];
  libOf = a: serviceidLib.${a} { inherit version; };
  # The C toolchain of the library of an architecture (its SBOM; S-542).
  libToolchain = a: let l = libOf a; in "${l.gccVersion} ${l.glibcVersion} ${l.binutilsVersion}";
  nameLib = nameLibOf "serviceid";
  nameLibOf = library: a: "libmagrathea-${library}-${version}-linux-${a}-gnu";
  embedOf = a: embedLib.${a} { inherit version; };
  # The page of the documentation in a tarball of a library.
  libReadme = {
    serviceid = ../doc/admin/service-identity-library.md;
    embed = ../doc/admin/workload-library.md;
  };
  libTarball = libTarballWith "serviceid" libOf;
  libTarballWith = library: of: a: let l = of a; n = nameLibOf library a; ln = "libmagrathea-${library}"; in ''
    d=work/${n}
    mkdir -p $d/lib/pkgconfig $d/include
    install -m 0755 ${l}/lib/${ln}.so.0 $d/lib/${ln}.so.0
    ln -s ${ln}.so.0 $d/lib/${ln}.so
    install -m 0644 ${l}/include/magrathea_${library}.h $d/include/magrathea_${library}.h
    sed -e 's|@PREFIX@|/usr/local|' -e 's|@LIBDIR@|''${prefix}/lib|' -e 's|@INCLUDEDIR@|''${prefix}/include|' \
      -e 's|@VERSION@|${version}|' ${l}/share/${ln}.pc.in > $d/lib/pkgconfig/${ln}.pc
    install -m 0644 ${libReadme.${library}} $d/README.md
    install -m 0644 ${../LICENSE-MIT} $d/LICENSE-MIT
    install -m 0644 ${../LICENSE-APACHE} $d/LICENSE-APACHE
    install -m 0644 ${l}/share/THIRD_PARTY_NOTICES $d/THIRD_PARTY_NOTICES
    chmod 0644 $d/lib/pkgconfig/*.pc
    tar -C work --sort=name --mtime=@1 --owner=0 --group=0 --numeric-owner -cf - ${n} | gzip -9n > $out/${n}.tar.gz
  '';
  # The tarball of a target as its own build: the release copies it, and the VM tests of the distributions install it
  # (passthru.serviceidTarballs).
  libTarballOf = a: runCommand (nameLib a) { } ''
    mkdir -p $out work
    ${libTarball a}
  '';
  embedTarballOf = a: runCommand (nameLibOf "embed" a) { } ''
    mkdir -p $out work
    ${libTarballWith "embed" embedOf a}
  '';
  # The C toolchain in the SBOM of a library (S-542): the tools (GCC, the GNU C Library, binutils), and the parts of
  # the C runtime in the file as components: crtbeginS.o, crtendS.o and libgcc of GCC; crti.o, crtn.o and
  # libc_nonshared.a of glibc. One SBOM for both architectures: their toolchains have the same versions (the check).
  libSbomToolchain = of: f: ''
    ${lib.concatMapStrings (a: ''
      [ "${let l = of a; in "${l.gccVersion} ${l.glibcVersion} ${l.binutilsVersion}"}" = "${libToolchain (builtins.head libTargets)}" ] ||
        { echo "the C toolchain of ${a} has other versions than the SBOM"; exit 1; }
    '') libTargets}
    jq --arg gcc "${(of (builtins.head libTargets)).gccVersion}" \
      --arg glibc "${(of (builtins.head libTargets)).glibcVersion}" \
      --arg binutils "${(of (builtins.head libTargets)).binutilsVersion}" '
      .metadata.component.type = "library"
      | .metadata.tools.components += [{type: "application", name: "gcc", version: $gcc},
          {type: "library", name: "glibc", version: $glibc}, {type: "application", name: "binutils", version: $binutils}]
      | .components += [
          {type: "library", name: "libgcc", version: $gcc, purl: ("pkg:generic/gcc@" + $gcc),
            description: "crtbeginS.o, crtendS.o and libgcc of GCC, linked into the library",
            licenses: [{expression: "GPL-3.0-or-later WITH GCC-exception-3.1"}]},
          {type: "library", name: "glibc", version: $glibc, purl: ("pkg:generic/glibc@" + $glibc),
            description: "crti.o, crtn.o and libc_nonshared.a of the GNU C Library, linked into the library",
            licenses: [{expression: "LGPL-2.1-or-later"}]}]' ${f} > sbom.tmp && mv sbom.tmp ${f}
    jq -e '(.metadata.tools.components | map(.name) | contains(["gcc", "glibc", "binutils"]))
      and (.components | map(.name) | contains(["libgcc", "glibc"]))' ${f} > /dev/null ||
      { echo "the SBOM of the library does not name the C toolchain"; exit 1; }
  '';
  libPackages = lib.concatMap (
    a:
    map
      (
        p:
        serviceidPkg (
          p
          // {
            serviceidLib = libOf a;
            inherit version;
            libVersion = version;
            glibc = (libOf a).glibcBaseline;
          }
        )
      )
      [
        { format = "deb"; kind = "lib"; }
        { format = "deb"; kind = "dev"; }
        { format = "rpm"; kind = "lib"; }
        { format = "rpm"; kind = "dev"; }
      ]
  ) libTargets;
  name = t: "magrathea-${version}-linux-${t.name}";
  nameAgent = t: "magrathea-agent-${version}-linux-${t.name}";
  # The tarball of a build: the binary (always named magrathea: the units and magrathea install call it so), the
  # README, the documentation, the installation files of systemd (not for macOS: magrathea install writes the plist),
  # the licenses and the notices of the other software (THIRD_PARTY_NOTICES).
  tarballWith = contrib: n: drv: ''
    d=work/${n}
    mkdir -p $d
    # A cross build puts the binary into bin/<os>_<arch>/.
    install -m 0755 $(find ${drv}/bin -type f -name magrathea) $d/magrathea
    cp ${../README.md} $d/README.md
    cp -r ${../doc} $d/doc
    chmod -R u+w $d/doc
    ${lib.optionalString contrib "cp -r ${../contrib} $d/contrib && chmod -R u+w $d/contrib"}
    cp ${../LICENSE-MIT} $d/LICENSE-MIT
    cp ${../LICENSE-APACHE} $d/LICENSE-APACHE
    cp ${../internal/notices/notices.txt} $d/THIRD_PARTY_NOTICES # the licenses of the other software in the binary
    chmod 0644 $d/LICENSE-* $d/THIRD_PARTY_NOTICES $d/README.md
    find $d/doc -type d -exec chmod 0755 {} + -o -type f -exec chmod 0644 {} +
    # Reproducible: sorted names, fixed times and owners, gzip without a name and time.
    tar -C work --sort=name --mtime=@1 --owner=0 --group=0 --numeric-owner -cf - ${n} | gzip -9n > $out/${n}.tar.gz
  '';
  # The SBOM (plan 30, M-05): the Go modules of a binary (its build information), as CycloneDX JSON; the same for
  # all targets. Reproducible: no time, no random serial number.
  tarball = tarballWith true;
  # sbomTo writes the SBOM of the binary bin to the file of the release.
  sbom = component: sbomTo component "${component}-${version}.cdx.json";
  sbomTo = sbomWith 11;
  # sbomWith checks that the SBOM has at least min modules (the library has only protobuf).
  sbomWith = min: component: file: bin: ''
    go version -m ${bin} > buildinfo.txt
    goversion=$(head -n 1 buildinfo.txt | awk '{print $2}')
    # A line "=>" replaces the module of the line before it (the patched Nebula in third_party/, ADR-0040).
    awk -F'\t' '$2 == "dep" { if (row) print row; row = $3 "\t" $4 "\t" $5 "\t" } $2 == "=>" { row = row $3 }
      END { if (row) print row }' buildinfo.txt |
      jq -R -s --arg v "${version}" --arg go "$goversion" --arg name "${component}" '
        [split("\n")[] | select(length > 0) | split("\t")] as $rows
        | {bomFormat: "CycloneDX", specVersion: "1.5", version: 1,
           metadata: {component: {type: "application", name: $name, version: $v,
             purl: ("pkg:golang/github.com/scm2342/magrathea@v" + $v)},
             tools: {components: [{type: "application", name: "go", version: $go}]}},
           components: [ $rows[] | {type: "library", name: .[0], version: .[1],
             purl: ("pkg:golang/" + .[0] + "@" + .[1]),
             properties: ((if (.[2] // "") != "" then [{name: "go:sum", value: .[2]}] else [] end)
               + (if (.[3] // "") != "" then [{name: "go:replace", value: ("replaced by " + .[3])}] else [] end))}
             | if (.properties | length) == 0 then del(.properties) else . end ]}
      ' > $out/${file}
    jq -e '.components | length >= ${toString min}' $out/${file} > /dev/null
  '';
in
runCommand "magrathea-release-${version}" {
  nativeBuildInputs = [ go jq zip unzip ];
  passthru.serviceidTarballs = lib.genAttrs libTargets libTarballOf;
  passthru.embedTarballs = lib.genAttrs libTargets embedTarballOf;
} ''
  mkdir -p $out work
  unzip -q ${wintun}
  ${lib.concatMapStrings (t: tarball (name t) (build t) + tarball (nameAgent t) (buildAgent t)) targets}
  ${lib.concatMapStrings (
    t: tarballWith false (nameDarwin t) (buildDarwin t) + tarballWith false (nameDarwinAgent t) (buildDarwinAgent t)
  ) darwinTargets}
  ${bsdTarballs}
  ${lib.concatMapStrings windowsZip windowsTargets}
  # The amd64 binaries report the release version; the minimal build names itself.
  v=$(work/${name (builtins.head targets)}/magrathea version)
  echo "$v"
  case "$v" in "magrathea ${version} "*) ;; *) echo "wrong version: $v"; exit 1 ;; esac
  v=$(work/${nameAgent (builtins.head targets)}/magrathea version)
  echo "$v"
  case "$v" in "magrathea ${version} "*"magrathea-agent"*) ;; *) echo "wrong version of the minimal build: $v"; exit 1 ;; esac
  export HOME=$TMPDIR
  ${sbom "magrathea" "work/${name (builtins.head targets)}/magrathea"}
  ${sbom "magrathea-agent" "work/${nameAgent (builtins.head targets)}/magrathea"}
  # S-183: the binaries of macOS have other modules (for example the calls of the system libraries).
  ${sbomTo "magrathea" "magrathea-${version}-darwin.cdx.json" "work/${nameDarwin (builtins.head darwinTargets)}/magrathea"}
  ${sbomTo "magrathea-agent" "magrathea-agent-${version}-darwin.cdx.json"
    "work/${nameDarwinAgent (builtins.head darwinTargets)}/magrathea"}
  ${bsdSBOMs}
  # The SBOM of Windows: its binary has other modules (for example the Windows parts of x/sys, go-winio).
  ${sbomTo "magrathea" "magrathea-${version}-windows.cdx.json" "work/${nameWindows (builtins.head windowsTargets)}/magrathea.exe"}
  # S-395: wintun.dll of the zips is no Go module: a component of its own, with the SHA-256 of the DLL of each
  # architecture and the license of the prebuilt binaries (LICENSE.txt in the zip).
  f=$out/magrathea-${version}-windows.cdx.json
  jq --arg v "${wintunVersion}" ${lib.concatMapStrings (t: "--arg ${t.name} $(sha256sum wintun/bin/${t.name}/wintun.dll | cut -d' ' -f1) ") windowsTargets}'
    .components += [{type: "library", name: "wintun", version: $v, supplier: {name: "WireGuard LLC"},
      purl: ("pkg:generic/wintun@" + $v + "?download_url=https://www.wintun.net/builds/wintun-" + $v + ".zip"),
      licenses: [{license: {name: "Wintun Prebuilt Binaries License"}}],
      properties: [${lib.concatMapStringsSep ", " (t: ''{name: "sha256:dist/windows/wintun/bin/${t.name}/wintun.dll", value: ''$${t.name}}'') windowsTargets}]}]
  ' $f > sbom.tmp && mv sbom.tmp $f
  jq -e '.components | map(select(.name == "wintun")) | length == 1' $f > /dev/null
  # Plan 66 §10: the tarballs of the C ABI library and its SBOM: the Go modules, and the C toolchain as a tool.
  ${lib.concatMapStrings (a: ''
    cp ${libTarballOf a}/${nameLib a}.tar.gz $out/
    tar -xzf $out/${nameLib a}.tar.gz -C work
  '') libTargets}
  ${sbomWith 1 "libmagrathea-serviceid" "libmagrathea-serviceid-${version}.cdx.json"
    "work/${nameLib (builtins.head libTargets)}/lib/libmagrathea-serviceid.so.0"}
  f=$out/libmagrathea-serviceid-${version}.cdx.json
  ${libSbomToolchain libOf "$f"}
  jq -e '.components | map(select(.name == "google.golang.org/protobuf")) | length == 1' $f > /dev/null
  # Plan 73 §7: the tarballs of libmagrathea-embed and its SBOM (Nebula and its modules, the C toolchain).
  ${lib.concatMapStrings (a: ''
    cp ${embedTarballOf a}/${nameLibOf "embed" a}.tar.gz $out/
    tar -xzf $out/${nameLibOf "embed" a}.tar.gz -C work
  '') libTargets}
  ${sbomWith 11 "libmagrathea-embed" "libmagrathea-embed-${version}.cdx.json"
    "work/${nameLibOf "embed" (builtins.head libTargets)}/lib/libmagrathea-embed.so.0"}
  f=$out/libmagrathea-embed-${version}.cdx.json
  ${libSbomToolchain embedOf "$f"}
  jq -e '.components | map(select(.name == "github.com/slackhq/nebula")) | length == 1' $f > /dev/null ||
    { echo "the SBOM of libmagrathea-embed has no Nebula"; exit 1; }
  ${lib.concatMapStrings (p: "cp ${p}/* $out/
") (linuxPackages ++ libPackages)}
  chmod 0644 $out/*.deb $out/*.rpm $out/*.apk
  # Each target has its five packages (plan 42 §2.1; release sign checks the same).
  n=$(ls $out | grep -cE '[.](deb|rpm|apk)$')
  # Five packages for each target, the four packages of the roles (release 0.37: server and edge, deb and rpm), and
  # four packages of the C ABI library for each of its targets (plan 66 §10).
  [ "$n" -eq ${toString (5 * lib.length packageTargets + 4 + 4 * lib.length libTargets)} ] ||
    { ls -l $out; echo "$n packages, not ${toString (5 * lib.length packageTargets + 4 + 4 * lib.length libTargets)}"; exit 1; }
  (cd $out && sha256sum *.tar.gz *.zip *.cdx.json *.deb *.rpm *.apk > SHA256SUMS)
''
