# The Linux packages of the C ABI library (plan 66 §10, ADR-0098), one package for each call:
# - deb (dpkg-deb: nfpm has no file shlibs): libmagrathea-serviceid0 (the library in /usr/lib/<triplet>, Multi-Arch:
#   same, the file shlibs, the trigger ldconfig) and libmagrathea-serviceid-dev (the header, the link .so, the
#   pkg-config file);
# - rpm (nfpm): libmagrathea-serviceid (the library in /usr/lib64, the explicit Provides of the soname, ldconfig) and
#   libmagrathea-serviceid-devel.
# No Alpine package: musl has no library (plan 66 §9, the spike).
{
  lib,
  runCommand,
  dpkg,
  nfpm,
  # The output of nix/serviceid-lib.nix (lib/, include/, share/: the template of the pkg-config file and the notices).
  serviceidLib,
  # The version of the package (deb and rpm: a development build has "~dev").
  version,
  # The version of the library in the pkg-config file.
  libVersion,
  format ? "deb",
  # lib or dev.
  kind ? "lib",
  # The glibc version that the library needs.
  glibc,
}:
assert lib.elem format [ "deb" "rpm" ];
assert lib.elem kind [ "lib" "dev" ];
let
  goarch = serviceidLib.goarch;
  triplet =
    {
      amd64 = "x86_64-linux-gnu";
      arm64 = "aarch64-linux-gnu";
    }
    .${goarch};
  libdir = if format == "deb" then "/usr/lib/${triplet}" else "/usr/lib64";
  name =
    if format == "deb" then
      (if kind == "lib" then "libmagrathea-serviceid0" else "libmagrathea-serviceid-dev")
    else
      (if kind == "lib" then "libmagrathea-serviceid" else "libmagrathea-serviceid-devel");
  description =
    if kind == "lib" then
      "Magrathea: read and verify the identity of the caller (the C library)"
    else
      "Magrathea: read and verify the identity of the caller (the C header and the pkg-config file)";
  long = "The library libmagrathea-serviceid.so.0 reads and verifies the identity of the caller that Magrathea gives to the backend of a service.";
  # The files of the package in the directory root/.
  tree = ''
    mkdir -p root${libdir} root/usr/share/doc/${name}
    ${
      if kind == "lib" then
        "install -m 0644 ${serviceidLib}/lib/libmagrathea-serviceid.so.0 root${libdir}/libmagrathea-serviceid.so.0"
      else
        ''
          install -D -m 0644 ${serviceidLib}/include/magrathea_serviceid.h root/usr/include/magrathea_serviceid.h
          ln -s libmagrathea-serviceid.so.0 root${libdir}/libmagrathea-serviceid.so
          mkdir -p root${libdir}/pkgconfig
          sed -e 's|@PREFIX@|/usr|' -e 's|@LIBDIR@|${libdir}|' -e 's|@INCLUDEDIR@|/usr/include|' \
            -e 's|@VERSION@|${libVersion}|' ${serviceidLib}/share/libmagrathea-serviceid.pc.in \
            > root${libdir}/pkgconfig/libmagrathea-serviceid.pc
        ''
    }
    install -m 0644 ${../LICENSE-MIT} root/usr/share/doc/${name}/LICENSE-MIT
    install -m 0644 ${../LICENSE-APACHE} root/usr/share/doc/${name}/LICENSE-APACHE
    install -m 0644 ${serviceidLib}/share/THIRD_PARTY_NOTICES root/usr/share/doc/${name}/THIRD_PARTY_NOTICES
    find root -type d -exec chmod 0755 {} +
    find root -exec touch -h -d @1 {} +
  '';
  debControl = ''
    Package: ${name}
    Version: ${version}
    Architecture: ${goarch}
    Multi-Arch: same
    Section: ${if kind == "lib" then "libs" else "libdevel"}
    Priority: optional
    Maintainer: The Magrathea project <noreply@github.com>
    Homepage: https://github.com/scm2342/magrathea
    Depends: ${if kind == "lib" then "libc6 (>= ${glibc})" else "libmagrathea-serviceid0 (= ${version})"}
    Description: ${description}
     ${long}
  '';
  rpmConfig = {
    inherit name version;
    arch = goarch;
    platform = "linux";
    maintainer = "The Magrathea project";
    description = "${description}. ${long}";
    homepage = "https://github.com/scm2342/magrathea";
    license = "MIT OR Apache-2.0";
    # nfpm does not read the ELF file: the Provides and the Requires of the soname as rpm makes them.
    provides = lib.optionals (kind == "lib") [
      "libmagrathea-serviceid.so.0()(64bit)"
      "libmagrathea-serviceid.so.0(MAGRATHEA_SERVICEID_0)(64bit)"
    ];
    depends =
      if kind == "lib" then
        [ "libc.so.6(GLIBC_${glibc})(64bit)" ]
      else
        [ "libmagrathea-serviceid = ${version}" ];
    contents =
      let
        files = dst: {
          src = "root${dst}";
          inherit dst;
          type = "tree";
        };
      in
      [
        (files "/usr/share/doc/${name}")
      ]
      ++ (
        if kind == "lib" then
          [
            {
              src = "root${libdir}/libmagrathea-serviceid.so.0";
              dst = "${libdir}/libmagrathea-serviceid.so.0";
              file_info.mode = 493;
            }
          ]
        else
          [
            {
              src = "root/usr/include/magrathea_serviceid.h";
              dst = "/usr/include/magrathea_serviceid.h";
              file_info.mode = 420;
            }
            {
              src = "libmagrathea-serviceid.so.0";
              dst = "${libdir}/libmagrathea-serviceid.so";
              type = "symlink";
            }
            {
              src = "root${libdir}/pkgconfig/libmagrathea-serviceid.pc";
              dst = "${libdir}/pkgconfig/libmagrathea-serviceid.pc";
              file_info.mode = 420;
            }
          ]
      );
    scripts = lib.optionalAttrs (kind == "lib") {
      postinstall = "scripts/ldconfig.sh";
      postremove = "scripts/ldconfig.sh";
    };
  };
in
runCommand "${name}-${version}-${goarch}-${format}" { nativeBuildInputs = [ dpkg nfpm ]; } (
  ''
    mkdir -p $out
    ${tree}
  ''
  + (
    if format == "deb" then
      ''
        mkdir -p root/DEBIAN
        cat > root/DEBIAN/control <<'EOF'
        ${debControl}EOF
        ${lib.optionalString (kind == "lib") ''
          echo "libmagrathea-serviceid 0 libmagrathea-serviceid0 (>= ${version})" > root/DEBIAN/shlibs
          echo "activate-noawait ldconfig" > root/DEBIAN/triggers
        ''}
        (cd root && find usr -type f | LC_ALL=C sort | xargs md5sum) > root/DEBIAN/md5sums
        chmod 0644 root/DEBIAN/*
        touch -h -d @1 root/DEBIAN root/DEBIAN/*
        cat root/DEBIAN/control
        SOURCE_DATE_EPOCH=1 dpkg-deb --root-owner-group -Zxz --build root $out/${name}_${version}_${goarch}.deb
        dpkg-deb -I $out/${name}_${version}_${goarch}.deb
        dpkg-deb -c $out/${name}_${version}_${goarch}.deb
      ''
    else
      ''
        mkdir -p scripts
        printf '#!/bin/sh\n/sbin/ldconfig\n' > scripts/ldconfig.sh
        touch -d @1 scripts/*
        echo '${builtins.toJSON rpmConfig}' > nfpm.yaml
        SOURCE_DATE_EPOCH=1 nfpm package -f nfpm.yaml -p rpm -t $out/
        ls -l $out
      ''
  )
)
