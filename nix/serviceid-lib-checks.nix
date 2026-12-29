# The checks of the C ABI library libmagrathea-serviceid (plan 66 §9 and §10, ADR-0098), on Linux:
# - serviceid-lib: the ELF file of amd64 and arm64 (no RUNPATH, no path of /nix/store, the exports are the functions
#   of the header, the highest GLIBC_ version is the stated baseline), and two builds in two build directories give
#   the same bytes;
# - serviceid-lib-abi: the C test with AddressSanitizer and UBSan, the Python test through ctypes, and the examples
#   of doc/admin/service-identity-library.md, with the headers of magrathea-serviceid testheader;
# - cgo-only-in-the-library (§10): each Go binary of the release build and of the images has no cgo, except the
#   libraries.
# - embed-lib and embed-lib-abi: the same checks of libmagrathea-embed (plan 73 §7); its ABI test has no network (the
#   VM test has the full path).
{ pkgs, config }:
let
  inherit (pkgs) lib;
  libs = config.legacyPackages.serviceidLib;
  # The glibc version that the library needs (the packages and the documentation state it).
  glibcBaseline = (libs.amd64 { }).glibcBaseline;
  readelf = "${pkgs.binutils-unwrapped}/bin/readelf";
  # elfCheck <name> <header> <version node> <arch> <build>
  elfCheckOf = name: header: node: arch: l: ''
    f=${l}/lib/${name}.so.0
    echo "== ${arch}: $f"
    ${readelf} -d -W $f > dyn.txt
    cat dyn.txt
    grep -q '(SONAME).*\[${name}.so.0\]' dyn.txt || { echo "${arch}: no soname"; exit 1; }
    if grep -qE '\((RUNPATH|RPATH)\)' dyn.txt; then echo "${arch}: a RUNPATH"; exit 1; fi
    if grep -q '/nix/store' $f; then echo "${arch}: a path of /nix/store"; grep -ao '/nix/store[^[:space:]]*' $f | head; exit 1; fi
    if ${readelf} -n -W $f | grep -q 'Build ID'; then echo "${arch}: a build ID"; exit 1; fi
    # The exports: each defined symbol of the dynamic table (without its version; not the name of the version node)
    # is a function of the header, and each function of the header is defined.
    ${readelf} --dyn-syms -W $f | awk '$1 ~ /^[0-9]+:$/ && $4 != "SECTION" && $7 != "UND" && $8 != "" { sub(/@.*/, "", $8); if ($8 != "${node}") print $8 }' |
      sort -u > exports.txt
    grep -oE '\bmagrathea_[a-z_]+\(' ${header} | tr -d '(' | sort -u > header.txt
    diff header.txt exports.txt || { echo "${arch}: the exports are not the functions of the header"; exit 1; }
    glibc=$(${readelf} --dyn-syms -W $f | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)*' | sed 's/GLIBC_//' | sort -uV | tail -n 1)
    echo "${arch}: the highest GLIBC_ version $glibc"
    [ "$glibc" = "${glibcBaseline}" ] || { echo "${arch}: GLIBC_$glibc, not the baseline ${glibcBaseline}"; exit 1; }
  '';
  elfCheck = elfCheckOf "libmagrathea-serviceid" ../cmd/libmagrathea-serviceid/magrathea_serviceid.h
    "MAGRATHEA_SERVICEID_0";
  embedLibs = config.legacyPackages.embedLib;
in
{
  serviceid-lib = pkgs.runCommand "serviceid-lib" { } ''
    ${lib.concatStrings (lib.mapAttrsToList (arch: mk: elfCheck arch (mk { })) libs)}
    # Reproducible: another build directory gives the same bytes.
    ${lib.concatStrings (
      lib.mapAttrsToList (arch: mk: ''
        cmp ${mk { }}/lib/libmagrathea-serviceid.so.0 ${mk { workDir = "another-directory"; }}/lib/libmagrathea-serviceid.so.0 ||
          { echo "${arch}: two builds differ"; exit 1; }
      '') libs
    )}
    touch $out
  '';
  serviceid-lib-abi =
    let
      l = libs.${if pkgs.stdenv.hostPlatform.isAarch64 then "arm64" else "amd64"} { };
    in
    pkgs.runCommandCC "serviceid-lib-abi"
      {
        nativeBuildInputs = [
          pkgs.jq
          pkgs.python3
          config.packages.magrathea-serviceid
        ];
      }
      ''
        export HOME=$TMPDIR
        # The headers are valid for 30 seconds: each test writes them just before it runs.
        headers() {
          rm -rf th && magrathea-serviceid testheader -out th > /dev/null
          jq -r '.cases[] | "\(.file) \(if .reason == "" then "-" else .reason end) \(.remote)"' th/cases.json > cases.txt
        }
        $CC -std=gnu11 -Wall -Wextra -Werror -g -fsanitize=address,undefined -fno-sanitize-recover=all \
          -I${l}/include ${../cmd/libmagrathea-serviceid/testdata/abi_test.c} -L${l}/lib -lmagrathea-serviceid \
          -lpthread -o abi_test
        headers
        ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1 \
          LD_LIBRARY_PATH=${l}/lib ./abi_test th cases.txt
        headers
        python3 -I ${../cmd/libmagrathea-serviceid/testdata/abi_test.py} ${l}/lib/libmagrathea-serviceid.so.0 th
        # The examples of the documentation, as they are in the page.
        headers
        python3 -I ${../cmd/libmagrathea-serviceid/testdata/examples_test.py} ${../doc/admin/service-identity-library.md} \
          ${l} th
        touch $out
      '';
  embed-lib = pkgs.runCommand "embed-lib" { } ''
    ${lib.concatStrings (
      lib.mapAttrsToList (
        arch: mk:
        elfCheckOf "libmagrathea-embed" ../cmd/libmagrathea-embed/magrathea_embed.h "MAGRATHEA_EMBED_0" arch (mk { })
      ) embedLibs
    )}
    ${lib.concatStrings (
      lib.mapAttrsToList (arch: mk: ''
        cmp ${mk { }}/lib/libmagrathea-embed.so.0 ${mk { workDir = "another-directory"; }}/lib/libmagrathea-embed.so.0 ||
          { echo "${arch}: two builds differ"; exit 1; }
      '') embedLibs
    )}
    touch $out
  '';
  embed-lib-abi =
    let
      l = embedLibs.${if pkgs.stdenv.hostPlatform.isAarch64 then "arm64" else "amd64"} { };
    in
    pkgs.runCommandCC "embed-lib-abi" { nativeBuildInputs = [ pkgs.python3 ]; } ''
      export HOME=$TMPDIR
      $CC -std=gnu11 -Wall -Wextra -Werror -g -fsanitize=address,undefined -fno-sanitize-recover=all \
        -I${l}/include ${../cmd/libmagrathea-embed/testdata/abi_test.c} -L${l}/lib -lmagrathea-embed \
        -lpthread -o abi_test
      mkdir c-dir py-dir
      ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1 \
        LD_LIBRARY_PATH=${l}/lib ./abi_test c-dir
      python3 -I ${../cmd/libmagrathea-embed/testdata/abi_test.py} ${l}/lib/libmagrathea-embed.so.0 py-dir
      # The examples of doc/admin/workload-library.md, as they are in the page: the C example compiles and links, the
      # Python example compiles (they need a network to run; the VM test has the full path).
      example() { awk -v m="<!-- example: $1 -->" '$0 == m { p = 1; next } p && /^```/ { if (n++) exit; next } p' \
        ${../doc/admin/workload-library.md} > "$1"; [ -s "$1" ] || { echo "no example $1"; exit 1; }; }
      example example.c
      $CC -std=gnu11 -Wall -Wextra -Werror -I${l}/include example.c -L${l}/lib -lmagrathea-embed -o example
      example example.py
      python3 -I -m py_compile example.py
      touch $out
    '';
  # Plan 66 §10, ADR-0098 item 2: the check unpacks each archive and package of the release build and the images.
  # Each file with the magic of an executable (also without the execute bit; S-540) is a Go binary with build
  # information, or wintun.dll in a zip of Windows. Each Go binary has CGO_ENABLED=0 in its build information (each
  # OS); a Linux binary also has no PT_INTERP and no DT_NEEDED. The allow list: libmagrathea-serviceid.so.0 (cgo,
  # c-shared) only in the artifacts of the library, and the Go core of the Android app (libgojni.so; the app is not
  # in the release build). The function check is in nix/cgo-only-check.sh; the negative cases run first. Each
  # artifact with a binary has at least one Go binary (the unpack works), an artifact without a binary (the
  # development packages of the library, the packages of the roles) has none, and the library is in its two
  # tarballs and its two runtime packages of each architecture.
  cgo-only-in-the-library =
    pkgs.runCommandCC "cgo-only-in-the-library"
      {
        nativeBuildInputs = [
          pkgs.goMagrathea
          pkgs.binutils-unwrapped
          pkgs.dpkg
          pkgs.libarchive
          pkgs.unzip
          pkgs.gzip
        ];
      }
      ''
        export HOME=$TMPDIR GOTOOLCHAIN=local GOCACHE=$TMPDIR/gocache GOPATH=$TMPDIR/gopath GOFLAGS=-mod=mod
        source ${./cgo-only-check.sh}
        # S-540: the negative cases. A Go binary with cgo (also with the mode 0644), the library in another artifact,
        # and an executable file that is not a Go binary must fail; a Go binary without cgo with the mode 0644 passes.
        mkdir -p fx/src
        printf 'module fx\n\ngo 1.21\n' > fx/src/go.mod
        printf 'package main\n\nimport "C"\n\nfunc main() {}\n' > fx/src/cgo.go
        printf 'package main\n\nfunc main() {}\n' > fx/nocgo.go
        (cd fx/src && CGO_ENABLED=1 go build -trimpath -o ../cgo .)
        (cd fx/src && rm cgo.go && cp ../nocgo.go . && CGO_ENABLED=0 go build -trimpath -o ../nocgo .)
        printf 'int main(void) { return 0; }\n' > fx/c.c && $CC -o fx/cbin fx/c.c
        negative() { # negative <case> <name of the artifact> <file> <name in the artifact> <text of the failure>
          local d=fx/case-$1 got # not out: the output of the derivation
          mkdir -p "$d/bin" && install -m 0644 "$3" "$d/bin/$4"
          if got=$( (allowed=0 check "$2" "$PWD/$d") 2>&1); then
            echo "$got"
            fail "the negative case $1 passed"
          fi
          grep -qF "$5" <<< "$got" || fail "the negative case $1 failed for another reason: $got"
          echo "negative case $1: $got"
        }
        negative cgo magrathea-0-linux-amd64.tar.gz fx/cgo magrathea "has cgo"
        negative library magrathea-0-linux-amd64.tar.gz fx/cgo libmagrathea-serviceid.so.0 "has the library"
        negative other-library libmagrathea-serviceid-0-linux-amd64-gnu.tar.gz fx/cgo libmagrathea-embed.so.0 "has the library"
        negative not-go magrathea-0-linux-amd64.tar.gz fx/cbin magrathea-helper "not a Go binary"
        mkdir -p fx/good/bin && install -m 0644 fx/nocgo fx/good/bin/magrathea
        (allowed=0 check magrathea-0-linux-amd64.tar.gz "$PWD/fx/good") || fail "the positive case failed"
        allowed=0
        for f in ${config.packages.release}/*; do
          name=''${f##*/}
          d=$TMPDIR/u/$name
          mkdir -p "$d"
          case "$name" in
          *.tar.gz) tar -xzf "$f" -C "$d" ;;
          *.zip) unzip -q "$f" -d "$d" ;;
          *.deb) dpkg-deb -x "$f" "$d" ;;
          *.rpm) bsdtar -xf "$f" -C "$d" ;;
          *.apk) gzip -dc "$f" | tar -xi -C "$d" ;;
          *.cdx.json | SHA256SUMS) continue ;;
          *) fail "an unknown file $name" ;;
          esac
          check "$name" "$d"
          chmod -R u+w "$d" && rm -rf "$d"
        done
        # libmagrathea-serviceid: two tarballs and four packages; libmagrathea-embed: two tarballs.
        [ "$allowed" -eq 8 ] || fail "the libraries are in $allowed files, not 8"
        # The images (refer to packages.edge-image and packages.k8s-image): each layer.
        for img in ${config.packages.edge-image} ${config.packages.k8s-image}; do
          d=$TMPDIR/img
          [ ! -e "$d" ] || { chmod -R u+w "$d" && rm -rf "$d"; }
          mkdir -p "$d/archive" "$d/root"
          tar -xzf "$img" -C "$d/archive"
          # Each layer in its own directory (the directories of the store are read-only).
          i=0
          for l in $(find "$d/archive" -name layer.tar); do
            i=$((i + 1)) && mkdir "$d/root/$i" && tar -xf "$l" -C "$d/root/$i"
          done
          check "''${img##*/}" "$d/root"
        done
        touch $out
      '';
}
