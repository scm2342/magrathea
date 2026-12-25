# The checks of the C ABI library libmagrathea-serviceid (plan 66 §9 and §10, ADR-0098), on Linux:
# - serviceid-lib: the ELF file of amd64 and arm64 (no RUNPATH, no path of /nix/store, the exports are the functions
#   of the header, the highest GLIBC_ version is the stated baseline), and two builds in two build directories give
#   the same bytes;
# - serviceid-lib-abi: the C test with AddressSanitizer and UBSan, the Python test through ctypes, and the examples
#   of doc/admin/service-identity-library.md, with the headers of magrathea-serviceid testheader.
{ pkgs, config }:
let
  inherit (pkgs) lib;
  libs = config.legacyPackages.serviceidLib;
  # The glibc version that the library needs (the documentation states it).
  glibcBaseline = "2.34";
  readelf = "${pkgs.binutils-unwrapped}/bin/readelf";
  header = ../cmd/libmagrathea-serviceid/magrathea_serviceid.h;
  elfCheck = arch: l: ''
    f=${l}/lib/libmagrathea-serviceid.so.0
    echo "== ${arch}: $f"
    ${readelf} -d -W $f > dyn.txt
    cat dyn.txt
    grep -q '(SONAME).*\[libmagrathea-serviceid.so.0\]' dyn.txt || { echo "${arch}: no soname"; exit 1; }
    if grep -qE '\((RUNPATH|RPATH)\)' dyn.txt; then echo "${arch}: a RUNPATH"; exit 1; fi
    if grep -q '/nix/store' $f; then echo "${arch}: a path of /nix/store"; grep -ao '/nix/store[^[:space:]]*' $f | head; exit 1; fi
    if ${readelf} -n -W $f | grep -q 'Build ID'; then echo "${arch}: a build ID"; exit 1; fi
    # The exports: each defined symbol of the dynamic table (without its version; not the name of the version node)
    # is a function of the header, and each function of the header is defined.
    ${readelf} --dyn-syms -W $f | awk '$1 ~ /^[0-9]+:$/ && $4 != "SECTION" && $7 != "UND" && $8 != "" { sub(/@.*/, "", $8); if ($8 != "MAGRATHEA_SERVICEID_0") print $8 }' |
      sort -u > exports.txt
    grep -oE '\bmagrathea_serviceid_[a-z_]+\(' ${header} | tr -d '(' | sort -u > header.txt
    diff header.txt exports.txt || { echo "${arch}: the exports are not the functions of the header"; exit 1; }
    glibc=$(${readelf} --dyn-syms -W $f | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)*' | sed 's/GLIBC_//' | sort -uV | tail -n 1)
    echo "${arch}: the highest GLIBC_ version $glibc"
    [ "$glibc" = "${glibcBaseline}" ] || { echo "${arch}: GLIBC_$glibc, not the baseline ${glibcBaseline}"; exit 1; }
  '';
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
}
