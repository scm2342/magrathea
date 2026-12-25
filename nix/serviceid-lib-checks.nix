# The checks of the C ABI library libmagrathea-serviceid (plan 66 §9 and §10, ADR-0098), on Linux:
# - serviceid-lib: the ELF file of amd64 and arm64 (no RUNPATH, no path of /nix/store, the exports are the functions
#   of the header, the highest GLIBC_ version is the stated baseline), and two builds in two build directories give
#   the same bytes;
# - serviceid-lib-abi: the C test with AddressSanitizer and UBSan, the Python test through ctypes, and the examples
#   of doc/admin/service-identity-library.md, with the headers of magrathea-serviceid testheader;
# - cgo-only-in-the-library (§10): each Go binary of the release build and of the images has no cgo, except the
#   library.
{ pkgs, config }:
let
  inherit (pkgs) lib;
  libs = config.legacyPackages.serviceidLib;
  # The glibc version that the library needs (the packages and the documentation state it).
  glibcBaseline = (libs.amd64 { }).glibcBaseline;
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
  # Plan 66 §10, ADR-0098 item 2: the check unpacks each archive and package of the release build and the images.
  # Each Go binary has CGO_ENABLED=0 in its build information (each OS); a Linux binary also has no PT_INTERP and no
  # DT_NEEDED. The allow list: libmagrathea-serviceid.so.0 (cgo, c-shared) only in the artifacts of the library, and
  # the Go core of the Android app (libgojni.so; the app is not in the release build). The expected files: each
  # artifact with a binary has at least one Go binary (the unpack works), an artifact without a binary (the
  # development packages of the library, the packages of the roles) has none, and the library is in its two
  # tarballs and its two runtime packages of each architecture.
  cgo-only-in-the-library =
    pkgs.runCommand "cgo-only-in-the-library"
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
        export HOME=$TMPDIR GOTOOLCHAIN=local
        fail() { echo "cgo-only-in-the-library: $*"; exit 1; }
        allowed=0
        check() { # check <name of the artifact> <directory>
          local name=$1 dir=$2 n=0 f info
          go version -m "$dir" > info.txt 2> /dev/null || true
          while IFS= read -r f; do
            # A link (libmagrathea-serviceid.so) is not a second binary.
            [ -L "$f" ] && continue
            n=$((n + 1))
            info=$(go version -m "$f")
            case "''${f##*/}" in
            libmagrathea-serviceid.so.0 | libgojni.so)
              case "$name" in libmagrathea-serviceid* | *.aar) ;; *) fail "$name has the library ''${f#"$dir"/}" ;; esac
              grep -qP '^\tbuild\tCGO_ENABLED=1$' <<< "$info" && grep -qP '^\tbuild\t-buildmode=c-shared$' <<< "$info" ||
                fail "$name: ''${f#"$dir"/} is not the c-shared library"
              allowed=$((allowed + 1))
              ;;
            *)
              grep -qP '^\tbuild\tCGO_ENABLED=0$' <<< "$info" || fail "$name: ''${f#"$dir"/} has cgo: $info"
              if grep -qP '^\tbuild\tGOOS=linux$' <<< "$info"; then
                ! readelf -l -W "$f" | grep -q 'INTERP' || fail "$name: ''${f#"$dir"/} has PT_INTERP"
                ! readelf -d -W "$f" 2> /dev/null | grep -q '(NEEDED)' || fail "$name: ''${f#"$dir"/} has DT_NEEDED"
              fi
              ;;
            esac
          done < <(awk -F': ' '/^[^\t]/ { print $1 }' info.txt)
          case "$name" in
          libmagrathea-serviceid-dev_* | libmagrathea-serviceid-devel-* | magrathea-server[_-]* | magrathea-edge[_-]*)
            [ "$n" -eq 0 ] || fail "$name has $n Go binaries, not 0" ;;
          *) [ "$n" -ge 1 ] || fail "$name has no Go binary (the unpack failed?)" ;;
          esac
          echo "$name: $n Go binaries"
        }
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
        [ "$allowed" -eq 6 ] || fail "the library is in $allowed files, not 6 (two tarballs, four packages)"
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
