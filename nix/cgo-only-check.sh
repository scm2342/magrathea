# The function check of the check cgo-only-in-the-library (nix/serviceid-lib-checks.nix; plan 66 §10, ADR-0098
# item 2). Source it; it needs go, readelf and od, and the variable allowed (the number of the library files).
#
# check <name of the artifact> <directory>: each regular file of the directory with the magic of an executable (ELF,
# PE, Mach-O), also without the execute bit, must be a Go binary with build information (go version -m reads it), or
# be on the allow list (wintun.dll, a DLL of other authors in the zips of Windows). A Go binary has CGO_ENABLED=0,
# and on Linux no PT_INTERP and no DT_NEEDED; each library (libmagrathea-serviceid.so.0 and libmagrathea-embed.so.0,
# c-shared with cgo) is permitted only in the artifacts of that library. S-540: no error of the scan is hidden.

fail() {
  echo "cgo-only-in-the-library: $*"
  exit 1
}

# isBinary <file>: the file starts with the magic of an executable (ELF, PE, Mach-O).
isBinary() {
  local m
  m=$(od -An -tx1 -N4 "$1" | tr -d ' \n')
  case "$m" in
  7f454c46 | 4d5a* | cffaedfe | cefaedfe | feedfacf | feedface | cafebabe) return 0 ;;
  *) return 1 ;;
  esac
}

check() {
  local name=$1 dir=$2 n=0 f info rel
  while IFS= read -r -d "" f; do
    isBinary "$f" || continue
    rel=${f#"$dir"/}
    case "${f##*/}" in
    wintun.dll)
      case "$name" in *windows*) continue ;; *) fail "$name has wintun.dll" ;; esac
      ;;
    esac
    info=$(go version -m "$f" 2>&1) ||
      fail "$name: $rel is an executable file, but not a Go binary with build information: $info"
    n=$((n + 1))
    case "${f##*/}" in
    libmagrathea-serviceid.so.0 | libmagrathea-embed.so.0 | libgojni.so)
      case "${f##*/}:$name" in
      libmagrathea-serviceid.so.0:libmagrathea-serviceid* | libmagrathea-embed.so.0:libmagrathea-embed* | libgojni.so:*.aar) ;;
      *) fail "$name has the library $rel" ;;
      esac
      grep -qP '^\tbuild\tCGO_ENABLED=1$' <<< "$info" && grep -qP '^\tbuild\t-buildmode=c-shared$' <<< "$info" ||
        fail "$name: $rel is not the c-shared library"
      allowed=$((allowed + 1))
      ;;
    *)
      grep -qP '^\tbuild\tCGO_ENABLED=0$' <<< "$info" || fail "$name: $rel has cgo: $info"
      if grep -qP '^\tbuild\tGOOS=linux$' <<< "$info"; then
        ! readelf -l -W "$f" | grep -q 'INTERP' || fail "$name: $rel has PT_INTERP"
        ! readelf -d -W "$f" 2> /dev/null | grep -q '(NEEDED)' || fail "$name: $rel has DT_NEEDED"
      fi
      ;;
    esac
  done < <(find "$dir" -type f -print0) # a link (libmagrathea-serviceid.so) is not a second binary
  case "$name" in
  libmagrathea-serviceid-dev_* | libmagrathea-serviceid-devel-* | magrathea-server[_-]* | magrathea-edge[_-]*)
    [ "$n" -eq 0 ] || fail "$name has $n Go binaries, not 0" ;;
  *) [ "$n" -ge 1 ] || fail "$name has no Go binary (the unpack failed?)" ;;
  esac
  echo "$name: $n Go binaries"
}
