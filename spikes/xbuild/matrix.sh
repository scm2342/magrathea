#!/usr/bin/env bash
# Cross-build matrix for the spikes cross and sqlite. Run in the devshell from spikes/xbuild.
# Output: one line for each target and role: ok/FAIL, size, linkage.
set -u
out=${OUT:-../../.cache/xbuild}
mkdir -p "$out"
targets="linux/amd64 linux/arm64 linux/386 linux/arm/6 linux/arm/7 linux/riscv64 linux/ppc64le linux/mips linux/mipsle linux/mips64 linux/mips64le linux/s390x linux/loong64 android/arm64 android/amd64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64 freebsd/amd64 freebsd/arm64 openbsd/amd64 openbsd/arm64 netbsd/amd64 netbsd/arm64"
for t in $targets; do
  IFS=/ read -r os arch arm <<<"$t"
  for role in agent server; do
    bin="$out/$role-$os-$arch${arm:+v$arm}"
    [ "$os" = windows ] && bin="$bin.exe"
    if err=$(CGO_ENABLED=0 GOOS=$os GOARCH=$arch GOARM=${arm:-} go build -trimpath -ldflags="-s -w" -o "$bin" "./$role" 2>&1); then
      size=$(( $(stat -c %s "$bin") / 1048576 ))
      link=$(file -b "$bin" | grep -o -E "statically linked|dynamically linked|PE32\+? executable|Mach-O[^,]*" | head -1)
      printf "%-18s %-7s ok    %3d MiB  %s\n" "$t" "$role" "$size" "$link"
    else
      printf "%-18s %-7s FAIL  %s\n" "$t" "$role" "$(echo "$err" | grep -v '^#' | head -2 | tr '\n' ' ' | cut -c1-150)"
    fi
  done
done
