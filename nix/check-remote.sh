# check-remote (nix/devshells.nix): all checks of CHECK_SYSTEM on a remote store. The evaluation is local; nix build
# copies the derivations to the store, and the builds run there. The log and the status are in
# $PRJ_ROOT/.cache/check/ (CHECK_LOG: nix/check-log.py, the same as check).
#
# Not nix flake check: with --eval-store auto and --store, it does not copy the derivations to the store, asks the
# store for the missing outputs, gets none, builds nothing and passes. Thus, the command passes only when each output
# of the checks is valid in the store after the build.
set -o pipefail
store=${MAGRATHEA_REMOTE_STORE:-ssh-ng://eu.nixbuild.net}
d="$PRJ_ROOT/.cache/check"
mkdir -p "$d"
log="$d/$(date +%Y%m%d-%H%M%S).log"
ln -sfn "$log" "$d/latest.log"
echo "check-remote: the builds run on $store"

# The evaluation and the copy take some minutes: check-status must not show the result of the run before.
step() { printf 'check: %s (since %s)\nlog: %s\n' "$1" "$(date +%H:%M:%S)" "$log" > "$d/status.txt"; }
fail() {
  printf 'check: ended, %s failed; nothing was built\nexit code: 1\n' "$1" > "$d/status.txt"
  exit 1
}
step "the evaluation (local), no build yet"

# The output path of each check (the evaluation is local).
outs=$(nix eval --json ".#checks.$CHECK_SYSTEM" --apply 'builtins.mapAttrs (_: c: c.outPath)') || fail "the evaluation"
mapfile -t attrs < <(jq -r --arg s "$CHECK_SYSTEM" 'keys[] | ".#checks.\($s).\(.)"' <<< "$outs")
mapfile -t paths < <(jq -r '.[]' <<< "$outs")

# The derivations first: nix build --eval-store auto copies only a part of them (release 0.53: 73 checks failed with
# "don't know how to build these paths" on ssh-ng://nixda, and built nothing).
drvjson=$(nix eval --json ".#checks.$CHECK_SYSTEM" --apply 'builtins.mapAttrs (_: c: c.drvPath)') || fail "the evaluation"
mapfile -t drvs < <(jq -r '.[]' <<< "$drvjson")
step "the copy of the derivations to the store, no build yet"
echo "check-remote: copying ${#drvs[@]} derivations to $store"
nix copy --derivation --to "$store" "${drvs[@]}" || fail "the copy of the derivations"

# --keep-going: one run shows all failures. (writeShellApplication sets errexit: the status of the build in rc.)
rc=0
nix build --eval-store auto --store "$store" -L --log-format internal-json --no-link --keep-going \
  "${attrs[@]}" "$@" 2>&1 |
  python3 "$CHECK_LOG" "$log" "$d/status.txt" || rc=$?

# After a failure, nix stops other builds, and the log filter counts them as finished: show what has no result.
if [ "$rc" -ne 0 ]; then
  if missing=$(nix-store --store "$store" --check-validity --print-invalid "${paths[@]}"); then
    { echo; echo "checks without a result (failed or stopped; they did not pass):"; echo "$missing"; } |
      tee -a "$d/status.txt"
  fi
else
  if ! missing=$(nix-store --store "$store" --check-validity --print-invalid "${paths[@]}"); then
    echo "check-remote: the store $store did not answer which outputs it has"
    rc=1
  elif [ -n "$missing" ]; then
    echo "check-remote: these outputs are not in the store $store (nothing built them):"
    echo "$missing"
    rc=1
  else
    builds=$(sed -n 's/^builds: //p' "$d/status.txt")
    echo "check-remote: ${#attrs[@]} checks; each output is in the store $store ($builds)"
  fi
fi
echo "exit code: $rc" >> "$d/status.txt"
exit "$rc"
