#!/usr/bin/env bash
# Build docs/magrathea.odp and docs/magrathea.pdf from build.py.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
out="$(dirname "$here")"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

nix-shell -p 'python3.withPackages (p: [ p.python-pptx ])' \
  --run "python3 '$here/build.py' '$tmp/magrathea.pptx'"

lo=(soffice "-env:UserInstallation=file://$tmp/lo-profile" --headless)
"${lo[@]}" --convert-to odp --outdir "$out" "$tmp/magrathea.pptx" >/dev/null
"${lo[@]}" --convert-to pdf --outdir "$out" "$out/magrathea.odp" >/dev/null
echo "wrote $out/magrathea.odp and $out/magrathea.pdf"
