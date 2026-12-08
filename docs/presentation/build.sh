#!/usr/bin/env bash
# Build docs/magrathea.odp and docs/magrathea.pdf from build.py: the Nix build nix/presentation.nix (python-pptx and
# LibreOffice in the Nix sandbox, with the fonts of the slides), then a copy into docs/. Nix sees only the files that
# git tracks: a changed build.py is enough, a new file needs `git add`.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
out="$(dirname "$here")"
root="$(git -C "$here" rev-parse --show-toplevel)"
system="$(nix eval --raw --impure --expr builtins.currentSystem 2>/dev/null || echo x86_64-linux)"
built="$(nix build --no-link --print-out-paths "$root#legacyPackages.$system.presentation")"
install -m 0644 "$built/magrathea.odp" "$built/magrathea.pdf" "$out/"
echo "wrote $out/magrathea.odp and $out/magrathea.pdf"
