#!/bin/sh
# The package magrathea-edge (release 0.37, plan 42 step i), deb and rpm: before the installation. A host with the edge
# of `magrathea install -edge` (the unit in /etc/systemd/system) refuses the package.
set -e
u=/etc/systemd/system/magrathea-edge.service
if [ -f "$u" ] && [ ! -L "$u" ]; then
  echo "magrathea-edge: this host has the edge of 'magrathea install -edge' ($u)." >&2
  echo "magrathea-edge: run 'sudo magrathea uninstall -edge' first (it keeps /etc/magrathea/edge.yaml), then install" >&2
  echo "magrathea-edge: the package again." >&2
  exit 1
fi
