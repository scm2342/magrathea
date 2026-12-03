#!/bin/sh
# The packages of Magrathea (plan 42, ADR-0071), deb and rpm: before the installation. A host with an installation of
# `magrathea install` (units in /etc/systemd/system) refuses the package: units in /etc override the units of the
# package, and two sources of one unit are an error that is hard to see.
set -e
for u in magrathea-agent.service magrathea-nebula.service magrathea-server.service; do
  if [ -f "/etc/systemd/system/$u" ] && [ ! -L "/etc/systemd/system/$u" ]; then
    echo "magrathea: this host has an installation of 'magrathea install' (/etc/systemd/system/$u)." >&2
    echo "magrathea: run 'sudo magrathea uninstall' first (it keeps the state), then install the package again." >&2
    exit 1
  fi
done
