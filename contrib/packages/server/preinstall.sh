#!/bin/sh
# The package magrathea-server (release 0.37, plan 42 step h), deb and rpm: before the installation. A host with a
# server node of `magrathea install -server` (units in /etc/systemd/system) refuses the package: units in /etc override
# the units of the package.
set -e
for u in magrathea-server.service magrathea-signer.service magrathea-server-nebula.service; do
  if [ -f "/etc/systemd/system/$u" ] && [ ! -L "/etc/systemd/system/$u" ]; then
    echo "magrathea-server: this host has a server node of 'magrathea install -server' (/etc/systemd/system/$u)." >&2
    echo "magrathea-server: run 'sudo magrathea uninstall -server' first (it keeps the state of the node), then install" >&2
    echo "magrathea-server: the package again: the node starts with its state." >&2
    exit 1
  fi
done
