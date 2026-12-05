#!/bin/sh
# The package magrathea-edge (release 0.37, plan 42 step i), deb and rpm: after the removal. `apt purge` deletes the
# state of the TLS mode acme (it is made again); /etc/magrathea/edge.yaml stays (a file of the admin).
set -e
case "$1" in
purge)
  # S-155 (as S-102): the edge of `magrathea install -edge` (its unit in /etc) uses the state: purge keeps it.
  if [ ! -f /etc/systemd/system/magrathea-edge.service ] || [ -L /etc/systemd/system/magrathea-edge.service ]; then
    rm -rf /var/lib/magrathea-edge
  fi
  ;;
esac
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
fi
