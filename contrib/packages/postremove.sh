#!/bin/sh
# The packages of Magrathea (plan 42, ADR-0071), deb and rpm: after the removal. `apt purge` also deletes the state
# and the configuration of the declarative join (question 308), as `magrathea uninstall -purge`; the users stay.
set -e
# S-102: purge deletes only the files of the device. It keeps the state while the other package or the units of
# `magrathea install` use it, and the files of other parts in /etc/magrathea (edge.yaml of the edge).
case "$1" in
purge)
  if dpkg-query -W -f='${Status}\n' magrathea magrathea-agent 2>/dev/null | grep -q '^install ok installed$' ||
    { [ -f /etc/systemd/system/magrathea-agent.service ] && [ ! -L /etc/systemd/system/magrathea-agent.service ]; }; then
    echo "magrathea: another installation uses /var/lib/magrathea; purge keeps it." >&2
  else
    rm -rf /var/lib/magrathea /var/lib/magrathea-identity
    rm -f /etc/magrathea/join.mgjoin /etc/magrathea/join.env
    rmdir /etc/magrathea 2>/dev/null || true
  fi
  ;;
esac
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
fi
