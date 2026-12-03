#!/bin/sh
# The packages of Magrathea (plan 42, ADR-0071), deb and rpm: after the removal. `apt purge` also deletes the state
# and the configuration of the declarative join (question 308), as `magrathea uninstall -purge`; the users stay.
set -e
case "$1" in
purge) rm -rf /var/lib/magrathea /etc/magrathea ;;
esac
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
fi
