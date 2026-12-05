#!/bin/sh
# The package magrathea-server (release 0.37, plan 42 step h), deb and rpm: after the removal. `apt purge` deletes the
# state of the node and of its signer, as the packages of a device (question 367): the state of the last node is the
# network. The warning of the documentation applies: a backup first.
set -e
case "$1" in
purge)
  # S-155 (as S-102): a node of `magrathea install -server` (its unit in /etc) uses the state: purge keeps it.
  if [ -f /etc/systemd/system/magrathea-server.service ] && [ ! -L /etc/systemd/system/magrathea-server.service ]; then
    echo "magrathea-server: magrathea install -server uses /var/lib/magrathea-server; purge keeps it." >&2
  else
    rm -rf /var/lib/magrathea-server /var/lib/magrathea-signer
    echo "magrathea-server: the state of the node and of its signer is deleted." >&2
  fi
  ;;
esac
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
fi
