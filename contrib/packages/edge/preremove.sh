#!/bin/sh
# The package magrathea-edge (release 0.37, plan 42 step i), deb and rpm: before the removal (not before an update).
set -e
case "$1" in
remove | 0) ;;
*) exit 0 ;;
esac
[ -d /run/systemd/system ] || exit 0
systemctl disable --now magrathea-edge.service >/dev/null 2>&1 || true
