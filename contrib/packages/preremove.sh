#!/bin/sh
# The packages of Magrathea (plan 42, ADR-0071), deb and rpm: before the removal (not before an update) the units
# stop. The state stays (purge on Debian deletes it). The device stays valid in its network until it forgets the
# network or an admin revokes it.
set -e
case "$1" in
remove | 0) ;;
*) exit 0 ;;
esac
[ -d /run/systemd/system ] || exit 0
systemctl disable --now magrathea-agent.path magrathea-nebula.path magrathea-agent.service \
  magrathea-agent-join.service >/dev/null 2>&1 || true
systemctl stop magrathea-nebula.service magrathea-agent-key.service >/dev/null 2>&1 || true
echo "magrathea: the device stays valid in its network unless you ran 'magrathea forget' before the removal;" >&2
echo "magrathea: else an admin revokes it (magrathea admin device revoke)." >&2
