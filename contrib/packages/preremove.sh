#!/bin/sh
# The packages of Magrathea (plan 42, ADR-0071), deb and rpm: before the removal (not before an update) the units
# stop. The state stays (purge on Debian deletes it). The device stays valid in its network until it forgets the
# network or an admin revokes it.
set -e
case "$1" in
remove | 0) ;;
*) exit 0 ;;
esac
# rpm: a change to the other package (dnf swap) installs it first; then both are installed, and its units must stay
# (S-105).
if [ "$1" = 0 ] && rpm -q magrathea >/dev/null 2>&1 && rpm -q magrathea-agent >/dev/null 2>&1; then
  exit 0
fi
# deb: the next installation (also of the same package, with the old version in configure) enables the units again
# (S-105).
if [ "$1" = remove ] && [ -d /var/lib/magrathea ]; then
  # S-160: the directory belongs to the user magrathea: no symlink is followed (rm, then O_EXCL with set -C).
  rm -f /var/lib/magrathea/package-removed
  (set -C; : >/var/lib/magrathea/package-removed) 2>/dev/null || true
fi
[ -d /run/systemd/system ] || exit 0
systemctl disable --now magrathea-agent.path magrathea-nebula.path magrathea-wgbridge.path magrathea-services.path \
  magrathea-agent.service magrathea-agent-join.service magrathea-hooks.service >/dev/null 2>&1 || true
systemctl stop magrathea-nebula.service magrathea-wgbridge.service magrathea-services.service \
  magrathea-agent-key.service >/dev/null 2>&1 || true
# S-264: the kill switch, the rules of the full tunnel and the forwarding that magrathea nebula set.
magrathea gateway release >/dev/null 2>&1 || true
echo "magrathea: the device stays valid in its network unless you ran 'magrathea forget' before the removal;" >&2
echo "magrathea: else an admin revokes it (magrathea admin device revoke)." >&2
