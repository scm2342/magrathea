#!/bin/sh
# The package magrathea-server (release 0.37, plan 42 step h), deb and rpm: before the removal (not before an update)
# the units stop. The node stays a member of its cluster until an admin removes it.
set -e
case "$1" in
remove | 0) ;;
*) exit 0 ;;
esac
# deb: the next installation is a first one (S-105).
if [ "$1" = remove ] && [ -d /var/lib/magrathea-server ]; then
  # S-160: the directory belongs to the user magrathea: no symlink is followed (rm, then O_EXCL with set -C).
  rm -f /var/lib/magrathea-server/package-removed
  (set -C; : >/var/lib/magrathea-server/package-removed) 2>/dev/null || true
fi
[ -d /run/systemd/system ] || exit 0
systemctl disable --now magrathea-server.path magrathea-signer.path magrathea-server-nebula.path \
  magrathea-server-wgbridge.path >/dev/null 2>&1 || true
systemctl stop magrathea-server.service magrathea-signer.service magrathea-server-nebula.service \
  magrathea-server-wgbridge.service magrathea-signer-key.service magrathea-server-key.service >/dev/null 2>&1 || true
# S-264: the kill switch, the rules of the full tunnel and the forwarding that magrathea nebula set.
magrathea gateway release -runtime-dir /run/magrathea-server >/dev/null 2>&1 || true
echo "magrathea-server: the node stays in its cluster: remove it with 'magrathea admin node remove <name>' from an" >&2
echo "magrathea-server: admin device, else the cluster counts a voter that does not answer." >&2
