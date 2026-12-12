#!/bin/sh
# The apk package magrathea-agent: before the removal the service stops. The state stays in /var/lib/magrathea. The
# device stays valid in its network until it forgets the network or an admin revokes it.
if [ -d /run/openrc ]; then
  rc-service magrathea --ifstarted stop >/dev/null 2>&1 || true
fi
rc-update del magrathea default >/dev/null 2>&1 || true
# S-264: the kill switch, the rules of the full tunnel and the forwarding that magrathea nebula set.
magrathea gateway release >/dev/null 2>&1 || true
echo "magrathea: the device stays valid in its network unless you ran 'magrathea forget' before the removal;" >&2
echo "magrathea: else an admin revokes it (magrathea admin device revoke)." >&2
exit 0
