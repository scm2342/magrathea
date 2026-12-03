#!/bin/sh
# The apk package magrathea-agent (Alpine, OpenRC; plan 42 §2.4): after the first installation. The users and groups
# of contrib/sysusers.d/magrathea.conf (busybox), the state directory, and the service at boot, started at once (the
# agent in the mode "not joined").
set -e
for g in magrathea magrathea-nebula magrathea-users magrathea-settings; do
  getent group "$g" >/dev/null || addgroup -S "$g"
done
id magrathea >/dev/null 2>&1 || adduser -S -D -H -h /var/lib/magrathea -s /sbin/nologin -G magrathea magrathea
id magrathea-nebula >/dev/null 2>&1 || adduser -S -D -H -h /var/lib/magrathea -s /sbin/nologin -G magrathea-nebula magrathea-nebula
addgroup magrathea magrathea-users >/dev/null 2>&1 || true
addgroup magrathea-nebula magrathea >/dev/null 2>&1 || true
install -d -o magrathea -g magrathea -m 0750 /var/lib/magrathea
rc-update add magrathea default >/dev/null
if [ -d /run/openrc ]; then
  rc-service magrathea start
fi
