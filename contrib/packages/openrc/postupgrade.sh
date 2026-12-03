#!/bin/sh
# The apk package magrathea-agent: after an update, the service restarts with the new binary (the tunnels stop for a
# short time).
if [ -d /run/openrc ]; then
  rc-service magrathea --ifstarted restart
fi
exit 0
