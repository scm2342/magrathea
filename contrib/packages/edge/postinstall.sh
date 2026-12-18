#!/bin/sh
# The package magrathea-edge (release 0.37, plan 42 step i), deb and rpm: after the installation. The unit starts when
# /etc/magrathea/edge.yaml exists (the documentation: The edge); an update restarts it.
set -e
systemd-sysusers /usr/lib/sysusers.d/magrathea.conf
install -d -m 0755 /etc/magrathea
[ -d /run/systemd/system ] || exit 0
systemctl daemon-reload
first=no
case "$1" in
configure) [ -z "$2" ] && first=yes ;;
1) first=yes ;;
esac
# Question 368: the agent of a device does not run on the host of the edge when it did not join as a device.
if [ ! -e /var/lib/magrathea/agent.json ]; then
  systemctl disable --now magrathea-agent.path magrathea-nebula.path magrathea-wgbridge.path magrathea-agent.service >/dev/null 2>&1 || true
fi
if [ "$first" = yes ]; then
  systemctl enable --now magrathea-edge.service
  if [ ! -e /etc/magrathea/edge.yaml ]; then
    echo "magrathea-edge: write /etc/magrathea/edge.yaml (the documentation: The edge), then:" >&2
    echo "magrathea-edge:   sudo systemctl start magrathea-edge" >&2
  fi
else
  systemctl try-restart magrathea-edge.service
fi
