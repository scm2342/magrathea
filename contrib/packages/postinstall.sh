#!/bin/sh
# The packages of Magrathea (plan 42, ADR-0071), deb and rpm: after the installation, the steps of `magrathea
# install` for a device. The first installation enables the path units and starts the agent (the mode "not joined",
# plan 40); an update restarts the running units with the new binary (S-31): the tunnels stop for a short time.
set -e
systemd-sysusers /usr/lib/sysusers.d/magrathea.conf
install -d -o magrathea -g magrathea -m 0750 /var/lib/magrathea
[ -d /run/systemd/system ] || exit 0 # no running systemd (a container, an image build)
systemctl daemon-reload
# The package magrathea: the D-Bus policy of the NetworkManager plugin (release 0.36, ADR-0072); dbus-broker reads it
# only after a reload.
if [ -e /usr/share/dbus-1/system.d/nm-magrathea-service.conf ]; then
  systemctl reload dbus.service 2>/dev/null || true
fi
first=no
case "$1" in
configure) [ -z "$2" ] && first=yes ;; # deb: configure <empty or the old version>
1) first=yes ;;                        # rpm: 1 = the first installation, 2 = an update
esac
# deb: after `apt remove` (the marker of preremove), the installation is a first one, also with an old version (S-105).
if [ -e /var/lib/magrathea/package-removed ]; then
  first=yes
  rm -f /var/lib/magrathea/package-removed
fi
# Question 368 (release 0.37): on a server node or the host of the edge (their packages), the agent of a device starts
# only when the host joined as a device.
role=no
for u in magrathea-server.service magrathea-edge.service; do
  if [ -e "/usr/lib/systemd/system/$u" ]; then role=yes; fi
done
if [ "$role" = yes ] && [ ! -e /var/lib/magrathea/agent.json ]; then
  first=no-agent
fi
if [ "$first" = yes ]; then
  systemctl enable --now magrathea-nebula.path magrathea-agent.path magrathea-agent.service magrathea-wgbridge.path \
    magrathea-services.path
else
  # Plan 58 and plan 61: an update from a release without the WireGuard bridges or the services enables their path
  # units on a device.
  if systemctl is-enabled -q magrathea-agent.path 2>/dev/null; then
    systemctl enable --now magrathea-wgbridge.path magrathea-services.path >/dev/null 2>&1 || true
  fi
  # Plan 61 §5: the credential services-key before the agent starts again (the unit runs when one credential is
  # missing).
  if systemctl is-active -q magrathea-agent-key.service 2>/dev/null; then
    systemctl restart magrathea-agent-key.service || true
  fi
  systemctl try-restart magrathea-agent.service magrathea-nebula.service magrathea-wgbridge.service \
    magrathea-services.service
fi
# S-254 (SR-2026-12-10): the hook service runs as root; an update restarts it when it runs (it is off by default).
systemctl try-restart magrathea-hooks.service >/dev/null 2>&1 || true
