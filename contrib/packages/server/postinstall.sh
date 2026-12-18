#!/bin/sh
# The package magrathea-server (release 0.37, plan 42 step h), deb and rpm: after the installation. The first
# installation enables the path units: the node starts when it has a state (magrathea-server-init, or a node of
# `magrathea install -server` before). An update restarts the signer, the server and the Nebula of the server. The script
# never makes a network, a key or a join, and never changes the firewall.
set -e
systemd-sysusers /usr/lib/sysusers.d/magrathea.conf
install -d -o magrathea -g magrathea -m 0750 /var/lib/magrathea-server
# The spool folder of the automatic backups (plan 44 §3.6): an external tool in the group magrathea-backup takes the files.
install -d -o magrathea -g magrathea-backup -m 2750 /var/lib/magrathea-backup
[ -d /run/systemd/system ] || exit 0
systemctl daemon-reload
first=no
case "$1" in
configure) [ -z "$2" ] && first=yes ;; # deb: configure <empty or the old version>
1) first=yes ;;                        # rpm: 1 = the first installation, 2 = an update
esac
# deb: after `apt remove` (the marker of preremove), the installation is a first one (S-105).
if [ -e /var/lib/magrathea-server/package-removed ]; then
  first=yes
  rm -f /var/lib/magrathea-server/package-removed
fi
# Question 368: the agent of a device does not run on a server node that did not join as a device.
if [ ! -e /var/lib/magrathea/agent.json ]; then
  systemctl disable --now magrathea-agent.path magrathea-nebula.path magrathea-wgbridge.path magrathea-agent.service >/dev/null 2>&1 || true
fi
if [ "$first" = yes ]; then
  systemctl enable --now magrathea-server-nebula.path magrathea-signer.path magrathea-server.path \
    magrathea-server-wgbridge.path
  if [ ! -e /var/lib/magrathea-server/node.json ]; then
    echo "magrathea-server: the node waits for its state. A new network: sudo magrathea-server-init -network <name> \\" >&2
    echo "magrathea-server:   -owner <login> -endpoint <host> ...; another node of a network: sudo" >&2
    echo "magrathea-server:   magrathea-server-join prepare ... (the documentation: Server nodes). Open the port 4242" >&2
    echo "magrathea-server:   (TCP and UDP) in the firewall." >&2
  fi
else
  # Requires= of the server restarts it with the signer; then the Nebula of the server (some seconds without the
  # lighthouse). One host at a time: update the server nodes one after the other.
  systemctl try-restart magrathea-signer.service magrathea-server.service magrathea-server-nebula.service
  # Plan 58: an update from a release without the WireGuard bridges enables their path unit on a server node.
  if systemctl is-enabled -q magrathea-server.path 2>/dev/null; then
    systemctl enable --now magrathea-server-wgbridge.path >/dev/null 2>&1 || true
  fi
  systemctl try-restart magrathea-server-wgbridge.service >/dev/null 2>&1 || true
fi
