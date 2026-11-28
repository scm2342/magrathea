# Installation files for Linux with systemd

`sudo magrathea install [-server]` writes these files (they are embedded in the binary, package `contrib`) and
enables the units; `sudo magrathea uninstall` removes them (questions 77 and 78). Package builders can use them
directly. They make the same installation as the NixOS module (`nix/module.nix`). The VM test `plain-systemd`
tests `install` and `uninstall`.

| File | Install to |
|------|------------|
| `bin/magrathea-join`, `bin/magrathea-server-init`, `bin/magrathea-server-join` | `/usr/local/bin/` (the `magrathea` binary also goes there) |
| `sysusers.d/magrathea.conf` | `/etc/sysusers.d/`, then `systemd-sysusers` |
| `systemd/*` | `/etc/systemd/system/`, then `systemctl daemon-reload` |

A subnet gateway, an exit node and a device that uses an exit node need the programs `nft` (nftables) and `ip`
(iproute2) in the `PATH` of `magrathea-nebula.service` (release 0.7, `plans/24-routing.md`); the distributions
put them in `/usr/sbin` or `/usr/bin`.

Device: enable `magrathea-nebula.path` and `magrathea-agent.path`. Server node: enable
`magrathea-server-nebula.path` and `magrathea-server.path`. A path unit starts its service when the first
configuration exists (after `magrathea-join`, `magrathea-server-init` or `magrathea-server-join complete`). The
units make their directories (`StateDirectory=`, `RuntimeDirectory=`); the commands make the state directory
before the first join.

A declarative join (release 0.15): `magrathea-agent-join.service` joins once while the device has no state. It
needs `/etc/magrathea/join.mgjoin` (the join file, root only, mode 0600) and `/etc/magrathea/join.env`
(`MAGRATHEA_JOIN_NAME=…` and `MAGRATHEA_JOIN_FINGERPRINT=…`); `magrathea install -join-file … -fingerprint …` writes
them and enables the unit.
