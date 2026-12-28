# Installation files for Linux with systemd

`sudo magrathea install [-server | -edge]` writes these files (they are embedded in the binary, package `contrib`) and
enables the units; `sudo magrathea uninstall` removes them (questions 77 and 78). Package builders can use them
directly. They make the same installation as the NixOS module (`nix/module.nix`). The VM test `plain-systemd`
tests `install` and `uninstall`.

| File | Install to |
|------|------------|
| `bin/magrathea-join`, `bin/magrathea-server-init`, `bin/magrathea-server-join` | `/usr/local/bin/` (the `magrathea` binary also goes there) |
| `sysusers.d/magrathea.conf` | `/etc/sysusers.d/`, then `systemd-sysusers` |
| `systemd/*` | `/etc/systemd/system/`, then `systemctl daemon-reload` |
| `polkit/50-magrathea.rules` | `/etc/polkit-1/rules.d/` (the overlay DNS: `magrathea-nebula` sets the link DNS of systemd-resolved) |
| `polkit/org.magrathea.agent.policy` | `/usr/share/polkit-1/actions/` (a device, release 0.33: the actions of the agent socket that polkit decides for the users outside the groups, ADR-0069) |

A subnet gateway, an exit node and a device that uses an exit node need the programs `nft` (nftables) and `ip`
(iproute2) in the `PATH` of `magrathea-nebula.service` (release 0.7, `plans/24-routing.md`); the distributions
put them in `/usr/sbin` or `/usr/bin`.

Device: enable `magrathea-nebula.path`, `magrathea-agent.path`, `magrathea-wgbridge.path` (the WireGuard bridges
of the host, plan 58: it starts `magrathea-wgbridge.service` when the host has a bridge; it needs `nft` and the
kernel module `wireguard`) and `magrathea-services.path` (the services of the device, plan 61: it starts
`magrathea-services.service` when the device has a service). Server node: enable
`magrathea-server-nebula.path`, `magrathea-signer.path`, `magrathea-server.path` and `magrathea-server-wgbridge.path`
(the WireGuard bridges of the node, as on a device; `magrathea-signer-key.service` makes the wrapping key of the signer
once, ADR-0049; `magrathea-server-key.service` makes the two wrapping keys of the server process once, ADR-0100). A path unit starts its service when the first
configuration exists (after `magrathea-join`, `magrathea-server-init` or `magrathea-server-join complete`). The
units make their directories (`StateDirectory=`, `RuntimeDirectory=`); the commands make the state directory
before the first join. `/var/lib/magrathea-identity` has the manifest chain for the backends with the signed identity
of the caller (plan 71 §6; mode 0755, no secrets).

A declarative join (release 0.15): `magrathea-agent-join.service` joins once while the device has no state. It
needs `/etc/magrathea/join.mgjoin` (the join file, root only, mode 0600) and `/etc/magrathea/join.env`
(`MAGRATHEA_JOIN_NAME=…` and `MAGRATHEA_JOIN_FINGERPRINT=…`); `magrathea install -join-file … -fingerprint …` writes
them and enables the unit.

The edge (release 0.22, `doc/admin/edge.md`): `magrathea install -edge` installs the user `magrathea-edge` and
`magrathea-edge.service` (enabled; it starts when `/etc/magrathea/edge.yaml` exists). `helm/magrathea-edge` is the
Helm chart of the edge for Kubernetes; it is not embedded in the binary.

The packages (plan 42, ADR-0071): `packages/` has the scripts of the deb and rpm packages of a device
(`packages/*.sh`, the units in `packages/device-units`), of the package `magrathea-server` (release 0.37, step h:
`packages/server/*.sh`, the units in `packages/server-units`) and of the package `magrathea-edge` (step i:
`packages/edge/*.sh`), and the files of the apk package (`packages/openrc/`). `nix/linuxpkg.nix` builds them;
`TestPackageUnits` compares the unit lists with `magrathea install`.

The desktop files (release 0.35, plan 42 step e; only in the Linux package `magrathea`, not embedded in the binary):
`desktop/io.github.scm2342.magrathea.desktop` (`/usr/share/applications/`, it opens the web GUI),
`desktop/magrathea-tray.desktop` (`/etc/xdg/autostart/`, the tray for each desktop user) and
`desktop/io.github.scm2342.magrathea.metainfo.xml` (`/usr/share/metainfo/`; the build replaces `@VERSION@`, `@DATE@`
and `@TYPE@`). The icon is `docs/logo/magrathea-icon.svg` (`/usr/share/icons/hicolor/scalable/apps/` as
`io.github.scm2342.magrathea.svg`). `contrib/packages/` has the scripts of the packages.
