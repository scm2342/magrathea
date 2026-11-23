# Installation files for Linux without NixOS

These files make the same installation as the NixOS module (`nix/module.nix`): the users, the directories, two
systemd units for each role (Nebula and the Magrathea process) and two commands. The VM test `plain-systemd`
installs them on a system without the module.

| File | Install to |
|------|------------|
| `bin/magrathea-join`, `bin/magrathea-server-init` | `/usr/local/bin/` (the `magrathea` binary also goes there) |
| `sysusers.d/magrathea.conf` | `/etc/sysusers.d/`, then `systemd-sysusers` |
| `tmpfiles.d/magrathea-agent.conf` (devices), `tmpfiles.d/magrathea-server.conf` (server node) | `/etc/tmpfiles.d/`, then `systemd-tmpfiles --create` |
| `systemd/*` | `/etc/systemd/system/`, then `systemctl daemon-reload` |

Device: enable `magrathea-nebula.path` and `magrathea-agent.path`. Server node: enable
`magrathea-server-nebula.path` and `magrathea-server.path`. A path unit starts its service when the first
configuration exists (after `magrathea-join` or `magrathea-server-init`). Refer to `README.md` (quick start).
