# 18 – Agent: local state, processes and control loop (Linux, Phase 1)

This document defines the local files of the agent, the two processes and their interface, and the control loop
(renewal, fallback, rollback). Refer to 02, 08 (G1, G4, G5, G7), 16 and the spikes two-certs, pki-reload and
re-adopt.

## Processes and users (ADR-0009)

| Unit | Program | User | Privileges |
|------|---------|------|------------|
| `magrathea-nebula.service` | `magrathea nebula -config /var/lib/magrathea/current/nebula.yml` | `magrathea-nebula` | `CAP_NET_ADMIN` (TUN, routes); `Restart=always`; output to journald |
| `magrathea-agent.service` | `magrathea agent` | `magrathea` | `CAP_NET_ADMIN` (from Phase 2: DNS, routes); no root |

- The Nebula unit does not depend on the agent unit. It starts from the current generation **before** and
  **without** any contact with Magrathea (G5).
- The agent controls Nebula only through the Nebula control socket `/run/magrathea/nebula.sock`
  (`local_api.control.socket`, `local_api.control.group: magrathea`, mode 0660). Commands that the agent uses:
  `version`, `reload`, `print-cert`, `list-hostmap`, `identity`.
- Without systemd (later platforms), the agent starts Nebula as a child in a new session and re-adopts it through
  the same socket (spike re-adopt). The output of Nebula never goes through a pipe of the agent.

## Files

```
/var/lib/magrathea/                     owner magrathea, mode 0750, group magrathea-nebula
  keys/nebula.key                       0640 (group magrathea-nebula reads it)
  keys/signing.key                      0600
  trust/fingerprint                     network fingerprint from the join descriptor (16)
  trust/manifests/<version>.pb          the verified manifest chain (16)
  generations/<n>/                      one directory for each configuration generation
    nebula.yml  bootstrap.crt  operational.crt  ca.crt  meta.pb
  current -> generations/<n>            symlink; Nebula reads only through it
  previous -> generations/<n-1>
  state.db                              local SQLite: device ID, renewal times, issue history, audit queue
/run/magrathea/
  nebula.sock                           control socket of Nebula (0660, group magrathea)
  agent.sock                            agent socket for frontends (0660, group magrathea-users; refer to 13)
```

- `nebula.yml` refers to the files of its own generation with absolute paths (through `current`).
- The agent keeps the last 3 known-good generations (08 G7).
- **Atomic change of the configuration**: write the new generation directory, `fsync` the files and the
  directory, make the symlink `current.new`, `rename` it to `current` (atomic), then `ctl reload`. A crash at any
  step leaves a valid `current`.

## Changes that need a restart of Nebula

From the spikes: a reload accepts a new certificate only with the same networks and curve, and new groups,
firewall rules, CA bundle and blocklist without a restart. A change of the IP or of the curve (only at a key
rotation with a new curve, not planned) needs a restart: the agent writes the generation and runs
`systemctl restart magrathea-nebula` (through a polkit rule for the user `magrathea`, or a small helper).

## Control loop

```
start:
  load state; verify the manifest chain against trust/fingerprint (16)
  if not enrolled: wait for `magrathea join` (through agent.sock)
loop:
  long-poll the configuration version from any node in the manifest (signed requests, 16)
  new configuration or new manifest → new generation → apply with the dead-man check
  operational certificate older than 1/4 of its lifetime (+ random delay) → renew
  renewal fails and the operational certificate expires in less than 2 min + clock error
      → install the bootstrap certificate (spike two-certs), continue the renewal through it
  bootstrap certificate older than 1/2 of its lifetime → renew it with the next renewal (02)
  both certificates expired, or no node reachable through the overlay → HTTPS fallback (02, pins)
  key older than the rotation interval (default 12 months) → key rotation (16)
  each renewal: compare the server time; warn if the difference is more than 30 s (08)
```

- Renewals use exponential backoff with a random delay after failures (08 G4).
- The agent sends the issue time, the reload result and its effective settings to the node (posture report,
  informational, ADR-0014).

## Dead-man check (08 G7)

After the agent applies a new generation (except when it only changes a certificate for renewal):
1. Within 60 s (configurable), it needs: one successful API call to a Magrathea node through the overlay, and a
   tunnel to one or more lighthouses (`ctl list-hostmap`).
2. If not: switch `current` back to `previous`, `ctl reload`, and report the failure with the generation number
   (also through the HTTPS fallback if necessary).
3. The agent marks the failed configuration version. It does not apply it again until the node sends a newer
   version.

## Server nodes

`magrathea server` uses the same layout under `/var/lib/magrathea-server/` and its own `magrathea-nebula`
instance (lighthouse, relay). Its Nebula certificate comes from its own CA (02). The node keys (16) are in
`keys/`; the node CA key in `keys/ca.key` (0600, owner `magrathea`); the offline root key is not on the node.

## NixOS module (Phase 1)

`services.magrathea.agent` and `services.magrathea.server` make the users, the directories, the two units each,
and the polkit rule. The integration tests (14) use this module.
