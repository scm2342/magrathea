# 18 – Agent: local state, processes and control loop (Linux, Phase 1)

This document defines the local files of the agent, the two processes and their interface, and the control loop
(renewal, fallback, rollback). Refer to 02, 08 (G1, G4, G5, G7), 16 and the spikes two-certs, pki-reload and
re-adopt.

## Processes and users (ADR-0009)

| Unit | Program | User | Privileges |
|------|---------|------|------------|
| `magrathea-nebula.service` | `magrathea nebula -config /var/lib/magrathea/current/nebula.yml` | `magrathea-nebula` | `CAP_NET_ADMIN` (TUN, routes); `Restart=always`; output to journald |
| `magrathea-agent.service` | `magrathea agent` | `magrathea` | only `CAP_NET_BIND_SERVICE` (from release 0.4: the stub resolver on port 53, question 87); no root |

- The Nebula unit does not depend on the agent unit. It starts from the current generation **before** and
  **without** any contact with Magrathea (G5).
- The agent controls Nebula only through the Nebula control socket `/run/magrathea/nebula.sock`
  (`local_api.control.socket`, `local_api.control.group: magrathea`, mode 0660). Commands that the agent uses:
  `version`, `reload`, `print-cert`, `list-hostmap`, `identity`.
- Without systemd: `magrathea up` (below) starts Nebula as a child in a new session and re-adopts it through the
  same socket (spike re-adopt). The output of Nebula never goes through a pipe.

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

Phase 1 step 7c (`internal/agent`, `magrathea join`, `magrathea agent`):
- The agent state is the file `agent.json` (device ID and name, network, fingerprint, node ID, endpoints, pins,
  manifest version, device state), not `state.db`: Phase 1 needs only these values. A local database comes when
  the agent needs a history or a queue.
- Each generation has `nebula.yml`, `host.crt` (the operational certificate while it is valid for more than 2
  minutes, else the bootstrap certificate), `bootstrap.crt`, `operational.crt`, `ca.crt` and `bundle.pb` (the
  configuration bundle of the server; its hash is the known hash of the long-poll).
- Later releases add files to each generation: `dns.json` (the zone view and the DNS mode, 0.4 and 0.8; 21, 24) and
  `routing.json` (the routes as a gateway or an exit node, the full tunnel through an exit node; 0.7, 24).
  `overrides.json` next to `agent.json` has the advanced mode and the values of the user (0.8, 24); a new
  configuration does not change it.
- `join` verifies the descriptor against the manifest chain (16) and asks for a confirmation (`-yes` for
  automation) **before** it makes keys or sends the token.
- The agent calls the API first through the overlay (the lighthouse addresses of its configuration; Phase 1: the
  server nodes, same port as the underlay endpoint), then through the underlay endpoints of the descriptor. It
  tries the next address when the connection fails (connect timeout 5 seconds), not when a node answers.
  Each call has a deadline of 30 seconds (the long-poll: its own), and the HTTP/2 connections send pings (15 s,
  answer within 10 s): a connection that died without a close (for example, a laptop that went offline) must not
  stop the loop, else the agent can not install the bootstrap certificate in time (step 9h, 08 G4).
- At the start, the stored manifest chain is verified again from version 1 against the fingerprint.
- The random part of the renewal time (step 9g) is up to 5 % of the lifetime, and it is **earlier**: the agent
  renews after (1/4 − 0.05 · u) of the lifetime (bootstrap certificate: 1/2 − 0.05 · u). u in [0, 1) comes from the
  fingerprint of the certificate. Thus, the time is the same at each step and after a restart, and the certificates
  that a node issued at the same time (for example, after an outage) are not renewed at the same time. A later
  renewal is not permitted: after the renewal at 1/4, the certificate is still valid for the outage budget (08 G4;
  the exception: a certificate that ends at the due time of the confirmation, plan 68 §4.2).
  For the same reason, the long-poll ends before the next renewal time and before the time of the bootstrap
  fallback (at least 5 s, at most 70 s). Key rotation: refer to 16. Dead-man check: below.

Phase 1 step 7d (minimal admin path, `internal/admin`, `magrathea admin`):
- The CLI uses the signing key of the agent of the same host (`-dir`, Phase 1: as root or the agent user). It makes
  a change set on the current revision (`PreviewChangeSet` returns the base), signs and approves it (self-approval,
  05), and submits it (`ChangeService.SubmitChangeSet`). The FSM checks the signatures and the roles. Sessions with
  password and TOTP, and the agent socket for frontends (13), come in step 8.
- `admin token create`: the CLI makes the token value; the change set has only its hash. Then the node signs the
  descriptor (`AdminService.MakeJoinDescriptor`: only for a valid token of the state, only for `owner` or `admin`),
  with its endpoints, its pin and its `NodeCert`. The token value is never in the Raft log.
- Commands: `token create`, `profile put`, `group create`, `device list|approve|groups|suspend|activate|revoke`,
  `policy set|show`.

## Lighthouse reports (Phase 1, before v0.1.1)

- A device reports its addresses to the lighthouses each 10 s (`lighthouse.interval: 10`; Nebula default 60).
  Reason: a lighthouse forgets a host when it closes the tunnel to it, for example when the old certificates of a
  key rotation go on the blocklist, or when the lighthouse restarts. Until the next report of the host, no other
  host can get its address, and new tunnels to it fail. Nebula has no control command for an immediate report.
- Thus, after a key rotation, a renewal or a restart of a server node, new tunnels to the device can fail for at
  most about 10 s plus a handshake. Existing tunnels with valid certificates continue. The VM test e2e-basic
  checks 20 s. The cost: one small UDP packet for each device each 10 s.

## Changes that need a restart of Nebula

From the spikes: a reload accepts a new certificate only with the same networks and curve, and new groups,
firewall rules, CA bundle and blocklist without a restart. A change of the IP or of the curve (only at a key
rotation with a new curve, not planned) needs a restart: the agent writes the generation and runs
`systemctl restart magrathea-nebula` (through a polkit rule for the user `magrathea`, or a small helper).

## Control loop

From release 0.14 (ADR-0043, F28, F09, F06 of plan 30): the agent makes `nebula.yml` from a typed allowlist,
refuses an older configuration version, takes the CA bundle from the manifest, applies a new compiled configuration
only when a second node agrees on its hash (with two or more nodes), asks two nodes for the manifest, and checks the
freshness statements of the voters (7 days).

```
start:
  load state; verify the manifest chain against trust/fingerprint (16)
  if not enrolled: wait for `magrathea join` (through agent.sock)
loop:
  long-poll the configuration version from any node in the manifest (signed requests, 16)
  new configuration or new manifest → new generation → apply with the dead-man check
  operational certificate older than 1/4 of its lifetime (+ random delay) → renew
  the configuration has other groups (cert_groups, 01) or other unsafe networks (a gateway or an exit node, 24)
      than the operational certificate → renew at once (at most once each minute)
  renewal fails and the operational certificate expires in less than 2 min + clock error
      → install the bootstrap certificate (spike two-certs), continue the renewal through it
  bootstrap certificate older than 1/2 of its lifetime → renew it with the next renewal (02)
  both certificates expired, or no node reachable through the overlay → HTTPS fallback (02, pins)
  key older than the rotation interval (default 12 months) → key rotation (16)
  each renewal: compare the server time; warn if the difference is more than 30 s (08)
```

- The local checks (release 0.14, step C1 of plan 30; done): the agent reads the Nebula configuration of a
  bundle into the type `nebulacfg.Config` (the type that the server writes) with an allowlist of the keys: an
  unknown key, also in a section, and a second YAML document are refused. For a device, the values are checked:
  not a lighthouse, `listen` on `[::]` with port 0, the lighthouse interval, each lighthouse in the static host
  map, the addresses and endpoints, the fingerprints of the blocklist, the firewall rules (proto, port, exactly
  one of host and group, `local_cidr`) and the unsafe routes. `nebula.yml` is made from the type again, so only
  these settings reach Nebula (with the local settings of the agent). A bundle with a lower configuration version
  than the applied one is refused. A refused bundle keeps the current configuration (Nebula continues) and counts
  in `magrathea_agent_bundles_refused_total`. The CA bundle of a generation comes from the verified manifest chain
  (the agent warns when the node sends another one). Technical default: the endpoints of the static host map are
  not compared with the manifest (they come from the replicated table `node_endpoints`; a wrong endpoint only stops
  the tunnel, because the Nebula handshake checks the certificate).
- The agreement (release 0.14, step C2 of plan 30; question 148): with two or more nodes in the manifest, the agent
  applies a new bundle only when another node gives the same agreement hash (`nebulacfg.AgreementHash`: the
  bundle without the version, the hashes, the CA bundle and the blocklist, also not in the Nebula configuration).
  The agent computes both hashes itself. It asks the other nodes one after the other (`WatchConfig` without a
  known hash, 10 s each) and applies the bundle with the union of both blocklists (a node adds its local entries:
  a revocation without quorum, the issue log of the unmanaged devices). Without the agreement, the current
  configuration stays (`magrathea_agent_config_disagreements_total`), the long-poll waits for another bundle than
  the pending one, and the agent asks again each 30 s. The first configuration at the join needs no agreement (the
  device has no configuration yet, and the node that enrolls it also issues its certificates). Technical
  defaults: during the upgrade of the nodes, a node of another version can compile another bundle; the agents then
  wait until a second node has the same version (upgrade the nodes one after the other, soon). The switch of the
  admin (ADR-0043): `magrathea admin node config-agreement off` (critical; operation 41, behind the feature gate)
  makes the next manifest with `config_agreement_off`; the agent reads it only from its verified chain, so one node
  can not turn the check off. The FSM compares each field of the manifest of a manifest operation, also the switch:
  another manifest operation can not change it on the way.
- The manifest from two nodes (release 0.14, step C3 of plan 30; question 149, F06): besides the node of the
  long-poll, the agent asks one other node of the manifest each 10 minutes (the nodes in turn) for newer manifests;
  the chain verifies each one, so a node can not hide a newer manifest from its agents. The endpoints of the join
  descriptor are used only for a node of the current manifest, and only when the manifest lists them as API
  endpoints of that node (a manifest without API endpoints of the node keeps them).
- The freshness (release 0.14, step C4 of plan 30; ADR-0043): the manifest check of each 10 minutes also reads
  the freshness statement of the voters (16), and the agent keeps the time of the newest valid one for its current
  manifest (`manifest_confirmed_ms` in `agent.json`, `magrathea status`, the local status). Older than 7 days: the
  agent asks each node of the manifest at each check, and warns (log, status). An agent that has no statement yet
  (nodes before release 0.14) does not warn. In a network with one node, the check asks that node.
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

Phase 1 step 9e (technical defaults):
- The check runs for a new configuration (a new `config_hash`), not for a generation with only new certificates
  (renewal, bootstrap fallback, key rotation), and not for the first generation (nothing to go back to).
- Probe each 2 s: `ctl list-hostmap` has a tunnel to a lighthouse address of the configuration, and
  `GetManifests` to a lighthouse address (the API port) answers. `magrathea agent -dead-man 60s`.
- The mark is `failed_config_hash` in `agent.json`. The long-poll sends it as `known_hash`, so the node answers
  only with another configuration. A configuration that passes the check removes the mark.
- The report (`ReportStatus` with `rollback` and the reason) uses the normal address order, thus also the
  underlay. Metric `magrathea_agent_rollbacks_total`.

## Server nodes

`magrathea server` uses the same layout under `/var/lib/magrathea-server/` and its own `magrathea-nebula`
instance (lighthouse, relay). Its Nebula certificate comes from its own CA (02). The node keys (16) are in
`keys/`; the node CA key in `keys/ca.key` (0600, owner `magrathea`); the offline root key is not on the node.

Phase 1 step 7b (`internal/servernode`, `magrathea server init|run`):

```
/var/lib/magrathea-server/
  node.json                 node and network IDs, fingerprint, API listen address and endpoints, Nebula settings
  keys/node.key             node key (Ed25519, PKCS#8 PEM), 0600
  keys/ca.crt ca.key        node CA (ca.key 0600)
  keys/nebula.key           Nebula key of the node's own Nebula, 0640
  keys/node-cert.pb         NodeCert of the offline root (only with a root)
  state.db local.db raft/   replicated state, node-local data, Raft (07)
  nebula/generations/<n>/   nebula.yml host.crt ca.crt bundle.hash; nebula/current -> generations/<n>
  owner.mgjoin              the owner invitation (0600; valid 24 hours)
```

- `server init -network <name> -owner <login> -endpoint <host> [-endpoint …] -root-pub <key>`: makes the network
  (offline root by default, question 5; `-no-offline-root` to opt out; from release 0.14 the root signs on the
  machine of the admin through a request file, ADR-0044, and `-root-on-node -root-key <file>` is only for a
  lab), applies `InitNetwork`, writes the first generation of the node's Nebula, and prints the owner
  invitation (MGJ1 text, also in `owner.mgjoin`). Each `-endpoint` is a host: the Nebula endpoint is `<host>:4242/udp`, the API endpoint `https://<host>:4242`. The
  passphrase of the root comes from `-root-passphrase-file` or the first line of stdin. `node.json` is written
  last: a node without it is incomplete.
- `server run`: serves the API, and writes a new Nebula generation for the node when its configuration changes or
  its certificate is older than 1/4 of its lifetime (30 days, 08 G4), then runs `ctl reload`.

## Server API (Phase 1 step 6, `internal/server`)

- **Listener**: one HTTPS listener, default port **4242/tcp**, on the underlay (enrollment, HTTPS fallback) and on
  the overlay IP of the node. TLS 1.3 with a TLS key of 7 days that the node key signs (ADR-0048; older clients:
  the self-signed certificate of the node key); clients check the SPKI pin of the node key (16), not a CA
  (`internal/tlspin`).
- **Authentication**: `Enroll` has no request signature; its body carries the proof of possession (16). All other
  calls are signed requests of a device in the state `active`, `pending` or `quarantined` (the signing key is
  found by its key ID). A request from an overlay address must come from the address of that device.
- **Enroll**: the node checks the proof of possession, the token hash, the fingerprint of the network and the
  clock (±5 minutes), selects the lowest free address, and applies `EnrollDevice` through Raft (one enrollment at
  a time). Then it issues the certificates and returns the manifests and the configuration. The state comes
  from the approval mode of the token (15).
- **Certificates**: the bootstrap certificate has the device ID as its name and only `mg:bootstrap` (02). The
  operational certificate (only for `active`) has the FQDN (`<device>.<login>.<zone>`, or `<device>.<zone>` for a
  service device) and the groups of `pki.OperationalGroups`. Lifetimes: operational L = 4/3 × (the outage budget of
  the profile + 2 min) (08 G4; without a profile 1 day, so 32 hours; at most until the due time of the confirmation of
  the device, plan 68 §4.2); bootstrap: the bootstrap lifetime of the profile
  (without a profile 90 days). A certificate never outlives the node CA. Each certificate goes into the local issue
  log; the node replicates the log with `RecordIssuedCerts` (15).
- **Renew**: the operational certificate only for an active device; the bootstrap certificate also for pending and
  quarantined devices. Suspended and revoked devices can not call the API.
- **Configuration**: the server compiles the configuration of all hosts once for each applied Raft index (17) and
  adds: the CA bundle of the newest manifest, the blocklist (certificates of revoked devices that are not expired,
  from the replicated and the local issue log), `static_host_map` and `lighthouse.hosts` (Phase 1: the server
  nodes are the lighthouses; `ManifestNode.endpoints` are their Nebula UDP endpoints `host:port`), `listen` and
  `punchy`. The agent adds the paths of the certificate, the key and the CA, and the control socket.
- **Configuration version**: the Raft index at which the configuration of the host last changed. `config_hash` is
  the SHA-256 of the bundle without version and hash. `WatchConfig` returns at once if the hash or the manifest
  version of the agent is old, else it waits for the next applied entry, at most 55 seconds.
- **Verification code** (03): 6 Crockford base32 digits of SHA-256(Nebula key || signing key), as `XXX-XXX`.
- **Node certificates**: the name is the node ID. The node signs its own certificate with its own CA (02).
- The CLI (`server init`, `server run`) comes with the agent in step 7. `server.NewNetwork` makes the keys, the
  CA, manifest version 1 and the `InitNetwork` command; the owner invitation is a token `mgj_<256 random bits>`
  (valid 24 hours, single-use, mode `auto`).

## NixOS module (Phase 1)

`services.magrathea.agent` and `services.magrathea.server` make the users, the directories, the two units each,
and the polkit rule. The integration tests (14) use this module.

Phase 1 step 7e (`nix/module.nix`, flake output `nixosModules.magrathea`):
- Users: `magrathea` (agent, server) and `magrathea-nebula` (Nebula; member of the group `magrathea`, so that it
  can give the control socket to that group). Nebula has only `CAP_NET_ADMIN`.
- Nebula runs with the group `magrathea` (supplementary group `magrathea-nebula`: the group of the files of
  v0.1.0 installations). The data directories have mode 0750, owner and group `magrathea`: the files that the
  agent or the server writes with mode 0640 are readable by Nebula; the signing key and the CA key stay 0600.
  (Step 10: before, the directories were setgid with the group `magrathea-nebula`.)
- The units make the runtime directories (`RuntimeDirectory=`): `/run/magrathea` and `/run/magrathea-server`
  have mode 0750 (owner `magrathea-nebula`, group `magrathea`): Nebula refuses a socket directory that a group can
  write, because a member could replace the socket; the users of the CLI can not reach it. `/run/magrathea-agent`
  has mode 0755; the agent socket (0660, group `magrathea-users`) limits the access.
- The data directory: `StateDirectory=` in `contrib/` (`magrathea install`); a tmpfiles rule in the NixOS module,
  because `dataDir` can be outside `/var/lib`. `magrathea-join` and `magrathea-server-init` make it before the
  first join.
- Path units start Nebula when `current/nebula.yml` exists and the agent or the server when `agent.json` or
  `node.json` exists. After that, Nebula starts at boot without Magrathea (08 G5).
- The NixOS firewall trusts the Nebula interface (`mg0`, `mg-server`): the Nebula firewall enforces the policy.
  A server node opens 4242/tcp (API) and 4242/udp (Nebula).
- Wrappers for root: `magrathea-join` and `magrathea-server-init` run as the user `magrathea` with the flags of the
  units. The users in `services.magrathea.agent.users` get the group `magrathea-users` and use `magrathea login`,
  `credential`, `admin` … through the agent socket (13; step 8b). A polkit rule is not necessary yet (no restart
  of Nebula in Phase 1).
- **The settings of the host** (release 0.13, F26 of plan 30): the socket group gives the signatures and the
  reading. `SetOverride`, `SetAdvanced` and `SetExit` change the DNS and the routes of the whole host; they need
  root, the user of the agent (`magrathea up`), or a member of the group of `-settings-group`
  (`magrathea-settings`; `services.magrathea.agent.settingsUsers`, default none: the secure default, ADR-0002).
- Renewal times count from the time of issue (`NotBefore` + 1 hour, 08), not from `NotBefore`; else a short
  lifetime is always due (`pki.RenewalDue`).

## End-user mode: `magrathea up` (Phase 1 step 10, questions 74–76)

`sudo magrathea up [-name <device>] [-yes] [<join file | MGJ1 text>]`, `magrathea down`, `magrathea status`.
Technical defaults:
- The calling user comes from `SUDO_USER` (not root). The state is `~/.local/state/magrathea` (0700 for `run/`),
  owned by the user. Files: `run/nebula.sock`, `run/agent.sock`, `run/up.pid`, `run/agent.pid`, `run/nebula.pid`,
  `nebula.log` (the output of Nebula, append).
- Processes: `up` (root) starts `magrathea nebula` as the user with only the ambient capability `CAP_NET_ADMIN`,
  in a new session (`setsid`), and `magrathea agent` as the user with only the ambient capability
  `CAP_NET_BIND_SERVICE` (release 0.4: the stub resolver on port 53), with the parent-death signal SIGTERM (the
  agent stops when `up` dies). The agent logs as text to the terminal.
- At the first start, root reads the join file and `magrathea join` runs as the user (with the confirmation).
- The file operations of root in the directory of the user (release 0.13, F25 of plan 30): the user controls the
  directory, thus root opens each path below the home directory without symbolic links (`openat2` with
  `RESOLVE_NO_SYMLINKS` and `RESOLVE_BENEATH`), makes each pid file new (a link with the name goes first), opens
  `nebula.log` only when it is a regular file of the user with one link (else a new file), and changes the owner
  by the file descriptor. `dns.json` is read through `current` only below the state directory. Root signals a pid
  from a pid file only when the process is of the user, or is `magrathea up` (this binary with the argument `up`),
  with a pidfd between the check and the signal. Of a join file, root gives the user only a valid join text (at
  most 64 KiB); the error does not show the content.
- Supervision: each 5 s, `up` checks the control socket of Nebula. If Nebula does not answer and is not its
  child, `up` starts Nebula again (also after a crash). If Nebula answers at the start of `up` (an earlier `up`
  crashed), `up` re-adopts it.
- Stop: Ctrl-C or SIGTERM to `up`: SIGTERM to the agent (10 s, then SIGKILL), then SIGTERM to Nebula (10 s, then
  SIGKILL). `magrathea down` as the user sends SIGTERM to the agent: an exit with status 0 means a stop, and `up`
  stops Nebula too. As root, `down` sends SIGTERM to `up`. Without `up`, `down` stops a remaining Nebula.
- `magrathea down -purge` (question 156): after a `[y/N]` question (`-yes`: none), the stop, then the deletion of
  `~/.local/state/magrathea` (the keys and the certificates of the device); nothing goes while a process of `up`
  runs. Root removes each name relative to the file descriptor of its directory, with `O_NOFOLLOW`: a link of the
  user is removed, not followed (F25 of plan 30). The device stays in the network until an admin revokes it.
- A crash of the agent (exit status not 0): Nebula continues; `up` starts the agent again after 1 s, doubled to
  at most 30 s.
- `up` refuses to start when `magrathea-nebula.service` or `magrathea-agent.service` is active, or when another
  `up` runs for this user. One device per host: both use `mg0`.
- The client commands (`login`, `admin`, `change`, `credential`, `status`) use `/var/lib/magrathea` if it has a
  device, else the state of `up` of the user; with the state of `up`, they use the key directly (no socket).
- VM test `up-mode` (14).

