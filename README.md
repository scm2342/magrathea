# Magrathea

Magrathea manages [Nebula](https://github.com/slackhq/nebula) overlay networks. It operates the certificate
authority, issues and renews the certificates, compiles one central firewall policy for all hosts, and enrolls new
devices. It runs next to the lighthouses and has the same resilience as Nebula: the tunnels continue when
Magrathea is not available.

**Status: Phase 1 (`v0.1.0`).** One server node, Linux, command line. Phase 1 replaces `nebula-cert` and the manual
distribution of certificates and configurations. More than one node, a TUI, DNS and other platforms come in later
phases (refer to [the roadmap](plans/05-roadmap.md)). Do not use this release for production networks yet.

## Contents

- [Features](#features)
- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Daily tasks](#daily-tasks)
- [Monitoring](#monitoring)
- [Development](#development)
- [Documentation](#documentation)
- [License](#license)

## Features

- **Certificate authority**: one CA for each node, an optional offline root key, Nebula v2 certificates.
- **Automatic renewal**: the admin sets an *outage budget* for each profile. Magrathea calculates the certificate
  lifetimes from it, and the agents renew without user action.
- **Central policy**: one policy file for the network (`allow from group:web to group:db tcp/5432`). Magrathea
  compiles the Nebula firewall of each host.
- **Enrollment**: join files and `MGJ1:` text with signed descriptors and TLS pins. Approval modes `auto` and
  `holding` (the device waits for an approval). Verification codes.
- **Revocation**: all certificates of a device go on the blocklist of all hosts.
- **Signed changes**: each change is a change set, signed by the device of the admin. Revisions form a hash chain.
  You can roll back a revision.
- **Local users**: password, TOTP and recovery codes. Sessions are bound to the device and the operating-system
  user.
- **Resilience**: last-known-good configurations, a rollback when a new configuration breaks the connection to
  Magrathea, a fallback certificate for long offline times.
- **Monitoring**: Prometheus metrics, `/healthz` and `/readyz`, structured logs, an audit log.

## How it works

```
 server host                                   each device
┌─────────────────────────────┐             ┌──────────────────────────────┐
│ magrathea server   (API,    │  API (TLS,  │ magrathea agent              │
│   CA, Raft + SQLite state)  │◄────────────┤   renews, downloads config,  │
│ magrathea nebula            │  pins,      │   writes generations         │
│   (lighthouse)              │  signed     │ magrathea nebula             │
└─────────────────────────────┘  requests)  │   (data plane, from the      │
                                            │    last-known-good config)   │
                                            └──────────────────────────────┘
```

- Nebula and the Magrathea process are two separate processes and two systemd units. Nebula starts from the last
  configuration on the disk. It does not need Magrathea to start or to operate.
- Each device has two certificates with the same key: an **operational** certificate with its groups, and a
  **bootstrap** certificate that can only reach the Magrathea API. The agent uses the bootstrap certificate when
  the operational certificate expired (for example, after a long time offline).
- **Outage budget B**: the time that the fleet operates when no Magrathea node is reachable. The certificate
  lifetime is 4/3 × (B + 2 min); the agent renews after approximately 1/4 of the lifetime. The default B is 24
  hours. Refer to [plan 08](plans/08-resilience.md).

## Requirements

- Linux. With systemd for the permanent installation; `magrathea up` operates without systemd. Phase 1 is tested
  on NixOS: with the NixOS module, with `magrathea install`, and with `magrathea up`.
- Binaries for amd64, arm64, 386, armv6, armv7, riscv64, ppc64le, mips, mipsle, mips64 and mips64le. On the mips
  family, `magrathea server` is not available (no SQLite); these hosts can only be devices.
- The server host needs a public address or host name, TCP 4242 (API) and UDP 4242 (Nebula) open.
- The TUN device (`/dev/net/tun`) and `CAP_NET_ADMIN` for Nebula.
- An authenticator app (TOTP) for the owner.

## Installation

### NixOS (recommended)

Add the flake and its module:

```nix
{
  inputs.magrathea.url = "git+https://<repository URL>?ref=refs/tags/v0.1.0";

  outputs = { nixpkgs, magrathea, ... }: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      modules = [
        magrathea.nixosModules.magrathea
        ./configuration.nix
      ];
    };
  };
}
```

The module has these options:

| Option | Default | Use |
|--------|---------|-----|
| `services.magrathea.server.enable` | `false` | a server node and its lighthouse |
| `services.magrathea.server.openFirewall` | `true` | open TCP and UDP 4242 |
| `services.magrathea.server.metricsListen` | `127.0.0.1:9464` | metrics and health of the node |
| `services.magrathea.agent.enable` | `false` | the agent and Nebula of a device |
| `services.magrathea.agent.users` | `[ ]` | users that can use `login`, `admin` and `change` |
| `services.magrathea.agent.metricsListen` | `127.0.0.1:9465` | metrics and health of the agent |
| `services.magrathea.agent.trustInterface` | `true` | trust `mg0` in the NixOS firewall (Nebula filters) |

The module adds the commands `magrathea-server-init` and `magrathea-join`. They run as the service user.

### Release tarball

Each release has a static binary for each architecture, `SHA256SUMS` and minisign signatures. Verify them
before you install:

```sh
minisign -Vm SHA256SUMS -P RWTKfJh+BtQAflNta1hU8IbuOMJnuGvONiFbWCAJ+yUZm9lJAkMUpGHu
sha256sum -c --ignore-missing SHA256SUMS
tar xzf magrathea-0.1.0-linux-amd64.tar.gz
cd magrathea-0.1.0-linux-amd64
```

The public key is also in [`release/minisign.pub`](release/minisign.pub). Then select one of the two ways below.

### Other Linux distributions: permanent installation (systemd)

For server nodes and for hosts where Magrathea must always run. One command installs the binary, the users, the
systemd units and the commands `magrathea-join` and `magrathea-server-init`, and enables the units:

```sh
sudo ./magrathea install            # a device
sudo ./magrathea install -server    # a server node
sudo usermod -a -G magrathea-users alice   # each user that uses login, admin and change; log in again
```

This is the same installation as the NixOS module. No process runs as root: Nebula has only `CAP_NET_ADMIN`, the
agent and the node have no privileges. The units start when the first configuration exists (after
`magrathea-join` or `magrathea-server-init`). Open TCP and UDP 4242 in the firewall of the server node. On the
devices, do not block the interface `mg0`: the Nebula firewall enforces the policy.

To remove it: `sudo magrathea uninstall` (add `-server` on a server node). The state in `/var/lib/magrathea…`
and the users stay, so that a new installation continues with the same identity; `-purge` removes them too. On a
server node, `-purge` removes the network and asks for its name. Before you purge a device, revoke it
(`magrathea admin device revoke <name>`).

Package builders can use the files in [`contrib/`](contrib/README.md) directly (`install` writes the same files).

### Any Linux: one command for one user (`magrathea up`)

For a laptop or a test, without an installation and without systemd. Put the binary into your `PATH` (or call it
as `./magrathea`):

```sh
sudo install -m 0755 magrathea /usr/local/bin/
sudo magrathea up owner.mgjoin      # the first time: join (compare the fingerprint), then run
sudo magrathea up                   # later: run again
magrathea status                    # in another terminal
magrathea down                      # or Ctrl-C in the terminal of up
```

- `up` needs sudo only for the network interface. Nebula runs as your user with only `CAP_NET_ADMIN`, the agent
  as your user without privileges.
- The state is in `~/.local/state/magrathea` (the log of Nebula is `nebula.log` there). `magrathea login`,
  `admin` and `change` use it without options.
- Ctrl-C and `magrathea down` stop everything. If the agent fails, Nebula continues and `up` starts the agent
  again. There is no start at boot: use the permanent installation for that.
- `up` refuses to start when the systemd units of Magrathea run on the same host. To remove it: `magrathea down`,
  then remove `~/.local/state/magrathea` (revoke the device first).

## Quick start

This example uses three hosts: a server host `vpn.example.com`, the laptop of the owner `alice`, and a
server `db`.

### 1. Make the network (server host)

Enable the node (on other distributions: `sudo ./magrathea install -server`, refer to
[Installation](#other-linux-distributions-permanent-installation-systemd)):

```nix
services.magrathea.server.enable = true;
```

Make the network. The command asks for the passphrase of the offline root key:

```sh
sudo magrathea-server-init -network home -owner alice -endpoint vpn.example.com \
  -root-key /root/magrathea-root.key
```

The output shows the **network fingerprint** and a join text for the first device of `alice`. The same text is in
`/var/lib/magrathea-server/owner.mgjoin`. It is valid for 24 hours and for one device.

Move the root key file to an offline place (for example, a USB drive in a safe). Magrathea needs it only to add
nodes. Without an offline root, use `-no-offline-root` (trust on first use).

### 2. Join the owner's laptop

On the laptop (on other distributions: `sudo ./magrathea install`, and `alice` in the group `magrathea-users`; or
skip to `sudo magrathea up owner.mgjoin` and continue with step 3):

```nix
services.magrathea.agent.enable = true;
services.magrathea.agent.users = [ "alice" ];
```

Copy `owner.mgjoin` to the laptop, then:

```sh
sudo magrathea-join -name laptop owner.mgjoin
```

Compare the fingerprint with the output of step 1, then type `y`. The laptop is now `active`.

### 3. Set the credentials and log in (as `alice`)

```sh
magrathea credential setup   # password, TOTP (add the account to your authenticator app), recovery codes
magrathea login              # password and TOTP code
magrathea whoami
```

Keep the recovery codes offline. Each code works once (`magrathea login -recovery`).

### 4. Add a server

Make a profile and a token. The mode `holding` keeps the new device in quarantine until you approve it:

```sh
magrathea admin profile put -name servers -outage-budget 72h
magrathea admin token create -profile servers -mode holding -out db.mgjoin
```

On `db` (installed as a device: `services.magrathea.agent.enable = true`, or `sudo ./magrathea install`), copy
`db.mgjoin` and join:

```sh
sudo magrathea-join -name db db.mgjoin
```

The output shows a **verification code**. On the laptop, compare it, then approve the device:

```sh
magrathea admin device list
magrathea admin device approve db
```

### 5. Set the policy

Magrathea denies all traffic that the policy does not allow. Write a policy file `home.mgpolicy`:

```
allow from user:alice to any icmp, tcp/22
allow from user:alice to device:db tcp/5432
```

Apply it:

```sh
magrathea admin policy set home.mgpolicy
magrathea admin device list    # the overlay addresses
ping <overlay address of db>
```

The agents apply the new configuration in some seconds. Refer to [plan 17](plans/17-policy-language.md) for the
policy language (users, devices, groups, port lists and ranges).

## Daily tasks

| Task | Command |
|------|---------|
| Make a group, set the groups of a device | `magrathea admin group create web`, `magrathea admin device groups web1 web` |
| Token for another device of a user | `magrathea admin token create -user alice` |
| Suspend, activate or revoke a device | `magrathea admin device suspend\|activate\|revoke <name>` |
| Show the policy | `magrathea admin policy show` |
| Show the revisions, roll one back | `magrathea change list`, `magrathea change show <n>`, `magrathea change rollback <n>` |
| Show the audit log | `magrathea admin audit list -since 24h` |
| Change the own password or TOTP | `magrathea credential password`, `magrathea credential totp` |
| Log out | `magrathea logout` |

A revoked device loses all its tunnels at once: its certificates go on the blocklist of all hosts. A revocation
can not be rolled back; enroll the device again with a new token.

## Monitoring

| Endpoint | Default | Content |
|----------|---------|---------|
| node `/metrics` | `127.0.0.1:9464` | Raft, certificates, enrollments, renewals, logins, rate limits, audit log |
| agent `/metrics` | `127.0.0.1:9465` | certificate expiry, renewals, rollbacks, configuration version |
| `/healthz`, `/readyz` | on both, and on the API port of the node | liveness and readiness |

The metrics of the node can require a bearer token (`magrathea server run -metrics-token-file <file>`). The logs
are JSON on stderr (journald); use `-log-format text` and `-log-level debug` for more detail. Refer to
[plan 12](plans/12-monitoring.md).

## Development

You need Nix with flakes. The devshell has Go, the linters, the pinned Nebula and the release tools:

```sh
nix develop          # or: direnv allow
check                # all checks: Go tests, lint, VM tests (takes some minutes)
vm-test e2e-basic    # one NixOS VM test
nix build            # the binary for this host
nix build .#release  # the release tarballs and SHA256SUMS
```

- [`AGENTS.md`](AGENTS.md) has the rules of the project: how we decide, write, test and commit.
- New files must be in git (`git add`) before `check`, because Nix sees only the tracked files.
- The release procedure is in [`release/README.md`](release/README.md).

## Documentation

- [`plans/`](plans/README.md): the design, with the [concept](plans/01-concept.md), the
  [architecture](plans/02-architecture.md), [onboarding](plans/03-onboarding.md), the
  [resilience guarantees](plans/08-resilience.md) and the [roadmap](plans/05-roadmap.md).
- [`adr/`](adr/README.md): the architecture decisions.
- [`plans/06-open-questions.md`](plans/06-open-questions.md): the open and the decided questions.
- [`docs/`](docs/README.md): the presentation.

## License

Magrathea is available under the terms of the [MIT License](LICENSE-MIT) or the
[Apache License 2.0](LICENSE-APACHE), at your option.
