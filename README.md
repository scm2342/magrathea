# Magrathea

Magrathea manages [Nebula](https://github.com/slackhq/nebula) overlay networks. It operates the certificate
authority, issues and renews the certificates, compiles one central firewall policy for all hosts, and enrolls new
devices. It runs next to the lighthouses and has the same resilience as Nebula: the tunnels continue when
Magrathea is not available.

**Status: release 0.12 (Phases 1 to 5, and the web GUI and passkeys of Phase 6).** Linux: command line, terminal
frontend, a local web GUI and an MCP server, with one or more server nodes; Android: an app for the devices. Phase 1
replaces `nebula-cert` and the manual distribution of certificates and configurations. Release 0.2 adds more users and
roles, a review with the effects of each change, step-up and four-eyes. Release 0.3 adds the TUI (`magrathea tui`),
release 0.4 the overlay DNS with systemd-resolved, release 0.5 the MCP server for AI tools (`magrathea mcp`), release
0.6 more server nodes (a Raft cluster with a CA for each node), release 0.7 subnet gateways and exit nodes, release
0.8 client settings with layers and override rules, release 0.9 devices with a plain Nebula (Mobile Nebula, routers)
behind a gate, releases 0.9.2 and 0.9.4 make the server nodes participants: rules and groups for them (`node:`), the
overlay DNS on their hosts, and groups of users; release 0.9.5 lets a server node be a gateway and an exit node,
behind a gate; release 0.10 adds the Android app (a managed client for Android 13 or later); release 0.11 adds the
local web GUI (`magrathea gui`); release 0.12 adds passkeys for local users (in the GUI, and `magrathea login
-webauthn`). Other platforms come in later releases (refer to [the roadmap](plans/05-roadmap.md)). Do not use this
release for production networks yet.

## Contents

- [Features](#features)
- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick start](#quick-start): the first server node, the first device, a second device, the policy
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
- **Enrollment**: join files and `MGJ1:` text with signed descriptors and TLS pins. Approval modes `auto`,
  `holding` and `approval` (the device waits for an approval). Verification codes.
- **Revocation**: all certificates of a device go on the blocklist of all hosts.
- **Signed changes**: each change is a change set, signed by the device of the admin. Revisions form a hash chain.
  You can roll back a revision.
- **Review and governance** (0.2): each change shows its effects (who gets which access on how many hosts) and its
  risk class before it is applied. Medium changes need a recent login (step-up); high and critical changes need a
  second owner or admin when the network has two or more (four-eyes), or the offline root key (break-glass). More
  users with the roles `owner`, `admin`, `approver` and `viewer`.
- **TUI** (0.3): `magrathea tui` for the daily tasks: the devices (pending first), users, policy, certificates,
  audit log and proposals, with the same review and step-up as the CLI. "Add device" shows a QR code.
- **Overlay DNS** (0.4): each device resolves `<device>.<login>.<zone>` and the admin records through
  systemd-resolved; it knows only the names of the hosts that it can reach. The names resolve also without a server
  node.
- **MCP server** (0.5): `magrathea mcp` lets an AI tool read and analyze the network and propose changes; a human
  approves each change in the CLI or the TUI. Secrets never go to the AI.
- **More server nodes** (0.6): a cluster of nodes, each with its own CA and lighthouse; the devices use all of them.
  Renewals continue without quorum; recovery after the loss of the voters; staged rollout of large changes;
  `magrathea monitor` for the telemetry of all nodes.
- **Routing** (0.7): routes to site networks through one or more gateways (`route:<name>` in the policy, enforced
  by the gateways), and exit nodes for the internet traffic of devices (`exit:<name>`; full tunnel, kill switch).
- **Client settings** (0.8): DNS (also the mode `full`), routes, MTU, log level and the exit node settings in layers
  (network, profile or group, device); the admin permits or locks the changes of the user; the posture report.
- **Unmanaged Nebula clients** (0.9): devices with a plain Nebula (Mobile Nebula on a phone, a
  router) behind a gate of the network, with certificates of at most 90 days that an admin renews.
- **Android app** (0.10): a managed client for Android 13 or later. Join with the QR code of "add device" or a
  join file; the signing key in the Android Keystore; automatic renewal, overlay DNS, routes and exit nodes, client
  settings and the login of the user.
- **Web GUI** (0.11): `magrathea gui`, a local web server on `localhost` with the views and the actions of the TUI in
  the browser: this device, add a device (QR code), the devices, users, groups, policy edit, certificates, audit and
  proposals, with the same review and step-up.
- **Local users**: password, TOTP and recovery codes; passkeys (0.12) in the web GUI, also as the only step-up for
  critical changes. Sessions are bound to the device and the operating-system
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
  on NixOS: with the NixOS module, with `magrathea install`, and with `magrathea up` (VM tests).
- Binaries for amd64, arm64, 386, armv6, armv7, riscv64, ppc64le, mips, mipsle, mips64 and mips64le. On the mips
  family, `magrathea server` is not available (no SQLite); these hosts can only be devices.
- The server host needs a public address or host name, TCP 4242 (API) and UDP 4242 (Nebula) open.
- The TUN device (`/dev/net/tun`) and `CAP_NET_ADMIN` for Nebula.
- For the overlay DNS (optional): systemd-resolved, and polkit for the systemd installation.
- For a subnet gateway or an exit node, and on a device that uses an exit node (optional, release 0.7): the
  programs `nft` (nftables) and `ip` (iproute2), and a kernel with nftables and NAT.
- An authenticator app (TOTP) for the owner.
- For the Android app (release 0.10): Android 13 (API 33) or later, and all server nodes on release 0.10 or later
  (they accept the P-256 signing key of the Android Keystore only when each node has the feature).

## Installation

### Three ways to run Magrathea

| Way | For | Start at boot | Command |
|-----|-----|---------------|---------|
| **NixOS module** | NixOS hosts | yes | `services.magrathea.server.enable` or `services.magrathea.agent.enable` |
| **systemd installation** | other Linux hosts that must always be connected; all server nodes | yes | `sudo magrathea install [-server]` |
| **`magrathea up`** | one user on a laptop, a test; no installation, no systemd | no | `sudo magrathea up` |

All three run the same two processes: Nebula and the Magrathea process (refer to [How it works](#how-it-works)). No
process runs as root: Nebula has only `CAP_NET_ADMIN`, the agent has only `CAP_NET_BIND_SERVICE` (the overlay DNS on
port 53), and the node has no privileges. Use one way for each host. `magrathea up` refuses to start when the systemd
units run.

### Get the release (systemd installation and `magrathea up`)

Each release has a static binary for each architecture, `SHA256SUMS` and minisign signatures. Verify them
before you use the binary:

```sh
minisign -Vm SHA256SUMS -P RWTKfJh+BtQAflNta1hU8IbuOMJnuGvONiFbWCAJ+yUZm9lJAkMUpGHu
sha256sum -c --ignore-missing SHA256SUMS
tar xzf magrathea-0.1.0-linux-amd64.tar.gz
cd magrathea-0.1.0-linux-amd64
```

- `minisign -Vm …` checks that the release key signed the list of checksums. The public key is also in
  [`release/minisign.pub`](release/minisign.pub).
- `sha256sum -c …` checks the tarball against the list.
- The tarball has the binary `magrathea`, this README, the licenses and `contrib/` (the installation files for
  package builders; `magrathea install` contains the same files).

### Get the flake (NixOS)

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
| `services.magrathea.agent.settingsUsers` | `[ ]` | users that can change the settings of the host (`magrathea settings`, `magrathea exit`; from release 0.13); root can always |
| `services.magrathea.agent.metricsListen` | `127.0.0.1:9465` | metrics and health of the agent |
| `services.magrathea.agent.trustInterface` | `true` | trust `mg0` in the NixOS firewall (Nebula filters) |
| `services.magrathea.agent.dns` | `true` | the overlay DNS: the stub resolver of the agent and the polkit rule for systemd-resolved |

### Update Magrathea

| Way | Commands |
|-----|----------|
| NixOS module | update the flake input of Magrathea, then `sudo nixos-rebuild switch` (the VM test `upgrade-v0.1.0` tests this from v0.1.0) |
| systemd installation | verify and unpack the new release, `sudo ./magrathea install [-server]`, then `sudo systemctl restart magrathea-agent magrathea-nebula` (a server node: `magrathea-server magrathea-server-nebula`). Not tested. |
| `magrathea up` | `magrathea down`, then `sudo ./magrathea up` with the new binary. Not tested. |

`install` writes the new binary, units and files (for example the polkit rule of release 0.4), but it does not
restart the running services. The restart of Nebula stops the tunnels for some seconds. The server node migrates
its state database at the start.

### Shell completion (release 0.14)

`magrathea completion bash|zsh|fish` prints a completion script. It completes the commands, the flags, fixed
values (for example `on|off`) and file names, but not the names of devices or users. The Nix package installs
the scripts (on NixOS, the shells load them automatically). For the release binary:

```sh
source <(magrathea completion bash)            # bash: put this line into ~/.bashrc
source <(magrathea completion zsh)             # zsh: put this line into ~/.zshrc (after compinit)
magrathea completion fish | source             # fish: or save it as ~/.config/fish/completions/magrathea.fish
```

### The Android app (release 0.10)

The app is a client only: it joins a network, but it does not run a server node or the admin functions.

- Get the APK of the release (`magrathea-<version>.apk`, signed by the owner of the project; F-Droid comes after
  the move to a public host), and install it ("install unknown apps" for the file manager or the browser). Not
  tested on a phone yet: the test of the app runs in the Android emulator (the check `android-emulator`).
- Or build it: `nix build .#android-release` (the release APK, unsigned: sign it with `apksigner`, or use
  `release sign` of the devshell, `release/README.md`) or `nix build .#android-apk` (the debug APK). Without Nix:
  `android/build-core.sh` (Go, `patch`, the Android SDK and NDK), then Gradle 9.4.1 in `android/` (not tested).

### Remove Magrathea

| Way | Command | Result |
|-----|---------|--------|
| NixOS module | remove the options, `sudo nixos-rebuild switch` | the units stop; the state in `/var/lib/magrathea…` stays |
| systemd installation | `sudo magrathea uninstall [-server]` | the units, the commands, the users file and the binary go; the state and the users stay |
| | `sudo magrathea uninstall -purge [-server]` | also the state and the users; on a server node, it asks for the name of the network, because the state is the network |
| `magrathea up` | `magrathea down`, then `rm -r ~/.local/state/magrathea` | |

Before you remove the state of a device, revoke it: `magrathea admin device revoke <name>`.

## Quick start

This is a story in four steps: you make the network on a server host, you join your own laptop as the owner, you
add a server `db`, and you allow traffic with a policy. Each step has a variant for each way to run.

The example uses a server host `vpn.example.com` (a public address; TCP and UDP 4242 open), the laptop of the
owner `alice`, and a server `db`.

### Step 1: the first server node (and lighthouse)

The server node is the CA, the API and the state of the network. Its Nebula is the lighthouse: the devices find
each other through it. Start with one node; add more nodes later (refer to
[More server nodes](#more-server-nodes-and-lighthouses-release-06)).

**1a. NixOS.** In `configuration.nix` of the server host:

```nix
services.magrathea.server.enable = true;
```

```sh
sudo nixos-rebuild switch
```

This makes the users `magrathea` and `magrathea-nebula`, the units `magrathea-server` and
`magrathea-server-nebula`, the commands `magrathea-server-init` and `magrathea-server-join`, and opens TCP and UDP
4242. The units wait: they start when the network exists.

**1b. Other Linux (systemd).** In the unpacked release:

```sh
sudo ./magrathea install -server
```

This copies the binary to `/usr/local/bin`, makes the users `magrathea` and `magrathea-nebula`, installs the units
`magrathea-server` and `magrathea-server-nebula` and the commands `magrathea-server-init` and
`magrathea-server-join`, and enables the units.
They wait until the network exists. Open TCP and UDP 4242 in your firewall.

**Then, on both:** make the network.

```sh
sudo magrathea-server-init -network home -owner alice -endpoint vpn.example.com \
  -root-key /root/magrathea-root.key
```

- `-network home`: the name of the network. The DNS zone is `home.internal`.
- `-owner alice`: the login of the first user. This user has the role `owner`.
- `-endpoint vpn.example.com`: the public name or address. The devices connect to it (API: TCP 4242, Nebula: UDP
  4242). Repeat the option for more names.
- `-root-key …`: makes the offline root key in this file (it belongs to root, mode 0600). The command asks for
  its passphrase two times; the terminal does not show it. The root key
  confirms the server nodes of the network. Move the file to an offline place (for example, a USB drive in a
  safe). Without it, use `-no-offline-root`: then the fingerprint in the invitation is the only trust anchor
  (trust on first use).

The command makes the CA of the node, the state of the network and an **invitation** for the first device of
`alice`. It shows the **network fingerprint** and the invitation as `MGJ1:` text, also in the file
`/var/lib/magrathea-server/owner.mgjoin`. The invitation is valid for 24 hours and for one device. Then the units
start: the node and its lighthouse run. To check:

```sh
systemctl status magrathea-server magrathea-server-nebula
curl -sk https://127.0.0.1:4242/healthz
```

Copy `owner.mgjoin` to the laptop (for example, with `scp`), and write down the network fingerprint.

### Step 2: the first device (the laptop of the owner)

**2a. `magrathea up` (one command, no installation).**

```sh
sudo install -m 0755 magrathea /usr/local/bin/    # optional: put the binary into the PATH
sudo magrathea up -name laptop owner.mgjoin
```

`up` shows the network name and the fingerprint. Compare the fingerprint with step 1, then type `y`. `up` makes
the keys of the device (they never leave it), enrolls it, and then runs Nebula and the agent until Ctrl-C. Keep
this terminal open and use another one. The state is in `~/.local/state/magrathea`. Later, `sudo magrathea up`
starts it again without the invitation.

**2b. Other Linux (systemd).** In the unpacked release:

```sh
sudo ./magrathea install
sudo usermod -a -G magrathea-users alice
sudo magrathea-join -name laptop owner.mgjoin
```

- `install`: the same as in step 1b, but with the units of a device: `magrathea-agent` and `magrathea-nebula`,
  and the command `magrathea-join`.
- `usermod …`: the group `magrathea-users` lets `alice` use `login`, `admin` and `change` through the agent socket.
  Log out and in again. From release 0.13, the changes of the settings of the host (`magrathea settings set`,
  `magrathea exit use`) need root (`sudo`) or the group `magrathea-settings`
  (`sudo usermod -a -G magrathea-settings alice`): the DNS and the routes are of the whole host.
- `magrathea-join`: shows the network name and the fingerprint. Compare the fingerprint with step 1, then type
  `y`. It makes the keys of the device, enrolls it, and writes the first configuration. The units then start.
  When the server node just started (no quorum yet) or does not answer the connection, the enrollment tries again
  for up to 60 seconds (also `magrathea up` and `magrathea join`).

**2c. NixOS.** In `configuration.nix` of the laptop:

```nix
services.magrathea.agent.enable = true;
services.magrathea.agent.users = [ "alice" ];   # the users of login, admin and change
services.magrathea.agent.settingsUsers = [ "alice" ];   # optional: magrathea settings and exit without sudo
```

```sh
sudo nixos-rebuild switch
sudo magrathea-join -name laptop owner.mgjoin
```

The module makes the same users, units and command as 2b. `magrathea-join` works as in 2b.

**Then, on all:** the laptop is `active`. To check:

```sh
magrathea status         # with up
sudo magrathea status    # with the systemd installation or NixOS
```

`status` shows the device, its overlay address, its certificates, the tunnels of Nebula and the state of the overlay
DNS.

### Step 3: the credentials of the owner (as `alice` on the laptop)

```sh
magrathea credential setup
magrathea login
magrathea whoami
```

- `credential setup`: asks for a new password (at least 12 characters; two times), shows a TOTP account for your
  authenticator app (`Magrathea`, account `<login>@<network>`; in a terminal as a QR code, and always as an
  `otpauth://` link and as a secret) and asks for a code from the app. The QR code needs a terminal with about 25
  lines and 50 columns, and a dark background. Then it shows 10 **recovery codes**: keep them offline; each one
  works once (`magrathea login -recovery`).
- `login`: asks for the password and a TOTP code, and starts a session for 12 hours on this device and for this
  operating-system user. `admin` and `change` need it.
- `whoami`: shows the user, the roles, the device and the session.

A change of the risk class medium or higher (for example, a policy, an approval, a revocation) needs a **step-up**:
a login with password and TOTP in the last 10 minutes. Later, renew it with `magrathea login -step-up`. When the
network has two or more owners or admins, a change of the class high or critical also needs a second of them.

### Step 4: add a server (`db`) with an approval

On the laptop, make a profile and an invitation for servers:

```sh
magrathea admin profile put -name servers -outage-budget 72h
magrathea admin token create -profile servers -mode holding -out db.mgjoin
```

- `profile put`: the settings of a group of devices. The outage budget is the time that the devices of the
  profile operate without any server node; the certificates then live 4/3 × (72 h + 2 min).
- `token create … -mode holding`: an invitation for one device of this profile. `holding`: the new device stays in
  quarantine until you approve it. `-out` writes it to a file.

On `db`, join with one of the ways of step 2 (`sudo magrathea up -name db db.mgjoin`, or `install` and
`sudo magrathea-join -name db db.mgjoin`, or the NixOS module). The output shows a **verification code**. In
quarantine, `db` can reach only the API of the server node.

On the laptop, compare the code and approve the device:

```sh
magrathea admin device list
magrathea admin device approve db
```

- `device list`: the devices with their state, overlay address and verification code.
- `device approve db`: `db` becomes `active` and gets its certificate with its groups.

### Step 5: allow traffic with a policy

Magrathea denies all traffic that the policy does not allow. Write a policy file `home.mgpolicy`:

```
allow from user:alice to any icmp, tcp/22
allow from user:alice to device:db tcp/5432
```

```sh
magrathea admin policy set home.mgpolicy
ping <overlay address of db>
```

`policy set` first shows a **review**: the risk class (low, medium, high, critical), the reachability change (for
example, `user:alice gets icmp on 1 host`) and the hosts that get a new configuration or certificate. In a terminal, it
asks for a confirmation (`-yes`: no question). Then it makes a signed change set, and the server node compiles a Nebula
firewall for each device. The agents apply it in some seconds. Refer to [plan 17](plans/17-policy-language.md) for the
policy language (users, devices, groups, port lists and ranges).

A server node is not a device. To allow a service on a server node (for example on the lighthouse), use
`node:<name>` (release 0.9.1): `allow from user:alice to node:n1 tcp/443`, or give the node a group (release 0.9.2):
`magrathea admin node groups n1 services`. Each grant on a server node has the risk class high: the node has a CA
key. With `magrathea admin node strict-outbound n1 on` (release 0.9.4), the node opens connections only to the hosts
that accept it; the API of the other nodes always stays reachable.

A change of the configuration of more than 20 hosts goes first to some canaries (5 % of the hosts, service devices
first). The other hosts get it when the canaries are healthy (at least 2 minutes, at most 10). When a canary goes
back to its last configuration, the rollout stops: `magrathea admin rollout status` shows it, and `magrathea admin
rollout continue` sends it to all hosts (or roll the change back). A revocation is never held. To skip the
canaries: `magrathea admin policy set -now home.mgpolicy`.

### More server nodes and lighthouses (release 0.6)

With one server node, there is one lighthouse. The tunnels continue when it is down, but new tunnels and renewals
need it. Magrathea makes the Nebula configuration of each host: a lighthouse that you add by hand is not in these
configurations. Release 0.6 adds more server nodes (refer to [plan 23](plans/23-cluster.md)). Each node has its
own CA and its own lighthouse, and has a copy of the state (Raft). The devices use all server nodes: when one
node is not reachable, they use the next one.

These commands are tested with real hosts in the VM test `cluster` (three nodes: the join, a partition 2/1 and
a recovery); refer to [plan 14](plans/14-testing.md).

**Add a node:**

1. Install the new host (`n2`) as a server node (step 1a or 1b of the quick start), but do not make a network.
   Make the keys of the node and its request. The request has no secret:

   ```sh
   sudo magrathea-server-join prepare -name n2 -endpoint n2.example.org
   ```

   The command shows the request as `MGN1:` text, also in the file
   `/var/lib/magrathea-server/join-request.mgnode`.

2. Copy the request file to your device as `n2.mgnode`. Add the node. This is a critical change set (step-up, and
   the approval of a second owner or admin when the network has one). With an offline root, give its key:

   ```sh
   magrathea admin node add -root-key root.key n2.mgnode
   magrathea admin node list
   ```

   Without `-voter` or `-nonvoter`, the new node is a voter until the cluster has the voter target (default 3),
   then a non-voter. A non-voter has a copy of the state but does not vote. `node list` shows the network
   fingerprint, the role, the Raft state and the version of each node, and the credential nodes. Without an
   offline root, the voter nodes sign the new cluster manifest after the approvals. Until a majority of them
   signed it, the change set has the state `signing`.

3. On the new host, get the signed manifests from the first node and compare them with the fingerprint. Then the
   units start the node, and the leader sends the state:

   ```sh
   sudo magrathea-server-join complete -fingerprint <fingerprint> https://vpn.example.com:4242
   ```

**Voters:** make a node a voter or a non-voter, or remove it (critical change sets; with an offline root, add
`-root-key <file>`):

```sh
magrathea admin node demote n2
magrathea admin node promote n2
magrathea admin node remove n2
```

The last voter can not be demoted or removed. After `remove`, stop the removed node and remove its data
directory. Devices with a certificate of its CA get a new certificate from another node. `node list` warns about
2 voters (no fault tolerance) and an even number of voters.

**Voter management:** `manual` (default) or `automatic`, with the voter target 3 (default) or 5:

```sh
magrathea admin node settings -management automatic -target 3
magrathea admin node recommendation apply
```

With `automatic`, the leader recommends the promotion of a reachable non-voter when a voter is unreachable for
longer than 24 hours, or when the cluster has fewer voters than the target. `node list`, the TUI and the MCP
server show the recommendation. It changes nothing alone: `node recommendation apply` makes the change set.

**Credential nodes:** each voter is a credential node: it gets the credential key from another credential node
and can check logins. A login needs one reachable credential node; the clients go to the next node when a node
can not check logins. To change the setting of a node (critical change set):

```sh
magrathea admin node credentials n3 on
magrathea admin node credentials n2 off
```

The last credential node can not lose the setting. When a credential node loses the setting or is removed,
Magrathea makes a new credential key; the old node has only the old key.

**Without quorum:** the nodes renew device certificates from their copy of the state. A node whose copy was not
confirmed for longer than `max_replica_staleness` (default: the outage budget of the profile) stops these
renewals: it can not know the newest revocations. The devices then use another node. A new device can join
without quorum only with a profile token: the node uses its own address range and its part of the token uses,
and sends the enrollment to the cluster when quorum returns. A user token needs quorum. To change the staleness
limit (high risk):

```sh
magrathea admin node settings -max-staleness 48h     # or: budget, off
```

**Revocation without quorum:** an owner or admin (with a step-up) can revoke a device on the node that
answers. The node blocks the device at once and sends the revocation to the cluster when quorum returns. As
root on a node, without a session, the revocation stays on that node: also revoke the device in the cluster.

```sh
magrathea admin device revoke -local laptop
sudo -u magrathea magrathea server revoke-local laptop   # as the user of the node: the database stays writable
```

**Certificate checks:** each node checks the certificates of the other nodes: their groups and lifetimes against
the state, and the certificates that it sees in its tunnels against the issue logs. A difference shows in
`node list` as "Certificate anomaly". Examine the node that issued the certificate.

**Recovery:** when the quorum is lost permanently (for example, 2 of 3 voters are destroyed), stop the node with
the newest data and make it a new cluster with one voter. Then stop each other node and let it join:

```sh
sudo magrathea server recover -root-key /root/magrathea-root.key   # shows the age of its data; asks
sudo chown -R magrathea:magrathea /var/lib/magrathea-server        # the files of the node user
sudo -u magrathea magrathea server rejoin https://n1.example.org:4242   # on each other node
```

Do not start an old node with its old data: it can make a second cluster with another old node. Without an
offline root, the cluster can not add nodes after a recovery until the old voters are back.

**Upgrade:** upgrade one node after the other. A new function that needs a new version of the state machine
works only when all nodes have the new version. Until then, Magrathea refuses the change and shows the old nodes.
Upgrade the nodes before the clients. From release 0.14, a client sends only the hash and a proof of a join token
(never the value), and a join file has the value outside the signature of the node: a node before 0.14 and an agent
before 0.14 can not use them. Until all nodes have 0.14, a new token is refused.

## Daily tasks

| Task | Command |
|------|---------|
| Make a group, set the groups of a device | `magrathea admin group create web`, `magrathea admin device groups web1 web` |
| Put users into a group: each device of the user gets the group (the complete list of users; release 0.9.2) | `magrathea admin group members admins alice bob`, `magrathea admin group list` |
| Give a server node groups: they go into its certificate (the complete list; release 0.9.2) | `magrathea admin node groups n1 services`, `magrathea admin node list` |
| Add a user and invite the user | `magrathea admin user create -login bob [-roles admin]`, then `magrathea admin token create -user bob -out bob.mgjoin`: Bob joins with it and runs `magrathea credential setup` |
| Show the users, change roles, disable a user (from release 0.13, this suspends the devices of the user; the enable makes them active again) | `magrathea admin user list`, `magrathea admin user roles bob approver viewer`, `magrathea admin user disable bob` |
| Token for another device of a user | `magrathea admin token create -user alice` |
| Show the devices (pending and quarantined first, with the verification code; the server nodes last, from release 0.9.4) | `magrathea admin device list` |
| Suspend, activate or revoke a device | `magrathea admin device suspend\|activate\|revoke <name>` |
| Rename a device (a name of a server node is not free; release 0.9.2) | `magrathea admin device rename <name> <new name>` |
| Show the policy | `magrathea admin policy show` |
| Names in the overlay zone (admin records A, AAAA, CNAME; refer to [Overlay DNS](#overlay-dns)) | `magrathea admin dns record add -name gitlab -type A -value 10.87.0.30`, `magrathea admin dns record list`, `magrathea admin dns record remove gitlab` |
| Routes to site networks through gateways (release 0.7; refer to [Subnet gateways](#subnet-gateways-release-07)) | `magrathea admin route put -name office -cidr 192.168.2.0/24 -gateway gw1`, `magrathea admin route list`, `magrathea admin route remove office` |
| Exit nodes: offer them, select one on a device (release 0.7; refer to [Exit nodes](#exit-nodes-release-07)) | `magrathea admin exit put -name eu-1 -device exit1`, `magrathea admin exit offer -group remote -mode optional -exits eu-1`, `magrathea exit use eu-1` |
| Client settings: set them for the network, a profile, a group or a device; on a device: show and change them (release 0.8; refer to [Client settings](#client-settings-release-08)) | `magrathea admin setting set -group remote dns.mode full`, `magrathea admin setting list -device laptop`, `magrathea settings` |
| A device with a plain Nebula, for example Mobile Nebula (release 0.9; refer to [Unmanaged Nebula clients](#unmanaged-nebula-clients-release-09)) | `magrathea admin unmanaged gate 90d`, `magrathea admin unmanaged add -name simon -user alice -pubkey device.pub -out simon`, `magrathea admin unmanaged renew -out simon simon` |
| Change sets that wait for a second admin (four-eyes) | `magrathea change list -proposed`, `magrathea change show <ID>`, `magrathea change approve <ID>` or `magrathea change reject <ID>` |
| A proposal in conflict (another change came first): propose it again at the current revision, review and approve it | `magrathea change rebase <ID>`, then `magrathea change approve <new ID>` |
| Break-glass: approve a high or critical change alone, as an owner, when no second admin is available (all admins see an alert) | `magrathea change approve -root-key /media/usb/magrathea-root.key <ID>` |
| Show the revisions, roll one back | `magrathea change list`, `magrathea change show <n>`, `magrathea change rollback <n>` |
| Show the audit log | `magrathea admin audit list -since 24h` |
| Change the own password or TOTP | `magrathea credential password`, `magrathea credential totp` |
| Log out | `magrathea logout` |

A revoked device loses all its tunnels at once: its certificates go on the blocklist of all hosts. A revocation
can not be rolled back; enroll the device again with a new token.

### Overlay DNS

With systemd-resolved, each device resolves the names of the overlay zone (`<network>.internal`, for example
`home.internal`). The VM test `dns` covers the whole path on NixOS; other distributions are not tested.

- Names: `<device>.<login>.<zone>` for the devices of users, `<device>.<zone>` for the devices of profiles,
  `<node>.<zone>` for the server nodes, and the admin records (`magrathea admin dns record …`). An admin record
  hides an automatic name with the same name.
- A device knows only the names of the hosts that it can reach under the policy, its own names, the server nodes and
  the admin records.
- The agent answers the zone on its overlay address, port 53. `magrathea nebula` tells systemd-resolved to send only
  the zone there (a polkit rule permits this to the user `magrathea-nebula`; `magrathea install` and the NixOS
  module install it). In `magrathea up`, root does it. All other names use the normal resolver of the device;
  with the setting `dns.mode full` (release 0.8, refer to [Client settings](#client-settings-release-08)), all
  names go to the stub resolver, and it sends the other names to the DNS servers of the admin.
- The names resolve also when no server node is reachable: the agent has the zone view of the last configuration.
- `magrathea status` shows the state (`DNS:`). To turn it off on a device: `magrathea agent -dns=false`, or the
  NixOS option `services.magrathea.agent.dns = false`.
- The host of a server node also resolves the zone (release 0.9.4): its own names and the hosts that the node can
  reach under the policy. The node answers on its overlay address, port 53. To turn it off: `magrathea server run
  -dns=false`, or the NixOS option `services.magrathea.server.dns = false`.

### Subnet gateways (release 0.7)

A **route** makes a site network (for example the office LAN) reachable through one or more **gateways** (devices
with an agent in the overlay and in the site network). The VM test `routing` covers it on NixOS; other
distributions are not tested.

```sh
magrathea admin route put -name office -cidr 192.168.2.0/24 -gateway gw1,gw2:3   # high: step-up, four-eyes
echo 'allow from group:developers to route:office tcp/443' >> net.mgpolicy
magrathea admin policy set net.mgpolicy
magrathea admin route list
```

- The networks of the route go into the certificate of each gateway. The agent of a gateway renews its certificate
  at once when its routes change. Until then (some seconds), flows that Nebula gives to a new gateway fail.
- A device that a policy rule with `route:<name>` lets use the route gets it in its Nebula configuration
  (`tun.unsafe_routes`), through all gateways (`:3` is the weight of the gateway: the part of the flows). The
  gateways enforce the rules (`local_cidr`). A rule to a route does not give access to the gateway itself.
- `magrathea nebula` on the gateway sets IP forwarding and an nftables table `magrathea`: NAT (masquerade) to the
  site network (without `-routed`), and a block of new connections from the site into the overlay. Replies always
  pass. It needs the program `nft` (the NixOS module adds it). When the routes are gone, it removes the table and
  turns forwarding off again, if it turned it on. A route with IPv6 networks turns on IPv6 forwarding: then Linux
  does not accept router advertisements on the interfaces of the gateway (set `accept_ra = 2` if necessary).
- `-site-connections` permits new connections from the site into the overlay. Then the hosts of the site act with
  the groups of the gateway: give a gateway a profile with few groups. On a device of a user, the user controls
  the block.
- `-routed`: no NAT; the site network needs a route to the overlay network through the gateways.

#### A server node as a gateway or an exit node (release 0.9.5)

A server node, for example a lighthouse with a public address, can be a gateway and an exit node when the gate of
the network is on. The server node has a CA key, and it then forwards the traffic of other hosts (ADR-0038).

```sh
magrathea admin node routing on                                       # critical: step-up, four-eyes
magrathea admin route put -name office -cidr 192.168.2.0/24 -gateway n1   # critical with a server node
magrathea admin exit put -name eu-1 -device n1                          # critical on a server node
magrathea admin node routing off       # the routes and exit nodes stay, but the nodes stop the routing
```

- `-gateway` and `-device` take the name of a device or of a server node. The lists show "server node".
- The node renews its certificate for the networks at once, and its `magrathea nebula` sets forwarding and the
  table `magrathea`, as on a device. The VM test `node-routing` covers it.

### Exit nodes (release 0.7)

An **exit node** sends the internet traffic of other devices (a full tunnel). The admin offers exit nodes to a
profile or a group; the user selects one. The VM test `routing` covers it on NixOS (Linux only).

```sh
magrathea admin exit put -name eu-1 -device exit1                              # high
magrathea admin exit offer -group remote -mode default-on -exits eu-1          # high
echo 'allow from group:remote to exit:eu-1 any' >> net.mgpolicy
magrathea admin policy set net.mgpolicy
magrathea exit                 # on a device: the offer and the exit node in use
magrathea exit use eu-1        # or: use off, use default
```

- Modes: `off`; `optional` (the user selects an exit node, default none); `default-on` (the first offered exit node,
  the user can turn it off); `required` (the user can not turn it off; a compliance setting, not a security
  control). The strongest offer of the profile and the groups of a device decides.
- `exit:<name>` gives access to the public address ranges only, never to the private networks of the exit node
  (its LAN, link-local, the metadata service of a cloud). The exit node also blocks them. From release 0.14, it
  also blocks each network of its routing table (also a global IPv6 LAN, and the network on its uplink: hosts on the
  same link as the exit node), and the services on its own addresses (not on its overlay address).
- On the device, `magrathea nebula` makes a route table (4647) with the default route through the Nebula interface
  and the rules of WireGuard: Nebula marks its own packets (`0x4d47`), so that they do not go into the tunnel. The
  local network does not go through the exit node, unless the offer has `-block-local-network`.
- The kill switch (`-kill-switch on`; default on for `required`): an nftables chain blocks all traffic outside the
  tunnel, except Nebula, DHCP and the local network. Without the kill switch, the traffic goes directly when the
  exit node is not reachable for 30 seconds, and through it again when it is reachable.
- It needs the programs `ip` (iproute2) and `nft` (the NixOS module adds them).

### Client settings (release 0.8)

The admin sets client settings in layers: the network, a profile or a group, a device. The user can change a
setting on the device when the admin permits it. The VM test `settings` covers it on NixOS.

```sh
magrathea admin setting set -group remote -rule locked tun.mtu 1400   # locked: high; else medium
magrathea admin setting list -device laptop                            # the effective settings and their source
magrathea settings                                                     # on the device
magrathea settings advanced on                                         # after a warning
magrathea settings set routes.excluded 203.0.113.0/24
magrathea settings reset
```

- Settings: `exit.selection`, `exit.kill_switch`, `exit.local_network`, `exit.mode` and `exit.nodes` (the exit
  offers are this layer), `routes.unused`, `routes.excluded`, `routes.additional`, `tun.mtu`, `log.level`,
  `dns.mode`, `dns.servers`, `dns.search`. `magrathea settings` shows each with its rule and source.
- `dns.mode full` (with `dns.servers`): systemd-resolved sends all names to the stub resolver of the agent; it
  answers the overlay zone and sends the other names to these servers. Write a policy rule that lets the devices
  reach the servers (udp/53, tcp/53); the review warns when it is missing. In the mode `split`, `dns.search` can
  only have the zone and names in it.
- Override rules: `simple` (the user can change it), `advanced` (only in the advanced mode), `locked` (not on the
  device; the admin's lock removes the value of the user). A rule is not a security control: the user controls
  the device.
- In the layer of the profiles and groups, the highest `-priority` wins, then the profile, then the first group
  name. The review warns about two values with the same priority.
- `magrathea exit use` sets `exit.selection`.
- A change of the settings (`settings set`, `settings advanced`, `settings reset`, `exit use`) changes the whole
  host: from release 0.13 it needs root, the group `magrathea-settings` (`services.magrathea.agent.settingsUsers`),
  or `magrathea up` (the user of `up`). Reading them stays with the group `magrathea-users`.
- The posture report: each agent reports its effective settings and your values (with each new configuration and
  each hour). `magrathea admin device list`, the TUI and MCP show "custom settings" for a device with the advanced
  mode or a value of the user. This is information only: the user controls the device.

### Unmanaged Nebula clients (release 0.9)

A device with a plain Nebula, without the agent: Mobile Nebula on a phone, a router, the Nebula CLI. The policy
treats it as each device, and the other hosts enforce the policy. But the device does not change by itself: it does
not get new revocations, new server nodes or changes of its firewall, and its certificate does not renew. Thus,
the network must allow it first (a gate), and its certificates have a short lifetime (ADR-0036).

```sh
magrathea admin unmanaged gate 90d          # critical: allow unmanaged devices, certificates of at most 90 days
magrathea admin unmanaged add -name simon -user alice -pubkey device.pub -out simon   # high; -lifetime 30d
magrathea admin unmanaged renew -out simon simon                                      # before the end
magrathea admin unmanaged gate off
```

- Way 1 (recommended): the device makes its key. In Mobile Nebula, make a new site, open "Certificate" and share
  the public key (`device.pub`). After `add`, scan the QR codes of the certificate and the CA bundle (or paste the
  text), and enter the lighthouses and the firewall that the command shows. For the Nebula CLI, make the key with
  `nebula-cert keygen` and use `nebula.yml` of `-out` (it reads the key from `/etc/nebula/host.key`).
- Way 2: `-make-key` (with `-out`) makes the key on your device and writes `<name>.key` and a `nebula.yml` with the
  key inline (mode 0600). Import the file into Mobile Nebula ("from file") or use it with the Nebula CLI. Then
  remove the files from your device: the key left the device (ADR-0036). For a renewal, give the key again:
  `magrathea admin unmanaged renew -key simon/simon.key -out simon simon`.
- Each certificate needs `add` or `renew`: high risk, thus step-up and, with a second admin, four-eyes. After the
  approval, the nodes issue it in the next hour: `magrathea admin unmanaged issue [-key <file>] -out <dir> <name>`.
- `magrathea admin device list`, the TUI and MCP mark the device as "unmanaged". `magrathea admin device revoke`
  blocks it on all managed hosts.
- From release 0.14, a renewal blocks the older certificate of the device, and a certificate with a group that the
  device no longer has goes on the blocklist of all managed hosts (the review warns about it): renew the device
  after it loses a group.
- No overlay DNS, no client settings and no exit node selection on the device; only the fixed unsafe routes of its
  `route:` rules.
- After a change of the server nodes, renew the device: the CA bundle and the lighthouses changed.
- The steps in Mobile Nebula are not tested. The VM test `unmanaged` uses the Nebula CLI of nixpkgs (1.10) with the
  files of both ways: the policy, the renewal and a revocation.

### Android (release 0.10)

Add a phone of the user `alice`:

1. Make the invitation on a device of Alice: in the TUI, "This device", key `a` (a token for one new device of
   yours; it shows a QR code). Or: `magrathea admin token create -user alice -out phone.mgjoin` (the join file;
   the command also prints the `MGJ1:` text).
2. In the app: "Scan QR code", "Open join file" (for example from a share of the file), or paste the `MGJ1:` text.
   Compare the network fingerprint with the one of the administrator (`magrathea admin node list`), then "Join".
   The app shows the verification code; with the approval mode `approval`, an admin compares it and approves.
3. "Connect": Android asks for the VPN permission once. The phone then has the overlay addresses, the routes of
   its policy and the names of the zone.

- **Always-on VPN and kill switch**: in the settings of Android, "VPN", Magrathea: "Always-on VPN" starts the app
  after a reboot; "Block connections without VPN" is the kill switch. The app can not turn them on itself; when
  the network needs a kill switch, "This device" shows a hint.
- **Exit node**: "This device" lists the exit nodes of the offer; the choice is the same as `magrathea exit`.
  With the full tunnel, the local network stays local unless the setting `exit.local_network` is `block`.
- **Settings**: the same settings as `magrathea settings` (simple, and advanced after a warning).
- **Account**: the first credentials of the user (password and TOTP, and the recovery codes), the login, the
  logout. The phone needs a login only for the credentials; the admin functions are in the CLI, the TUI and MCP.
- The app is outside its own VPN: it reaches the server nodes on their public endpoints (as at the join), and
  Nebula sends its packets past the tunnel. Thus, the phone needs the endpoints of the join descriptor or of the
  API of a node on the underlay.
- DNS: the DNS servers of the VPN are the overlay addresses of the lighthouses; the app answers the names of the
  zone itself (also without a tunnel), and sends the other names to the DNS servers of the network of the phone
  (with the full tunnel: through the exit node, when the VPN routes the server into the tunnel).
- The emulator test `android-emulator` covers the join, the tunnel, the operational certificate and a name of the
  zone. The Go tests cover the key rotation with a P-256 key (`internal/agent`), and the Keystore keys, the DNS,
  the settings and the account of the core against a server node (`mobile`). The scan of a QR code, the renewal,
  the account and the settings in the app on a phone are not tested yet.

### The MCP server

`magrathea mcp` is an MCP server through stdio for an AI tool on this device (for example Claude Code or another
MCP client). It uses the session of `magrathea login` and has the permissions of the user, never more. Example
configuration of an MCP client:

```json
{ "mcpServers": { "magrathea": { "command": "magrathea", "args": ["mcp"] } } }
```

- Read tools: `whoami`, `device_status`, `list_devices`, `list_users`, `list_groups`, `get_policy`,
  `list_certificate_expiry`, `list_audit_events`, `list_revisions`, `list_proposals`, `list_dns_records`,
  `list_server_nodes`, `list_routes`, `list_exit_nodes` (release 0.7), `list_settings` (0.8), and the telemetry of a
  server node:
  `get_metrics`, `tail_logs`, `get_traces`.
- Analyze tools: `explain_reachability` ("can laptop reach db on tcp/22?": the Nebula rules and the policy lines
  that permit it, or the reason why not) and `preview_policy` (the effects and the risk class of a policy draft;
  nothing changes).
- Propose tools: `propose_policy`, `propose_device_groups`, `propose_device_approve`, `propose_device_revoke`,
  `propose_device_rename`, `propose_dns_record_add`, `propose_dns_record_remove`, and from release 0.7
  `propose_route`, `propose_route_remove`, `propose_exit_node`, `propose_exit_offer`, from 0.8 `propose_setting`,
  from 0.9.2 `propose_group_users`, and from 0.9.4 `propose_node_groups` and `propose_node_strict_outbound`.
  A proposal changes nothing: it
  waits until you review and approve it with `magrathea change show <ID>` and `magrathea change approve <ID>`, or
  in the TUI (view Changes). The AI can not approve it. The proposal shows where it comes from (`mcp: <client
  name>`, a name that the client sets). The rules of the risk classes stay (step-up, four-eyes). From release
  0.13, the approval of such a proposal needs your password and TOTP code (or a passkey in the GUI) for this change
  set, also for a low change: a program with your session file (for example an AI agent with a shell) does not have
  them. Without a terminal: `magrathea change approve -password-file <file> <ID>`, with the TOTP code on stdin.
- `propose_join_token` proposes a token for a new device. The value of the token never goes to the AI: it stays in
  a file of your user on this device (mode 0600). After your approval, `magrathea change approve <ID>` prints the
  join text, the TUI shows the QR code, and `magrathea admin token show <token ID>` shows it again.
- `magrathea mcp -local`: only the state of this device (`device_status`), without a login.
- The display names of users are hidden; `-show names` shows them to the AI.
- Secrets (keys, the values of join tokens) never go through MCP.
- When you approve one of two proposals, the other one is in conflict: `magrathea change rebase <ID>` proposes it
  again. The VM test `mcp` covers the read, analyze and propose tools, the join token and `-local`; the work with a
  real AI tool is not tested.

### The TUI

```sh
magrathea tui
```

`magrathea tui` is a terminal frontend. It uses the same agent socket and the same session as the CLI; it needs a
terminal.

- **This device** (each user who can use the agent socket, also without a role): the device, its certificates,
  Nebula and the tunnels with the name of each peer.
- With the role `owner`, `admin`, `approver` or `viewer`: the views Devices (pending first), Users, Groups,
  Policy, Certificates (the earliest end first), Audit (24 hours) and Changes (the proposals). The header shows a
  badge with the number of pending devices and of the proposals that wait for you.
- Without a session, the TUI asks for the password and the TOTP code (`ctrl+r`: a recovery code). This login is
  also the login of the CLI.
- Keys: `1` … `8` or `tab` select a view, `j`/`k` move, `enter` shows the details, `/` filters, `r` refreshes (else
  every 5 seconds), `?` shows the help, `q` stops.
- Actions: in Devices, `a` approves a pending or quarantined device (compare the verification code), `x` rejects
  it, `R` revokes a device and `n` renames it; on a server node (release 0.9.4), `m` sets its groups and `o` its
  strict outbound rules. In Groups, `u` sets the users of a group. In Users, `d` disables and `e` enables a user.
  Each action shows
  the review first (risk class and effects); `y` applies it, `n` cancels. When the change needs a step-up, the TUI
  asks for the password and the TOTP code. A change that needs a second admin becomes a proposal.
- In Changes, `a` approves and `x` rejects a proposal of another user, after its review. From release 0.13, a
  rejection of a proposal of risk medium or higher needs a step-up too (the password and the TOTP code).
- In Policy, `e` opens the policy in `$VISUAL` or `$EDITOR` (default `vi`). After the editor, the TUI shows the
  review. When the node does not accept the text, the TUI shows the error: `e` edits again, `esc` cancels.

- In This device, `a` adds a device: the TUI creates a token for one new device of your user, valid for 24 hours,
  and shows it as a QR code and as `MGJ1:` text. `w` writes it to a join file (`add-device-<time>.mgjoin`, mode
  0600, in the current directory). Owners and admins get the mode `auto`. A user without a role gets the mode
  `approval`: the new device waits until an admin approves it. The QR code needs a terminal with about 44 lines
  and 73 columns, and a dark background.
- In This device, the section "Exit node" shows the offer and the exit node in use (release 0.7). `x` selects the
  next one: the default of the mode, each offered exit node, and off (not for the mode `required`). This is the
  same as `magrathea exit use` and needs the agent socket (and, from release 0.13, the group `magrathea-settings`).

The VM test `tui` covers the login, "add device", the approval and the policy edit. The scan of the QR code with
a phone is not tested.

### The web GUI (releases 0.11 and 0.12)

```sh
magrathea gui
```

`magrathea gui` starts a local web server on `localhost` (127.0.0.1 and ::1, a random port) and opens the browser.
It uses the same agent socket and the same session as the CLI and the TUI. It has the views and the actions of the
TUI:

- **This device**: the device, its certificates, DNS, the exit node (with the selection) and the Nebula tunnels.
  The page updates every 5 seconds.
- **Log in** with the password and the TOTP code, or with a recovery code. This login is also the login of the CLI
  and the TUI.
- **Add a device**: the review, then the token as a QR code, as a join file to download, and as `MGJ1:` text (as in
  the TUI). A change that needs a step-up asks for the password and the TOTP code on the review page.
- With the role `owner`, `admin`, `approver` or `viewer` and a session: the pages **Devices** (approve or reject a
  pending device with its verification code, revoke, rename; the groups and the strict outbound rules of a server
  node), **Users** (disable, enable), **Groups** (the users of a group), **Policy**, **Certificates** (the earliest
  end first), **Audit** (24 hours) and **Changes** (the proposals). Each list has a filter; the actions of a row are
  under "Actions". The header shows the badge: the pending devices and the proposals that wait for you.
- **Policy**: "Edit" opens the policy in a text area; "Review the change" shows the review. When the node does not
  accept the text, the page shows the error with your text, so that you can correct it.
- **Changes**: "Review" shows the effects, the operations and the approvals of a proposal; "Approve" and "Reject"
  show the review page first. From release 0.13, a rejection of a proposal of another user of risk medium or higher
  needs a step-up too (the password and the TOTP code).
- Each action shows the review first (the risk class and the effects), as in the TUI; a change that needs a second
  admin becomes a proposal. The server checks each change again.
- **Passkeys** (release 0.12): on the page **Account**, a user with a session and a step-up registers a passkey (a
  security key, or the passkey of a password manager) with a name, and removes it; at most 10. A passkey with a PIN
  or a fingerprint (user verification) is a login alone ("Log in with a passkey") and a step-up ("Use a passkey" on
  the review page). The password and TOTP stay as the fallback. Passkeys need the address `http://localhost:<port>`
  of the GUI (the RP ID is `localhost`), and the method `webauthn` in the network (the default of new networks).
- An owner or admin turns passkeys on in a network of an older release with `magrathea admin auth methods password
  totp recovery webauthn` (critical; `magrathea admin auth show` shows the setting). When each owner and admin has a
  passkey, `magrathea admin auth step-up-critical webauthn` (critical) makes the critical changes need a step-up
  with a passkey; the GUI then offers only the passkey for them, and the TUI asks for `magrathea login -webauthn`.
  From release 0.14, the passkey is in the approval itself (a node can not make it): the GUI shows "Approve with a
  passkey" on the review page; the CLI and the TUI send you to the GUI. `webauthn-high` also includes the high
  changes. A passkey of 0.12 or 0.13 must be registered again for it (its public key goes into the state), and the
  policy works so only when all nodes have 0.14.
- From release 0.14, `magrathea admin auth step-up-each-change on` (critical) makes each change set need your
  password and TOTP code (or a passkey) for this change set, also a low one: a program that has your session file
  (for example an AI agent with a shell) can then not change the network alone. The CLI asks for them at each
  change (`MAGRATHEA_PASSWORD_FILE` and the code on stdin for scripts), the GUI on the review page; the TUI only
  for the approval of a proposal (make own changes in the GUI or the CLI then).
- `magrathea login -webauthn` logs in with a passkey from a terminal: it opens the login page of the GUI in the
  browser (`-no-browser`: it only prints the link) and stops after the login. The CLI, the TUI and the GUI then use
  this session.

Protections: the link that `magrathea gui` prints (and gives to the browser) contains a secret that is valid once
and for 60 seconds; the browser changes it into a cookie for this browser session. The pages are below a random
path (`/s/<random>/`), and the cookie is only for this path: other web servers on `localhost` do not get it (from
release 0.13). The browser gets the link from a file of mode 0600, not from the arguments of a process. When the
link is used a second time (possibly by another program that used it first), the GUI ends all its sessions and
stops: start it again. The GUI refuses requests for other host names and form posts from other pages, and it does
not permit frames or scripts of other origins. `-no-browser` only prints the link. The GUI stops after 12 hours
without a request (`-idle-stop`), or with `ctrl+c`. A new browser session needs a new start of `magrathea gui`.

Tested: the unit tests of the GUI (the secret, the cookie, the host and origin checks, the headers, the login, the
review and step-up, "add device", the admin pages and their actions, the proposals, the policy edit), and the VM test
`gui` with headless Chromium: the start with the link, the login, "add device" (a phone joins with the token from
the page), the updates, the badge, the approval and the rename of a pending device, the policy edit, the admin
pages, a passkey with the virtual authenticator of Chromium (the registration, the login with the passkey alone,
`magrathea login -webauthn`), a used link. Not tested: other browsers; a real security key; a proposal of a second
admin in a VM (only in the unit tests).

## Monitoring

| Endpoint | Default | Content |
|----------|---------|---------|
| node `/metrics` | `127.0.0.1:9464` | Raft, certificates, enrollments, renewals, logins, rate limits, audit log |
| agent `/metrics` | `127.0.0.1:9465` | certificate expiry, renewals, rollbacks, configuration version |
| `/healthz`, `/readyz` | on both, and on the API port of the node | liveness and readiness |

The metrics of the node can require a bearer token (`magrathea server run -metrics-token-file <file>`). The logs
are JSON on stderr (journald); use `-log-format text` and `-log-level debug` for more detail. Refer to
[plan 12](plans/12-monitoring.md).

`magrathea monitor` shows the telemetry of all server nodes on your device, through your session (the roles
`owner`, `admin`, `viewer`, or `monitor` for telemetry only). Each node writes the first call of a session to the
audit log.

```sh
magrathea monitor logs -level warn -follow     # the recent logs of all nodes (their memory, 5000 lines each)
magrathea monitor top                          # nodes, leader, quorum, staleness, renewals, anomalies
magrathea monitor traces -operation raft       # the recent sampled spans (10 % of the requests)
magrathea monitor serve                        # Prometheus: http://127.0.0.1:9466/metrics (label node), /sd
```

To send the logs and traces of all server nodes to an OpenTelemetry collector (OTLP/HTTP; a change set with
the risk high, because the data goes out of the cluster): `magrathea admin node settings -otlp
https://otel.example.org:4318` (`-otlp off` stops it). The MCP server has the read tools `get_metrics`,
`tail_logs` and `get_traces`.

`serve` listens only on a loopback address and needs the bearer token in `~/.config/magrathea/monitor.token`
(it makes the file with mode 0600). With Nix, a local Prometheus and Grafana with the alert rules and the dashboard
of Magrathea (`contrib/monitoring/`) use it:

```sh
magrathea monitor serve &
nix run "git+https://<repository URL>#monitoring-stack"   # Prometheus :9090, Grafana :3000
```

## Development

You need Nix with flakes. The devshell has Go, the linters, the pinned Nebula and the release tools:

```sh
nix develop          # or: direnv allow
check                # all checks: Go tests, lint, VM tests, release build (about one hour)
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
