# Server nodes

A server node is the CA, the API and a copy of the state of the network. Its Nebula is a lighthouse. Start with
one node; add more nodes later.

Other pages about server nodes:

- [The keys of a server node](node-keys.md): the offline root key, the CA rotation, the protection of the keys, the
  entitlements and the certificate checks.
- [Backup and recovery of server nodes](recovery.md): the manual backup, the restore, and the recovery after the loss
  of the quorum.

## Make the network (the first node)

Before you start, you must have:

- the offline root key on your own machine
  ([The offline root key](node-keys.md#the-offline-root-key-on-your-own-machine));
- a host that is installed as a server node ([Installation](../installation.md)).

1. On the host, make the network:

   ```sh
   sudo magrathea-server-init -network home -owner alice -endpoint vpn.example.com -root-pub MGK1:…
   ```

   - `-network home`: the network name. The DNS zone is `home.internal`.
   - `-owner alice`: the login of the first user, with the role `owner`.
   - `-endpoint vpn.example.com`: the public name or address for the devices (API: TCP 4242, Nebula: UDP 4242).
     Repeat it for more names.
   - `-root-pub MGK1:…`: the public key of the offline root (from `magrathea root init`).

2. The command writes a request file for the root (the first manifest and the node key) and waits for the path of the
   signature file. Sign the request on your machine with `magrathea root sign`, and give the path of the `.sig` file
   ([Sign a request of the root](node-keys.md#sign-a-request-of-the-root)).
3. The command makes the CA of the node, the state and an **invitation** for the first device of `alice`. It shows the
   **network fingerprint** and the invitation (`MGJ1:` text, also in `/var/lib/magrathea-server/owner.mgjoin`). Write
   down the network fingerprint.
4. The units start the node and its lighthouse. Check them:

   ```sh
   systemctl status magrathea-server magrathea-server-nebula
   curl -sk https://127.0.0.1:4242/healthz
   ```

5. Copy `owner.mgjoin` to the first device of the owner. Join the device ([Join a device](../user/join.md)) and set
   the credentials ([Your account](../user/account.md)).

The invitation is valid for 24 hours and for one device. No command makes a new one. When it expired, or a wrong
device used it, and no other device joined: stop the units of the node, remove `/var/lib/magrathea-server` and
`/var/lib/magrathea-signer`, and run `magrathea-server-init` again. Not tested.

### Options of magrathea-server-init

- `-zone`: a different DNS zone.
- `-cidr4`, `-cidr6`: the overlay networks (default: random private networks).
- `-node-name`: the node name.
- `-no-offline-root`: no root. **The fingerprint in the invitation is then the only trust anchor (trust on first
  use).** Such a network can not restore a backup. `magrathea admin root set` adds a root later.
- `-root-on-node -root-key /root/magrathea-root.key`: only for a lab. Makes the root key on the node (asks for the
  passphrase two times). Move the file off the node.

## Why more server nodes

With one server node, there is one lighthouse. When it is down, the tunnels continue, but new tunnels and renewals
fail. A lighthouse that you add by hand is not in the Nebula configurations that Magrathea makes. Each server node
has its own CA, its own lighthouse and a copy of the state (Raft). The devices use all server nodes; when one is not
reachable, they use the next one.

### Configuration agreement

With two or more server nodes, a device applies a new configuration only when a second node gives the same
configuration. **Thus one compromised node can not change the firewall of its devices.** The diagram shows the steps
on the device:

```mermaid
sequenceDiagram
    participant A as Server node A
    participant D as Device (agent)
    participant B as Other server node
    A->>D: New configuration
    Note over D: Check: not older than the applied configuration<br/>Check: a valid configuration for a device
    D->>B: Ask for the configuration of this device
    B-->>D: Configuration
    Note over D: Compare the two (without the version, the CA bundle and the blocklist)
    alt equal
        Note over D: Apply it, with the blocklists of both nodes
    else different, or no other node answers
        Note over D: Keep the current configuration (the tunnels continue)<br/>Ask the other nodes again after 30 seconds
    end
```

- A new device applies the first configuration from the node that it joins, without a second node.
- When only one node is reachable, the devices keep their configuration (the tunnels continue) until a second node
  answers.
- Upgrade the nodes one after the other in a short time: nodes of different releases can compile different
  configurations, and the devices then wait.
- To turn the agreement off (not recommended; for example when your nodes are often not reachable at the same time):
  `magrathea admin node config-agreement off` (critical; with an offline root, add `-root-detached` or
  `-root-key <file>`). The setting is in the signed manifest, so one node can not change it.

### Manifest freshness

Each hour, a majority of the voters signs that the newest manifest (the list of the server nodes) is current. A device
also asks a second node for newer manifests. When a device has no such statement for more than 7 days, it asks each
node and warns (`magrathea status`, line `Manifest:`). **Thus a removed or compromised node can not keep its devices on
an old list of server nodes.** When a device warns, check that `magrathea admin node list` shows a leader
([The loss of the quorum](runbooks-server-nodes.md#the-loss-of-the-quorum)), and that the device reaches a server node.

### Clocks

Keep the clocks of the server nodes correct (NTP). Each entry of the state has the time of the node that made it.

- The state refuses an entry that is more than 10 minutes older than the time of the state.
- The time of the state is the time that more than half of the active server nodes reached: one node with a clock
  ahead, or a compromised node, can not move it.
- The leader refuses an entry of a node whose clock is more than 10 minutes ahead of its own clock. The error tells
  you to check the clocks.

## Add a node

Before you start, you must have an owner or admin session. The change is critical: a step-up, and the approval of a
second owner or admin when the network has one. With an offline root, have the root key ready.

1. Install the new host (`n2`) as a server node, but do not make a network. Make the keys of the node and its
   request (it has no secret):

   ```sh
   sudo magrathea-server-join prepare -name n2 -endpoint n2.example.org
   ```

   The command shows the request as `MGN1:` text, also in `/var/lib/magrathea-server/join-request.mgnode`.

2. Copy the request file to your device as `n2.mgnode`, and add the node:

   ```sh
   magrathea admin node add -root-detached n2.mgnode     # or: -root-key <file> on this machine
   ```

3. On the new host, get the signed manifests from the first node and compare them with the fingerprint. Then the
   units start the node, and the leader sends the state:

   ```sh
   sudo magrathea-server-join complete -fingerprint <fingerprint> https://vpn.example.com:4242
   ```

4. Check: `magrathea admin node list` shows `n2` with its role, Raft state and version.

Without `-voter` or `-nonvoter`, the new node is a voter until the cluster has the voter target (default 3), then a
non-voter. A non-voter has a copy of the state but does not vote. Without an offline root, the voters sign the new
cluster manifest after the approvals; until a majority signed, the change set has the state `signing`.

## Voters

Make a node a voter or a non-voter, or remove it (critical change sets; with an offline root, add `-root-detached`
or `-root-key <file>`):

```sh
magrathea admin node demote n2
magrathea admin node promote n2
magrathea admin node remove n2
```

- You can not demote or remove the last voter.
- After `remove`, stop the removed node and remove its data directory. **The directory can have identified values of
  devices ([Reports](reports.md)): a removed node deletes them only when it learns of its removal before it leaves the
  cluster.**
- Devices with a certificate of its CA get a new certificate from a different node.
- `node list` warns about 2 voters (no fault tolerance) and about an even number of voters.

### Voter management

The voter management is `manual` (default) or `automatic`, with the voter target 3 (default) or 5:

```sh
magrathea admin node setting -management automatic -target 3
magrathea admin node recommendation apply
```

With `automatic`, the leader recommends to promote a reachable non-voter when a voter is unreachable for more than
24 hours, or when the cluster has fewer voters than the target. `node list`, the TUI and the MCP server show the
recommendation; it changes nothing. `node recommendation apply` makes the change set (with an offline root:
`node recommendation -root-key <file> apply`).

## Credential nodes

A credential node gets the credential key from a different credential node and checks logins. **It sees the password
of each login that it checks** ([Users](users.md#authentication-methods)). A new voter is a credential node. A
non-voter is one only when an admin turns the setting on. A login needs one reachable credential node; the clients try
the next node.

To change the setting (critical change set; with an offline root, also `-root-key <file>` or `-root-detached`):

```sh
magrathea admin node credentials n3 on
magrathea admin node credentials n2 off
```

- The last credential node can not lose the setting.
- When a credential node loses the setting or is removed, Magrathea makes a new credential key; the old node has only
  the old key.
- The cluster manifest has the credential nodes: the voters sign the list, and the edge accepts only these nodes
  ([The edge](edge.md)). Thus a change of the setting is a manifest change.

The frontends (the CLI, the TUI, the web GUI, MCP and the Android app) encrypt secrets to the credential key: the
passwords, the TOTP seeds, the passkeys, the client secrets of the IdPs, the webhooks and the secrets of the backup
targets. **The frontends take only a credential key that a majority of the voters signed, so a dishonest server node
can not give its own key.** The voters sign the key each hour, and some seconds after a new credential key. The agent
accepts a statement of at most 3 hours, by the clock of the device. Without a valid statement, the frontends send no
secret and tell why (for example: the server nodes are older than the frontend; update them).

## Without quorum

Without quorum, the server nodes continue with their copy of the state:

- They renew device certificates until their copy was not confirmed for longer than `max_replica_staleness` (default:
  the outage budget of the profile). Then they can not know the newest revocations, and stop these renewals. The
  devices then use a different node.
- A new device can join only with a profile token. The node uses its own address range and its part of the token
  uses, and sends the enrollment to the cluster when quorum returns.
- A user token needs quorum.

A node also stops the renewals when its clock is more than 10 seconds before the last confirmation, until the other
nodes confirm its state again.

When the cluster rejects a queued enrollment, the node logs "queued enrollment rejected by the cluster: the device has
certificates, but the cluster does not know it" (`magrathea_security_alerts_total{kind="queued_enrollment_rejected"}`).
Then join the device again with a new token.

To change the staleness limit (high risk):

```sh
magrathea admin node setting -max-staleness 48h     # or: budget, off
```

### Revoke a device without quorum

An owner or admin (with a step-up) can revoke a device on the node that answers. The node blocks the device
immediately and sends the revocation to the cluster when quorum returns.

```sh
magrathea admin device revoke -local laptop
sudo -u magrathea magrathea server revoke-local laptop   # as the user of the node: the database stays writable
```

Web GUI: **Devices** › **Actions** of the device › **Revoke on this node (without quorum)**. Type the device name;
there is no review.

- As root on a node, without a session, the revocation stays on that node: also revoke the device in the cluster.
- When the cluster rejects a local revocation, the node logs "local revocation rejected by the cluster; this node still
  blocks the device" (`magrathea_security_alerts_total{kind="local_revocation_rejected"}`). Then revoke the device in
  the cluster (`magrathea admin device revoke laptop`).

## Upgrade

Upgrade the server nodes first, one after the other, then the devices. A new function that needs a new version of
the state machine operates only when all active server nodes have it (the node gate). Until then, Magrathea refuses
the change and shows the old nodes. **An enabled function stays enabled (the ratchet): a node that you set back to an
older release stops until you upgrade it again.**

To see the versions, the functions after the base of the gate (release 0.15.0) and the nodes that do not have them:

```sh
magrathea admin feature list
```

The output is, for example:

```text
Versions: server nodes: 0.19.0 ×2, 0.18.0 ×1; agents: 0.19.0 ×12, 0.18.0 ×3, unknown ×1
Node features: 31 after the base of release 0.15.0, 30 enabled (they stay enabled)
  enabled  cmd/39/1
  waits    op/60 (lacking: n3 (0.18.0))
```

The versions: the server nodes by their reported version, and the active devices by the agent version of their last
status report ("unknown": no report yet). The list names each enabled feature. The same view is in the web GUI
(**Advanced** › **Versions and the feature gate**), the TUI (tab 9, Features) and MCP (`get_features`). `admin device
list` shows the agent version of each device: `(agent 0.19.0)`.

A frontend that is newer than the server nodes (for example, on a device that updated first) can use a call that the
nodes do not have yet. All frontends then show `the server nodes are older than this frontend: upgrade the server
nodes first (<call>)`, not the raw error `unimplemented: 404 Not Found`. On the page **Advanced** of the web GUI, only
the sections of the missing calls (the identity providers, the edge) show this note; the other sections load. The page
**Devices** hides the access requests.

### Device features

Some changes also need the new agent on the devices: a device feature. The server nodes make the old format until
enough devices have the new agent, then they stop it:

1. **waiting**: all server nodes have the feature, and the agents report it. When the quota of the active devices
   (default 90 %) has it, the notice starts. The quota counts the active devices with a report in the last 30 days.
2. **notice**: the grace period (default 10 days) starts. The old devices tell their users to update (`magrathea
   status`, the TUI, the web GUI, the Android app). The alert `MagratheaDeviceFeatureDeadline` fires 3 days before
   the end when devices do not have the feature. `feature list` shows these devices.
3. **enabled**: after the grace period, the server nodes stop the old format. A device without the feature gets no
   new certificate: it operates until its certificate expires (its outage budget), then drops out until it updates.
   Enabled stays.

The time of the phases is the time that a majority of the voters signed (their freshness statement, each hour), not
the clock of one node. The settings and the controls:

```sh
magrathea admin feature setting -quota 80 -grace 14d   # high
magrathea admin feature hold device/<name> on            # stop the phases of a feature (high); off: continue
magrathea admin feature enable device/<name>             # at once, without the quota and the grace (critical)
```

The first device feature is `device/consent` (the agent shows the documents, [Documents](consent.md)). It goes
through the phases also in a network without documents. After the grace period, a device with an agent older than
0.35 (also an Android app older than 0.35) gets no certificate. Update all devices within the grace period, or hold
the feature until they have the update (`magrathea admin feature hold device/consent on`, high).

## Server nodes as participants

A server node is not a device, but it can be in the policy: `node:<name>`, or groups of the node
(`magrathea admin node groups n1 services`). Refer to [Policy](policy.md#server-nodes-in-the-policy). The host of a
server node also resolves the overlay zone ([Overlay DNS](dns.md)). A server node can be a gateway or an exit node
([Routing](routing.md#a-server-node-as-a-gateway-or-an-exit-node)).

## New endpoints of a node

To give a server node new public endpoints (for example a new address or DNS name):

```sh
magrathea admin node endpoints -endpoint vpn2.example.org -overlap 7d n1   # critical; a root: -root-detached
```

The ports stay; `-nebula-port` and `-api-port` change them. The next manifest has the new endpoints (the voters sign
it; with an offline root, the root too), and new join files have the new API endpoint. The old endpoints stay in the
configuration of the hosts for the overlap (default 7 days, at most 90; `0`: immediately), so that a host that was
offline for some days still finds the node. Keep the node reachable at the old endpoints until then. The end of the
overlap uses the time of the state (the newest command of the cluster), so all nodes give the same configuration.
`change rollback` can not reverse the change; give the old endpoints again.

Web GUI: **Advanced** › **Actions** of the node › **New public endpoints** (the hosts, the ports, the overlap). With an
offline root, the page shows the command with `-root-key`.

## Relays

Sometimes two devices can not make a direct tunnel, for example because each device is behind its own NAT (a phone
behind a carrier NAT and a host behind a home router). Then a server node can be a Nebula relay: it forwards the
traffic of the tunnel between the two devices. The diagram shows the two paths:

```mermaid
flowchart LR
    A["Device A<br/>behind a NAT"]
    B["Device B<br/>behind a NAT"]
    L["Lighthouse<br/>(each server node)"]
    R["Relay<br/>a server node with relay on"]
    A -.->|"1. where is B?"| L
    A <-->|"2. direct tunnel, when possible"| B
    A <-->|"3. else: the tunnel through the relay<br/>(encrypted from A to B)"| R
    R <--> B
```

One relay serves many pairs of devices. For a network behind a device (for example a printer in a home network),
refer to [Routing](routing.md). **The relay forwards only encrypted packets, but it carries the traffic and sees which
devices talk to each other.** Thus no node is a relay by default. Select the nodes:

```sh
magrathea admin node relay n1 on     # risk high; off: medium (devices behind NAT can lose their connection)
magrathea admin node list            # "relay" after the groups
```

The devices use the relays only when a direct tunnel is not possible. The agent accepts a relay only when it is one
of the lighthouses of the same configuration; the configuration agreement of the server nodes protects the list of
the lighthouses. The client setting `relay.use off` (rule `advanced`) stops the relays for one device: it does not use
them, and the other devices do not reach it through them ([Client settings](client-settings.md)).

### Direct paths first

A relay is the fallback: the devices use a direct tunnel when possible. Each managed device (Linux and Android) has
hole punching on (`punchy.punch` and `punchy.respond` of Nebula, without a delay). When a host starts a handshake,
the lighthouse tells the peer, and the peer immediately sends a packet back. This packet opens the stateful firewall
of the peer (for example the firewall of NixOS) and a simple NAT, so the direct handshake gets through before the
relay answers. Thus two hosts in one LAN with the firewall of NixOS use a direct tunnel.

- The client setting `punchy off` (rule `advanced`) turns hole punching off on a device, for a network that does not
  permit the punch packets. The punch packets are not authenticated and open nothing in Magrathea.
- A direct tunnel without hole punching: on NixOS, `services.magrathea.agent.nebulaPort` (a fixed port) and
  `services.magrathea.agent.openFirewall` (the source networks, for example `[ "192.168.178.0/24" ]`) open the port
  of a device for its LAN ([Installation](../installation.md)). On other systems: the client setting `listen.port`
  and a rule of the local firewall.
- A tunnel that started through a relay stays on the relay until its next handshake (Nebula does not change it to
  direct).
- Behind a NAT that changes the port for each destination (a symmetric NAT, for example many carrier NATs), no
  direct path is possible; the relay carries the tunnel.
- A device reports the addresses of its interfaces to the lighthouses (the peers try each of them), also the private
  IPv4 addresses and the IPv6 ULAs (for a direct path in the same local network). The list of the addresses that it
  does not report is below.
- On a network without IPv6, a try to an IPv6 address of a peer fails immediately. `magrathea nebula` logs it at the
  level `debug`, not as an error.

A device does not report these addresses:

- the addresses of container and virtual machine interfaces (`docker*`, `br-*`, `veth*`, `virbr*`, `vnet*`, `cni*`,
  `flannel*`, `cali*`, `podman*`, `lxcbr*`, `lxdbr*`, `vboxnet*`, `vmnet*`);
- the addresses of the Nebula interface;
- link-local addresses;
- NAT64 addresses (`64:ff9b::/96`) of a private or link-local IPv4 address.

## Networks with older server nodes

- The time of the state is the majority time of the active server nodes only when all server nodes have release
  0.39.2 or later.
- A network from a release before 0.26 has no credential nodes in the manifest: `magrathea admin node list` warns "the
  manifest has no credential nodes". Update all server nodes, then write the credential nodes into the manifest one
  time (critical; with an offline root, also `-root-key`): `magrathea admin node credential-roles`, or in the web GUI
  **Advanced** › **Cluster** › **Credential nodes in the manifest**.

### Upgrade from 0.59 or older

Update each device and server node that other hosts connect to, not only the server nodes. A destination with release
0.59 or older does not stop the open connections of a device that lost a group or that is restricted
([The open connections](gatekeepers.md#the-open-connections)).

### Upgrade from 0.55 or older

The server process encrypts its key files ([The keys of a node](node-keys.md#the-keys-of-a-node)). The update
installs the unit `magrathea-server-key` (the packages, `magrathea install -server`, the NixOS module). On a node that
you installed by hand, run `sudo magrathea install -server` again after the update: a unit without the credentials
does not start ("no wrapping keys").

At the first start, the node encrypts `credential.key`, `credential-share.key`, `nebula.key` and the keys of its
bridges, and removes the plain files. There is no way back: a binary of 0.55 or older finds no `nebula.key` on the
node and stops. Do not set a server node back to an older release.

**Old unencrypted copies of a server node stay a risk: replace each credential node after all server nodes run 0.56
or later.** Add a new credential node, then remove the old node (`magrathea admin node remove`). The reasons:

- The keys stay the same keys. When the disks, the snapshots or the file backups of your server nodes were not
  encrypted, an old copy still has the plain keys and the secrets of the state of that time.
- A new credential key alone does not make such a copy useless. The copy also has the plain share key of its node
  (`credential-share.key`), and the network seals each new credential key to the share keys of the credential nodes,
  which do not change. With the old share key and a later copy of the state (a file backup, or a node that is not a
  credential node), the new credential key opens again.
- A new node makes a new share key. Each removal of a credential node makes a new credential key, sealed only to the
  share keys of the credential nodes that stay.

`magrathea admin node rotate-keys` does not help here: it does not make a new Nebula key or a new share key. The
secrets in the old copy of the state (the password hashes, the TOTP seeds, the client secrets of the IdPs, the secrets
of the backup targets and of the webhooks) stay readable for the holder of the copy: change them where the copy is a
risk.
