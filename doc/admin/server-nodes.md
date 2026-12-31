# Server nodes

A server node is the CA, the API and a copy of the state of the network. Its Nebula is a lighthouse. Start with
one node; add more nodes later.

## Make the network (the first node)

Make the offline root key on your machine ([The offline root key](#the-offline-root-key-on-your-own-machine)),
install the host as a server node ([Installation](../installation.md)), then make the network:

```sh
sudo magrathea-server-init -network home -owner alice -endpoint vpn.example.com -root-pub MGK1:…
```

- `-network home`: the network name. The DNS zone is `home.internal` (`-zone` sets a different zone).
- `-owner alice`: the login of the first user, with the role `owner`.
- `-endpoint vpn.example.com`: the public name or address for the devices (API: TCP 4242, Nebula: UDP 4242).
  Repeat it for more names.
- `-root-pub MGK1:…`: the public key of the offline root (from `magrathea root init`). The command writes a request
  file for the root (the first manifest and the node key) and waits for the path of the signature file. Sign the
  request with `magrathea root sign` on your machine.
- `-no-offline-root`: no root. The fingerprint in the invitation is then the only trust anchor (trust on first use).
  Such a network can not restore a backup. `magrathea admin root set` adds a root later.
- `-root-on-node -root-key /root/magrathea-root.key`: only for a lab. Makes the root key on the node (asks for the
  passphrase two times). Move the file off the node.
- `-cidr4`, `-cidr6`: the overlay networks (default: random private networks). `-node-name`: the node name.

The command makes the CA of the node, the state and an **invitation** for the first device of `alice`. It shows the
**network fingerprint** and the invitation (`MGJ1:` text, also in `/var/lib/magrathea-server/owner.mgjoin`). The
invitation is valid for 24 hours and for one device. No command makes a new one. When it expired, or a wrong device
used it, and no other device joined: stop the units of the node, remove `/var/lib/magrathea-server` and
`/var/lib/magrathea-signer`, and run `magrathea-server-init` again. Not tested.

After the init, the units start the node and its lighthouse. To check:

```sh
systemctl status magrathea-server magrathea-server-nebula
curl -sk https://127.0.0.1:4242/healthz
```

Copy `owner.mgjoin` to the first device of the owner, and write down the network fingerprint. Then join the device
([Join a device](../user/join.md)) and set the credentials ([Your account](../user/account.md)).

## The offline root key on your own machine

The offline root key confirms the server nodes and break-glass approvals. Make it, and sign its requests, on the
machine of the admin, not on a server node:

```sh
magrathea root init -out magrathea-root.key   # asks for a passphrase two times; prints the public key (MGK1:…)
magrathea root pub -root-key magrathea-root.key
magrathea root sign -root-key magrathea-root.key root-request-1.mgroot   # shows the request, asks, writes .sig
```

A command that needs the root takes `-root-key <file>` (the key on this machine) or `-root-detached`. With
`-root-detached`, it writes a request file (`root-request-<n>.mgroot`) into the current directory (or
`-root-request-dir <dir>`) and waits for the path of the signature file. Copy the request to the machine with the
root key. Check what `root sign` shows (for a manifest: its version, its nodes and the root), sign, and copy the
`.sig` file back. The root key never goes to a server node.
The commands on a server node run as the user `magrathea`, so it must be able to read the `.sig` file: `root sign`
writes mode 0644, and `scp` keeps it. A wrong path, an unreadable file or a wrong signature gives the reason and the
prompt again.

**Keep a backup of the root key.** You can not make it again. Without it, you can not restore a backup of the network
([Backup](#backup)), and after a recovery the cluster can not add server nodes. Keep the key file and its passphrase
in two places, offline and apart (for example two USB drives in two safes; the passphrase on paper or in a password
manager). Check a copy with `magrathea root pub -root-key <the copy>` (the same `MGK1:…`).

To replace the root (for example when the key file can be lost or stolen), make a new key with `root init`, and set
it while the old key still exists (critical):

```sh
magrathea admin root set -new-root-pub MGK1:… -root-detached     # the old root and the new root sign
```

The old root confirms the change; the new root proves that its key exists. With `-new-root-key <file>` and
`-root-key <file>`, the keys on this machine sign; else each root gets a request. After the change, only the new
root confirms. A network without a root gets its first root with the same
command (the voters and the new root sign). When the old root is lost too, the network can not get a new root. It
operates while it has its quorum; after a loss of the quorum, the [recovery](#recovery) also needs the root, and
only a new network is possible.

## Why more server nodes

With one server node, there is one lighthouse. When it is down, the tunnels continue, but new tunnels and renewals
fail. A lighthouse that you add by hand is not in the Nebula configurations that Magrathea makes. Each server node
has its own CA, its own lighthouse and a copy of the state (Raft). The devices use all server nodes; when one is not
reachable, they use the next one.

**Configuration agreement.** With two or more server nodes, a device applies a new configuration only when a second
node gives the same configuration. Thus one compromised node can not change the firewall of its devices. The diagram
shows the steps on the device:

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

**Manifest freshness.** Each hour, a majority of the voters signs that the newest manifest (the list of the server
nodes) is current. A device also asks a second node for newer manifests. When a device has no such statement for
more than 7 days, it asks each node and warns (`magrathea status`, line `Manifest:`). Thus a removed or compromised
node can not keep its devices on an old list of server nodes. When a device warns, check that
`magrathea admin node list` shows a leader ([The loss of the quorum](runbooks.md#the-loss-of-the-quorum)), and that
the device reaches a server node.

**Clocks.** Keep the clocks of the server nodes correct (NTP). Each entry of the state has the time of the node that
made it. The state refuses an entry that is more than 10 minutes older than the time of the state. When all server
nodes have release 0.39.2 or later, the time of the state is the time that more than half of the active server nodes
reached: one node with a clock ahead, or a compromised node, can not move it. The leader refuses an entry of a node
whose clock is more than 10 minutes ahead of its own clock; the error tells you to check the clocks.

The VM test `cluster` tests the commands of this page with three nodes: the join, a partition 2/1 and a recovery.

## Add a node

1. Install the new host (`n2`) as a server node, but do not make a network. Make the keys of the node and its
   request (it has no secret):

   ```sh
   sudo magrathea-server-join prepare -name n2 -endpoint n2.example.org
   ```

   The command shows the request as `MGN1:` text, also in `/var/lib/magrathea-server/join-request.mgnode`.

2. Copy the request file to your device as `n2.mgnode`, and add the node. This is a critical change set (step-up,
   and the approval of a second owner or admin when the network has one). With an offline root, give its key:

   ```sh
   magrathea admin node add -root-detached n2.mgnode     # or: -root-key <file> on this machine
   magrathea admin node list
   ```

   Without `-voter` or `-nonvoter`, the new node is a voter until the cluster has the voter target (default 3),
   then a non-voter. A non-voter has a copy of the state but does not vote. `node list` shows the network
   fingerprint, the credential nodes, and the role, Raft state and version of each node. Without an offline root,
   the voters sign the new cluster manifest after the approvals; until a majority signed, the change set has the
   state `signing`.

3. On the new host, get the signed manifests from the first node and compare them with the fingerprint. Then the
   units start the node, and the leader sends the state:

   ```sh
   sudo magrathea-server-join complete -fingerprint <fingerprint> https://vpn.example.com:4242
   ```

## Voters

Make a node a voter or a non-voter, or remove it (critical change sets; with an offline root, add `-root-detached`
or `-root-key <file>`):

```sh
magrathea admin node demote n2
magrathea admin node promote n2
magrathea admin node remove n2
```

You can not demote or remove the last voter. After `remove`, stop the removed node and remove its data directory. The
directory can have identified values of devices ([Reports](reports.md)): a removed node deletes them only when it learns
of its removal before it leaves the cluster.
Devices with a certificate of its CA get a new certificate from a different node. `node list` warns about 2 voters
(no fault tolerance) and about an even number of voters.

**Voter management:** `manual` (default) or `automatic`, with the voter target 3 (default) or 5:

```sh
magrathea admin node setting -management automatic -target 3
magrathea admin node recommendation apply
```

With `automatic`, the leader recommends to promote a reachable non-voter when a voter is unreachable for more than
24 hours, or when the cluster has fewer voters than the target. `node list`, the TUI and the MCP server show the
recommendation; it changes nothing. `node recommendation apply` makes the change set (with an offline root:
`node recommendation -root-key <file> apply`).

## Credential nodes

A new voter is a credential node. A non-voter is one only when an admin turns the setting on. A credential node gets
the credential key from a different credential node and checks logins. It sees the password of each login that it
checks ([Users](users.md#authentication-methods)). A login needs one reachable credential node; the clients try the
next node. To change the setting (critical change set):

```sh
magrathea admin node credentials n3 on
magrathea admin node credentials n2 off
```

The last credential node can not lose the setting. When a credential node loses the setting or is removed,
Magrathea makes a new credential key; the old node has only the old key.

The frontends (the CLI, the TUI, the web GUI, MCP and the Android app) encrypt secrets to the credential key: the
passwords, the TOTP seeds, the passkeys, the client secrets of the IdPs, the webhooks and the secrets of the backup
targets. They do not take the key from one server node. The state has the current key, and each hour the voters sign
a statement of it. The agent checks the statement against its cluster manifest (more than half of the voters, at
most 3 hours old by the clock of the device) and gives the key to the frontends. Thus a dishonest server node can not
give its own key. After a new credential key, the voters sign a statement some seconds later. Without a valid
statement, the frontends send no secret and tell why (for example: the server nodes are older than the frontend;
update them).

The cluster manifest has the credential nodes: the voters sign the list, and the edge accepts only these nodes
([The edge](edge.md)). Thus a change of the setting is a manifest change: the voters sign it, and with an offline
root, give the root key (`-root-key <file>` or `-root-detached`). In a network from a release before 0.26, update
all nodes, then write the credential nodes into the manifest one time (critical; with an offline root, also
`-root-key`):

```sh
magrathea admin node credential-roles
```

Until then, `magrathea admin node list` warns ("the manifest has no credential nodes"). A new network has them from
the start. Web GUI: Advanced, Cluster, "Credential nodes in the manifest".

## Without quorum

The nodes renew device certificates from their copy of the state. A node whose copy was not confirmed for longer than
`max_replica_staleness` (default: the outage budget of the profile) stops these renewals, because it can not know the
newest revocations. It also stops them when its clock is more than 10 seconds before the last confirmation, until
the other nodes confirm its state again. The devices then use a different node. Without quorum, a new device can join
only with a profile token: the node uses its own address range and its part of the token uses, and sends the
enrollment to the cluster when quorum returns. A user token needs quorum.

When the cluster rejects a queued enrollment, the node logs "queued enrollment rejected by the cluster: the device has
certificates, but the cluster does not know it" (`magrathea_security_alerts_total{kind="queued_enrollment_rejected"}`).
Then join the device again with a new token.

To change the staleness limit (high risk):

```sh
magrathea admin node setting -max-staleness 48h     # or: budget, off
```

**Revocation without quorum:** an owner or admin (with a step-up) can revoke a device on the node that answers. The
node blocks the device immediately and sends the revocation to the cluster when quorum returns. As root on a node,
without a session, the revocation stays on that node: also revoke the device in the cluster.
When the cluster rejects a local revocation, the node logs "local revocation rejected by the cluster; this node still
blocks the device" (`magrathea_security_alerts_total{kind="local_revocation_rejected"}`). Then revoke the device in
the cluster (`magrathea admin device revoke laptop`).

```sh
magrathea admin device revoke -local laptop
sudo -u magrathea magrathea server revoke-local laptop   # as the user of the node: the database stays writable
```

Web GUI: page Devices, "Actions" of the device, "Revoke on this node (without quorum)". Type the device name; there
is no review.

## The rotation of the CA of a node

The CA of a server node is valid for 2 years. The node rotates it. The diagram shows the steps; the list below has
the details:

```mermaid
sequenceDiagram
    participant N as Server node
    participant V as Voters, or the offline root
    participant S as State of the network
    participant D as Devices
    Note over N: 6 months before the end of its newest CA
    N->>S: Make a new CA, and propose the next manifest with it
    V->>S: Sign the manifest: the voters automatically, or the offline root (admin node rotate-ca)
    S-->>D: The manifest: the CA bundle has the old and the new CA of the node
    Note over N: Overlap: the longest certificate lifetime in the network<br/>The node signs with the old CA
    N->>D: After the overlap: certificates from the new CA
    Note over N,S: 18 months later, the next rotation removes the old (expired) CA
```

1. 6 months before the end of its newest CA, the node makes a new CA on its host (`keys/ca-proposed.key`) and
   proposes the next manifest with it.
2. Without an offline root, the voters sign it automatically. With an offline root, the root must sign it: `node
   list` shows "a new CA waits for signatures" and a warning, and Prometheus has the alert
   `MagratheaCARotationWaiting` after one day. Sign it (risk high):

   ```sh
   magrathea admin node rotate-ca -root-detached n1     # or -root-key /media/usb/magrathea-root.key
   ```

3. The devices get both CAs of the node in their CA bundle (`node list`: "next CA until …"). The node signs with the
   new CA only after the overlap: the longest certificate lifetime in the network (the profiles, the unmanaged
   devices, the node certificates; at least the 90 days of the bootstrap certificates), from the acceptance of the
   manifest. Then each device in use has the new CA.
4. The next rotation, 18 months later, removes the old CA (expired by then) from the manifest. Until then, the
   expired CA can stay in the bundle; Nebula logs a warning for it.

`node list` (and the TUI, the GUI and MCP) warns when the newest CA of a node ends in less than 150 days (the
rotation did not occur; examine the log of the node), and urgently in the last month. Prometheus alerts:
`MagratheaCAExpiresSoon` and `MagratheaCAExpiresVerySoon` (`contrib/monitoring/`). Near the end, the node issues
certificates with shorter lifetimes; after the end, none. Without a rotation, replace the node: add a new node, then
remove the old one ([Add a node](#add-a-node), [Voters](#voters)).

An unmanaged device ([unmanaged devices](unmanaged-clients.md)) gets the new CA only with its next renewal
(`unmanaged renew`); its maximum lifetime is part of the overlap.

## The keys of a node

A server node has two keys: the node key (its identity: the TLS pin, and the signatures of its commands, sessions and
join descriptors) and the vote key (only its votes on the cluster manifest). Each day, the node key signs a new TLS
key; the clients still pin the node key. A node from before release 0.14 has no vote key until a rotation.

The keys and the CAs of the node are in a separate process, `magrathea signer`: its own user `magrathea-signer`, no
network, and a socket that only the server node can use. It signs only the fixed purposes of each key, makes the
certificates itself, and writes each certificate into its issue log (`/var/lib/magrathea-signer/issued.log`). A
wrapping key in a systemd credential (`wrapping-key.cred`, sealed with the TPM when the host has one) encrypts its
key files (`/var/lib/magrathea-signer/keys/`): a copy of the directory is of no use on a different host.

This page gives the commands and the protections of Linux. On OpenBSD and FreeBSD the signer has its own user, but no
sandbox and access to the network, and the wrapping key is a file: refer to
[A server node on OpenBSD or FreeBSD](../installation.md#a-server-node-on-openbsd-or-freebsd) and its procedures.

Each node reports how it keeps the wrapping keys of its keys: the weaker value of the signer and of the server
process (below). The values, from strong to weak: `credential` (a systemd credential sealed with the TPM and the host
key), `host` (a systemd credential sealed only with the host key: the host has no TPM, for example a virtual
server), `file` (files of the users of the node, on OpenBSD and FreeBSD) or `none` (plain key files: a node without
the signer process, a server process with `-allow-plain-keys`, or plain key files of the Nebula of the node that wait
until it accepts the encrypted key). The units `magrathea-signer-key` and
`magrathea-server-key` write the seal into `key-protection` next to their credentials (`/var/lib/magrathea-signer/`
and `/var/lib/magrathea-server/`) when they make them. When the values of the signer and of the server process
differ, the server process logs both at its start ("key protection of the node"). When all server nodes have the
feature `check/key-protection`, `admin node list` (and the web GUI and MCP, the field `key_protection`) shows a
warning for each node with `host`, `file` or `none`: root and a copy of the disk have the keys. Encrypt the disk of
such a node. The value is the report of the node itself: information, not a control.

At its start, when it has no keys yet, the signer moves the key files of the node into itself
(`/var/lib/magrathea-server/keys/`: from `server init`, `server join` or an older installation). Key files that
appear there later stay, and the signer logs a warning: the server process does not write them, so check the node.
Do not back up the signer; replace a lost node ([recovery](#recovery)).

The server process has its own keys in `/var/lib/magrathea-server/keys/`. Two wrapping keys in systemd credentials
encrypt them (AES-256-GCM, the file name in the authenticated data). The diagram shows which process gets which
wrapping key, and which files each wrapping key opens:

```mermaid
flowchart LR
    U["magrathea-server-key (root, once)"] -->|makes| SK["server-key"]
    U -->|makes| NK["nebula-key"]
    SK -->|only to| S["magrathea-server"]
    NK --> S
    NK --> N["the Nebula and the bridges of the node"]
    SK -->|opens| CF["credential.key.enc, credential-share.key.enc"]
    NK -->|opens| NF["nebula.key.enc, the bridge keys"]
```

The files:

| File | Key | Wrapping key | Readers |
|------|-----|--------------|---------|
| `credential.key.enc` (0600) | the credential key (only on a credential node) | `server-key` | the server process |
| `credential-share.key.enc` (0600) | the key that opens the credential key from the share of the node | `server-key` | the server process |
| `nebula.key.enc` (0640) | the Nebula key of the node | `nebula-key` | the server process, the Nebula of the node |
| `<bridge>.nebula.key.enc`, `<bridge>.wireguard.key.enc` (0640) | the keys of the [WireGuard bridges](wireguard.md) of the node | `nebula-key` | the bridges of the node |

The unit `magrathea-server-key` (root, once) makes the credentials `/var/lib/magrathea-server/server-key.cred` and
`/var/lib/magrathea-server/server-nebula-key.cred` with `magrathea server -make-wrapping-keys`: sealed with the TPM
and the host key when the host has a TPM, else with the host key only. The units `magrathea-server`,
`magrathea-server-nebula` and `magrathea-server-wgbridge` load `server-nebula-key.cred` under the name `nebula-key`;
only `magrathea-server` loads `server-key`. Thus the Nebula process can not open the credential key, and the signer
can not open the keys of the server process. `magrathea nebula` and the bridges decrypt their key in memory.

`magrathea server init`, `server join` and `server recover -from-backup` run before the unit, without the
credentials: they write plain key files. At each start, before it uses a key, the server process encrypts each plain
key file: it writes `<name>.enc`, reads it back and compares the key, and then removes the plain file. For the Nebula
key it first writes a new configuration of the Nebula of the node with `nebula.key.enc` and waits until Nebula loads
it. When both files are there and have the same key, the encrypted file is used. When they have different keys, the
node does not start and names both files ([Runbooks](runbooks.md#two-key-files-with-different-keys)).

The server process does not start without its wrapping keys: a unit without the credentials stops with "no wrapping
keys". `magrathea server run -allow-plain-keys` starts with plain key files (a lab, an emergency): the node logs a
warning at each start and reports `none`. An encrypted key file without its wrapping key, or one that the wrapping
key does not open, always stops the start: the node never makes a new key in its place. `magrathea server
-make-wrapping-keys` refuses to make a new credential while encrypted key files are there, because a new key can not
open them. The loss of the TPM or of a credential file is the loss of the node: refer to
[Runbooks](runbooks.md#the-wrapping-keys-of-a-server-node-are-lost).

The limits:

- Without a TPM, the host key of systemd is a file on the same disk (`/var/lib/systemd/credential.secret`): a copy of
  the full disk still opens the keys. Use disk encryption on each credential node without a TPM.
- The seal has no condition on the boot state: a stolen server with its TPM opens the keys when it starts.
  Magrathea seals with no PCR (`--tpm2-pcrs=`). A credential that a release before 0.56 made with an older systemd
  can be bound to PCR 7 (the Secure Boot state): an update of the Secure Boot keys then makes it unreadable.
- Root on the running node can read the keys.
- On OpenBSD and FreeBSD the wrapping keys are files of the server user in `/var/db/magrathea-server-keys/` (0700),
  not in the data directory. Do not put this folder into a backup of the host.
- Between `server init`, `server join` or `server recover -from-backup` and the first start of the unit, the key
  files are plain.
- `owner.mgjoin` (the one-time invitation of the owner) stays a plain file. Delete it after the owner joined.
- Old copies keep the old keys: a disk, a snapshot or a file backup of a node from before the encryption opens the
  secrets of today, because the keys stay the same. Refer to
  [the upgrade of a node from 0.55 or older](#the-upgrade-of-a-node-from-055-or-older-the-encrypted-key-files).

The other data of the node are not encrypted at rest: `/var/lib/magrathea-server` has the replicated state (the users,
the devices, the policy, the audit log) in plain SQLite files. The secrets in it (the TOTP seeds and the password
hashes of the users, the data of the recovery codes, the client secrets and refresh tokens of the IdPs, the webhook
secret, the secrets of the backup targets) are sealed to the credential key. Without the wrapping keys (the TPM or
the host), a copy of `/var/lib/magrathea-server` does not open them. Do not use a file backup of
`/var/lib/magrathea-server` to recover a node: it is of no use without the credentials of the same host. Use
`magrathea admin backup` (its backups do not contain the credential key).

The nonces of signed requests (the replay protection) are only in memory: after a restart of the node, a captured
request can be sent again within its time window of some minutes. The requests that change the state have a time and
a seal that the state machine checks again.

Rotate the keys of a node after a suspected compromise, or when `node list` warns that they are older than 2 years
(risk high):

```sh
magrathea admin node rotate-keys n2                        # the node makes new keys and proposes them
magrathea admin node rotate-keys -root-detached n2         # only with an offline root: sign the proposed keys
```

Without an offline root, the voters sign the new keys automatically. With an offline root, `node list` shows "new
keys wait for signatures" until the root signs. Then the node starts again with the new keys. For 30 days, it also
shows its old TLS identity, so that devices with the old pin connect and get the new manifest. The sessions that the
node issued end: log in again (`magrathea login`).

A Kubernetes Service with the identity of the caller stops for some minutes after the rotation or the removal of a
node: refer to [The identity of the caller](kubernetes.md#the-identity-of-the-caller). The same is true for a TCP
backend with the signed identity on a host ([A backend on the host of the
proxy](service-identity.md#a-backend-on-the-host-of-the-proxy)).

### Entitlements: one compromised node can not mint certificates

Without this protection, the signer issues each certificate that its server process asks for: an attacker who
controls `magrathea server` on one node can get a certificate for each device, address and group. With it, the signer
issues only with an **entitlement**: the name, the addresses, the groups and the Nebula key of the device or node,
signed by a majority of the voters. A compromised server process can then only ask for what the state already gives.
The diagram shows who signs and where the signer checks:

```mermaid
sequenceDiagram
    participant A as Admin
    participant V as Voters (each server node with a vote key)
    participant S as Server process of a node
    participant G as Signer of the node
    participant D as Device
    A->>V: Signed change (for example a new device or new groups)
    Note over V: Some seconds later: each voter signs the entitlement<br/>(name, addresses, groups, Nebula key, longest lifetime)
    D->>S: Request a certificate (enrollment or renewal)
    S->>G: Request, entitlements, manifest chain
    Note over G: Check: the manifest chain from the pinned network fingerprint<br/>Check: a majority of the voters of the newest manifest signed the same entitlement<br/>Check: the request is equal to the entitlement, and its lifetime is not longer
    alt a check fails
        G-->>S: Refuse: no certificate
    else all checks pass
        Note over G: The certificate gets the time of the clock of the signer<br/>and a line in the issue log
        G-->>S: Certificate
        S-->>D: Certificate
    end
```

- A new device, or a device with new groups, waits for the signatures of the voters. A renewal uses the existing
  entitlement and needs no quorum. A signature is valid for 1.5 × `max_replica_staleness` (by default the outage
  budget; at most 30 days); the voters sign again when less than 1.25 × is left. Thus a node without quorum renews
  until its state is stale.
- The switch is in the cluster manifest, because the signer trusts only the manifest, not its server. A new network
  (`server init`) has it on. In a network from a release before 0.18, upgrade all server nodes, then turn it on
  (critical; with an offline root, with the root key):

  ```sh
  magrathea admin node entitlements on        # -root-key <file> or -root-detached with an offline root
  ```

- The signer checks the manifests from the network fingerprint in `/var/lib/magrathea-signer/network-fingerprint`.
  At its first start, when it has none, it copies it from `node.json` of the node. It is safer to give it explicitly,
  so that a server that is already compromised at the upgrade can not give a different one: `magrathea signer
  -fingerprint <hex>`, or in NixOS `services.magrathea.server.networkFingerprint`.
- Limits: the protection needs two or more voters (with one voter, that node is the majority; `admin node list` and
  `magrathea status` warn). It does not stop an attacker with root on a node (the CA key is then open). Without the
  signer (the key files of a lab), there is no check.
- No legacy mode: the signer issues a certificate only with its network fingerprint and a verified manifest (the
  kept one, or the chain of the request). Without them, or when it can not read the kept manifest, it refuses. When a
  verified manifest required the entitlements, the signer keeps a mark
  (`/var/lib/magrathea-signer/entitlements-required`) and requires them also after the loss of the kept manifest.
- The signer takes the time of a certificate and of its issue log from its own clock. When all server nodes have
  release 0.24 or later, the entitlements have the longest certificate lifetime (from the profile or the defaults;
  30 days for a server node; the authorization of an unmanaged device), and the signer refuses a longer certificate.

Tests: the VM test `e2e-basic` (a new network: the pinned fingerprint, the renewals with entitlements, the refusal
of a request without an entitlement). No current test covers the update of a network of release 0.30 or older to the
signer without the legacy mode. The unit tests of the signer cover the refusals (no pin, no verified manifest, the
mark, the lifetimes, the repair).

#### A signer that refuses

`admin node list` (and the web GUI and MCP) shows "the signer of n2 refuses certificates: …" with the reason; the TUI
shows it in its status line. Each node reports the state of its signer at the start and each 5 minutes. When the
signer does not run, refer to [the runbook](runbooks.md#the-signer-of-a-node-does-not-run): it has the time until the
certificates end. When the signer lost its network fingerprint, set it again as root, with the
fingerprint from `admin node list` (as at `server join`):

```sh
sudo systemctl stop magrathea-signer
sudo magrathea signer -repair-fingerprint 033bc0c0…   # the network fingerprint (64 hex digits)
sudo systemctl start magrathea-signer
```

There is no way back to the legacy mode. The signer keeps the newest manifest chain and verifies it from the
network fingerprint at each use. When its refusal names the file `manifest-chain.pb` (or `manifest.pb`, the file of an
older release), remove this file in `/var/lib/magrathea-signer`; the next certificate brings the chain again (the mark
stays).

## Certificate checks

Each node checks the certificates of the other nodes: their groups and lifetimes against the state, and the
certificates in its tunnels against the issue logs. `node list` shows a difference as "Certificate anomaly".
Examine the node that issued the certificate.

The signer gives each certificate the next number and signs its issue log line with the node key. The server process
can not make or change such a line. The cluster reports these anomalies:

- A missing number: the signer issued a certificate that is not in the issue log of the server. Two concurrent
  certificates can come in the other sequence, so a missing number becomes an anomaly only after a line that is 10
  minutes newer (by the clock of the signer). The late line resolves the anomaly. A crash of the server between the
  issue and its log also gives a missing number.
- A number that came before (for example, from a signer that a backup restored), an incorrect line, and a
  certificate without a line from a node that sent lines.

A node can keep back its newest lines; the cluster can not see this gap. The metric
`magrathea_issue_log_last_line_seconds{issuer}` shows the time since the newest line of each node. The alert
`MagratheaIssueLogSilent` fires when a node sends no line for a day while other nodes issue certificates. A node that
the devices do not use also sends few lines (its own certificate: each 7.5 days).

## Backup

For the automatic backups (spool folder, S3, WebDAV), refer to [Backups](backups.md). An owner can also make an
encrypted backup of the replicated state manually. First set the age recipients (risk critical: a holder of a
recipient key can read the whole state, also the credentials). With two or more owners, a second owner must approve
([owner rule](changes.md#risk-classes-and-approvals)):

```sh
age-keygen -pq -o backup-key.txt                   # on an offline machine; keep the key offline
magrathea admin backup recipients "$(age-keygen -y backup-key.txt)"   # 1 to 8 recipients (age1pq1…)
magrathea admin backup -out state-2026-11-28.mgbackup   # an owner, with a step-up
```

The recipients are post-quantum age keys (`age1pq1…`; `age-keygen -pq` of age 1.3 or later), because you can keep a
backup for a long time, and a quantum computer could later decrypt a backup to an X25519 key (`age1…`). When all
server nodes have the feature `check/pq-backup`, the network refuses X25519 recipients in a new setting. Existing
X25519 recipients still work; `magrathea admin backup show` warns until you replace them. Until all server nodes have
the feature (an update from an older release), the network accepts only X25519 recipients: set the post-quantum keys
after the update of the last server node. To decrypt a file for post-quantum keys, use age 1.3 or later.

The backup has the newest checkpoint of the state with the attestations of the voters, and the entries after it. It
has no node keys. When the network has no checkpoint yet (a new network), the node makes one first. The audit log
records each backup.

The file has a header before the encrypted data: the network, the node that made the file, the time, the revision,
the manifest chain, the attestations of the voters, and the hash of the encrypted data. The node signs the header.
Check a file without the age key, for example on the backup host (`-fingerprint`: the network fingerprint, 64 hex
characters, from `magrathea admin node list`):

```sh
magrathea backup verify -fingerprint 033bc0c0… state-2026-11-28.mgbackup
# The header is good: network net_…, node n1 (nod_…), made 2026-11-28 03:00, revision 812, …
magrathea backup verify -fingerprint 033bc0c0… -identity backup-key.txt state-2026-11-28.mgbackup   # also the content
```

Without the key, `verify` checks the header (the chain, the node signature, the attestations) and that the encrypted
data are complete and not changed. It can not see the content: the node that made the file signs that the data belong
to the header. `-identity` also checks the content against the header. A changed or cut file, a file of a different
network, and a header without the attestations of a majority of the voters fail. A file of a server node older than
release 0.37 has no header (only the encrypted data): `verify` refuses it, but the restore reads it.

After the loss of all server nodes, restore the backup on a new host. The restore needs the offline root, and the
backup must pass the check of the attestations of the voters:

```sh
sudo -u magrathea magrathea server recover -from-backup state-2026-11-28.mgbackup -identity backup-key.txt \
    -name n1 -endpoint n1.example.org -root-detached
```

Before it changes anything, the restore shows the network, the time, the revision and the node of the backup, and
asks for `yes` (`-yes` for a script): do not restore an old backup by mistake. When the header differs from the
encrypted content, the restore stops.

**The changes after the time of the backup are not in the restored state.** A device that was revoked or suspended after
it is active again, a removed or disabled user is back, and an unmanaged device whose end was after it works again. Do
these actions again directly after the restore: refer to [the runbook](runbooks.md#after-a-restore-from-a-backup).

The new node gets the state of the backup and new keys. The root signs the manifest with the new node as the only
voter, and its NodeCert. The old nodes stay as non-voters: remove them later (`magrathea admin node remove`). A lost
node with the name of the new node gets the name `<name>-lost`. The credentials of all users are lost: each user sets
them again. The owner gets a new invitation (`owner.mgjoin`, valid for 24 hours). When the node feature
`check/fixes-0.34` is enabled ([Upgrade](#upgrade)), the other values that the lost credential key sealed are lost
too: the client secrets of the IdPs (an admin sets them again: `magrathea admin idp put`), the refresh tokens of the
OIDC users (a new login), and the webhook with its waiting events (the owner sets it again).

Give the new node the endpoint of a lost node (the same DNS name or address in `-endpoint`): the devices know only
the endpoints of their manifest. When no node answers with the key of the manifest, a device asks these endpoints for
the manifest chain without the key check (at most each 5 minutes). It accepts only manifests that the chain verifies
(the root signs the manifest of the restore), and then uses the new node key.

## Recovery

When the quorum is lost permanently (for example, 2 of 3 voters are destroyed), make the node with the newest data a
new cluster with one voter. Then let each other node join it. With an offline root, the root signs before the recovery
changes anything (only for a lab: `-root-on-node -root-key <file>`).

1. Stop each server node: `sudo systemctl stop magrathea-server.path magrathea-server`.
2. On the node with the newest data (here `n1`), recover, and start it:

   ```sh
   sudo magrathea server recover -root-detached                  # shows the age of its data; asks; the root signs
   sudo chown -R magrathea:magrathea /var/lib/magrathea-server   # the files of the node user
   sudo systemctl start magrathea-server.path magrathea-server
   ```

3. On each other node, join the recovered cluster, and start the node:

   ```sh
   sudo -u magrathea magrathea server rejoin https://n1.example.org:4242
   sudo systemctl reset-failed magrathea-server
   sudo systemctl restart magrathea-server.path magrathea-server
   ```

4. Check: `magrathea admin node list` shows `n1` as the `leader`, and the other nodes with the role `nonvoter`.

Do not start an old node with its old data: it can make a second cluster with a different old node. A voter protects
itself against this mistake. Before its Raft starts, and each 5 minutes while it runs, it asks the other nodes of its
manifest for their manifest chain (with the pin of each node in its manifest; at most 10 seconds and 4 MiB) and
checks the chain against the fingerprint. When a newer manifest makes it a non-voter or removes it, the node:

- does not start (or stops) its Raft, and logs "an old voter";
- writes the file `stale-voter` with the reason into its data directory;
- stops with the exit code 78. systemd does not start it again while the file exists.

A node that started alone and made an old cluster with a different old node refuses the log of the recovered cluster
when it differs in entries that the node applied (the recovery increases the Raft term, so the node sees the
difference). The node keeps its state, logs "a node sends a log that differs", and immediately asks the other nodes
for their manifest (at most each 30 seconds). When a newer manifest demotes it, it stops as above. A different log
alone does not stop a node, because a compromised node could send one. Run `magrathea server rejoin` on the stopped
node (it removes the file). `magrathea server recover` also removes the file: the recovered node is the new cluster.

The limits:

- The guard needs an offline root; without it, the recovery does not change the manifest.
- The node asks the nodes of its own (old) manifest. When none of them is in the recovered cluster (for example, all
  its nodes have new addresses), it sees no newer manifest.
- When the node reaches no other node, it starts (else no node starts after a power failure of all nodes). When it
  sees the recovered cluster later, it stops at the next check.
- A voter that was demoted while it was stopped also stops at its start: run `magrathea server rejoin` on it too.

Old voters that start together without the recovered cluster (for example during a network outage) can elect a
leader of the old cluster. When the network is open again, the recovered cluster ends it: its leader refuses the Raft
connections of the old voters (non-voters in its manifest) and sends them its log. The old voters refuse this log, see
the newer manifest, and stop with the file `stale-voter` and the exit code 78 (tested in the VM test `cluster`). Run
`magrathea server rejoin` on each of them. Until then, an agent does not use a node that is a non-voter in the newest
manifest of the agent and serves an older manifest. The changes that the old cluster accepted in this time are lost.

systemd does not start a unit again after the exit code 78. Start such a node as in step 3 (tested in the VM test
`cluster`).

Without an offline root, the cluster can not add nodes after a recovery until the old voters are back.

More server nodes protect against the loss of a host; a [backup](#backup) protects against the loss of all of them.

## Upgrade

Upgrade the server nodes first, one after the other, then the devices. A new function that needs a new version of
the state machine operates only when all active server nodes have it (the node gate). Until then, Magrathea refuses
the change and shows the old nodes. An enabled function stays enabled (the ratchet): a node that you set back to an
older release stops until you upgrade it again. To see the versions, the functions after the base of the gate
(release 0.15.0) and the nodes that do not have them:

```sh
magrathea admin feature list
# Versions: server nodes: 0.19.0 ×2, 0.18.0 ×1; agents: 0.19.0 ×12, 0.18.0 ×3, unknown ×1
# Node features: 31 after the base of release 0.15.0, 30 enabled (they stay enabled)
#   enabled  cmd/39/1
#   waits    op/60 (lacking: n3 (0.18.0))
```

The versions: the server nodes by their reported version, and the active devices by the agent version of their last
status report ("unknown": no report yet). The list names each enabled feature. The same view is in the web GUI
(Advanced, Versions and the feature gate), the TUI (tab 9, Features) and MCP (`get_features`). `admin device list`
shows the agent version of each device: `(agent 0.19.0)`.

A frontend that is newer than the server nodes (for example, on a device that updated first) can use a call that the
nodes do not have yet. All frontends then show `the server nodes are older than this frontend: upgrade the server
nodes first (<call>)`, not the raw error `unimplemented: 404 Not Found`. On the page Advanced of the web GUI, only the
sections of the missing calls (the identity providers, the edge) show this note; the other sections load. The page
Devices hides the access requests.

### The upgrade of a node from 0.55 or older: the encrypted key files

From 0.56, the server process encrypts its key files ([The keys of a node](#the-keys-of-a-node)). The update
installs the unit `magrathea-server-key` (the packages, `magrathea install -server`, the NixOS module). On a node that
you installed by hand, run `sudo magrathea install -server` again after the update: a unit without the credentials
does not start ("no wrapping keys").

At the first start, the node encrypts `credential.key`, `credential-share.key`, `nebula.key` and the keys of its
bridges, and removes the plain files. There is no way back: a binary of 0.55 or older finds no `nebula.key` on the
node and stops. Do not set a server node back to an older release.

The keys stay the same keys. When the disks, the snapshots or the file backups of your server nodes were not
encrypted, an old copy still has the plain keys and the secrets of the state of that time. A new credential key alone
does not make such a copy useless: the copy also has the plain share key of its node (`credential-share.key`), and
the network seals each new credential key to the share keys of the credential nodes, which do not change. With the
old share key and a later copy of the state (a file backup, or a node that is not a credential node), the new
credential key opens again. To make old copies useless, replace each credential node after all server nodes run 0.56:
add a new credential node, then remove the old node (`magrathea admin node remove`). A new node makes a new share key,
and each removal of a credential node makes a new credential key, sealed only to the share keys of the credential
nodes that stay. `magrathea admin node rotate-keys` makes a new node key and a new vote key in the signer; it does not
make a new Nebula key or a new share key. The secrets in the old copy of the state (the password hashes, the TOTP
seeds, the client secrets of the IdPs, the secrets of the backup targets and of the webhooks) stay readable for the
holder of the copy: change them where the copy is a risk.

### Device features

Some changes also need the new agent on the devices: a device feature. The servers make the old format until enough
devices have the new agent, then they stop it:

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

Web GUI: Advanced, "Actions" of the node, "New public endpoints" (the hosts, the ports, the overlap). With an offline
root, the page shows the command with `-root-key`.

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
refer to [Routing](routing.md). The relay forwards only encrypted packets, but it carries the traffic and sees which
devices talk to each other. Thus no node is a relay by default. Select the nodes:

```sh
magrathea admin node relay n1 on     # risk high; off: medium (devices behind NAT can lose their connection)
magrathea admin node list            # "relay" after the groups
```

The devices use the relays only when a direct tunnel is not possible. The agent accepts a relay only when it is one
of the lighthouses of the same configuration; the configuration agreement of the server nodes protects the list of
the lighthouses. The client setting `relay.use off` (rule
`advanced`) stops the relays for one device: it does not use them, and the other devices do not reach it through them
([Client settings](client-settings.md)). The VM test `relay` tests two clients behind NAT routers that block a direct
tunnel.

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
- The VM test `direct-paths` tests two clients in one LAN, each behind the firewall of NixOS with a random port, and
  the relay n1: the tunnel between them is direct.
- A device reports the addresses of its interfaces to the lighthouses (the peers try each of them), also the private
  IPv4 addresses and the IPv6 ULAs (for a direct path in the same local network). Not reported: the addresses of
  container and virtual machine interfaces (`docker*`, `br-*`, `veth*`, `virbr*`, `vnet*`, `cni*`, `flannel*`,
  `cali*`, `podman*`, `lxcbr*`, `lxdbr*`, `vboxnet*`, `vmnet*`) and of the Nebula interface, link-local addresses,
  and NAT64 addresses (`64:ff9b::/96`) of a private or link-local IPv4 address.
- On a network without IPv6, a try to an IPv6 address of a peer fails immediately. `magrathea nebula` logs it at the
  level `debug`, not as an error.
