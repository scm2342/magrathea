# Server nodes

A server node is the CA, the API and a copy of the state of the network. Its Nebula is a lighthouse. Start with
one node; add more nodes later.

## Make the network (the first node)

Make the offline root key on your machine (refer to
[The offline root key](#the-offline-root-key-on-your-own-machine)), install the host as a server node
(refer to [Installation](../installation.md)), and make the network with the public key of the root:

```sh
sudo magrathea-server-init -network home -owner alice -endpoint vpn.example.com -root-pub MGK1:…
```

- `-network home`: the name of the network. The DNS zone is `home.internal` (`-zone` sets another one).
- `-owner alice`: the login of the first user. This user has the role `owner`.
- `-endpoint vpn.example.com`: the public name or address. The devices connect to it (API: TCP 4242, Nebula: UDP
  4242). Repeat the option for more names.
- `-root-pub MGK1:…`: the public key of the offline root (`magrathea root init` prints it). The root confirms the
  server nodes of the network. The command writes one request file for the root (the first manifest and the key of
  the node) and waits for the path of the signature file: sign the request with `magrathea root sign` on your
  machine. Without a root, use `-no-offline-root`: then the fingerprint in the invitation is the only trust anchor
  (trust on first use). Only for a lab: `-root-on-node -root-key /root/magrathea-root.key` makes the root key on
  the node (it asks for the passphrase two times; move the file off the node).
- `-cidr4` and `-cidr6` set the overlay networks (default: random private networks); `-node-name` the name of
  the node.

The command makes the CA of the node, the state of the network and an **invitation** for the first device of
`alice`. It shows the **network fingerprint** and the invitation as `MGJ1:` text, also in the file
`/var/lib/magrathea-server/owner.mgjoin`. The invitation is valid for 24 hours and for one device. Then the units
start: the node and its lighthouse run. To check:

```sh
systemctl status magrathea-server magrathea-server-nebula
curl -sk https://127.0.0.1:4242/healthz
```

Copy `owner.mgjoin` to the first device of the owner, and write down the network fingerprint. Then join the
device ([Join a device](../user/join.md)) and set the credentials ([Your account](../user/account.md)).

## The offline root key on your own machine

The offline root key confirms the server nodes of the network. Make it on the machine of the admin, not on a server
node, and sign the requests of the root there:

```sh
magrathea root init -out magrathea-root.key   # asks for a passphrase two times; prints the public key (MGK1:…)
magrathea root pub -root-key magrathea-root.key
magrathea root sign -root-key magrathea-root.key root-request-1.mgroot   # shows the request, asks, writes .sig
```

A command that needs the root writes a request file (`root-request-<n>.mgroot`) and waits for the path of the signature
file. Copy the request to the machine with the root key, check what `root sign` shows (for a manifest: its version, its
nodes and the root), sign it, and copy the `.sig` file back. The root key never goes to a server node. The commands on a
server node run as the user `magrathea`: the `.sig` file must be readable for it. `root sign` writes it with mode 0644
(`scp` keeps the mode). A wrong path, a file that the command can not read, or a wrong signature gives the reason and
the prompt again.

**Keep a backup of the root key.** The root key is the one key that you can not make again. Without it, a backup
of the network can not be restored (refer to [Backup](#backup)), and after a recovery the cluster can not add server
nodes. Keep the key file and its passphrase in two places, offline and apart (for example two USB drives in two
safes; the passphrase on paper or in a password manager), and check the backup with `magrathea root pub -root-key
<the copy>` (the same `MGK1:…`).

To replace the root (for example when the key file can be lost or stolen), make a new key with `root init` and set
it while the old key still exists (critical):

```sh
magrathea admin root set -new-root-pub MGK1:… -root-detached     # the old root and the new root sign
```

Both roots sign the new manifest: the old one confirms the change, the new one proves that its key exists. With
`-new-root-key <file>` and `-root-key <file>`, the keys on this machine sign; else each one gets a request. After
the change, only the new root confirms server nodes and break-glass approvals. A network without a root can get
its first root with the same command (the voters and the new root sign). When the old root is lost too, the network
can not get a new root. It continues to operate while it has its quorum; after a loss of the quorum, the
[recovery](#recovery) also needs the root, and only a new network is left.

## Why more server nodes

With one server node, there is one lighthouse. The tunnels continue when it is down, but new tunnels and renewals
need it. Magrathea makes the Nebula configuration of each host: a lighthouse that you add by hand is not in these
configurations. Each server node has its own CA and its own lighthouse, and has a copy of the state (Raft). The
devices use all server nodes: when one node is not reachable, they use the next one.

With two or more server nodes, a device applies a new configuration only when a second node
gives the same configuration: one compromised node can not change the firewall of its devices alone. The exception
is the join: a new device applies the first configuration from the node that it joins, without a second node. When
only one node is reachable, the devices keep their current configuration (the tunnels continue) until a second node
answers. Upgrade the nodes one after the other in a short time: a node of another release can compile another
configuration, and the devices then wait. To turn the agreement off (not recommended; for example when your
nodes are often not reachable at the same time): `magrathea admin node config-agreement off` (critical; with an
offline root, add `-root-detached` or `-root-key <file>`). The setting is in the signed manifest, so one node can
not change it.

Each hour, a majority of the voters signs that the newest manifest (the list of the server nodes) is current. A
device also asks a second node for newer manifests. When a device has no such statement for more than 7 days, it
asks each node and warns (`magrathea status`, line `Manifest:`): a removed or compromised node can not keep its
devices on an old list of server nodes.

Keep the clocks of the server nodes correct (NTP). Each entry of the state has the time of the node that made it, and
the state refuses an entry that is more than 10 minutes older than the time of the state. When all server nodes have
release 0.39.2 or later, the time of the state is the time that more than half of the active server nodes reached:
one node with a clock ahead, or a compromised node, can not move it. The leader refuses an entry of a node whose
clock is more than 10 minutes ahead of its own clock; the error tells you to check the clocks.

The commands of this page are tested with real hosts in the VM test `cluster` (three nodes: the join, a partition
2/1 and a recovery).

## Add a node

1. Install the new host (`n2`) as a server node, but do not make a network. Make the keys of the node and its
   request. The request has no secret:

   ```sh
   sudo magrathea-server-join prepare -name n2 -endpoint n2.example.org
   ```

   The command shows the request as `MGN1:` text, also in the file
   `/var/lib/magrathea-server/join-request.mgnode`.

2. Copy the request file to your device as `n2.mgnode`. Add the node. This is a critical change set (step-up, and
   the approval of a second owner or admin when the network has one). With an offline root, give its key:

   ```sh
   magrathea admin node add -root-detached n2.mgnode     # or: -root-key <file> on this machine
   magrathea admin node list
   ```

   `-root-detached` writes a request file for the root and waits for the path of the signature file of
   `magrathea root sign` (refer to [The offline root key](#the-offline-root-key-on-your-own-machine)).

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

## Voters

Make a node a voter or a non-voter, or remove it (critical change sets; with an offline root, add
`-root-detached` or `-root-key <file>`):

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
server show the recommendation. It changes nothing alone: `node recommendation apply` makes the change set (with
an offline root: `node recommendation -root-key <file> apply`).

## Credential nodes

A new voter is a credential node; a non-voter is one only when an admin turns the setting on (below). A credential
node gets the credential key from another credential node and can check logins.
A credential node sees the password of each login that it checks (refer to [Users](users.md#authentication-methods)).
A login needs one reachable credential node; the clients go to the next node when a node can not check logins. To
change the setting of a node (critical change set):

```sh
magrathea admin node credentials n3 on
magrathea admin node credentials n2 off
```

The last credential node can not lose the setting. When a credential node loses the setting or is removed,
Magrathea makes a new credential key; the old node has only the old key.

The frontends (the CLI, the TUI, the web GUI, MCP and the Android app) encrypt secrets to the credential key: the
passwords, the TOTP seeds, the passkeys, the client secrets of the IdPs, the webhooks and the secrets of the backup
targets. They do not take the key from one server node. The state has the current key, and each hour the voters sign
a statement of it. The agent of the device checks the statement against its cluster manifest (more than half of the
voters, at most 3 hours old by the clock of the device) and gives the key to the frontends. Thus one server node that
is not honest can not give its own key. After a new credential key, the voters sign a statement of the new key some
seconds later. Without a valid statement the frontends do not send a secret; the message says why (for example, the
server nodes are older than the frontend: update them).

The cluster manifest has the credential nodes: the voters sign the list, and the edge accepts only these nodes (refer to
[The edge](edge.md)). A change of the setting is then a manifest change: the voters sign it, and with an offline root,
give the root key (`-root-key <file>` or `-root-detached`). In a network from a release before 0.26, after the update of
all nodes, write the credential nodes into the manifest one time (critical; with an offline root, also `-root-key`):

```sh
magrathea admin node credential-roles
```

Until then, `magrathea admin node list` warns ("the manifest has no credential nodes"). A new network has them
from the start. The web GUI: Advanced, Cluster, "Credential nodes in the manifest".

## Without quorum

The nodes renew device certificates from their copy of the state. A node whose copy was not confirmed for longer
than `max_replica_staleness` (default: the outage budget of the profile) stops these renewals: it can not know
the newest revocations. The devices then use another node. A new device can join without quorum only with a
profile token: the node uses its own address range and its part of the token uses, and sends the enrollment to
the cluster when quorum returns. A user token needs quorum. To change the staleness limit (high risk):

```sh
magrathea admin node settings -max-staleness 48h     # or: budget, off
```

**Revocation without quorum:** an owner or admin (with a step-up) can revoke a device on the node that answers.
The node blocks the device at once and sends the revocation to the cluster when quorum returns. As root on a node,
without a session, the revocation stays on that node: also revoke the device in the cluster.

```sh
magrathea admin device revoke -local laptop
sudo -u magrathea magrathea server revoke-local laptop   # as the user of the node: the database stays writable
```

The web GUI has it on the page Devices, "Actions" of the device: "Revoke on this node (without quorum)". Type the name
of the device; there is no review.

## The rotation of the CA of a node

The CA of a server node lives 2 years. The node rotates it itself:

1. 6 months before the end of its newest CA, the node makes a new CA on its host (`keys/ca-proposed.key`) and
   proposes the next manifest with it.
2. Without an offline root, the voters sign it automatically. With an offline root, the root must sign it:
   `node list` shows "a new CA waits for signatures" and a warning, and Prometheus has the alert
   `MagratheaCARotationWaiting` after one day. Sign it (risk high):

   ```sh
   magrathea admin node rotate-ca -root-detached n1     # or -root-key /media/usb/magrathea-root.key
   ```

3. The devices get both CAs of the node in their CA bundle (`node list`: "next CA until …"). The node signs with
   the new CA only after the overlap: the largest lifetime of a certificate in the network (at least the 30 days of
   the node certificates), counted from the acceptance of the manifest. Then each device that is in use has the new
   CA.
4. The next rotation, 18 months later, removes the old CA from the manifest; it has expired by then. An expired CA
   can stay in the bundle until then; Nebula logs a warning for it.

`node list` (and the TUI, the GUI and MCP) warns when the newest CA of a node ends in less than 150 days (the
rotation did not happen; examine the log of the node), and urgently in the last month; Prometheus has the alerts
`MagratheaCAExpiresSoon` and `MagratheaCAExpiresVerySoon` (`contrib/monitoring/`). Near the end, the node issues
certificates with shorter lifetimes, and after the end none. Without a rotation, replace the node: add a new node,
then remove the old one (refer to [Add a node](#add-a-node) and [Voters](#voters)).

An unmanaged device (a plain Nebula, refer to [unmanaged devices](unmanaged-clients.md)) gets the new CA only with its
next renewal (`unmanaged renew`); its maximum lifetime is part of the overlap.

## The keys of a node

A server node has two keys: the node key (its identity: the TLS pin, the signatures of its commands, its
sessions and its join descriptors) and the vote key (only its votes on the cluster manifest). The node key
signs a new TLS key each day; the clients still pin the node key. A node from before release 0.14
has no vote key until a rotation.

The keys and the CAs of the node are in a separate process, `magrathea signer`, with its own user `magrathea-signer`, no
network and a socket that only the server node can use. It signs only the fixed purposes of each key, makes the
certificates itself, and writes each certificate into its issue log (`/var/lib/magrathea-signer/issued.log`). Its key
files (`/var/lib/magrathea-signer/keys/`) are encrypted with a wrapping key in a systemd credential
(`wrapping-key.cred`, sealed with the TPM when the host has one): a copy of the directory gives nothing on another host.
At its start, the signer moves the key files of the node (`/var/lib/magrathea-server/keys/`: from `server init`, `server
join` or an older installation) into itself, only when the signer has no keys yet. Later key files in that directory
stay there, and the signer logs a warning: the server process does not write them, so check the node. Back up nothing of
the signer: a lost node is replaced (refer to [recovery](#recovery)).

The state of a node is not encrypted at rest: `/var/lib/magrathea-server`
has the replicated state (the users, the devices, the policy, the audit log) in plain SQLite files; the secrets in
it (the credentials of the users, the refresh tokens of the IdPs) are sealed to the credential key. Use a disk
encryption of the host for the rest. The memory of the replays of signed requests (the nonces) is only in memory:
after a restart of the node, a captured request can be sent again within its time window of some minutes;
the requests that change the state have a time and a seal that the state machine checks again.

Rotate the keys of a node after a suspected compromise, or when `node list` warns that they are older than 2 years
(risk high):

```sh
magrathea admin node rotate-keys n2                        # the node makes new keys and proposes them
magrathea admin node rotate-keys -root-detached n2         # only with an offline root: sign the proposed keys
```

Without an offline root, the voters sign the new keys automatically. With an offline root, `node list` shows "new
keys wait for signatures" until the root signs. Then the node starts again with the new keys. For 30 days, it also
shows its old TLS identity, so that the devices with the old pin connect and get the new manifest. The sessions
that the node issued end: log in again (`magrathea login`).

### Entitlements: one compromised node can not mint certificates

Without this protection, the signer of a node issues each certificate that its server process asks for: an attacker
who controls the process `magrathea server` of one node can get a certificate for each device, address and group.
With it, the signer issues only with an **entitlement**: the name, the addresses, the groups and the
Nebula key of the device or node, signed by a majority of the voters. A compromised server process can then only
ask for what the state already gives.

- The voters sign the entitlements soon after each change (some seconds). A new device, or a device with new
  groups, waits for them; a renewal uses the existing entitlement and needs no quorum. A signature is valid for
  1.5 × `max_replica_staleness` (by default the outage budget; at most 30 days), and the voters sign again when
  less than 1.25 × is left: a node without quorum renews until its state is stale, as before.
- The switch is in the cluster manifest, because the signer trusts only it, not its server. A new network
  (`server init`) has it on. A network from a release before 0.18: upgrade all server nodes first, then turn it on
  (critical; with an offline root, with the root key):

  ```sh
  magrathea admin node entitlements on        # -root-key <file> or -root-detached with an offline root
  ```

- The signer checks the manifests from the network fingerprint in its directory
  (`/var/lib/magrathea-signer/network-fingerprint`). At its first start, the signer copies it from `node.json` of
  the node, only when it has none. Safer: give it explicitly, so that a server that is already compromised at the
  upgrade can not give another one: `magrathea signer -fingerprint <hex>`, or in NixOS
  `services.magrathea.server.networkFingerprint`.
- Limits: the protection needs two or more voters (with one voter, that node is the majority;
  `admin node list` and `magrathea status` warn). It does not stop an attacker with root on a node (then the key of
  its CA is open). Without the signer (the key files of a lab), there is no check.
- No legacy mode: the signer issues a certificate only with its network fingerprint and a
  verified manifest (the kept one, or the chain of the request). Without them, or with a kept manifest that it can
  not read, it refuses. When a verified manifest required the entitlements, the signer keeps a mark
  (`/var/lib/magrathea-signer/entitlements-required`) and requires them also after the loss of the kept manifest.
- The time and the lifetimes: the signer takes the time of a certificate and of its issue log from its own clock.
  When all server nodes have release 0.24 or later, the entitlements have the longest lifetime of the
  certificates (from the profile, or the defaults; 30 days for a server node; the authorization of an unmanaged
  device), and the signer refuses a longer certificate.

Tested in the VM test `e2e-basic` (a new network; the update of a network of release 0.30 or older to the signer without
the legacy mode is not in the current tests): the pinned fingerprint, the renewals with entitlements, and the refusal of
a request of the server process without an entitlement. The refusals (no pin, no verified manifest, the mark, the
lifetimes, the repair) are tested in the unit tests of the signer.

#### A signer that refuses

`admin node list` (and the web GUI and MCP) shows "the signer of n2 refuses certificates: …" with the reason;
the TUI shows it in its status line. Each
node reports the state of its signer at the start and each 5 minutes. When the signer lost its network fingerprint,
set it again as root, from the fingerprint of `admin node list` (as at `server join`):

```sh
sudo systemctl stop magrathea-signer
sudo magrathea signer -repair-fingerprint 033bc0c0…   # the network fingerprint (64 hex digits)
sudo systemctl start magrathea-signer
```

There is no way back to the legacy mode. A kept manifest that the signer can not read: remove
`/var/lib/magrathea-signer/manifest.pb`; the next certificate brings the chain again (the mark stays).

## Certificate checks

Each node checks the certificates of the other nodes: their groups and lifetimes against the state, and the
certificates that it sees in its tunnels against the issue logs. A difference shows in `node list` as
"Certificate anomaly". Examine the node that issued the certificate.

The signer gives each certificate the next number and signs the line of its
issue log with the node key. The server process can not make or change such a line. The cluster reports these
anomalies:

- A missing number: the signer issued a certificate that the issue log of the server does not have. Two
  certificates at the same time can come in the other sequence: a missing number becomes an anomaly only when a line
  that is 10 minutes newer (by the clock of the signer) came. The late line resolves the anomaly. A crash of the
  server between the issue and its log also gives a missing number.
- A number that came before (for example, a signer that a backup restored), a line that is not correct, and a
  certificate without a line from a node that sent lines.

A node can keep back its newest lines: this is not a gap that the cluster can see. The metric
`magrathea_issue_log_last_line_seconds{issuer}` shows the time since the newest line of each node, and the alert
`MagratheaIssueLogSilent` fires when a node sends no line for a day while other nodes issue certificates. A node
that the devices do not use also sends few lines (its own certificate: each 7.5 days).

## Backup

The automatic backups to the spool folder, S3 and WebDAV: refer to [Backups](backups.md). An owner can also make an
encrypted backup of the replicated state by hand. First set the age
recipients (risk critical: a holder of a recipient key can read the whole state, also the credentials). With two or
more owners, a second owner must approve the change (the [owner rule](changes.md#risk-classes-and-approvals)):

```sh
age-keygen -pq -o backup-key.txt                   # on an offline machine; keep the key offline
magrathea admin backup recipients "$(age-keygen -y backup-key.txt)"   # 1 to 8 recipients (age1pq1…)
magrathea admin backup -out state-2026-11-28.mgbackup   # an owner, with a step-up
```

The recipients are post-quantum age keys (`age1pq1…`; `age-keygen -pq` of age 1.3 or later): an encrypted backup
can be kept for a long time, and a quantum computer could later decrypt a backup to an X25519 key (`age1…`). When all
server nodes have the feature `check/pq-backup`, the network refuses X25519 recipients for a new setting. X25519
recipients that the network has from before still work, and `magrathea admin backup show` shows a warning until
you replace them. Until all server nodes have the feature (an update from an older release), the network accepts
only X25519 recipients: set the post-quantum keys after the update of the last server node. A file that is encrypted
to post-quantum keys needs age 1.3 or later to decrypt it.

The backup has the newest checkpoint of the state with the attestations of the voters, and the entries after
it; it has no keys of the nodes. When the network has no checkpoint yet (a new network), the node makes one first.
The audit log has each backup.

The file has a header before the encrypted data: the network, the node that made the file, the time, the revision,
the manifest chain, the attestations of the voters, and the hash of the encrypted data. The node signs the header. Check
a file without the age key, for example on the host of the backups (`-fingerprint`: the fingerprint of the network,
64 hex characters; `magrathea admin node list` shows it):

```sh
magrathea backup verify -fingerprint 033bc0c0… state-2026-11-28.mgbackup
# The header is good: network net_…, node n1 (nod_…), made 2026-11-28 03:00, revision 812, …
magrathea backup verify -fingerprint 033bc0c0… -identity backup-key.txt state-2026-11-28.mgbackup   # also the content
```

A changed or cut file, a file of another network, and a header without the attestations of a majority of the voters
fail. Without the key, `verify` does not see the content: the node that made the file signs that the data belong to
the header; `-identity` checks it. A file of a server node older than release 0.37 has no header (only the encrypted
data): `verify` refuses it, and the restore still reads it.

After the loss of all server nodes, restore the backup on a new host (it needs the offline root; the backup must
pass the check of the attestations of the voters):

```sh
sudo -u magrathea magrathea server recover -from-backup state-2026-11-28.mgbackup -identity backup-key.txt \
    -name n1 -endpoint n1.example.org -root-detached
```

Before it changes anything, the restore shows the network, the time, the revision and the node of the backup, and asks
for `yes` (`-yes` for a script): do not restore an old backup by mistake. A header that differs from the encrypted
content stops the restore.

The new node gets the state of the backup and new keys; the root signs the manifest with the new node as the only voter
and its NodeCert. The old nodes stay as non-voters: remove them later (`magrathea admin node remove`). A lost node with
the name of the new node gets the name `<name>-lost`. The credentials of all users go: each user sets them again; the
owner gets a new invitation (`owner.mgjoin`, valid for 24 hours). When the node feature `check/fixes-0.34` is enabled
(refer to [Upgrade](#upgrade)), the other values that the lost credential key sealed go too: the client secrets of the
IdPs (an admin sets them again: `magrathea admin idp put`), the refresh tokens of the OIDC users (a new login), and the
webhook with its waiting events (the owner sets it again).

Give the new node the endpoint of a lost node (the same DNS name or address in `-endpoint`): the devices know only
the endpoints of their manifest. When no node answers with the key of the manifest, a device asks these endpoints
for the manifest chain without the key check (at most each 5 minutes). It accepts only manifests that the chain
verifies (the root signs the manifest of the restore), and then uses the new key of the node.

## Recovery

When the quorum is lost permanently (for example, 2 of 3 voters are destroyed), stop the node with the newest data
and make it a new cluster with one voter. Then stop each other node and let it join:

```sh
sudo magrathea server recover -root-detached                       # shows the age of its data; asks; the root signs
sudo chown -R magrathea:magrathea /var/lib/magrathea-server        # the files of the node user
sudo -u magrathea magrathea server rejoin https://n1.example.org:4242   # on each other node
```

With an offline root, `-root-detached` writes the request of the root into the current directory (or
`-root-request-dir <dir>`) and waits for the path of the signature file of `magrathea root sign`; the root signs
before the recovery changes anything. Only for a lab: `-root-on-node -root-key <file>`.

Do not start an old node with its old data: it can make a second cluster with another old node. A
voter protects itself against this mistake: before its Raft starts, and each 5 minutes while it runs, it
asks the other nodes of its manifest for their manifest chain (with the pin of each node in its manifest, at most 10
seconds and 4 MiB) and checks the chain against the fingerprint. When a newer manifest makes it a non-voter or removes
it, the node does not start (or stops) its Raft, logs "an old voter", writes the file `stale-voter` with the reason into
its data directory, and stops with the exit code 78; systemd does not start it again while the file exists. A node that
started alone and made an old cluster with another old node refuses the log of the recovered cluster when it differs
from its own log in entries that it applied (the recovery increases the Raft term, so that the node sees the
difference): the node keeps its state, logs "a node sends a log that differs", and asks the other nodes for their
manifest at once (at most each 30 seconds). It stops in the same way when a newer manifest demotes it. A log that
differs alone does not stop a node: a compromised node could send one. Run `magrathea server rejoin` on it (rejoin
removes the file). `magrathea server recover` also removes the file: the recovered node is the new cluster.
The limits:

- The guard needs an offline root: without it, the recovery does not change the manifest.
- The node asks the nodes of its own (old) manifest. When none of them is in the recovered cluster (for example, all
  nodes of the recovered cluster have new addresses), it sees no newer manifest.
- When the node reaches no other node, it starts as before (else no node starts after a power failure of all nodes).
  When it sees the recovered cluster later, it stops at the next check.
- A voter that was demoted while it was stopped also stops at its start: run `magrathea server rejoin` on it too.

When old voters start together without the recovered cluster (for example during an outage of the network), two of
them can elect a leader of the old cluster. When the network is open again, the recovered cluster ends it: its leader
refuses the Raft connections of the old voters (they are non-voters in its manifest) and sends them its log. The old
voters refuse this log (it differs from their log), see the newer manifest, and stop with the file `stale-voter` and
the exit code 78 (tested in the VM test `cluster`); run `magrathea server rejoin` on each of them. Until then, an
agent does not use a node that is a non-voter in the newest manifest of the agent and serves an older manifest;
the changes that the old cluster accepted in this time are lost.

After `magrathea server rejoin` on a node that stopped as an old voter, start it again (systemd does not start a unit
again after the exit code 78; tested in the VM test `cluster`):

```sh
sudo systemctl reset-failed magrathea-server
sudo systemctl restart magrathea-server.path magrathea-server
```

Without an offline root, the cluster can not add nodes after a recovery until the old voters are back.

More server nodes are the protection against the loss of a host; a backup (refer to [Backup](#backup)) is the
protection against the loss of all of them.

## Upgrade

Upgrade the server nodes first, one after the other, then the devices. A new function that needs a new version of
the state machine works only when all active server nodes have it (the node gate). Until then, Magrathea refuses
the change and shows the old nodes. A function that was enabled once stays enabled: a node that you set back to
an older release stops until you upgrade it again. To see the functions after the base of the gate (release 0.15.0)
and the nodes that lack them:

```sh
magrathea admin features list
# Versions: server nodes: 0.19.0 ×2, 0.18.0 ×1; agents: 0.19.0 ×12, 0.18.0 ×3, unknown ×1
# Node features: 31 after the base of release 0.15.0, 30 enabled (they stay enabled)
#   enabled  cmd/39/1
#   waits    op/60 (lacking: n3 (0.18.0))
```

The list also has the versions: the server nodes by their reported version, and the
active devices by the agent version of their last status report ("unknown": no report yet), and each enabled
feature by name. An enabled feature is the ratchet: it stays enabled. The same view is in the web GUI (Advanced,
Versions and the feature gate), the TUI (tab 9, Features) and MCP (`get_features`). The device list shows the
agent version of each device: `(agent 0.19.0)` in `admin device list`.

A frontend that is newer than the server nodes (for example, a device that updated first) can use a call that the
nodes do not have yet. All frontends then show `the server nodes are older than this frontend:
upgrade the server nodes first (<call>)`, not the raw error `unimplemented: 404 Not Found`. On the page Advanced of the
web GUI, only the sections of the missing calls (the identity providers, the edge) show this note; the other
sections load. The page Devices hides the access requests.

### Device features

Some changes also need the new agent on the devices: a device feature. The
servers make the old format until enough devices have the new agent, then they stop it:

1. **waiting**: all server nodes have the feature, and the agents report it. When the quota of the active devices
   (default 90 %) has it, the notice starts. The quota counts the active devices with a report in the last 30
   days.
2. **notice**: the grace period (default 10 days) starts. The old devices tell their users to update (`magrathea
   status`, the TUI, the web GUI, the Android app), and the alert `MagratheaDeviceFeatureDeadline` fires 3 days
   before the end when devices lack the feature. `features list` shows the devices that lack the feature.
3. **enabled**: after the grace period, the server nodes stop the old format. A device without the feature gets no
   new certificate; it operates until its certificate expires (its outage budget), then it drops out until it
   updates. Enabled stays.

The time of the steps is the time that a majority of the voters signed (their freshness statement, each hour), not
the clock of one node. The settings and the controls:

```sh
magrathea admin features settings -quota 80 -grace 14d   # high
magrathea admin features hold device/<name> on            # stop the phases of a feature (high); off: continue
magrathea admin features enable device/<name>             # at once, without the quota and the grace (critical)
```

The first device feature is `device/consent` (the agent shows the documents, [Documents](consent.md)). It goes through
the phases as each device feature, also in a network without documents: when the quota of the devices reports it, the
notice starts, and after the grace period a device with an agent older than 0.35 (also an Android app older than 0.35)
gets no certificate. Update all devices within the grace period, or hold the feature (`magrathea admin features hold
device/consent on`, high) until they have the update.

## Server nodes as participants

A server node is not a device, but it can be in the policy: `node:<name>`, or groups of the node
(`magrathea admin node groups n1 services`). Refer to [Policy](policy.md#server-nodes-in-the-policy). The host of a
server node also resolves the overlay zone ([Overlay DNS](dns.md)), and a server node can be a gateway or an exit
node ([Routing](routing.md#a-server-node-as-a-gateway-or-an-exit-node)).

## New endpoints of a node

A server node can get new public endpoints (for example a new address or a new DNS name):

```sh
magrathea admin node endpoints -endpoint vpn2.example.org -overlap 7d n1   # critical; a root: -root-detached
```

The ports stay (`-nebula-port` and `-api-port` change them). The next manifest has the new endpoints (the voters
sign it; with an offline root, the root too), and new join files have the new API endpoint. The old endpoints
stay in the configuration of the hosts for the overlap (default 7 days, at most 90; `0`: at once), so that a host
that was offline for some days still finds the node: keep the node reachable at the old endpoints until then. The
end of the overlap uses the time of the state (the newest command of the cluster), so all nodes give the same
configuration. The change is not reversible with `change rollback`; give the old endpoints again.

In the web GUI: Advanced, "Actions" of the node, "New public endpoints" (the hosts, the ports, the overlap). With an
offline root, the page shows the command with `-root-key`.

## Relays

A server node can be a Nebula relay. Two devices behind NAT that can not make a
direct tunnel (for example a phone behind a carrier NAT and a host behind a home router) then connect through the
relay. The relay forwards only encrypted packets, but it carries the traffic and sees which devices talk to each
other. Thus, no node is a relay by default; select the nodes:

```sh
magrathea admin node relay n1 on     # risk high; off: medium (devices behind NAT can lose their connection)
magrathea admin node list            # "relay" after the groups
```

The devices get the relays in their configuration and use them when a direct tunnel is not possible. A device
accepts only server nodes of the network as relays. The client setting `relay.use off` (rule `advanced`) stops the
use on one device: the device does not use the relays, and the other devices do not reach it through them
([Client settings](client-settings.md)). The VM test `relay` tests two clients behind NAT routers that block a
direct tunnel.

### Direct paths first

A relay is the fallback: the devices use a direct tunnel when it is possible. Each managed
device (Linux and Android) has hole punching on (`punchy.punch` and `punchy.respond` of Nebula, without a delay):
when a host starts a handshake, the lighthouse tells the peer, and the peer sends a packet back at once. This packet
opens the stateful firewall of the peer (for example the firewall of NixOS) and a simple NAT, so that the direct
handshake gets through before the relay answers. Thus two hosts in one LAN with the firewall of NixOS use a direct
tunnel.

- The client setting `punchy off` (rule `advanced`) turns it off on a device, for a network that does not permit
  the punch packets. The punch packets are not authenticated and open nothing in Magrathea.
- NixOS: `services.magrathea.agent.nebulaPort` (a fixed port) and `services.magrathea.agent.openFirewall` (the
  source networks, for example `[ "192.168.178.0/24" ]`) open the port of a device for its LAN: a direct tunnel
  without hole punching ([Installation](../installation.md)). Other systems: the client setting `listen.port` and
  a rule of the local firewall.
- A tunnel that started through a relay stays on the relay until its next handshake (Nebula does not change it to
  direct).
- When the hosts are behind a NAT that changes the port for each destination (a symmetric NAT, for example many
  carrier NATs), no direct path is possible, and the relay carries the tunnel.
- Tested: the VM test `direct-paths` (two clients in one LAN, each behind the firewall of NixOS, with a random
  port, and the relay n1: the tunnel between them is direct).
- The addresses that a device reports to the lighthouses (the peers try each of them): the addresses of its
  interfaces, also the private IPv4 addresses and the IPv6 ULAs (a direct path in the same local network). Not
  reported: the addresses of the interfaces of containers and virtual machines (`docker*`, `br-*`, `veth*`,
  `virbr*`, `vnet*`, `cni*`, `flannel*`, `cali*`, `podman*`, `lxcbr*`, `lxdbr*`, `vboxnet*`, `vmnet*`) and of the
  Nebula interface, link-local addresses, and NAT64 addresses (`64:ff9b::/96`) of a private or link-local IPv4
  address. On a network without IPv6, a try to an IPv6 address of a peer fails at once; `magrathea nebula` logs it
  at the level `debug`, not as an error.
