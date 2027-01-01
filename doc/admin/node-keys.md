# The keys of a server node

This page tells the admin of server nodes how to keep the offline root key, how to sign the CA rotation, how the keys of
a node are protected, and how to rotate them. For the operation of the cluster, refer to
[Server nodes](server-nodes.md).

## The offline root key on your own machine

The offline root key confirms the server nodes and break-glass approvals. Make it, and sign its requests, on the
machine of the admin, not on a server node. **The root key never goes to a server node.**

1. Make the key. The command asks for a passphrase two times and prints the public key (`MGK1:…`):

   ```sh
   magrathea root init -out magrathea-root.key
   ```

2. Show the public key again when you need it (for example for `magrathea-server-init -root-pub`):

   ```sh
   magrathea root pub -root-key magrathea-root.key
   ```

3. Make a backup of the key (below).

**Keep a backup of the root key.** You can not make it again. Without it, you can not restore a backup of the network
([Restore from a backup](recovery.md#restore-from-a-backup)), and after a recovery the cluster can not add server
nodes. Keep the key file and its passphrase in two places, offline and apart (for example two USB drives in two safes;
the passphrase on paper or in a password manager). Check a copy with `magrathea root pub -root-key <the copy>`: it
shows the same `MGK1:…`.

### Sign a request of the root

A command that needs the root takes `-root-key <file>` (the key is on this machine) or `-root-detached`. The diagram
shows the flow with `-root-detached`:

```mermaid
sequenceDiagram
    participant C as Command (server node or admin device)
    participant R as Machine with the root key
    Note over C: Write the request (.mgroot), wait
    C->>R: Copy the request
    Note over R: magrathea root sign: shows the request, asks
    R-->>C: Copy the .sig file back
    Note over C: Check the signature, then continue
```

The command writes the request into the current directory, or into `-root-request-dir <dir>`. Sign it on the machine
with the root key:

```sh
magrathea root sign -root-key magrathea-root.key root-request-1.mgroot
```

Check what `root sign` shows before you sign (for a manifest: its version, its nodes and the root).

The commands on a server node run as the user `magrathea`, so this user must be able to read the `.sig` file. `root
sign` writes mode 0644, and `scp` keeps it. A wrong path, an unreadable file or a wrong signature gives the reason and
the prompt again.

### Replace the root key

Replace the root when the key file can be lost or stolen. Do it while the old key still exists (critical):

1. Make a new key with `magrathea root init`.
2. Set it. The old root confirms the change, and the new root proves that its key exists:

   ```sh
   magrathea admin root set -new-root-pub MGK1:… -root-detached
   ```

   With `-new-root-key <file>` and `-root-key <file>`, the keys on this machine sign; else each root gets a request.

After the change, only the new root confirms. A network without a root gets its first root with the same command (the
voters and the new root sign).

When the old root is lost too, the network can not get a new root. It operates while it has its quorum. After a loss
of the quorum, the [recovery](recovery.md#recovery) also needs the root, and only a new network is possible.

## The rotation of the CA of a node

The CA of a server node is valid for 2 years, and the node rotates it automatically. Without an offline root, the
voters sign the new CA, and you do nothing. With an offline root, sign the new CA when `node list` shows "a new CA
waits for signatures" (risk high):

```sh
magrathea admin node rotate-ca -root-detached n1     # or -root-key /media/usb/magrathea-root.key
```

Prometheus has the alert `MagratheaCARotationWaiting` after one day of waiting. The diagram shows the steps of a
rotation:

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

The defaults and the limits:

- The node makes the new CA on its host (`keys/ca-proposed.key`). `node list` shows "next CA until …" while both CAs
  are in the bundle.
- The overlap is the longest certificate lifetime in the network (the profiles, the unmanaged devices, the node
  certificates; at least the 90 days of the bootstrap certificates), from the acceptance of the manifest. Then each
  device in use has the new CA.
- Until the next rotation, the expired CA can stay in the bundle; Nebula logs a warning for it.
- An [unmanaged device](unmanaged-clients.md) gets the new CA only with its next renewal (`unmanaged renew`). Its
  maximum lifetime is part of the overlap.

`node list` (and the TUI, the web GUI and MCP) warns when the newest CA of a node ends in less than 150 days (the
rotation did not occur), and urgently in the last month. Examine the log of the node. The Prometheus alerts are
`MagratheaCAExpiresSoon` and `MagratheaCAExpiresVerySoon` (`contrib/monitoring/`). Near the end, the node issues
certificates with shorter lifetimes; after the end, none. Without a rotation, replace the node: add a new node, then
remove the old one ([Add a node](server-nodes.md#add-a-node), [Voters](server-nodes.md#voters)).

## The keys of a node

A server node has two keys:

- the node key: its identity (the TLS pin, and the signatures of its commands, sessions and join descriptors). Each
  day, the node key signs a new TLS key; the clients still pin the node key.
- the vote key: only its votes on the cluster manifest.

The keys and the CAs of the node are in a separate process, `magrathea signer`: its own user `magrathea-signer`, no
network, and a socket that only the server node can use. It signs only the fixed purposes of each key, makes the
certificates itself, and writes each certificate into its issue log (`/var/lib/magrathea-signer/issued.log`). A
wrapping key in a systemd credential (sealed with the TPM when the host has one) encrypts its key files
(`/var/lib/magrathea-signer/keys/`): **a copy of the directory is of no use on a different host. Do not back up the
signer; replace a lost node** ([Recovery](recovery.md#recovery)).

The server process has its own keys in `/var/lib/magrathea-server/keys/`: the credential key (only on a credential
node), the share key of the node, the Nebula key of the node and the keys of its [WireGuard bridges](wireguard.md).
Two wrapping keys in systemd credentials encrypt them (the files `*.enc`). **The Nebula process of the node and the
bridges get only the wrapping key of the Nebula and bridge keys, so they can not open the credential key. The signer
can not open the keys of the server process.**

This page gives the commands and the protections of Linux. On OpenBSD and FreeBSD the signer has its own user, but no
sandbox and access to the network, and the wrapping key is a file: refer to
[A server node on OpenBSD or FreeBSD](../installation/bsd.md#a-server-node-on-openbsd-or-freebsd) and its procedures.

### Key protection

Each node reports how it keeps the wrapping keys of its keys: the weaker value of the signer and of the server
process. `admin node list` (and the web GUI and MCP, the field `key_protection`) shows it, and warns for `host`,
`file` and `none`: root and a copy of the disk have the keys.

| Value | Meaning | Action |
|-------|---------|--------|
| `credential` | A systemd credential, sealed with the TPM and the host key. | None. |
| `host` | A systemd credential, sealed only with the host key (the host has no TPM, for example a virtual server). | Encrypt the disk of the node. |
| `file` | Files of the users of the node (OpenBSD and FreeBSD). | Encrypt the disk of the node. |
| `none` | Plain key files: a node without the signer process, or a server process with `-allow-plain-keys`. | Only for a lab or an emergency. Encrypt the disk. |

A node can also report `none` for a short time, while the Nebula of the node waits to accept its encrypted key. When
the values of the signer and of the server process differ, the server process logs both at its start ("key
protection of the node").

**The value is the report of the node itself: information, not a control.**

### Start and errors

`magrathea server init`, `server join` and `server recover -from-backup` write plain key files. At each start, before
it uses a key, the server process encrypts each plain key file and removes the plain file.

- A unit without the credentials stops with "no wrapping keys".
- `magrathea server run -allow-plain-keys` starts with plain key files (a lab, an emergency). The node logs a warning
  at each start and reports `none`.
- An encrypted key file without its wrapping key, or one that the wrapping key does not open, always stops the
  start. The node never makes a new key in its place.
- `magrathea server -make-wrapping-keys` refuses to make a new credential while encrypted key files are there,
  because a new key can not open them.
- When a plain file and an encrypted file have different keys, the node does not start and names both files
  ([Runbooks](runbooks-server-nodes.md#two-key-files-with-different-keys)).
- The loss of the TPM or of a credential file is the loss of the node
  ([Runbooks](runbooks-server-nodes.md#the-wrapping-keys-of-a-server-node-are-lost)).
- At its first start, the signer moves the key files of the node into itself (from
  `/var/lib/magrathea-server/keys/`). Such key files that appear there later stay, and the signer logs a warning: the
  server process does not write them, so check the node.

### The limits

On the disk:

- Without a TPM, the host key of systemd is a file on the same disk (`/var/lib/systemd/credential.secret`): a copy of
  the full disk still opens the keys. Use disk encryption on each credential node without a TPM.
- On OpenBSD and FreeBSD the wrapping keys are files of the server user in `/var/db/magrathea-server-keys/` (0700),
  not in the data directory. Do not put this folder into a backup of the host.
- Between `server init`, `server join` or `server recover -from-backup` and the first start of the unit, the key
  files are plain.
- `owner.mgjoin` (the one-time invitation of the owner) stays a plain file. Delete it after the owner joined.
- Old copies keep the old keys: a disk, a snapshot or a file backup of a node from before the encryption opens the
  secrets of today, because the keys stay the same. Refer to
  [the upgrade from 0.55 or older](server-nodes.md#upgrade-from-055-or-older).

In operation:

- The seal has no condition on the boot state: a stolen server with its TPM opens the keys when it starts. Magrathea
  seals with no PCR (`--tpm2-pcrs=`).
- Root on the running node can read the keys.
- The nonces of signed requests (the replay protection) are only in memory: after a restart of the node, a captured
  request can be sent again within its time window of some minutes. The requests that change the state have a time
  and a seal that the state machine checks again.

### The data of the node

**The other data of the node are not encrypted at rest:** `/var/lib/magrathea-server` has the replicated state (the
users, the devices, the policy, the audit log) in plain SQLite files. The secrets in it are sealed to the credential
key: the TOTP seeds and the password hashes of the users, the data of the recovery codes, the client secrets and
refresh tokens of the IdPs, the webhook secret, and the secrets of the backup targets. Without the wrapping keys (the
TPM or the host), a copy of `/var/lib/magrathea-server` does not open them.

Do not use a file backup of `/var/lib/magrathea-server` to recover a node: it is of no use without the credentials of
the same host. Use `magrathea admin backup` ([Backup](recovery.md#backup)); its backups do not contain the credential
key.

### Rotate the keys of a node

Rotate the keys of a node after a suspected compromise, or when `node list` warns that they are older than 2 years
(risk high):

1. Make the new keys. The node makes them and proposes them:

   ```sh
   magrathea admin node rotate-keys n2
   ```

2. Only with an offline root: `node list` shows "new keys wait for signatures". Sign the proposed keys:

   ```sh
   magrathea admin node rotate-keys -root-detached n2
   ```

   Without an offline root, the voters sign the new keys automatically.

3. The node starts again with the new keys. The sessions that the node issued end: log in again (`magrathea login`).

For 30 days, the node also shows its old TLS identity, so that devices with the old pin connect and get the new
manifest. `rotate-keys` makes a new node key and a new vote key in the signer; it does not make a new Nebula key or a
new share key.

A Kubernetes Service with the identity of the caller stops for some minutes after the rotation or the removal of a node:
refer to [The identity of the caller](kubernetes-caller-identity.md#the-identity-of-the-caller). The same is true for a
TCP backend with the signed identity on a host ([A backend on the host of the
proxy](service-identity.md#a-backend-on-the-host-of-the-proxy)).

## Entitlements

**Entitlements stop one compromised node from minting certificates.** Without them, an attacker who controls
`magrathea server` on one node can get a certificate for each device, address and group. With them, the signer issues
only with an **entitlement**: the name, the addresses, the groups and the Nebula key of the device or node, signed by a
majority of the voters. A compromised server process can then only ask for what the state already gives. A new network
(`server init`) has them on. The diagram shows who signs and where the signer checks:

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
  entitlement and needs no quorum.
- A signature is valid for 1.5 × `max_replica_staleness` (by default the outage budget; at most 30 days). The voters
  sign again when less than 1.25 × is left. Thus a node without quorum renews until its state is stale.
- The entitlement has the longest certificate lifetime (from the profile or the defaults; 30 days for a server node;
  the authorization of an unmanaged device). The signer refuses a longer certificate, and takes the time of a
  certificate and of its issue log from its own clock.
- The switch is in the cluster manifest, because the signer trusts only the manifest, not its server process.
- The signer checks the manifests from the network fingerprint in `/var/lib/magrathea-signer/network-fingerprint`.
  At its first start, when it has none, it copies it from `node.json` of the node. It is safer to give it explicitly,
  so that a server process that is already compromised at the upgrade can not give a different one: `magrathea signer
  -fingerprint <hex>`, or in NixOS `services.magrathea.server.networkFingerprint`.
- There is no legacy mode: the signer issues a certificate only with its network fingerprint and a verified manifest
  (the kept one, or the chain of the request). Without them, or when it can not read the kept manifest, it refuses.
  When a verified manifest required the entitlements, the signer keeps a mark
  (`/var/lib/magrathea-signer/entitlements-required`) and requires them also after the loss of the kept manifest.

The limits: the protection needs two or more voters (with one voter, that node is the majority; `admin node list` and
`magrathea status` warn). It does not stop an attacker with root on a node (the CA key is then open). Without the
signer (the key files of a lab), there is no check.

### A signer that refuses

`admin node list` (and the web GUI and MCP) shows "the signer of n2 refuses certificates: …" with the reason; the TUI
shows it in its status line. Each node reports the state of its signer at the start and each 5 minutes.

- When the signer does not run, refer to
  [the runbook](runbooks-certificates.md#the-signer-of-a-node-does-not-run): it has the time until the certificates
  end.
- When the refusal names the file `manifest-chain.pb`, remove this file in `/var/lib/magrathea-signer`. The next
  certificate brings the chain again (the mark stays). The signer keeps the newest manifest chain and verifies it from
  the network fingerprint at each use.
- When the signer lost its network fingerprint, set it again as root, with the fingerprint from `admin node list` (as
  at `server join`):

  ```sh
  sudo systemctl stop magrathea-signer
  sudo magrathea signer -repair-fingerprint 033bc0c0…   # the network fingerprint (64 hex digits)
  sudo systemctl start magrathea-signer
  ```

There is no way back to the legacy mode.

## Certificate checks

Each node checks the certificates of the other nodes: their groups and lifetimes against the state, and the
certificates in its tunnels against the issue logs. `node list` shows a difference as "Certificate anomaly".
Examine the node that issued the certificate.

The signer gives each certificate the next number and signs its issue log line with the node key. The server process
can not make or change such a line. The cluster reports these anomalies:

- A missing number: the signer issued a certificate that is not in the issue log of the server process. Two concurrent
  certificates can come in the other sequence, so a missing number becomes an anomaly only after a line that is 10
  minutes newer (by the clock of the signer). The late line resolves the anomaly. A crash of the server process
  between the issue and its log also gives a missing number.
- A number that came before (for example, from a signer that a backup restored), an incorrect line, and a
  certificate without a line from a node that sent lines.

A node can keep back its newest lines; the cluster can not see this gap. The metric
`magrathea_issue_log_last_line_seconds{issuer}` shows the time since the newest line of each node. The alert
`MagratheaIssueLogSilent` fires when a node sends no line for a day while other nodes issue certificates. A node that
the devices do not use also sends few lines (its own certificate: each 7.5 days).

## Networks with older server nodes

- A node from before release 0.14 has no vote key until a rotation of its keys.
- A credential that a release before 0.56 made with an older systemd can be bound to PCR 7 (the Secure Boot state):
  an update of the Secure Boot keys then makes it unreadable.
- A network from a release before 0.18 has no entitlements. Upgrade all server nodes, then turn them on (critical):
  `magrathea admin node entitlements on` (`-root-key <file>` or `-root-detached` with an offline root).
- The entitlements have the longest certificate lifetime only when all server nodes have release 0.24 or later.
- The update of a network of release 0.30 or older to the signer without the legacy mode is not tested.
- The warnings about `host`, `file` and `none` in `admin node list` need the feature `check/key-protection` on all
  server nodes.
- A signer of an older release keeps the file `manifest.pb`: when a refusal names it, remove it as `manifest-chain.pb`
  above.
