# Backup and recovery of server nodes

This page tells an owner how to make a manual backup of the state of the network and how to restore it, and tells the
admin of server nodes how to recover the cluster after the loss of the quorum. More server nodes protect against the
loss of a host; a backup protects against the loss of all of them.

## Backup

For the automatic backups (spool folder, S3, WebDAV), refer to [Backups](backups.md). An owner can also make an
encrypted backup of the replicated state manually.

Before you start, you must have:

- the role `owner` and a step-up;
- age 1.3 or later (`age-keygen -pq`);
- with two or more owners: a second owner who approves the recipients
  ([owner rule](changes.md#risk-classes-and-approvals)).

**The recipients are critical: a holder of a recipient key can read the whole state, also the credentials.**

1. On an offline machine, make the age key. Keep the key offline:

   ```sh
   age-keygen -pq -o backup-key.txt
   ```

2. Set the recipients (1 to 8 post-quantum age keys, `age1pq1…`; risk critical):

   ```sh
   magrathea admin backup recipients "$(age-keygen -y backup-key.txt)"
   ```

3. Make the backup:

   ```sh
   magrathea admin backup -out state-2026-11-28.mgbackup
   ```

4. Check the file. Without the age key (for example on the backup host), give the network fingerprint (64 hex
   characters, from `magrathea admin node list`). With `-identity`, the command also checks the content:

   ```sh
   magrathea backup verify -fingerprint 033bc0c0… state-2026-11-28.mgbackup
   magrathea backup verify -fingerprint 033bc0c0… -identity backup-key.txt state-2026-11-28.mgbackup
   ```

   The output of a good file starts with:

   ```text
   The header is good: network net_…, node n1 (nod_…), made 2026-11-28 03:00, revision 812, …
   ```

The audit log records each backup.

### What a backup has

The backup has the newest checkpoint of the state with the attestations of the voters, and the entries after it. **It
has no node keys.** When the network has no checkpoint yet (a new network), the node makes one first.

The file has a header before the encrypted data: the network, the node that made the file, the time, the revision,
the manifest chain, the attestations of the voters, and the hash of the encrypted data. The node signs the header.

Without the key, `verify` checks the header (the chain, the node signature, the attestations) and that the encrypted
data are complete and not changed. It can not see the content: the node that made the file signs that the data belong
to the header. `-identity` also checks the content against the header. These files fail: a changed or cut file, a file
of a different network, and a header without the attestations of a majority of the voters.

### Post-quantum recipients

Use post-quantum age keys (`age-keygen -pq`), because you can keep a backup for a long time, and a quantum computer
could later decrypt a backup to an X25519 key (`age1…`). The network refuses X25519 recipients in a new setting.
Existing X25519 recipients still work; `magrathea admin backup show` warns until you replace them. To decrypt a file
for post-quantum keys, use age 1.3 or later.

## Restore from a backup

After the loss of all server nodes, restore the backup on a new host.

Before you start, you must have:

- the offline root key ([The offline root key](node-keys.md#the-offline-root-key-on-your-own-machine));
- the backup file and its age key;
- a new host, installed as a server node, without a network ([Installation](../installation.md)).

Give the new node the endpoint of a lost node (the same DNS name or address in `-endpoint`): the devices know only the
endpoints of their manifest.

1. Restore the backup. The root signs the new manifest:

   ```sh
   sudo -u magrathea magrathea server recover -from-backup state-2026-11-28.mgbackup -identity backup-key.txt \
       -name n1 -endpoint n1.example.org -root-detached
   ```

2. Before it changes anything, the restore shows the network, the time, the revision and the node of the backup. Make
   sure that it is the correct backup, not an old one, and type `yes` (`-yes` for a script). When the header differs
   from the encrypted content, the restore stops.
3. Start the units of the node:

   ```sh
   sudo systemctl start magrathea-signer.path magrathea-server.path magrathea-server-nebula.path
   ```

4. Check that the node answers: `curl -sk https://127.0.0.1:4242/healthz`.
5. Copy the new invitation of the owner (`/var/lib/magrathea-server/owner.mgjoin`, valid for 24 hours) to a device of
   the owner, and join it ([Join a device](../user/join.md)).
6. Do the actions after the time of the backup again (below).
7. Remove the old nodes: `magrathea admin node remove <name>`.

**The changes after the time of the backup are not in the restored state.** A device that was revoked or suspended
after it is active again, a removed or disabled user is back, and an unmanaged device whose end was after it works
again. The token of a gatekeeper or a proposer that you rotated or revoked after it is valid again, and the later
verdicts of the gatekeepers are lost. Do these actions again directly after the restore: refer to
[the runbook](runbooks-backups-and-services.md#after-a-restore-from-a-backup).

What changes with the restore:

- The new node gets the state of the backup and new keys. The root signs the manifest with the new node as the only
  voter.
- The old nodes stay as non-voters. A lost node with the name of the new node gets the name `<name>-lost`.
- The credentials of all users are lost: each user sets them again.
- The other values that the lost credential key sealed are lost too: the client secrets of the IdPs (an admin sets them
  again: `magrathea admin idp put`), the refresh tokens of the OIDC users (a new login), and the webhook with its
  waiting events (the owner sets it again).
- When no node answers with the key of the manifest, a device asks the endpoints of its manifest for the manifest
  chain without the key check (at most each 5 minutes). It accepts only manifests that the chain verifies (the root
  signs the manifest of the restore), and then uses the new node key.

## Recovery

When the quorum is lost permanently (for example, 2 of 3 voters are destroyed), make the node with the newest data a
new cluster with one voter. Then let each other node join it. With an offline root, the root signs before the recovery
changes anything (only for a lab: `-root-on-node -root-key <file>`).

1. Stop each server node: `sudo systemctl stop magrathea-server.path magrathea-server`.
2. On the node with the newest data (here `n1`), recover, and start it. The command shows the age of its data and
   asks; then the root signs:

   ```sh
   sudo magrathea server recover -root-detached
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

Without an offline root, the cluster can not add nodes after a recovery until the old voters are back.

### Old voters

**Do not start an old node with its old data:** it can make a second cluster with a different old node. A voter
protects itself against this mistake. Before its Raft starts, and each 5 minutes while it runs, it asks the other nodes
of its manifest for their manifest chain (with the pin of each node in its manifest; at most 10 seconds and 4 MiB) and
checks the chain against the fingerprint. When a newer manifest makes it a non-voter or removes it, the node:

- does not start (or stops) its Raft, and logs "an old voter";
- writes the file `stale-voter` with the reason into its data directory;
- stops with the exit code 78. systemd does not start it again while the file exists.

To start such a node, run step 3 of the recovery on it. `magrathea server rejoin` removes the file;
`magrathea server recover` also removes it, because the recovered node is the new cluster.

A node that started alone and made an old cluster with a different old node refuses the log of the recovered cluster
when it differs in entries that the node applied (the recovery increases the Raft term, so the node sees the
difference). The node keeps its state, logs "a node sends a log that differs", and immediately asks the other nodes for
their manifest (at most each 30 seconds). When a newer manifest demotes it, it stops as above. A different log alone
does not stop a node, because a compromised node could send one.

Old voters that start together without the recovered cluster (for example during a network outage) can elect a leader
of the old cluster. When the network is open again, the recovered cluster ends it: its leader refuses the Raft
connections of the old voters (non-voters in its manifest) and sends them its log. The old voters refuse this log, see
the newer manifest, and stop with the file `stale-voter` and the exit code 78. Run `magrathea server rejoin` on each of
them. Until then, an agent does not use a node that is a non-voter in the newest manifest of the agent and serves an
older manifest. **The changes that the old cluster accepted in this time are lost.**

The limits of the guard:

- The guard needs an offline root; without it, the recovery does not change the manifest.
- The node asks the nodes of its own (old) manifest. When none of them is in the recovered cluster (for example, all
  its nodes have new addresses), it sees no newer manifest.
- When the node reaches no other node, it starts (else no node starts after a power failure of all nodes). When it
  sees the recovered cluster later, it stops at the next check.
- A voter that was demoted while it was stopped also stops at its start: run `magrathea server rejoin` on it too.

## Networks with older server nodes

- Until all server nodes have the feature `check/pq-backup` (an update from an older release), the network accepts
  only X25519 recipients. Set the post-quantum keys after the update of the last server node.
- A backup file of a server node older than release 0.37 has no header (only the encrypted data): `verify` refuses it,
  but the restore reads it.
- The restore loses the client secrets of the IdPs, the refresh tokens and the webhook only when the node feature
  `check/fixes-0.34` is enabled ([Upgrade](server-nodes.md#upgrade)).
