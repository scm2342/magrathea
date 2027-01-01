# Runbooks: server nodes

This page has the runbooks for the server nodes: a compromised server node, the quorum, the disk, the state machine, the
checkpoints, the load of the API and the key files of a node. The common rules of all runbooks are in
[Runbooks](runbooks.md): the login, the step-up, the approvals, and the table of the alerts.

## A compromised server node

Signs: an alert `MagratheaIssueAnomaly`, a "Certificate anomaly" in `magrathea admin node list`, a report of the
host. The alert `MagratheaSecurityAlert` has many kinds: [the alerts](runbooks.md#the-alerts) give the section of
each kind.

One node can not issue certificates alone (the entitlements), and the devices apply a configuration only when a
second node agrees. Still, remove the node fast:

1. Stop the services of the node on its host, or isolate the host.
2. When it is the only credential node (`magrathea admin node list`), first give the role to a clean node:
   `magrathea admin node credentials <clean node> on`. The removal of the last credential node is refused.
3. Remove the node (critical; with an offline root, the root signs):
   `magrathea admin node remove [-root-key <file> | -root-detached] <name>`.
4. When it was a credential node, change each secret that is sealed to the credential key:
   - Ask the users to change their passwords and TOTP secrets (`magrathea credential password`,
     `magrathea credential totp`).
   - Make new client secrets at the IdP and set them (`magrathea admin idp put …`).
   - Make a new SCIM token (`magrathea admin idp scim-token <idp>`).
   - Set the webhook with a new secret (`magrathea admin webhook put …`).
   - Make new secrets at the backup targets and set them
     (`magrathea admin backup target put <name> -secret-file <file>`).
   - End the refresh tokens at the IdP; the OIDC users then log in again.
5. Examine the issue logs: `magrathea admin node list` (the anomalies) and the certificates of the node (refer to
   [Certificate checks](node-keys.md#certificate-checks)).
6. Install the host again from a clean image and add it as a new node (refer to
   [Add a node](server-nodes.md#add-a-node)).

Check: `magrathea admin node list` has no anomaly and no line of the removed node.

**A removed credential node could read each secret that is sealed to the credential key**: the credentials, the
client secrets of the IdPs, the refresh tokens, the webhook and the secrets of the backup targets. The removal makes a
new credential key, but the old secrets stay known to the removed node: thus step 4.

After the removal (and after `magrathea admin node rotate-keys`), a Kubernetes Service with the identity of the caller
can refuse connections for some minutes (refer to
[The identity of the caller](kubernetes-caller-identity.md#the-identity-of-the-caller)).

## The loss of the quorum

Signs: the alert `MagratheaNoQuorum`; changes fail ("no leader").

The devices keep their tunnels. The nodes renew from their copy of the state for `max_replica_staleness` (refer to
[Without quorum](server-nodes.md#without-quorum)).

1. Start the voters that are down. Most outages end here.
2. When voters are destroyed and can not come back, follow [Recovery](recovery.md#recovery) (`magrathea server
   recover` on the node with the newest data; with an offline root, the root signs).
3. Run `magrathea server rejoin` on each old voter that comes back (refer to [An old voter](#an-old-voter)).

Check: `magrathea admin node list` shows a leader, and a change passes (for example `magrathea admin group create
test`, then remove the group).

### With a short confirmation limit

With a confirmation limit of 24 hours or shorter (refer to [Idle devices and network
access](network-access.md#a-short-limit-a-login-each-work-day)), the loss of the quorum also stops the devices:

- **The effect.** The users can not start a new network access. The login tells them "The server nodes can not start
  your network access now (no quorum). Try again later.", and their devices stop at the end of the network access.
  The devices of the admins stop too. The counter
  `magrathea_device_confirmations_total{result="failed", reason="no-quorum"}` shows the failed logins.
- **Before an outage: keep a path to the server nodes outside the overlay** (SSH on the underlay, a console). An admin
  who reaches the server nodes only through the overlay (for example SSH on an overlay address) loses this path after
  at most one limit. Or give the devices that you use for the repair a long value of their own
  (`magrathea admin device idle <device> -confirm 30d`, high).
- **During the outage**, tell the users through another channel (for example a status page). Without quorum, no
  change is possible.

When the outage is long, give the affected users a longer value after the quorum is back:

1. Make the value longer where the short limit is: `magrathea admin group idle contractors -confirm 7d` for a group,
   or `magrathea admin device idle-defaults -confirm-user-devices 7d` for the network default (critical). For single
   users: `magrathea admin user idle <login> -confirm 7d` (high). A longer group value does not help a user who is in
   a group with a shorter value: the shortest value of the groups wins.
2. After the outage, set the old values again: the same commands with the old value, and
   `magrathea admin user idle <login> -confirm inherit` for each user value. A user value wins over the groups and
   stays until you remove it. `magrathea admin user list` shows the layer of the effective limit of each user:
   `(user)` is a value of the user.

Check: `magrathea admin user list` shows the old limits.

Not tested: that a device after the end of its network access renews without a login after a longer value, and
the loss of the quorum with a short limit in a cluster (only unit tests with one server node).

## An old voter

Signs: a node does not start; its log has "an old voter"; the file `stale-voter` is in its data directory.

After a recovery, the node saw a newer manifest that makes it a non-voter or removes it. Do not delete the file to
start the node: this can make a second cluster.

1. On the node: `sudo -u magrathea magrathea server rejoin https://<a node of the recovered cluster>:4242`.
2. Start it again: `sudo systemctl reset-failed magrathea-server`, then
   `sudo systemctl restart magrathea-server.path magrathea-server` (tested in the VM test `cluster`).

Check: the node is a non-voter in `magrathea admin node list` and has the newest revision
(`curl -s http://127.0.0.1:9464/metrics | grep magrathea_revision` on both nodes).

## A full disk

Signs: the alert `MagratheaStateDiskLow` (before the disk is full); a node or a device logs write errors; a node stops;
the alert `MagratheaNodeDown`.

A server node stops when it can not write its state: this is correct, because a node must not skip a change. It
continues at the same change after the restart. All server nodes have a state of approximately the same size: when one
disk is full, examine the disks of the other nodes at once.

1. Free space on the host (old logs, other programs). Do not delete files in the data directories of Magrathea
   (`/var/lib/magrathea-server`, `/var/lib/magrathea-signer`, `/var/lib/magrathea`).
2. Restart the services of the node or of the device (`systemctl restart magrathea-server` or
   `magrathea-agent`).
3. If more than one server node stopped: make space on each of them, and restart one after the other. The network has
   quorum again when a majority of the voters runs. The tunnels of the devices continue in this time.

Check: `magrathea admin node list` shows the node, and its revision is the same as on the other nodes.

## The state machine stopped

Signs: the alert `MagratheaFSMStopped`; the node stops, and its log has "the state machine stopped" and
"fsm: unknown command type or version".

Another node has a newer release. Upgrade this node to the release of the others (refer to
[Upgrade](server-nodes.md#upgrade)).

Check: the alert ends, and the revision of the node is the same as on the other nodes.

## A checkpoint fails or a snapshot is refused

Signs: the alert `MagratheaCheckpointFailed` or `MagratheaSnapshotRefused`.

A server node makes a checkpoint of its state at intervals. A node that was away for a long time gets the newest
checkpoint of another node as a snapshot, and backups use it too.

- `MagratheaCheckpointFailed`: the log of the node has "checkpoint of the state" with the error. Most times the disk is
  full: refer to [A full disk](#a-full-disk). The node continues to work, but its snapshots and its backups start from
  the older checkpoint. The next checkpoint tries again.
- `MagratheaSnapshotRefused`: the log of the node has "snapshot refused" with the reason. The node does not get new
  changes. When the reason says "upgrade this node", install the release of the other nodes
  ([Upgrade](server-nodes.md#upgrade)). For another reason, examine the node as in
  [A compromised server node](#a-compromised-server-node).

Check: `magrathea_raft_checkpoint_index` goes up, and the revision of the node is the same as on the other nodes.

These steps are not tested.

## The API refuses many requests

Signs: the alert `MagratheaApiOverload`; the log of the node has "request refused" with the reason "overload".

The requests that are not authenticated yet use all the memory that they can have, together or from one source (refer
to [Limits of the API](monitoring.md#limits-of-the-api)). The requests through the overlay have their own limit, so the
devices with a tunnel continue. A new device and a device without a tunnel can fail at this node.

1. Find the sources: the lines "request refused" in `journalctl -u magrathea-server` (at most one line each 10 seconds
   for one source).
2. One source that you know, for example many devices behind one NAT: find the cause there.
3. Other sources: block them in the firewall of the host or at your provider. The other server nodes have their own
   limits, and the agents try the next node.

Check: `magrathea_api_refused_total{reason="overload"}` does not go up.

These steps are not tested.

## The wrapping keys of a server node are lost

Signs:

- systemd can not open a credential: `systemctl status magrathea-server` (also `magrathea-server-nebula` and
  `magrathea-server-wgbridge`) shows `status=243/CREDENTIALS`, and `journalctl -u magrathea-server` has "Failed to set
  up credentials"; the unit starts again every 5 seconds. This is the sign of a cleared or replaced TPM, a new
  mainboard, a virtual machine without its virtual TPM, or a new `/var/lib/systemd/credential.secret`. The binary does
  not start, so none of the texts below is in the log.
- The log of `magrathea-server` has "does not open with the wrapping key" or "is encrypted, and the server process has
  no wrapping key"; or `magrathea-server-key` refuses with "the keys of this node are lost" (a deleted
  `server-key.cred` or `server-nebula-key.cred` in `/var/lib/magrathea-server`).
- OpenBSD and FreeBSD: the service `magrathea_server` refuses with "the keys of this node are lost" in
  `/var/log/magrathea-server.log` (a file of `/var/db/magrathea-server-keys/` is missing, for example after a restore
  of the host from a backup without this folder).

The key files of the server process can not be opened without their wrapping keys (refer to
[The keys of a node](node-keys.md#the-keys-of-a-node)). Do not delete the encrypted key files to make the node
start: replace the node. These steps are not tested.

1. When a credential file was deleted or moved by mistake and you still have it, put it back at its place on the same
   host and start the node again. A credential file opens only on the host (and with the TPM) that made it.
2. Else, when the other voters still have the quorum (for example 2 of 3 voters) and another credential node is
   active: remove the node (`magrathea admin node remove [-root-key <file> | -root-detached] <name>`, critical),
   install the host again and add it as a new node ([Add a node](server-nodes.md#add-a-node)). A new credential node
   gets the credential key from the share of another credential node.
3. When the other voters do not have the quorum (for example 1 of 2 voters), first follow
   [The loss of the quorum](#the-loss-of-the-quorum) on a node that works, then step 2.
4. When the lost node was the only credential node, restore the last backup on a new host (`magrathea server recover
   -from-backup`; refer to [Restore from a backup](recovery.md#restore-from-a-backup)). Then each user sets the
   credentials again.
5. With one server node, restore the last backup on a new host in the same way.

Check: `magrathea admin node list` shows the new node as active, and a credential node when it is a voter.

The credential key of the only credential node is lost with it: no user can log in (only a credential node checks
the credentials), and the network does not remove its last credential node. Thus keep two or more credential nodes,
and add a node before a change of the hardware.

## Two key files with different keys

Signs: `magrathea-server` does not start, and its log has "keys/<name> and keys/<name>.enc have different keys".

The node has a plain key file and an encrypted key file with the same name and different keys, for example after a
copy of old files into `/var/lib/magrathea-server/keys/`. The node does not select one.

1. Find the cause: which file is new (`ls -la --time-style=full-iso /var/lib/magrathea-server/keys/`), and who wrote
   it. A file that you did not put there: follow [A compromised server node](#a-compromised-server-node).
2. The encrypted file is the key of the running node. When you copied the plain file by mistake, remove the plain
   file and start the node: `sudo rm /var/lib/magrathea-server/keys/<name>`, then
   `sudo systemctl restart magrathea-server`.
3. When you are not sure, replace the node as in
   [The wrapping keys of a server node are lost](#the-wrapping-keys-of-a-server-node-are-lost).

Check: the node starts, and `ls /var/lib/magrathea-server/keys/` has no plain `credential.key`,
`credential-share.key` or `nebula.key`.

## A log that differs, a signer that refuses, a rollback

Signs: the webhook events `alert.log_diverged`, `alert.signer_refused` or `alert.config_rollback` (refer to
[Webhooks](webhooks.md)); the log of the node.

- `alert.log_diverged`: a node refused a log that replaces entries that it applied. The node asks the other nodes for
  a newer manifest. When the manifest makes it an old voter, follow [An old voter](#an-old-voter). Else a node sends a
  log of another cluster: find the node that is the leader for the others (`magrathea admin node list` on each node)
  and follow [A compromised server node](#a-compromised-server-node).
- `alert.signer_refused`: the signer of a node refuses to sign; `magrathea admin node list` shows the reason. Restart
  the signer with the new release, or examine the node as in [A compromised server node](#a-compromised-server-node).
- `alert.config_rollback`: a device did not reach the server nodes with a new configuration and went back to the old
  one. Many devices at once: the configuration is wrong (`magrathea admin rollout status`, the policy). One device:
  its network, or a compromised device ([A compromised device](runbooks-devices.md#a-compromised-device)).

Check: `magrathea admin node list` shows all nodes with the same revision, and no new webhook event comes.
