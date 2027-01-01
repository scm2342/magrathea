# Runbooks

Each section is for one incident: the signs, the steps, and the check at the end. The commands need a login with
the role owner or admin (`magrathea login`), unless the section says otherwise. A high or critical change needs a
step-up. With two or more owners or admins, it also needs the approval of a second one (refer to
[Change sets](changes.md#risk-classes-and-approvals)). Each alert of `contrib/monitoring/prometheus/alerts.yml` has
the annotation `runbook_url` with its section (refer to [the alerts](#the-alerts)).

Write down what you do and when. The audit log has the changes: `magrathea admin audit list -since 24h`.

## A lost or stolen device

Signs: a user reports it.

1. Revoke the device: `magrathea admin device revoke <name>`. The other hosts then close its tunnels.
   Without quorum, run `magrathea admin device revoke -local <name>`, and revoke it in the cluster when quorum is back
   (refer to [Server nodes](server-nodes.md#without-quorum)).
2. When the user had a passkey on the device, the user removes it on another device: `magrathea gui`, page
   **Account** (refer to [Your account](../user/account.md#passkeys)).
3. When the device had a session of a user with a role, the user changes the password and the TOTP secret on
   another device (`magrathea credential password`, `magrathea credential totp`, `magrathea credential recovery`).
4. Give the user a new device: `magrathea admin token create -replace <name>` keeps the name, the owner, the groups
   and the address of the old device (refer to [Devices](devices.md#join-tokens)).

Check: `magrathea admin device list -state revoked` shows the device.

A revocation puts the certificates of the device onto the blocklist, and the server nodes refuse its signed requests. A
device without a revocation loses its access at the idle limit or at the end of its network access (the confirmation
limit, refer to [Idle devices and network access](network-access.md#the-idle-limit-and-the-confirmation-limit)), but do
not wait for it.

The steps need a session of an owner or admin on another device. When the only owner or admin lost all devices and can
not join through an IdP, no command makes a new device for this user. Only a restore from a backup gives the owner a new
invitation. The restore loses all changes after the backup and the credentials of all users (refer to [Restore from a
backup](recovery.md#restore-from-a-backup)). Thus keep a second owner or admin, or a second admin device.

## A compromised device

Signs: malware on a device, a report of a scanner, changes that its user did not make.

1. Revoke the device as in [A lost or stolen device](#a-lost-or-stolen-device).
2. When its user has a role, run `magrathea admin user disable <login>`. When the user has a clean device, run
   `magrathea admin user enable <login>`. The user changes the password, the TOTP secret and the recovery codes on
   the clean device.
3. Examine the changes of the user: `magrathea admin audit list -since 72h` and `magrathea change list`. Roll back
   each change that the user did not make (refer to [Change sets](changes.md)).

Check: the audit log has no new change of the user after the disable.

## A compromised server node

Signs: an alert `MagratheaIssueAnomaly`, a "Certificate anomaly" in `magrathea admin node list`, a report of the
host. The alert `MagratheaSecurityAlert` has many kinds: [the alerts](#the-alerts) give the section of each kind.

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

## The offline root key

- **The key file or its passphrase is lost, and a copy exists:** use the copy, and check it with
  `magrathea root pub -root-key <copy>` (the same `MGK1:…`). Make a second copy again.
- **The key can be stolen, and you still have it:** make a new key with `magrathea root init` on an offline
  machine. Set it while the old key still exists: `magrathea admin root set -new-root-pub MGK1:… -root-detached`
  (critical; both roots sign).
- **The key is lost, and no copy exists:** the network can not get a new root and can not add server nodes after a
  recovery. A backup can not be restored. The network continues while it has its quorum. After a loss of the quorum,
  `magrathea server recover` also needs the root, and only a new network is possible (refer to
  [Recovery](recovery.md#recovery)).

Check: `magrathea admin node list` says `offline root: true`, and `magrathea root pub -root-key <your key>` gives the
`MGK1:…` that you set.

## A lost passkey or TOTP device of a user

Signs: a user can not log in.

1. With a recovery code: `magrathea login -recovery`, then a new TOTP secret (`magrathea credential totp`) and new
   recovery codes (`magrathea credential recovery`). For a lost passkey: remove it on the page **Account** of the
   web GUI.
2. With an account of the IdP (OIDC): log in with the IdP, then set new credentials.
3. Without a recovery code or an IdP account, the user can not log in again. An admin can not reset the credentials
   of a user. An owner can remove the user (`magrathea admin user remove <login>`: this revokes the devices and open
   tokens of the user) and make the user again with a new token.

Check: the user logs in, and `magrathea login` asks for the new TOTP code.

## The expiry of a CA

Signs: the alerts `MagratheaCAExpiresSoon`, `MagratheaCARotationWaiting`, `MagratheaCAExpiresVerySoon`.

A node rotates its CA six months before the end. With an offline root, the root must sign the new CA.

1. Sign the waiting CA: `magrathea admin node rotate-ca [-root-key <file> | -root-detached] <name>` (high).
2. When the rotation did not start, read
   [The rotation of the CA of a node](node-keys.md#the-rotation-of-the-ca-of-a-node).

Check: the alert ends; `magrathea admin node list` shows the new CA and its end.

## The renewals fail

Signs: the alerts `MagratheaRenewalFailures`, `MagratheaFleetValidityLow`, `MagratheaReplicaStale`.

1. Look at the quorum (`magrathea admin node list`). Without it, follow
   [The loss of the quorum](#the-loss-of-the-quorum).
2. A node with a stale state stops its renewals at `max_replica_staleness`. Repair its connection to the other nodes.
   Change the limit only for a planned outage: `magrathea admin node setting -max-staleness 48h` (high).
3. Look at the time of the nodes (a wrong clock refuses certificates) and at the free disk space (refer to
   [A full disk](#a-full-disk)).

Check: the alert ends, and `magrathea admin device list` shows the devices as connected.

## The edge does not answer

Signs: the discovery by domain, the OIDC login through the edge, access requests and SCIM fail; the node logs
"edge: …".

The devices and the server nodes do not need the edge. The tunnels, the renewals and the logins on a device with
password and TOTP continue.

1. Look at the edge: the pods or the unit `magrathea-edge`, its TLS certificate, its configuration (refer to
   [The edge](edge.md)).
2. `magrathea admin edge list` shows the attachment (the public URL, the relay URL, the pin). The log of a credential
   node shows its polls ("edge: …").

Check: `curl -s https://<edge>/.well-known/magrathea` lists the network.

## The IdP does not answer

Signs: OIDC logins and enrollments fail; users of the IdP report it.

Devices that joined continue. A user of the IdP stays in the network until `-unreachable-grace` ends (refer to
[Users](users.md#the-refresher-and-the-lapse)). Local users log in with password and TOTP. With
`oidc.local_credentials refused` (the default of a new network), a user of the IdP has no other login: only a local
user (without an IdP account) can do admin work during the outage. Keep a local owner; the review warns when a change
leaves none.

1. Look at the IdP and its keys (the issuer URL is in `magrathea admin idp show <name>`).
2. When the outage is long, a local admin can make join tokens for urgent devices (`magrathea admin token create`).
   Without a local admin, use the offline root key (refer to
   [The offline root key](node-keys.md#the-offline-root-key-on-your-own-machine)).

With a short confirmation limit, the users of the IdP can not start a new network access during the outage, and
their devices stop at the end of the network access. The admins who log in through the IdP lose their network access
too: keep a local admin with a password or a passkey. Give these users a longer value for the time of the outage, and
set the old values again after it, as in [With a short confirmation limit](#with-a-short-confirmation-limit). The
steps need the quorum, not the IdP.

Check: an OIDC login passes.

## The IdP does not ask for the login again

Signs: the users of an IdP log in, but their network access does not start ("Your identity provider did not ask for
your login again"); a join through the IdP stops with "the IdP did not ask for the login again (auth_time)"; the alert
`MagratheaIdpAuthTime`; the webhook event `alert.idp_auth_time`; the audit event `idp.auth_time`; the counter
`magrathea_device_confirmations_total{result="failed", reason="auth-time"}`.

The IdP does not send a fresh `auth_time`. This stops only a network access with a confirmation limit of 24 hours or
shorter (refer to [Users](users.md#the-confirmation-limit-and-the-liveness-of-an-idp)).

1. Find the IdP. `magrathea admin idp list` counts the users whose last login had no `auth_time`. An IdP that sends an
   old `auth_time` (it keeps its session and ignores `max_age` or `prompt=login`) does not show there:
   `magrathea admin idp show` then says "sent in the last login of … users".
2. Configure the IdP so that it uses `max_age` and `prompt=login` and sends `auth_time`.
3. Else give these users a longer value (`magrathea admin user idle <login> -confirm 7d`, high; refer to
   [With a short confirmation limit](#with-a-short-confirmation-limit)).

Check: a login through the IdP of an affected user starts the network access of the device (`magrathea status`).

## A limit got longer through the IdP

Signs: the alert `MagratheaLimitLonger`, the webhook event `alert.limit_longer`, the audit event
`device.limit_longer`.

A group membership of the IdP (the identity rules or SCIM) made the idle limit or the confirmation limit of a user
device longer, for example a user left a group with a short limit at the IdP. This is the only way to make a limit
longer without a change set of the risk class high.

1. Read the event: `magrathea admin audit list -since 24h` shows the device, the limit, and the old and the new value
   and layer.
2. Compare the groups of the user at the IdP and in Magrathea (`magrathea admin group list`), and the identity
   rules (`magrathea admin idp rules show`).
3. When the change was not intended, put the user back into the group at the IdP, or give the user an own value
   (`magrathea admin user idle <login> -confirm 8h`).

Check: `magrathea admin device list -state short-limit` lists the device again.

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

## Devices restricted by the documents

Signs: users report that their devices reach only the server nodes; the webhook event `consent.restricted`; the audit
event `consent.restricted` of the leader; the metric `magrathea_consent_restricted_devices`.

1. `magrathea admin consent list`: which required document waits, and how many users are restricted.
2. `magrathea admin consent show <doc> -missing`: the users and their state.
3. The users accept (`magrathea consent accept <doc>`, the page "Documents", the app). The restriction ends at once.
4. When the document was required by mistake: `magrathea admin document require <doc> off` (high). The same change
   set ends the restriction of all devices that wait for no other document.

Without a quorum, a restricted device stays restricted, and no acceptance can be recorded. First repair the quorum
(refer to [The loss of the quorum](#the-loss-of-the-quorum)).

Check: `magrathea admin consent list` shows no restricted users.

## A backup is too old

Signs: the alert `MagratheaBackupTooOld`; the webhook events `backup.failed` and `alert.backup_stale`; `magrathea admin
backup show` shows "the last upload failed" with a reason.

1. `magrathea admin backup show`: the reason of the last upload of the target.
2. Do the step for the reason:
   - `connect`, `tls`, `server`: the target does not answer, or its certificate is not valid. Repair the target, or
     set its CA certificate (`magrathea admin backup target put … -ca-file`).
   - `auth`: the credentials are wrong or expired. Set a new secret (`magrathea admin backup target put <name> …
     -secret-file <file>`). A new secret at the same location does not wait.
   - `credentials`: the leader has no credential key, or the secret was cleared (after a restore or a rotation). Set
     the secret again, or make the credential nodes the voters (refer to [Server nodes](server-nodes.md)).
   - `refused`: the target refused the file, or the leader has no spool folder (`-backup-spool`).
   - `size`: the target refused the size (the largest file is 1 GiB).
   - `attestations`: the voters did not attest the newest checkpoint. Examine the nodes (`magrathea admin node list`).
3. `magrathea admin backup run` (an owner with a step-up) makes a backup at once.

Check: `magrathea admin backup show` shows a new good backup of the target.

## After a restore from a backup

Signs: `magrathea server recover -from-backup` made a new node.

The restored state has the time of the backup. Do these steps before you tell the users that the network is back:

1. Find the changes after the time of the backup. The lost nodes had the audit log, so only a copy outside of them has
   the events: the syslog or the OTLP target of the audit log ([Monitoring](monitoring.md)). Without a copy, ask the
   admins.
2. Do these actions again:
   - the revocations and the suspensions of devices: `magrathea admin device revoke`, `magrathea admin device suspend`;
   - the removals and the disables of users: `magrathea admin user remove`, `magrathea admin user disable`;
   - the ends of unmanaged devices;
   - the changes of the policy and of the groups that took access away;
   - the revocations of the tokens of workload classes (`magrathea admin workload token revoke <class> <token ID>`):
     a token that an admin revoked or that instances used after the backup is open again;
   - the removals and the suspensions of workload classes (`magrathea admin workload class remove|suspend <name>`).
3. Compare the devices with your list: `magrathea admin device list`. Revoke each device that you do not know.
4. The credentials, the secrets of the IdPs and the targets of the backups: refer to
   [Restore from a backup](recovery.md#restore-from-a-backup).

Check: `magrathea admin device list` and `magrathea admin user list` show no device and no user that you removed.

These steps are not tested.

## An unknown backup target waits

Signs: the alert `MagratheaBackupTargetPending`; the webhook event `backup.target_pending`; the notice in `magrathea
admin backup show`, the TUI (tab Features) and the dashboard of the web GUI.

1. `magrathea admin backup show`: the location of the change, the end of the waiting time and the change set.
2. `magrathea change show <change set>`: the authors and the approvers.
3. When you do not know the change: `magrathea admin backup target cancel <name>` (or `recipients`). Each owner can do
   it alone. Two owners approved the change, so examine the accounts of the authors (refer to
   [A compromised device](#a-compromised-device)).

Check: `magrathea admin backup show` shows no waiting target.

## A lowering of the approval requirements waits

Signs: the alert `MagratheaApprovalsLowering`; the webhook event `approvals.lowering_pending`; the notice in `magrathea
admin approval show` and the review of the change set.

1. `magrathea admin approval show`: the requirements that apply now, the weaker ones that wait, the end of the
   waiting time and the change set.
2. `magrathea change show <change set>`: the authors and the approvers.
3. When you do not know the change, or do not agree: `magrathea admin approval cancel`. Each owner and each admin can
   do it alone. Then examine the accounts of the authors (refer to [A compromised device](#a-compromised-device)).

Check: `magrathea admin approval show` shows no weaker requirements that wait.

## A fast change in a managed scope

Signs: an incident needs a change of an object type that a file manages (for example the policy), and the CI is
slow or down.

1. Revoke the devices or users first. A revocation is an event and is always possible.
2. Without `-only`: change the file on your machine and run `magrathea config propose -approve <file>`. A second
   owner or admin approves a high change.
3. With `-only`: the change in a frontend waits as a proposal. Approve it with break-glass (`magrathea change approve
   -root-key <file> <ID>`), or remove the scope with `magrathea config unmanage <type>` (critical). Then put the
   change into the repository, so that the next document does not undo it.

Check: `magrathea config status` shows no drift after the change is in the repository.

## A stolen proposer token

Signs: proposals from a proposer with an unknown origin (`config: …`); a leak of the CI or of its secrets.

1. `magrathea admin proposer revoke <name>`: the proposer is refused at once, and its open proposals end.
2. Reject each open proposal of the proposer (`magrathea change list -proposed`, `magrathea change
   reject <ID>`).
3. `magrathea config status`: check the drift of the types of the proposer. The token could read their export (the
   policy, the groups, the logins of the members, the DNS names).
4. Make a new proposer and give its token to the CI:
   `magrathea admin proposer create -name ci -types <type,…> -out token.txt`.
5. When a managed scope has the old proposer (`-only`; `magrathea config status` warns), only break-glass changes
   the type. Replace the proposer in the scope with `magrathea config manage -only <new proposer> <type>`
   (critical), or remove the scope with `magrathea config unmanage <type>`.

Check: `magrathea admin proposer list` does not show the old proposer as active, and `magrathea change list -proposed`
has no proposal of it.

## A backup is missing on the target

Signs: the alert `MagratheaBackupMissing`; the audit event `backup.check_failed` of the node that checked; the
webhook event `alert.backup_missing`; `magrathea admin backup show` shows "the check of a second node: failed
(missing)".

1. On the target, look for the object of the newest good backup. A deletion on S3 with versioning leaves an older
   version.
2. When the object is missing, a node or a person deleted it, or the leader recorded an upload that it did not make.
   Examine the leader of that time (the record names the node) and the access log of the target (refer to
   [A compromised server node](#a-compromised-server-node)).
3. `magrathea admin backup run` makes a new backup.

Check: `magrathea admin backup show` shows a new good backup, and the check of a second node passes.

## A device revoked by mistake

A revocation is final: the device can not be activated again (`device activate` is for a suspended device).

1. Make a token that replaces the device: `magrathea admin token create -replace <name>` (it keeps the name, the
   owner, the groups and the address).
2. On the device, delete the old state: `magrathea forget -network <network>`. The node answers that the device was
   revoked, and the agent deletes its state.
3. The user joins the device again with the token (refer to [Join a device](../user/join.md)).

Check: `magrathea admin device list` shows the device as active.

## A WireGuard bridge does not run

Signs: the alert `MagratheaWireGuardBridgeDown`; `magrathea admin wireguard list` shows the bridge as `stopped`,
`fails` or with an unknown state; the peers of the bridge can not connect.

1. Read the reason in `magrathea admin wireguard list` (refer to [WireGuard](wireguard.md#the-bridge)).
2. `stopped`, the firewall mode: set the mode `managed` on the host again ([Host integration](hooks.md)).
   `stopped`, disconnected: the user of the host connects it again (`magrathea connect`). `stopped`, the unit does
   not run: on the host, `systemctl start magrathea-wgbridge` (a server node: `magrathea-server-wgbridge`).
3. `fails`: on the host, read `journalctl -u magrathea-wgbridge`. Usual causes: the UDP port of the endpoint is in
   use, the kernel has no module `wireguard`, or `nft` is missing.
4. The state is unknown: the host sent no report for two hours. Examine the host (it is off, or it has no network).
5. A bridge on a server node: its node has the metric; read the log of the unit `magrathea-server-wgbridge` there.

Check: `magrathea admin wireguard list` shows `runs`, and a peer has a new handshake.

## The proxy of a service does not run

Signs: the alert `MagratheaServiceProxyDown`; `magrathea admin service list` shows "in the overlay, but the proxy"
and the state.

1. Read the reason in `magrathea admin service list` (refer to [Services of a device](services.md)).
2. `stopped`: the user connects the device again, or root starts the unit (`systemctl start magrathea-services`).
3. `fails`: on the host, read `journalctl -u magrathea-services`. Usual causes: a kernel without Landlock, or a
   local port of the service that is in use.
4. The state is unknown: the host sent no report for two hours. Examine the host.

Check: `magrathea admin service list` shows the identity as `runs`.

## A workload class is full or its token is used up

Signs: the alert `MagratheaWorkloadClassFull` or `MagratheaWorkloadTokenUsedUp`; the enrollment of a new instance
fails, and `magrathea admin workload class show <class>` shows the instances and the open tokens.

1. Examine the instances of the class: `magrathea admin device list`. Revoke each instance that does not run any more
   (`magrathea admin device revoke <device>`): each revoked instance makes space for a new one.
2. The class is full and all instances are necessary: make the maximum larger, for example `magrathea admin workload
   class put -name <class> -max-instances 20` (refer to [Workloads](workloads.md#make-a-class)).
3. The tokens are used up: make a new token (`magrathea admin workload token create <class> -uses N`) and give the
   join text to the application. A class in the ServiceAccount mode uses no class tokens.
4. Many new instances in a short time can be an attack with a stolen token. Examine the audit events `device.enrolled`
   first: their actor is the token, and they name the devices. Revoke the token and each instance that it enrolled.

Check: the alert ends, and a new instance enrolls.

- An instance that does not run any more stays until the server nodes remove it after the end of its certificate
  (refer to [The shared name](workloads.md#the-shared-name)), or until you revoke it.
- An instance with a key directory that only had an outage can renew after it. When you revoke it, it must enroll
  again with a new token.
- **The revocation of a token does not stop the instances that it enrolled.**

## The identity of the caller waits for the limit

Signs: the alert `MagratheaIdentityCallerLimit` or `MagratheaIdentityCallersNearLimit`, the webhook event
`alert.identity_limit`; an admin list shows `on (waits: more callers than the limit)`; the backends get `unknown`. The
cause: more than 2000 callers, also only from new devices ([The state of the
identity](service-identity.md#the-state-of-the-identity)). The labels `kind` and `name` of the alert name the identity.

1. Make the audience smaller: the rules of the policy to the service admit fewer sources, for example a group and
   not `any` ([Policy](policy.md)).
2. When the backend does not need the identity, turn the option off: of the service or its offer, the field identity
   of the namespace entry, or the option of the workload class.

Check: the alert ends, and the admin list shows `on (active)`.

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

## The signer of a node does not run

Signs: `magrathea admin node list` shows "the signer does not answer"; the alerts `MagratheaNodeCertNotRenewed` and
`MagratheaRenewalFailures`.

Without its signer, a server node issues no certificates. The devices renew at another server node, so one node without
a signer is not urgent. The time that you have when no signer of the network runs:

| Certificate | Works without a renewal for |
|-------------|-----------------------------|
| the operational certificate of a device | at least the outage budget of its profile (default: 24 hours) |
| the bootstrap certificate of a device (only the server nodes) | the lifetime in its profile (default: 90 days) |
| the certificate of the server node | at least 22 days (30 days, with a renewal after a quarter) |

After the end of the operational certificates, the tunnels between the devices stop; they start again after the next
renewal.

1. On the node: `systemctl status magrathea-signer`, `journalctl -u magrathea-signer`.
2. A refusal with a reason: refer to [A signer that refuses](node-keys.md#a-signer-that-refuses).
3. The credential of the wrapping key can not be opened (another host, another TPM): refer to
   [The wrapping keys of a server node are lost](#the-wrapping-keys-of-a-server-node-are-lost).
4. Restart it: `systemctl restart magrathea-signer`.

Check: `magrathea admin node list` shows no warning about the signer, and `magrathea_node_cert_expiry_seconds` is
above 22 days after some minutes.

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
  its network, or a compromised device ([A compromised device](#a-compromised-device)).

Check: `magrathea admin node list` shows all nodes with the same revision, and no new webhook event comes.

## The alerts

| Alert | Section |
|-------|---------|
| `MagratheaNoQuorum` | [The loss of the quorum](#the-loss-of-the-quorum) |
| `MagratheaNodeDown` | [A full disk](#a-full-disk), [The loss of the quorum](#the-loss-of-the-quorum) |
| `MagratheaStateDiskLow` | [A full disk](#a-full-disk) |
| `MagratheaCheckpointFailed`, `MagratheaSnapshotRefused` | [A checkpoint fails or a snapshot is refused](#a-checkpoint-fails-or-a-snapshot-is-refused) |
| `MagratheaNodeCertNotRenewed` | [The signer of a node does not run](#the-signer-of-a-node-does-not-run) |
| `MagratheaApiOverload` | [The API refuses many requests](#the-api-refuses-many-requests) |
| `MagratheaFSMStopped` | [The state machine stopped](#the-state-machine-stopped) |
| `MagratheaReplicaStale` | [The renewals fail](#the-renewals-fail) |
| `MagratheaCAExpiresSoon`, `MagratheaCARotationWaiting`, `MagratheaCAExpiresVerySoon` | [The expiry of a CA](#the-expiry-of-a-ca) |
| `MagratheaDeviceFeatureDeadline` | the devices that need an update: `magrathea admin feature list` (refer to [Device features](server-nodes.md#device-features)) |
| `MagratheaAuditExportFailing` | the export to the target in the label `sink` fails: the node log has "audit export" with the error. Check the target, its address and its TLS certificate (`?ca=`). The node keeps the events and sends them when the target is back ([Export of the audit log](monitoring.md#export-of-the-audit-log)) |
| `MagratheaFleetValidityLow`, `MagratheaRenewalFailures` | [The renewals fail](#the-renewals-fail) |
| `MagratheaIPLeaseLow` | the IP pool lease of a node has fewer than 8 addresses for joins without quorum: the overlay network is nearly full (revoke unused devices), or the node used its lease (restore the quorum; the node then fills its lease again). Refer to [Join tokens](devices.md#join-tokens) |
| `MagratheaOldProposal` | a change set waits for an approval: `magrathea change list` (refer to [Change sets](changes.md)) |
| `MagratheaIssueAnomaly`, `MagratheaIssueLogSilent` | [A compromised server node](#a-compromised-server-node), [Certificate checks](node-keys.md#certificate-checks) |
| `MagratheaLocalRevocationOpen` | a revocation without quorum waits: revoke the device in the cluster too ([Without quorum](server-nodes.md#without-quorum)) |
| `MagratheaRolloutHalted` | the staged rollout of a policy stopped: `magrathea admin rollout status`, then `rollout continue` or a fix (refer to [Policy](policy.md)) |
| `MagratheaLimitLonger`, the webhook event `alert.limit_longer` | [A limit got longer through the IdP](#a-limit-got-longer-through-the-idp) |
| `MagratheaIdpAuthTime`, the webhook event `alert.idp_auth_time` | [The IdP does not ask for the login again](#the-idp-does-not-ask-for-the-login-again) |
| `MagratheaSecurityAlert` | the label `kind` selects the row below; the node log has the details (`magrathea monitor logs -level warn`) |
| `MagratheaSecurityAlert` `login_failures`, `enroll_failures` | each 20 failed logins or joins of one user or source: the audit events `alert.login_failures` and `alert.enroll_failures` name the source ([A compromised device](#a-compromised-device)) |
| `MagratheaSecurityAlert` `idp_unreachable`, `idp_faulty`, `idp_mass_refusal` | [The IdP does not answer](#the-idp-does-not-answer) |
| `MagratheaSecurityAlert` `identity_rules` | [Identity rules](users.md#identity-rules) |
| `MagratheaSecurityAlert` `scim_mass` | [SCIM](users.md#scim): `magrathea admin idp scim-held <idp>` |
| `MagratheaSecurityAlert` `break_glass` | [Break-glass and device approvals](governance-documents.md#break-glass-and-device-approvals) |
| `MagratheaSecurityAlert` `local_revocation_rejected`, `queued_enrollment_rejected` | [Without quorum](server-nodes.md#without-quorum) |
| `MagratheaSecurityAlert` `k8s_unknown_key`, `k8s_unpinned_key` | [The signing keys of the cluster](kubernetes.md#the-signing-keys-of-the-cluster) |
| `MagratheaSecurityAlert` `edge_publish` | [The edge does not answer](#the-edge-does-not-answer) |
| `MagratheaBackupTooOld`, the webhook events `backup.failed`, `alert.backup_stale` | [A backup is too old](#a-backup-is-too-old) |
| `MagratheaBackupTargetPending`, the webhook event `backup.target_pending` | [An unknown backup target waits](#an-unknown-backup-target-waits) |
| `MagratheaBackupMissing`, the webhook event `alert.backup_missing` | [A backup is missing on the target](#a-backup-is-missing-on-the-target) |
| `MagratheaApprovalsLowering`, the webhook event `approvals.lowering_pending` | [A lowering of the approval requirements waits](#a-lowering-of-the-approval-requirements-waits) |
| `MagratheaWireGuardBridgeDown` | [A WireGuard bridge does not run](#a-wireguard-bridge-does-not-run) |
| `MagratheaServiceProxyDown` | [The proxy of a service does not run](#the-proxy-of-a-service-does-not-run) |
| `MagratheaWorkloadClassFull`, `MagratheaWorkloadTokenUsedUp` | [A workload class is full or its token is used up](#a-workload-class-is-full-or-its-token-is-used-up) |
| `MagratheaIdentityCallerLimit`, `MagratheaIdentityCallersNearLimit`, the webhook event `alert.identity_limit` | [The identity of the caller waits for the limit](#the-identity-of-the-caller-waits-for-the-limit) |
| the webhook events `alert.log_diverged`, `alert.signer_refused`, `alert.config_rollback` | [A log that differs, a signer that refuses, a rollback](#a-log-that-differs-a-signer-that-refuses-a-rollback) |
| the webhook event `scim.held` | [SCIM](users.md#scim) |
| the webhook event `role.lapsed` | [The attestation of a role](governance-documents.md#the-attestation-of-a-role), [The access review](governance-documents.md#the-access-review) |
| the webhook event `consent.restricted` | [Devices restricted by the documents](#devices-restricted-by-the-documents) |
| the webhook event `alert.reports_missing` | [Missing reports](reports.md#missing-reports) |
| the webhook events `alert.old_voter`, `alert.unlogged_certificate` | [An old voter](#an-old-voter), [A compromised server node](#a-compromised-server-node) |
