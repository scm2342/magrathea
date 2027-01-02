# Runbooks: backups, configuration and services

This page has the runbooks for the backups, the changes of the configuration and the services: an old or missing backup,
the restore, the approval requirements, the managed scopes, a proposer token, the WireGuard bridges, the proxy of a
service and the limit of the identity of the caller. The common rules of all runbooks are in [Runbooks](runbooks.md):
the login, the step-up, the approvals, and the table of the alerts.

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
   - the removals and the suspensions of workload classes (`magrathea admin workload class remove|suspend <name>`);
   - the key rotations, the revocations and the pauses of [gatekeepers](gatekeepers.md): `magrathea admin gatekeeper
     rotate|revoke|pause`. **A key that you rotated away or revoked after the backup is valid again**: a person with
     the old token can end the restrictions of the gatekeeper and make new ones up to its brake;
   - the revocations of proposers: `magrathea admin proposer revoke <name>`. The old token is valid again.
3. Compare the devices with your list: `magrathea admin device list`. Revoke each device that you do not know.
4. The credentials, the secrets of the IdPs and the targets of the backups: refer to
   [Restore from a backup](recovery.md#restore-from-a-backup).
5. The identity of the caller: the hosts get the mode `table` until a new warm-up ends ([When a host gets the mode
   certificate](service-identity-modes.md#when-a-host-gets-the-mode-certificate)). When the network permits unmanaged
   devices, the warm-up includes their longest lifetime, as the backup has it. An admin could turn unmanaged devices on,
   or make their lifetime longer, after the time of the backup. Then the warm-up can end before the last certificate of
   an unmanaged device that the restored state does not have. In this case, do one of these:
   - remove the lost nodes ([Restore from a backup](recovery.md#restore-from-a-backup), step 7): the hosts then trust
     no certificate that these nodes issued;
   - use [`identity: strict`](service-identity-modes.md#identity-strict) for the services until the longest lifetime
     after the restore has passed.
6. The verdicts of the gatekeepers after the backup are lost: a device that a gatekeeper restricted after it has its
   groups again. After the rotations of step 2, let the other system of each gatekeeper send the verdicts of all its
   devices again (`magrathea gatekeeper sync -file <file>`). Do it soon: in the mode `required`, the hourly step
   restricts a device whose last `ok` in the backup is too old.

The restore does not pause the gatekeepers: a pause also ends the restriction of each new device that waits for its
first `ok` in the mode `required`.

Check: `magrathea admin device list` and `magrathea admin user list` show no device and no user that you removed.
`magrathea admin gatekeeper list` and `magrathea admin proposer list` show each gatekeeper and each proposer in the
state that you want.

These steps are not tested.

## An unknown backup target waits

Signs: the alert `MagratheaBackupTargetPending`; the webhook event `backup.target_pending`; the notice in `magrathea
admin backup show`, the TUI (tab Features) and the dashboard of the web GUI.

1. `magrathea admin backup show`: the location of the change, the end of the waiting time and the change set.
2. `magrathea change show <change set>`: the authors and the approvers.
3. When you do not know the change: `magrathea admin backup target cancel <name>` (or `recipients`). Each owner can do
   it alone. Two owners approved the change, so examine the accounts of the authors (refer to
   [A compromised device](runbooks-devices.md#a-compromised-device)).

Check: `magrathea admin backup show` shows no waiting target.

## A backup is missing on the target

Signs: the alert `MagratheaBackupMissing`; the audit event `backup.check_failed` of the node that checked; the
webhook event `alert.backup_missing`; `magrathea admin backup show` shows "the check of a second node: failed
(missing)".

1. On the target, look for the object of the newest good backup. A deletion on S3 with versioning leaves an older
   version.
2. When the object is missing, a node or a person deleted it, or the leader recorded an upload that it did not make.
   Examine the leader of that time (the record names the node) and the access log of the target (refer to
   [A compromised server node](runbooks-server-nodes.md#a-compromised-server-node)).
3. `magrathea admin backup run` makes a new backup.

Check: `magrathea admin backup show` shows a new good backup, and the check of a second node passes.

## A lowering of the approval requirements waits

Signs: the alert `MagratheaApprovalsLowering`; the webhook event `approvals.lowering_pending`; the notice in `magrathea
admin approval show` and the review of the change set.

1. `magrathea admin approval show`: the requirements that apply now, the weaker ones that wait, the end of the
   waiting time and the change set.
2. `magrathea change show <change set>`: the authors and the approvers.
3. When you do not know the change, or do not agree: `magrathea admin approval cancel`. Each owner and each admin can
   do it alone. Then examine the accounts of the authors (refer to
   [A compromised device](runbooks-devices.md#a-compromised-device)).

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

## The identity of the caller waits for the limit

Signs: the alert `MagratheaIdentityCallerLimit` or `MagratheaIdentityCallersNearLimit`, the webhook event
`alert.identity_limit`; an admin list shows `on (waits: more callers than the limit)`; the backends get `unknown`. The
cause: more than 2000 rows, also only from new devices ([The limit](service-identity.md#the-limit)). The labels
`kind` and `name` of the alert name the identity.

1. Find the mode after the state in the admin list ([See the mode](service-identity-modes.md#see-the-mode)).
   - `mode table: waits for the warm-up until <time>`: wait until this time. After it, the host gets the mode
     `certificate`, and only the changed callers count.
   - `mode table: waits for the capability …`: update the agent of the host, the proxy or the library.
   - `strict`: the option `identity: strict` keeps the table. Remove the option when the service does not need it.
   - `certificate`: the rows of the changed callers are more than the limit. After a removal of a group from many
     users, the server nodes start an [identity epoch](service-identity-modes.md#the-identity-epoch) of the group
     within a few minutes, and the identity becomes active again. The devices that keep the group renew their
     certificates in the next 10 minutes. `magrathea admin audit list -since 24h` shows each epoch as `identity.epoch`
     with its time, its group and the number of these devices. The identity waits when the rows come from a reduction
     of many whole devices (revocations, suspensions, restrictions, the idle limit, a deadline of a document): it
     waits until the rows end (approximately 3 days with the defaults). Also when the groups had an epoch in the last
     hour, or have too few reductions for an epoch, it waits.
2. Make the audience smaller: the rules of the policy to the service admit fewer sources, for example a group and
   not `any` ([Policy](policy.md)).
3. When the backend does not need the identity, turn the option off: of the service or its offer, the field identity
   of the namespace entry, or the option of the workload class.

Check: the alert ends, and the admin list shows `on (active; …)`.
