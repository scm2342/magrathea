# Runbooks: devices and users

This page has the runbooks for the devices and the users: a lost, stolen or compromised device, a lost passkey, devices
restricted by the documents, a device revoked by mistake and a full workload class. The common rules of all runbooks are
in [Runbooks](runbooks.md): the login, the step-up, the approvals, and the table of the alerts.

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

## Devices restricted by the documents

Signs: users report that their devices reach only the server nodes; the webhook event `consent.restricted`; the audit
event `consent.restricted` of the leader; the metric `magrathea_consent_restricted_devices{cause="consent"}`.

1. `magrathea admin consent list`: which required document waits, and how many users are restricted.
2. `magrathea admin consent show <doc> -missing`: the users and their state.
3. The users accept (`magrathea consent accept <doc>`, the page "Documents", the app). The restriction ends at once.
4. When the document was required by mistake: `magrathea admin document require <doc> off` (high). The same change
   set ends the restriction of all devices that wait for no other document.

Without a quorum, a restricted device stays restricted, and no acceptance can be recorded. First repair the quorum
(refer to [The loss of the quorum](runbooks-server-nodes.md#the-loss-of-the-quorum)).

Check: `magrathea admin consent list` shows no restricted users.

## A gatekeeper restricts too many devices

Signs: the webhook event `alert.gatekeeper_brake` and the Prometheus alert `MagratheaGatekeeperBraked`; the metric
`magrathea_consent_restricted_devices{cause="gatekeeper"}` rises; many webhook events `gatekeeper.restricted`; users
report that their devices reach only the server nodes (and the destinations for the repair); the audit lines
`gatekeeper.brake` and `gatekeeper.restricted` (`magrathea admin audit list -since 24h`). `magrathea admin gatekeeper
held` shows the held causes (refer to [Gatekeepers](gatekeepers.md#the-commands-of-the-admins)).

1. Stop the new restrictions: `magrathea admin gatekeeper pause <name>` (high). The restrictions stay, and `ok` still
   applies.
2. Compare the audit lines of the gatekeeper with the log of the other system: which verdicts are wrong, and why.
3. Drop the held entries: `magrathea admin gatekeeper decide -drop <name>` (low). Apply them (`-apply`) only when the
   other system is correct.
4. When the other system is correct again, it sends `ok` for the devices that it restricted by mistake. When it can
   not, `magrathea admin gatekeeper revoke <name>` (high) ends all restrictions of the gatekeeper at once; a new
   gatekeeper needs an owner.
5. When a person can have the token, do the steps of [A stolen gatekeeper token](#a-stolen-gatekeeper-token) too.
6. `magrathea admin gatekeeper resume <name>` (high) when the other system is correct.

For one device that must work now, `magrathea admin device exempt -reason <text> <device>` stops all restrictions of
the gatekeepers of the device for 24 hours (`-for`, at most 7 days; medium; the own device needs a second person).

Check: the audit log has `gatekeeper.released` for the devices, and the users reach their services again.

## A stolen gatekeeper token

Signs: verdicts that the other system did not send (compare the audit lines `gatekeeper.*` with the log of the other
system); the token is in a place that other persons can read; refused batches that the other system did not send. The
metric `magrathea_gatekeeper_batches_refused_total{gatekeeper, reason}` counts the refused batches, and the log of the
server node has a line at the level `warn` for each one. The reason `time` can show a person who sends an old batch
again, or only a wrong clock of the other system.

1. At once: `magrathea admin gatekeeper rotate -out <file> <name>` (critical; an owner as the author or an
   approver). The old key is refused when the change set is applied, and the restrictions stay. Put the new token
   into the store of secrets of the other system.
2. When no owner can approve at once: `magrathea admin gatekeeper pause <name>` stops new restrictions, but a thief can
   still end each restriction of this gatekeeper with `ok`. `magrathea admin gatekeeper revoke <name>` stops both, and
   it ends all restrictions of the gatekeeper.
3. Find the restrictions that the thief ended: the audit lines `gatekeeper.released` since the theft. The other system
   sends `restrict` again for these devices with the new token.

Check: `magrathea gatekeeper show` with the new token works; with the old token, the server nodes refuse the request.

## A gatekeeper expires or is paused

Signs: the alert `MagratheaGatekeeperExpiresSoon`, `MagratheaGatekeeperPaused` or
`MagratheaGatekeeperRequiredStopped`; the webhook event `alert.gatekeeper_expiring`, `alert.gatekeeper_ended` or
`alert.gatekeeper_paused`. **The expiry ends all restrictions of the gatekeeper.** A paused gatekeeper makes no new
restriction. When the brake stopped the mode `required`, a device without a verdict is not restricted.

1. `magrathea admin gatekeeper show <name>`: the expiry, the pause, the stop of the mode `required` and the held causes.
2. The gatekeeper expires, and the network still needs it: `magrathea admin gatekeeper set -expires 90d <name>`
   (critical; an owner as the author or an approver).
3. The gatekeeper is expired: all its restrictions ended, and it can not come back. Make a new gatekeeper
   (`magrathea admin gatekeeper create`), and give its token to the other system, which sends all its verdicts again
   (refer to [The commands of the admins](gatekeepers.md#the-commands-of-the-admins)).
4. The gatekeeper is paused, or the mode `required` stopped: find the reason in the audit log
   (`magrathea admin audit list`). When the other system is correct, run `magrathea admin gatekeeper resume <name>`
   (high).

Check: `magrathea admin gatekeeper list` shows the gatekeeper as `active`, without `paused` and `required stopped`.

## A device revoked by mistake

A revocation is final: the device can not be activated again (`device activate` is for a suspended device).

1. Make a token that replaces the device: `magrathea admin token create -replace <name>` (it keeps the name, the
   owner, the groups and the address).
2. On the device, delete the old state: `magrathea forget -network <network>`. The node answers that the device was
   revoked, and the agent deletes its state.
3. The user joins the device again with the token (refer to [Join a device](../user/join.md)).

Check: `magrathea admin device list` shows the device as active.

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
