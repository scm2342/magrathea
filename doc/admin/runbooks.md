# Runbooks

Each section is for one incident: the signs, the steps, and the check at the end. The commands need a login with
the role owner or admin (`magrathea login`), unless the section says otherwise. A change of the risk class high or
critical needs a step-up, and with two owners also the approval of the second one (refer to
[Change sets](changes.md)). Each alert of `contrib/monitoring/prometheus/alerts.yml` has the annotation
`runbook_url` with its section (refer to [the alerts](#the-alerts)).

Write down what you do and when (the audit log has the changes: `magrathea admin audit list -since 24h`).

## A lost or stolen device

Signs: a user reports it.

1. Revoke the device: `magrathea admin device revoke <name>`. Its certificates go onto the blocklist, the other
   hosts close its tunnels, and the nodes refuse its signed requests. Without quorum:
   `magrathea admin device revoke -local <name>` (refer to [Server nodes](server-nodes.md#without-quorum)), and
   the same revocation in the cluster when quorum is back.
2. When the user had a passkey on the device, the user removes it on another device: `magrathea gui`, page
   **Account** (refer to [Your account](../user/account.md#passkeys)).
3. When the device had a session of a user with a role, the user changes the password and the TOTP secret on
   another device (`magrathea credential password`, `magrathea credential totp`, `magrathea credential recovery`).
4. A new device for the user: `magrathea admin token create -replace <name>` keeps the name, the owner, the
   groups and the address of the old device (refer to [Devices](devices.md#join-tokens)).

Check: `magrathea admin device list -state revoked` shows the device. A device that nobody revoked loses its access
by the idle limit (refer to [Devices](devices.md#the-idle-limit-and-the-confirmation-limit-release-028)), but do not
wait for it.

## A compromised device

Signs: malware on a device, a report of a scanner, changes that its user did not make.

1. Revoke the device as in [A lost or stolen device](#a-lost-or-stolen-device).
2. When its user has a role: `magrathea admin user disable <login>` until the user has a clean device, then
   `magrathea admin user enable <login>`. The user changes the password, the TOTP secret and the recovery codes on
   the clean device.
3. Examine the changes of the user: `magrathea admin audit list -since 72h` and `magrathea change list`. Roll back
   a change that the user did not make (refer to [Change sets](changes.md)).

Check: the audit log has no new change of the user after the disable.

## A compromised server node

Signs: an alert `MagratheaIssueAnomaly` or `MagratheaSecurityAlert`, a "Certificate anomaly" in
`magrathea admin node list`, a report of the host.

One node can not issue certificates alone (the entitlements, ADR-0052), and the devices apply a configuration
only with the agreement of a second node (ADR-0043). Still remove it fast:

1. Stop the services of the node on its host, or isolate the host.
2. Remove the node: `magrathea admin node remove [-root-key <file> | -root-detached] <name>` (critical; with an
   offline root, the root signs).
3. When it was a credential node, it had the key of the credentials: give the role to a clean node
   (`magrathea admin node credentials <name> on`), and ask the users to change their passwords and TOTP secrets.
   Turn off the role of the removed node: `node credentials <name> off` makes a new credential key.
4. Examine the issue logs: `magrathea admin node list` (the anomalies) and the certificates of the node (refer to
   [Certificate checks](server-nodes.md#certificate-checks)).
5. Install the host again from a clean image and add it as a new node (refer to
   [Add a node](server-nodes.md#add-a-node)).

Check: `magrathea admin node list` has no anomaly and no line of the removed node.

## The loss of the quorum

Signs: the alert `MagratheaNoQuorum`; changes fail ("no leader").

The devices keep their tunnels, and the nodes renew from their copy of the state for `max_replica_staleness`
(refer to [Without quorum](server-nodes.md#without-quorum)).

1. Start the voters that are down. Most outages end here.
2. When voters are destroyed and can not come back: follow [Recovery](server-nodes.md#recovery) (`magrathea server
   recover` on the node with the newest data; with an offline root, the root signs).
3. Run `magrathea server rejoin` on each old voter that comes back (refer to [An old voter](#an-old-voter)).

Check: `magrathea admin node list` shows a leader, and a change (for example `magrathea admin group create test`,
then remove it) passes.

## An old voter

Signs: a node does not start; its log has "an old voter"; the file `stale-voter` is in its data directory.

The node saw a newer manifest that makes it a non-voter or removes it, after a recovery (ADR-0063). Do not delete
the file to start it: it can make a second cluster.

1. On the node: `sudo -u magrathea magrathea server rejoin https://<a node of the recovered cluster>:4242`.
2. Start it again: `sudo systemctl reset-failed magrathea-server`, then
   `sudo systemctl restart magrathea-server.path magrathea-server` (tested in the VM test `cluster`).

Check: the node is a non-voter in `magrathea admin node list` and has the newest revision
(`curl -s http://127.0.0.1:9464/metrics | grep magrathea_revision` on both nodes).

## The offline root key

- **The key file or its passphrase is lost, and a copy exists:** use the copy, and check it with
  `magrathea root pub -root-key <copy>` (the same `MGK1:…`). Make a second copy again.
- **The key can be stolen, and you still have it:** make a new key with `magrathea root init` on an offline
  machine, and set it while the old one still exists: `magrathea admin root set -new-root-pub MGK1:… -root-detached`
  (critical; both roots sign).
- **The key is lost, and no copy exists:** the network can not get a new root, can not add server nodes after a
  recovery, and a backup can not be restored. Only the recovery of plan 08 is left (refer to
  [Server nodes](server-nodes.md#the-offline-root-key-on-your-own-machine-release-014)).

Check: `magrathea admin node list` says `offline root: true`, and `magrathea root pub -root-key <your key>` gives the
`MGK1:…` that you set.

## A lost passkey or TOTP device of a user

Signs: a user can not log in.

1. With a recovery code: `magrathea login -recovery`, then a new TOTP secret (`magrathea credential totp`) and new
   recovery codes (`magrathea credential recovery`). A lost passkey: remove it on the page **Account** of the web GUI.
2. With an account of the IdP (OIDC): log in with the IdP, then set new credentials.
3. Without any of them, the user can not log in again. Magrathea has no reset of the credentials of a user by an
   admin. An owner can remove the user (`magrathea admin user remove <login>`: its devices and open tokens are
   revoked) and make it again with a new token.

Check: the user logs in, and `magrathea login` asks for the new TOTP code.

## The expiry of a CA

Signs: the alerts `MagratheaCAExpiresSoon`, `MagratheaCARotationWaiting`, `MagratheaCAExpiresVerySoon`.

A node rotates its CA six months before the end; with an offline root, the root must sign the new CA.

1. Sign the waiting CA: `magrathea admin node rotate-ca [-root-key <file> | -root-detached] <name>` (high).
2. When the rotation did not start, read
   [The rotation of the CA of a node](server-nodes.md#the-rotation-of-the-ca-of-a-node).

Check: the alert ends; `magrathea admin node list` shows the new CA and its end.

## The renewals fail

Signs: the alerts `MagratheaRenewalFailures`, `MagratheaFleetValidityLow`, `MagratheaReplicaStale`.

1. Look at the quorum (`magrathea admin node list`): without it, follow
   [The loss of the quorum](#the-loss-of-the-quorum).
2. A node with a stale state stops its renewals at `max_replica_staleness`: make its connection to the other nodes
   work again. Change the limit only for a planned outage: `magrathea admin node settings -max-staleness 48h`
   (high).
3. Look at the time of the nodes (a wrong clock refuses certificates) and at the free space of the disk
   (refer to [A full disk](#a-full-disk)).

Check: the alert ends, and `magrathea admin device list` shows the devices as connected.

## The edge does not answer

Signs: the discovery by domain, the OIDC login through the edge, access requests and SCIM fail; the node logs
"edge: …".

The devices and the server nodes do not need the edge: the tunnels, the renewals and the logins on a device with
password and TOTP continue (ADR-0054).

1. Look at the edge: the pods or the unit `magrathea-edge`, its TLS certificate, its configuration
   (refer to [The edge](edge.md)).
2. `magrathea admin edge list` shows the attachment (the public URL, the relay URL, the pin); the log of a credential
   node shows its polls ("edge: …").

Check: `curl -s https://<edge>/.well-known/magrathea` lists the network.

## The IdP does not answer

Signs: OIDC logins and enrollments fail; users of the IdP report it.

Devices that joined continue. A user of the IdP stays in the network for the soft lapse (refer to
[Users](users.md#identity-providers-oidc)); local users log in with password and TOTP.

1. Look at the IdP and its keys (the issuer URL in `magrathea admin idp show <name>`).
2. When the outage is long, an admin can make join tokens for urgent devices (`magrathea admin token create`).

Check: an OIDC login passes.

## A full disk

Signs: a node or a device logs write errors; a node stops; the alert `MagratheaNodeDown`.

1. Free space on the host (old logs, other programs). Do not delete files in the data directory of Magrathea
   (`/var/lib/magrathea-server`, `/var/lib/magrathea-signer`, `/var/lib/magrathea`).
2. Restart the services of the node, or of the device (`systemctl restart magrathea-server` or
   `magrathea-agent`).

Check: `magrathea admin node list` shows the node, and its revision is the same as on the other nodes.

## A device revoked by mistake

A revocation is final: the device can not be activated again (`device activate` is for a suspended device).

1. Make a token that replaces it: `magrathea admin token create -replace <name>` (it keeps the name, the owner, the
   groups and the address).
2. The user joins the device again with the token (refer to [Join a device](../user/join.md)).

Check: `magrathea admin device list` shows the device as active.

## The state machine stopped

Signs: the alert `MagratheaFSMStopped`; the log of the node has "an unknown command".

Another node has a newer release. Upgrade this node to the release of the others (refer to
[Upgrade](server-nodes.md#upgrade)).

Check: the alert ends, and the revision of the node is the same as on the other nodes.

## The alerts

| Alert | Section |
|-------|---------|
| `MagratheaNoQuorum` | [The loss of the quorum](#the-loss-of-the-quorum) |
| `MagratheaNodeDown` | [A full disk](#a-full-disk), [The loss of the quorum](#the-loss-of-the-quorum) |
| `MagratheaFSMStopped` | [The state machine stopped](#the-state-machine-stopped) |
| `MagratheaReplicaStale` | [The renewals fail](#the-renewals-fail) |
| `MagratheaCAExpiresSoon`, `MagratheaCARotationWaiting`, `MagratheaCAExpiresVerySoon` | [The expiry of a CA](#the-expiry-of-a-ca) |
| `MagratheaDeviceFeatureDeadline` | the devices that need an update: `magrathea admin features list` (refer to [Device features](server-nodes.md#device-features)) |
| `MagratheaAuditExportFailing` | the syslog target of the audit export (refer to [Monitoring](monitoring.md)) |
| `MagratheaFleetValidityLow`, `MagratheaRenewalFailures` | [The renewals fail](#the-renewals-fail) |
| `MagratheaIPLeaseLow` | the address range of the profile is nearly full: a larger range or fewer devices (refer to [Devices](devices.md)) |
| `MagratheaOldProposal` | a change set waits for an approval: `magrathea change list` (refer to [Change sets](changes.md)) |
| `MagratheaIssueAnomaly`, `MagratheaIssueLogSilent` | [A compromised server node](#a-compromised-server-node), [Certificate checks](server-nodes.md#certificate-checks) |
| `MagratheaLocalRevocationOpen` | a revocation without quorum waits: revoke the device in the cluster too ([Without quorum](server-nodes.md#without-quorum)) |
| `MagratheaRolloutHalted` | the staged rollout of a policy stopped: `magrathea admin rollout status`, then `rollout continue` or a fix (refer to [Policy](policy.md)) |
| `MagratheaSecurityAlert` | [A compromised server node](#a-compromised-server-node), [A compromised device](#a-compromised-device) |
