# Runbooks: certificates and login

This page has the runbooks for the certificates and the login: the offline root key, the CA, the renewals, the signer of
a node, the edge and the IdP. The common rules of all runbooks are in [Runbooks](runbooks.md): the login, the step-up,
the approvals, and the table of the alerts.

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
   [The loss of the quorum](runbooks-server-nodes.md#the-loss-of-the-quorum).
2. A node with a stale state stops its renewals at `max_replica_staleness`. Repair its connection to the other nodes.
   Change the limit only for a planned outage: `magrathea admin node setting -max-staleness 48h` (high).
3. Look at the time of the nodes (a wrong clock refuses certificates) and at the free disk space (refer to
   [A full disk](runbooks-server-nodes.md#a-full-disk)).

Check: the alert ends, and `magrathea admin device list` shows the devices as connected.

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
   [The wrapping keys of a server node are lost](runbooks-server-nodes.md#the-wrapping-keys-of-a-server-node-are-lost).
4. Restart it: `systemctl restart magrathea-signer`.

Check: `magrathea admin node list` shows no warning about the signer, and `magrathea_node_cert_expiry_seconds` is
above 22 days after some minutes.

These steps are not tested.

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
set the old values again after it, as in
[With a short confirmation limit](runbooks-server-nodes.md#with-a-short-confirmation-limit). The steps need the quorum,
not the IdP.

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
   [With a short confirmation limit](runbooks-server-nodes.md#with-a-short-confirmation-limit)).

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
