# Webhooks

The server nodes can send events of the network to your receiver, for example a chat or a small script: a device
that waits for an approval, a change set that waits for a second admin, an access request, the SCIM brake, and
security alerts. Webhooks add to the metrics ([Monitoring](monitoring.md)) and need no Prometheus.

## Set the webhook

An owner sets one webhook for the network. This is a change set of the risk class high, because the receiver gets
the IDs and the names of the objects of the events.

```sh
(umask 077; head -c 32 /dev/urandom | base64 > webhook.secret)   # the secret of the HMAC (at least 16 bytes)
magrathea admin webhook put -url https://hooks.example.com/magrathea -secret-file webhook.secret \
    -events device.pending,change_set.proposed,alert.unlogged_certificate   # without -events: all events
magrathea admin webhook show
magrathea admin webhook remove
```

The output of `magrathea admin webhook show` is:

```text
URL:       https://hooks.example.com (the origin; the full URL is sealed)
Events:    alert.unlogged_certificate, change_set.proposed, device.pending
Set:       …
Waiting:   0
Failed:    0 (no delivery in 1 hour; the last day)
Delivered: …
Sender:    nod_01…
```

The HMAC key is the content of the secret file as it is, without the line ends at its end (in the example: the
base64 text, not the decoded bytes). `-secret-file -` reads it from stdin. Give the receiver the same text.

The frontend encrypts the secret and the full URL to the credential key of the network, so only the credential nodes
can read them ([Credential nodes](server-nodes.md#credential-nodes)). The state, the change sets, the backups and
`webhook show` have only the origin of the URL (`https://host[:port]`), because the path of a chat webhook is its
credential. `magrathea admin webhook show` never shows the secret. The web GUI has the same functions (Advanced:
Webhook).

After a new credential key (a credential node was removed), the secret and the URL are sealed to the new key too, as
the client secrets of the IdPs and the refresh tokens. When a value does not open at that time, the webhook is
removed: the log of the node tells it, and you set the webhook again. When a secret does not open in the sender, the
sender logs it and counts it (`magrathea_webhook_deliveries_total{result="secret"}`).

## The receiver

- The URL is `https://`. The nodes check the certificate of the receiver with the web PKI certificates of the host
  (no own pin). They do not follow a redirect and do not use a proxy.
- The nodes refuse a receiver address that is loopback, link-local (for example the metadata service of a cloud,
  169.254.169.254), unspecified or multicast, or an address of the node itself. They check it at each connection,
  after DNS resolution. Private addresses (10.0.0.0/8, 192.168.0.0/16, fd00::/8, …) are permitted.
- The receiver must answer with a status 2xx within 10 seconds. The nodes read at most 4 KiB of the answer and do
  not show it.

## The events

| Kind | When | Objects |
|------|------|---------|
| `device.pending` | a device waits for an approval (the modes `approval` and `holding`) | the device: its ID, and its name (chosen by the person who joined; not verified) |
| `change_set.proposed` | a change set waits for more approvals (four-eyes) | the change set and its author (IDs) |
| `access.requested` | an access request waits | the request (ID); the device name and the claimed name of the person (not verified) |
| `scim.held` | the SCIM brake holds a deactivation | the IdP and the user (IDs) |
| `consent.restricted` | the gate of the documents restricted devices ("enforce now" or the step after a deadline) | the devices (IDs and names, at most 20) |
| `gatekeeper.restricted` | a gatekeeper started its restriction of devices: with a verdict; in the hourly step (the mode `required` without a fresh `ok`, or a restriction that waited for the rule of the last owner); when a person applied the held entries or resumed the gatekeeper; or when SCIM or an identity rule put the devices into the scope of a gatekeeper in the mode `required` ([Gatekeepers](gatekeepers.md)) | the gatekeeper (its ID and its name) and the devices (IDs and names, at most 20) |
| `gatekeeper.released` | a restriction of a gatekeeper ended: its verdict `ok`, the end of its verdict, or the device left the scope (the hourly step; at once after a change by SCIM or an identity rule) | the gatekeeper and the devices (IDs and names, at most 20; another cause can still restrict a device) |
| `role.lapsed` | roles lapsed: their holders did not attest the duties of the role (a required attestation of a role), or nobody confirmed their entry of the access review in its period (the name in the event is, for example, `dave (viewer, review)`) | the users with the role (IDs, logins and roles, at most 20) |
| `backup.target_pending` | a new or changed backup target, or new backup recipients, wait for the waiting time | the target (its ID, its name, its kind and its location) or the recipients, the end of the waiting time, and the author |
| `backup.target_active` | the waiting time of a target or of the recipients ended, or a root approval applied the target at once | the target or the recipients |
| `backup.target_cancelled` | an owner cancelled a change that waited | the target or the recipients, and the owner |
| `backup.disabled` | the automatic backups are off | the author |
| `backup.failed` | an upload to a target failed (the first failure after a good upload, then at most once each 24 hours) | the target, the node and the fixed reason |
| `alert.backup_stale` | a server node sees that the newest good backup of a target is older than the maximum age | the node and the target |
| `alert.backup_missing` | the check of a second node did not find the newest backup on a target | the target, the node and the object name |
| `approvals.lowering_pending` | a lowering of the approval requirements waits for the waiting time | the end of the waiting time, and the author |
| `approvals.lowering_active` | the waiting time ended: the weaker requirements apply | none |
| `approvals.lowering_cancelled` | an owner or an admin cancelled the lowering | the user |
| `alert.unlogged_certificate` | a server node saw a certificate that is not in an issue log | the certificate (the start of its fingerprint; its name, not verified) and the node |
| `alert.log_diverged` | a server node refuses a log that differs from its own | the node |
| `alert.old_voter` | a server node is an old voter and stops its Raft ([Runbooks](runbooks-server-nodes.md#an-old-voter)) | the node |
| `alert.signer_refused` | the signer of a server node starts to refuse | the node |
| `alert.config_rollback` | a device reports a rollback of its configuration | the node that got the report, and the device |
| `alert.limit_longer` | a group membership of the IdP (the identity rules or SCIM) made the idle limit or the confirmation limit of a user device longer | the node and the device |
| `alert.idp_auth_time` | an IdP did not ask for the login again (no fresh `auth_time`) in a login of a user with a confirmation limit of 24 hours or shorter: no network access started (at most once a day for each IdP and node) | the node and the IdP |
| `alert.identity_limit` | the identity of the caller of a service identity, a Kubernetes Service or a workload class started to wait for the limit: more callers than the limit, the host gets no table, and each caller is `unknown` ([Runbooks](runbooks-backups-and-services.md#the-identity-of-the-caller-waits-for-the-limit)). The leader sends it when the state changes to the limit, and a new leader again for each identity that waits. No event comes when the identity is active again: the metric `magrathea_identity_waiting` shows it | the leader, and the identity (its type `service_identity`, `k8s_publication` or `workload_class`, its ID and its name) |
| `alert.gatekeeper_ended` | a gatekeeper was revoked or expired: all its restrictions of devices ended | the gatekeeper (its ID and its name) and the devices whose restriction ended (IDs and names, at most 20; a device that another cause still restricts is not in the list) |
| `alert.gatekeeper_brake` | the brake of a gatekeeper holds its new restrictions until a person applies or drops them ([Gatekeepers](gatekeepers.md#the-brake)); one time until the decision | the gatekeeper and the first held device |
| `alert.gatekeeper_expiring` | a gatekeeper expires in 30 days, or in 7 days | the gatekeeper |
| `alert.gatekeeper_paused` | a gatekeeper is paused: one time for each full day of the pause | the gatekeeper |
| `alert.gatekeeper_exemption_repeated` | a device got a second exemption from the gatekeepers in 30 days | the device and the author of the change set (its ID) |
| `alert.reports_missing` | a device that accepted the reporting grant was connected for more than 3 intervals of the grant and sent no report in that time; the leader sends the devices of a UTC day after its end; only with the view of the connected devices on ([Reports](reports.md#missing-reports)) | the leader and the device |

`webhook put` refuses a kind that a server node does not know yet. Update the server nodes first (refer to
[Networks with older server nodes](#networks-with-older-server-nodes)).

The alerts (`alert.*`) go into the state through the cluster, so a node without quorum can not send them. Each node
sends an alert of one kind and object at most once an hour. The [Runbooks](runbooks.md#the-alerts) have the steps
for each alert.

## The body

Each post is a JSON object. The events of one kind that wait at the same time go in one post with their count:

```json
{
  "id": "whe_00000000000004d2_01",
  "events": ["whe_00000000000004d2_01", "whe_00000000000004d9_01"],
  "kind": "access.requested",
  "count": 2,
  "time": "2026-12-03T10:15:00Z",
  "network": "home",
  "node": "nod_01…",
  "objects": [
    {"type": "access_request", "id": "acr_01…", "verified": true},
    {"type": "device", "id": "", "name": "phone", "verified": false},
    {"type": "person", "id": "", "name": "Dana", "verified": false}
  ],
  "text": "Magrathea home: 2 access requests wait"
}
```

- `events` has the IDs of all events of the post. The nodes send each event at least once: after a change of the
  sender, a post can come again. Use the IDs to remove duplicates.
- `text` is one line for a chat: fixed words, the count and the network name (only letters, digits and `._-`). It has
  no name of a requester and no link. The names are only in `objects`; `verified: false` marks a name that a person
  chose without a check. Do not show such a name as a link or with markup.
- The header `Magrathea-Signature` has `sha256=` and the HMAC-SHA-256 of the body with the secret (hex). The header
  `Magrathea-Event` has the kind. Check the HMAC before you use the body, for example in Python:

```python
import hashlib, hmac
def valid(secret: bytes, body: bytes, header: str) -> bool:
    want = "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, header)
```

## The sender and the retries

One credential node at a time sends: it holds a lease of 5 minutes in the state, and the next credential node takes
the lease when it ends. The sender sends a failed post again with a backoff (10 seconds, then longer, at most 10
minutes). After 1 hour without a delivery, its events are `failed`: a log entry, and the metric
`magrathea_webhook_deliveries_total{result="failed"}`. The state keeps the delivered and the failed events for one
day, and waiting events (no credential node sends) for one week.

## What it does not protect

The receiver and the network between it and the nodes see the metadata of the events. A compromised credential node
can send false events or read the secret. The secret only lets the receiver check the sender; it is not a control of
Magrathea. The VM test `webhook` and the unit tests of the state machine and of the sender test the webhooks.

## Networks with older server nodes

The webhook can select these kinds only when all server nodes have the release or the feature:

- `consent.restricted`: release 0.35 or later.
- `backup.*` and `alert.backup_*`: release 0.37 or later.
- `role.lapsed`: release 0.40 or later.
- `approvals.*`: the feature `check/approval-requirements`.
- `alert.limit_longer` and `alert.idp_auth_time`: the feature `check/session-limit`.
- `alert.identity_limit`: the feature `check/fixes-0.60`.
- `gatekeeper.restricted`, `gatekeeper.released` and `alert.gatekeeper_*`: the feature `gatekeeper/verdicts`.
