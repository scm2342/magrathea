# Monitoring

This page is for admins and the role `monitor`: the metrics, the health, the logs and the telemetry of the server
nodes and the agents.

## Endpoints on each host

| Endpoint | Default | Content |
|----------|---------|---------|
| node `/metrics` | `127.0.0.1:9464` | Raft, certificates, enrollments, renewals, logins, rate limits, audit log, and the metrics of the features ([below](#the-metrics-of-the-features)) |
| agent `/metrics` | `127.0.0.1:9465` | certificate expiry, renewals, rollbacks, configuration version |
| `/healthz`, `/readyz` | on both, and on the API port of the node | liveness and readiness; the API port gives no reason (the log of the node has it) |

To require a bearer token for the metrics of the node: `magrathea server run -metrics-token-file <file>`. The logs
are JSON on stderr (journald). For more detail, use `-log-format text` and `-log-level debug`.

## The metrics of the features

The node `/metrics` also has a metric for each of these features. The linked page tells how to use it.

| Feature | Metrics |
|---------|---------|
| The device features ([Server nodes](server-nodes.md#device-features)) | `magrathea_device_feature_lacking`, `magrathea_device_feature_deadline_seconds` |
| The numbered issue logs ([Certificate checks](node-keys.md#certificate-checks)) | `magrathea_issue_log_last_line_seconds`, `magrathea_issue_log_waiting_lines` |
| The idle devices and the confirmations ([The limits of the devices](#the-limits-of-the-devices)) | `magrathea_device_idle{kind}`, `magrathea_device_confirmations_total{result, reason}`, `magrathea_device_limit_longer_total{by}` |
| The restricted devices by cause: the gate of the documents ([Documents](consent.md)) or a gatekeeper ([Gatekeepers](gatekeepers.md#the-display)) | `magrathea_consent_restricted_devices{cause}` (`consent`, `gatekeeper`; a device with both causes counts in both) |
| The gatekeepers ([Gatekeepers](gatekeepers.md#the-display)) | `magrathea_gatekeeper_braked{gatekeeper}` (1 while the brake holds new restrictions), `magrathea_gatekeeper_verdicts_total{gatekeeper, result}` (the entries of the batches that this node took, by result), `magrathea_gatekeeper_batches_refused_total{gatekeeper, reason}`, `magrathea_gatekeeper_expires_timestamp_seconds{gatekeeper}`, `magrathea_gatekeeper_paused{gatekeeper}`, `magrathea_gatekeeper_required_stopped{gatekeeper}` |
| The automatic backups ([Backups](backups.md#monitoring)) | `magrathea_backup_*` |
| A lowering of the approval requirements that waits ([Changes](changes.md#approval-requirements)) | `magrathea_approvals_lowering_until_timestamp_seconds` (0: none) |
| The WireGuard bridges ([WireGuard](wireguard.md#the-bridge)) | `magrathea_wireguard_bridge_up{bridge}` |
| The proxies of the services ([Services of a device](services.md)) | `magrathea_service_proxy_up{service, host}` |
| The workload classes ([Workloads](workloads.md#monitoring)) | `magrathea_workload_instances{class}`, `magrathea_workload_instances_max{class}`, `magrathea_workload_token_uses_left{class}`, `magrathea_workload_tokens_used_up{class}` |
| The identity of the caller ([The state of the identity](service-identity.md#the-state-of-the-identity)) | `magrathea_identity_callers{kind, id, name}`, `magrathea_identity_callers_max`, `magrathea_identity_waiting{kind, id, name, reason}`, `magrathea_identity_epochs_total{group}` |

- `magrathea_wireguard_bridge_up` and `magrathea_service_proxy_up` are 1 when the bridge or the proxy runs. They are 0
  when it does not run, or when the host sent no report for two hours.
- `magrathea_gatekeeper_batches_refused_total` counts the batches that this node or the state refused. The label
  `reason` is `form`, `gatekeeper` (the batch of another gatekeeper), `signature`, `time` (an old, repeated or future
  time) or `state` (each other refusal). A call that a rate limit refuses counts in `magrathea_rate_limited_total`.
- `magrathea_gatekeeper_paused` is 1 during a pause. `magrathea_gatekeeper_required_stopped` is 1 when the brake stopped
  the mode `required`. A revoked or ended gatekeeper has no metric of its state.
- `magrathea_workload_tokens_used_up` counts the valid tokens with more than one use that are used up.
- `magrathea_identity_callers` is the number of the rows of the callers of one service identity (`kind` `service`),
  Kubernetes Service (`k8s`, the name `<cluster>/<namespace>/<Service>`) or workload class (`workload`, the most
  callers of one instance). It is there only when the server nodes count the callers: the state is active or waits for
  the limit. `magrathea_identity_waiting` is 1 for each identity that waits; the label `reason` is `gate`,
  `capability`, `annotation` or `limit`.
- `magrathea_identity_epochs_total` counts the [identity epochs](service-identity-modes.md#the-identity-epoch) that
  this node started as the leader, by group. The audit event `identity.epoch` has each epoch.

## The limits of the devices

The [idle limit and the confirmation limit](network-access.md#the-idle-limit-and-the-confirmation-limit) of the devices:

| Metric or audit event | Content |
|-----------------------|---------|
| `magrathea_device_idle{kind}` | the active devices whose renewal the limits refuse now: `user` and `service` (idle, or the confirmation is due), `access-ended` (the end of the network access of a user device with a confirmation limit of 24 hours or shorter; a normal event each day, not a device that waits for an admin) |
| `magrathea_device_confirmations_total{result, reason}` | the confirmations of devices by a login of the owner on the node: `result` `confirmed`, `not-necessary` (the network access started a short time before) or `failed`, with the `reason` `no-quorum`, `auth-time` (the IdP did not ask for the login again), `not-owner` or `refused` |
| `magrathea_renewals_total{result}` | the renewals by result: `ok`, `rate_limited`, `limit` (a limit of the device refused the renewal: idle, the confirmation is due, or the end of a network access), or the code of another error. The alert `MagratheaRenewalFailures` does not count `limit` |
| `magrathea_fleet_min_validity_budget_ratio` | the shortest remaining validity of the operational certificate of an active device, in relation to its outage budget (the alert `MagratheaFleetValidityLow` below 0.5). It leaves out a device whose renewal a limit refuses, and a device whose certificate ends at the end of its network access (a short limit caps the certificate there) |
| `magrathea_device_limit_longer_total{by}` | the limits of user devices that a group membership of an IdP made longer: `by` `idp` (the identity rules) or `scim` |
| the audit event `device.confirmed` | a login of the owner confirmed the device |
| the audit event `device.idle` | the node refused a renewal because of a limit, with the `reason` (at most once a day for each device and node). For a user device with a confirmation limit of 24 hours or shorter: once for each network access and node, also with the reason `access-ending` in the last 10 minutes; this is a normal event each day, so filter on the `reason` in an alert |
| the audit event `device.limit_longer` | a membership change of the identity rules or of SCIM made a limit of a device longer: the limit, the old and the new value and layer |
| the audit event `idp.auth_time` | an IdP did not ask for the login again or sent no `auth_time` (at most once a day for each IdP and node) |

Many `failed` confirmations with `no-quorum` at the start of a work day mean that the users can not start their
network access: refer to [The loss of the quorum](runbooks-server-nodes.md#the-loss-of-the-quorum). Many with
`auth-time`: refer to [The IdP does not answer](runbooks-certificates.md#the-idp-does-not-answer). An unexpected
`device.limit_longer`: examine the identity rules and the groups at the IdP
([A short limit](network-access.md#a-short-limit-a-login-each-work-day)).

The alert rules have two alerts for these events: `MagratheaLimitLonger` (a membership of the IdP made a limit of a
device longer, at once) and `MagratheaIdpAuthTime` (logins through an IdP failed with `auth-time` and no login
confirmed a device in 30 minutes). The webhook has the events `alert.limit_longer` and `alert.idp_auth_time`
([Webhooks](webhooks.md)). The steps are in the [Runbooks](runbooks.md#the-alerts).

## The disk of a server node

A full disk stops a server node. `magrathea_state_bytes` is the size of the data directory (the state, its
checkpoints and the Raft log), `magrathea_state_free_bytes` the free space of its file system, and
`magrathea_state_disk_bytes` the size of the file system. The alert `MagratheaStateDiskLow` comes when less than 10 %
is free, or less than two times the size of the data directory. The steps are in the
[Runbooks](runbooks-server-nodes.md#a-full-disk).

The state keeps a certificate in its issue log for 7 days after the end of the certificate, and always the newest
certificate of each device and node. The audit log stays in the state.

## The size of the network

After approximately each 1024 changes, a server node makes a checkpoint of its state. No change applies during the
copy of the state. `magrathea_raft_checkpoint_seconds{part}` is the duration of the last `copy` and `hash`.

When the `copy` takes longer than some seconds, use a faster disk. A write through a server node that is not the
leader fails after 10 seconds without a result, although the change can apply later.

Measured on a fast development computer (a small server is slower):

| Devices | Audit events | Size of the state | Copy | Hash |
|---------|--------------|-------------------|------|------|
| 50 | 20,000 | 8 MiB | 0.04 s | 0.07 s |
| 500 | 100,000 | 42 MiB | 0.14 s | 0.45 s |
| 5000 | 1,000,000 | 414 MiB | 1.1 s | 5.2 s |

`magrathea_raft_checkpoint_index` and `magrathea_raft_checkpoint_timestamp_seconds` show the newest checkpoint,
`magrathea_raft_checkpoint_failures_total` the failed ones, and `magrathea_raft_snapshot_refused_total` the snapshots of
other nodes that this node refused ([Runbooks](runbooks-server-nodes.md#a-checkpoint-fails-or-a-snapshot-is-refused)).

Larger networks are not tested.

## Limits of the API

The API port of a server node has limits against an overload. `magrathea_rate_limited_total` counts the refused
requests by the limit (for example `login`, `enroll`, `renew`, `manifests`). `magrathea_api_refused_total` counts the
requests that the API refuses before or at the authentication, by the reason: `signature`, `slow-body`, `too-large`,
`overload` or `body` (another error of the body). The log has at most one line "request refused" each 10 seconds for
one source, thus the counter shows an attack, not the number of log lines. The alert
`MagratheaApiOverload` comes after more than 100 refusals with the reason `overload` in 10 minutes
([Runbooks](runbooks-server-nodes.md#the-api-refuses-many-requests)).

A source is an IPv4 address or an IPv6 /64 network. Many devices behind one NAT are one source (for example, the
Android app reaches the nodes on their public endpoints).

**These limits stop one source, not many.** 16 sources together can use all connections of the internet on a node.
Then a device can reach the API only through the overlay, and a new device can not join, until the flood ends. A
filter before the node (the firewall of the provider) can limit a flood of many sources.

The connections:

- At most 256 open connections of one source, and 4096 of all sources on the internet. A connection over the limit
  closes. The sources in the overlay have their own 4096. The connections of the other server nodes do not count.
- At most 16 TLS handshakes in progress of one source, and 1024 of all sources. A further connection waits up to 10
  seconds for a free slot, then closes.
- At most 2 parallel long-polls of one device. A third one ends the oldest.

The requests:

- The body of a request must come in 30 seconds (HTTP 408), with at most 1 MiB (HTTP 413). The headers have at most
  64 KiB.
- The requests that are not authenticated yet use at most 64 MiB of memory together, and 2 MiB for one source. A
  request over the limit gets HTTP 503, and the agent tries the next node. The requests through the overlay have
  their own 64 MiB: a flood from the internet does not stop them.

The rates:

- The manifest chain (open, without a signature): 60 requests of one address at once, then one each second.
- Logins: increasing delays for each user and each source address after 3 failures. There is no lockout.
- Renewals (the limit `renew`): 10 of one device at once, then one each 6 minutes. A renewal that a limit of the
  device refuses (idle, the confirmation is due, the end of a network access) does not count. This applies to at most
  20 such refusals at once, then one each 30 seconds. A device that asks more often in a loop reaches the limit.
- Change sets and approvals (the limit `change`): 120 of one user at once, then one each second. A script that makes
  many changes waits for the time in the answer (`Retry-After`).

## The telemetry of all server nodes

`magrathea monitor` shows the telemetry of all server nodes on your device, through your session (the roles
`owner`, `admin`, `viewer`, or `monitor` for telemetry only). Each node writes the first call of a session to the
audit log. From the state, the role `monitor` reads only the IDs and the names of the server nodes.

```sh
magrathea monitor logs -level warn -follow     # the recent logs of all nodes (their memory, 5000 lines each)
magrathea monitor top                          # nodes, leader, quorum, staleness, renewals, anomalies
magrathea monitor traces -operation raft       # the recent sampled spans (10 % of the requests)
magrathea monitor serve                        # Prometheus: http://127.0.0.1:9466/metrics (label node), /sd
```

The web GUI page **Monitor** (group Advanced, for the same roles) shows the same data:

- the table of the server nodes, as `monitor top`. "Live view" updates the page every 5 seconds;
- the newest 1000 logs or traces of one node or all nodes, filtered by the lowest level and the component (logs) or
  the start of the operation (traces). In the live view, the logs and the traces also update (as `-follow`).

A read without `-follow` takes at most 20000 records of each node. When a node sends more, the frontend stops its
stream and shows "the node sent too many records".

`serve` listens only on a loopback address and needs the bearer token in `~/.config/magrathea/monitor.token` (it makes
the file with mode 0600). With Nix, a local Prometheus and Grafana use it, with the alert rules and the dashboard of
Magrathea (`contrib/monitoring/`). Each alert has the annotation `runbook_url` with its runbook (refer to
[Runbooks](runbooks.md#the-alerts)):

```sh
magrathea monitor serve &
nix run github:scm2342/magrathea/v<version>#monitoring-stack   # Prometheus :9090, Grafana :3000
```

Without Nix, configure your Prometheus as `nix/monitoring.nix` does. Load `contrib/monitoring/prometheus/alerts.yml` of
your release tag in `rule_files`. Get the targets from `http://127.0.0.1:9466/sd` (`http_sd_configs`, with
`honor_labels: true`), and give the token file to the scrape and to the discovery (`authorization.credentials_file`).
Import `contrib/monitoring/grafana/magrathea-cluster.json` into Grafana.

## OpenTelemetry

To send the logs and traces of all server nodes to an OpenTelemetry collector (OTLP/HTTP):
`magrathea admin node setting -otlp https://otel.example.org:4318`. This is a change set with the risk high, because
the data goes out of the cluster. `-otlp off` stops it. The MCP server has the read tools `get_metrics`, `tail_logs`
and `get_traces`.

## Export of the audit log

Each server node exports its own audit events ([changes](changes.md#audit-log)) after they are in the hash chain,
with their number and hash, so that the receiver can also check the chain. Each target has a cursor on the node: the
node sends an event again until the target takes it (at least once). Syslog over TCP has no acknowledgment, so a lost
connection can lose the last events.

- **OTLP**: when the network has an OTLP endpoint (`-otlp` above), the audit events also go there, as log records
  of the scope `magrathea.audit` with the attributes `audit.id`, `audit.seq`, `audit.node`, `audit.actor`,
  `audit.action`, `audit.target`, `audit.prev_hash` and `audit.hash`. The body is the details (JSON).
- **Syslog** (RFC 5424): a flag of each node, `magrathea server run -audit-syslog <target>` (NixOS:
  `services.magrathea.server.auditSyslog`). The targets:
  - `tls://host:port` (RFC 5425; the system CAs, or `?ca=/path/ca.pem`);
  - only to the loopback: `tcp://127.0.0.1:514` (octet counting) or `udp://127.0.0.1:514`;
  - `unix:///dev/log`.

  The node refuses a plain target on a different host: the audit log does not go unencrypted over a network. The
  facility is 13 (log audit). The severity is alert for `alert.*`, warning for `*.failed`, else notice. The
  structured data `audit@32473` has `id`, `seq`, `node`, `actor`, `target`, `prev` and `hash`.

The metric `magrathea_audit_exported_total{sink, result}` counts the exported events (`ok`) and the failed sends
(`error`).

## Networks with older server nodes

- A server node older than release 0.43 refuses the read of the IDs and the names of the server nodes by the role
  `monitor`.
- Audit events from a network older than release 0.14 have no number and are not exported.
