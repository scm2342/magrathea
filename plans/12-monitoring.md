# 12 – Monitoring

Magrathea supplies metrics, logs and traces. It supports at a minimum:
- Prometheus (metrics, pull);
- structured logs;
- OpenTelemetry (OTLP: traces, metrics, logs, push).

Admins can start one command on their workstation. This command shows the telemetry of all server nodes
(ADR-0023).

## Principles

- **Monitoring must not affect the data plane or the control plane.** Exporters use bounded queues. If a
  collector is slow or not available, the exporter drops data. It does not block.
- **No central dependency.** Each node exports its own telemetry. A failure of one node does not stop the
  telemetry of the other nodes.
- **No secrets in telemetry.** Keys, tokens and request signatures never go into metrics, logs or traces.
- **Privacy:** Labels and log fields do not contain email addresses or user names by default. They use device
  IDs and user IDs. The admin can turn on names.
- **Clients are not monitored centrally by default.** The telemetry of user devices is available only through the
  debug mode (ADR-0022). Service devices can export telemetry if their profile permits it: OTLP to the
  endpoints of the network, and optionally `/metrics` on the Nebula IP for the group `mg:monitoring`.
- **The reports of the devices** (plan 65, ADR-0096) are not telemetry of the monitoring: they go to the state and
  the stores of the server nodes, not to the metrics. The role `monitor` reads no reports and no statistics of them
  (R-15). No metric has a label of a device or of a user from a report; the metric of the reports is the
  counter `magrathea_device_reports_total` (without a device label).

## Signals

### Metrics (Prometheus)

| Location | Endpoint | Access |
|----------|----------|--------|
| `magrathea server` | `/metrics` on the Nebula IP of the node | Nebula firewall: only group `mg:monitoring` (an invariant if monitoring is on) + bearer token |
| `magrathea agent` | `/metrics` on `127.0.0.1` | local only. Service devices: optionally on the Nebula IP for `mg:monitoring` |
| Nebula child process | Nebula `stats` (Prometheus) on a local socket | the agent or server reads it and exports it with the prefix `nebula_` |

Important server metrics:
- **Raft**: leader, term, commit index, apply lag, voters, non-voters, quorum (0/1).
- **Replica**: staleness (seconds since the last contact with the leader), revision number.
- **PKI**: certificates issued (by type and result), renewals (by result), CA expiry (seconds), the shortest
  remaining validity of the fleet in relation to the outage budget B.
- **Enrollment**: requests by channel, approval mode and result. Pending devices. Tokens used.
- **Change sets**: by state, age of the oldest proposal, revisions applied.
- **IP pool leases**: free addresses for each node.
- **DNS**: queries by zone and result.
- **MCP and API**: calls by tool or method, latency, errors, sessions.
- **Audit log**: replication lag.
- **Devices**: count by state and platform, last contact (histogram). Metrics for each device are off by default,
  because they give high cardinality. The admin can turn them on. They are usually acceptable up to some
  thousand devices.

Important agent metrics: time to certificate expiry, last renewal result, configuration generation, rollbacks,
tunnels, handshakes, lighthouse and relay state, DNS stub cache hits.

### Logs

- Structured logs with Go `log/slog`. Format: JSON or text. Output: stdout/journald, and OTLP if configured.
- Log levels for each component (api, raft, pki, enroll, dns, mcp, agent, nebula). The admin can change them
  through a change set. The user of a device can change them in advanced mode.
- Each node keeps a **ring buffer** of the recent logs in memory (bounded). `magrathea monitor` reads it. Thus,
  log tailing is possible without a collector.
- The **audit log** is separate from the operational logs (refer to 11). It can also go to OTLP or syslog.

### Traces (OpenTelemetry)

- Spans for API calls, enrollment, renewal, signing, Raft apply, policy compile, change set review and apply,
  MCP calls and DNS queries (sampled).
- The trace context goes from the agent to the server and from a follower to the leader. Thus, one trace shows a
  full enrollment or a forwarded write.
- Each node keeps a ring buffer of recent spans in memory (bounded, sampled). `magrathea monitor` reads it.

### OTLP export

- The admin configures OTLP endpoints in the network settings (change set). All server nodes then export to
  them (gRPC or HTTP, with TLS).
- Service devices export to the same endpoints if their profile permits it.
- Use the OpenTelemetry Go SDK.

### Health

- `/healthz` (the process runs) and `/readyz` (the node can serve renewals) on each server node. Use them for
  systemd, containers and load balancers.

### Phase 1 basics (technical defaults, step 9b)

- `magrathea server run` and `magrathea agent` have `-log-format json|text` (default `json`) and `-log-level`
  (default `info`). The output is stderr (journald).
- A separate HTTP listener serves `/metrics`, `/healthz` and `/readyz`: `-metrics-listen`, default
  `127.0.0.1:9464` on the server node and `127.0.0.1:9465` on the agent (NixOS option `metricsListen`). The
  listener on the Nebula IP with the group `mg:monitoring` comes with the monitoring settings (a later phase).
  `-metrics-token-file` on the server node: `/metrics` then needs the bearer token.
- The API port also serves `/healthz` and `/readyz` without a signature, for load balancers. The answers
  contain no secrets.
- `/readyz` of a server node: the state machine did not stop, the state has a network, the CA is valid now, and
  the state has the version report of this binary (before it, the feature gate refuses the features of the
  release).
  `/readyz` of the agent: the host certificate of the current generation is valid now.
- Server metrics: `magrathea_raft_*` (leader, quorum, term, indexes, voters, last contact),
  `magrathea_fsm_stopped`, `magrathea_state_bytes`, `magrathea_state_free_bytes`, `magrathea_state_disk_bytes`
  (S-592), `magrathea_raft_checkpoint_seconds{part}` (S-593),
  `magrathea_raft_checkpoint_index`, `magrathea_raft_checkpoint_timestamp_seconds`,
  `magrathea_raft_checkpoint_failures_total` (S-601), `magrathea_raft_snapshot_refused_total` (S-602),
  `magrathea_node_cert_expiry_seconds` (S-596),
  `magrathea_revision`, `magrathea_devices{state}`, `magrathea_ca_expiry_seconds`,
  `magrathea_certs_issued_total{kind,result}`, `magrathea_enrollments_total{result}`,
  `magrathea_renewals_total{result}`, `magrathea_logins_total{result}`, `magrathea_rate_limited_total{limit}`,
  `magrathea_security_alerts_total{kind}`, `magrathea_issue_log_unreplicated`,
  `magrathea_issue_log_replicated_total{result}`, `magrathea_audit_events_total{result}`,
  `magrathea_audit_log_unreplicated`, `magrathea_audit_log_oldest_unreplicated_seconds` (the replication lag),
  `magrathea_audit_log_replicated_total{result}`, `magrathea_posture_reports_replicated_total{result}` (release
  0.8),
  `magrathea_api_requests_total{procedure,code}` and `magrathea_api_request_duration_seconds{procedure}`
  (unknown paths have the label `other`), and the Go and process metrics.
- Agent metrics: `magrathea_agent_cert_expiry_seconds{kind}`, `magrathea_agent_host_cert_operational`,
  `magrathea_agent_config_version`, `magrathea_agent_renewals_total{result}`, `magrathea_agent_steps_total{result}`,
  `magrathea_agent_bootstrap_fallbacks_total`, `magrathea_agent_last_success_timestamp_seconds`.
- Labels have IDs and results only, no names (refer to the principles above).
- Later: the Nebula `stats` with the prefix `nebula_`, OTLP, the ring buffers and `magrathea monitor`.

## `magrathea monitor` (cluster-wide command)

The admin starts this command on a workstation. It works like `magrathea mcp`: it uses the session of the admin
and connects to all server nodes through Nebula. It needs the `monitor` permission.

```
magrathea monitor serve                 # expose the telemetry of all servers locally
  --prometheus 127.0.0.1:9466           #   /metrics: metrics of all nodes, with the label node=<name>
                                        #   (release 0.6: -listen; 9466, because 9464 is the node /metrics)
                                        #   /sd: Prometheus HTTP service discovery for the nodes (through this proxy)
  --otlp-forward http://localhost:4317  #   send the logs and spans of all nodes to a local collector
magrathea monitor logs  [--node all] [--level warn] [--component raft] [--follow] [--json]
magrathea monitor traces [--node all] [--operation enroll] [--follow]
magrathea monitor top                   # live summary in the terminal: nodes, quorum, renewals, errors
```

- The command reads from the monitoring API of each node (a Connect stream). It does not need an external
  collector.
- If a node is not reachable, the command shows this and continues with the other nodes.
- The command does not open a port on a public interface. The default bind address is `127.0.0.1`.
- `127.0.0.1` is open to all local users and to all processes of the workstation. Thus (ADR-0027):
  - The local endpoints supply only telemetry. They do not forward other API calls to the nodes. The `/sd`
    targets point to the local proxy paths for metrics only.
  - By default, the local endpoint requires a bearer token that the command writes to a file with mode 0600.
    Prometheus reads this file. On Linux, a Unix socket is also available.
  - The session of the admin stays in the process. The local endpoints never give it out.
- The server records each monitoring session in the audit log.
- MCP has read tools for the same data (for example, `get_metrics`, `tail_logs`, `get_traces`).

## Content that we supply

- **Grafana dashboards**: cluster health, PKI and renewals, enrollment, change sets, devices, Nebula.
- **Prometheus alert rules**:
  - no quorum; a node is down;
  - the replica staleness is too high;
  - a CA expires soon;
  - the shortest validity in the fleet is less than 50 % of B;
  - renewal failures increase;
  - an IP pool lease is almost empty;
  - a proposal is old.
- **Nix**: `nix run .#monitoring-stack` starts a local stack (Prometheus, Grafana, Loki, Tempo or an OTel
  collector) with the dashboards. Use it with `magrathea monitor serve` and with the devshell command
  `run-cluster`. A NixOS module option `services.magrathea.monitoring` configures the same for servers.
