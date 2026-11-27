# Monitoring

The design is in [plan 12](../../plans/12-monitoring.md).

## Endpoints on each host

| Endpoint | Default | Content |
|----------|---------|---------|
| node `/metrics` | `127.0.0.1:9464` | Raft, certificates, enrollments, renewals, logins, rate limits, audit log |
| agent `/metrics` | `127.0.0.1:9465` | certificate expiry, renewals, rollbacks, configuration version |
| `/healthz`, `/readyz` | on both, and on the API port of the node | liveness and readiness |

The metrics of the node can require a bearer token (`magrathea server run -metrics-token-file <file>`). The logs
are JSON on stderr (journald); use `-log-format text` and `-log-level debug` for more detail.

## The telemetry of all server nodes

`magrathea monitor` shows the telemetry of all server nodes on your device, through your session (the roles
`owner`, `admin`, `viewer`, or `monitor` for telemetry only). Each node writes the first call of a session to the
audit log.

```sh
magrathea monitor logs -level warn -follow     # the recent logs of all nodes (their memory, 5000 lines each)
magrathea monitor top                          # nodes, leader, quorum, staleness, renewals, anomalies
magrathea monitor traces -operation raft       # the recent sampled spans (10 % of the requests)
magrathea monitor serve                        # Prometheus: http://127.0.0.1:9466/metrics (label node), /sd
```

`serve` listens only on a loopback address and needs the bearer token in `~/.config/magrathea/monitor.token`
(it makes the file with mode 0600). With Nix, a local Prometheus and Grafana with the alert rules and the dashboard
of Magrathea (`contrib/monitoring/`) use it:

```sh
magrathea monitor serve &
nix run "git+https://<repository URL>#monitoring-stack"   # Prometheus :9090, Grafana :3000
```

## OpenTelemetry

To send the logs and traces of all server nodes to an OpenTelemetry collector (OTLP/HTTP; a change set with
the risk high, because the data goes out of the cluster): `magrathea admin node settings -otlp
https://otel.example.org:4318` (`-otlp off` stops it). The MCP server has the read tools `get_metrics`,
`tail_logs` and `get_traces`.
