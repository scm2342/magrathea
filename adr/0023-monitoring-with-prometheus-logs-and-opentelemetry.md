# ADR-0023: Monitoring with Prometheus, logs and OpenTelemetry

- Status: Accepted
- Date: 2026-11-22

## Context

Admins must monitor the cluster and the fleet. Developers need telemetry to examine the system. Many
organizations already use Prometheus or OpenTelemetry.

## Decision

- Support Prometheus metrics, structured logs (`log/slog`) and OpenTelemetry (OTLP traces, metrics and logs).
- Each node exports its own telemetry. Exporters never block. They drop data if necessary.
- Server metrics are on the Nebula IP, only for the group `mg:monitoring` and with a bearer token. Agent metrics
  are on `127.0.0.1`. User devices send telemetry only in debug mode (ADR-0022).
- `magrathea monitor` connects to all server nodes with the session of the admin. It exposes their metrics,
  logs and traces locally (Prometheus endpoint, log and trace tailing, OTLP forwarding). It is similar to
  `magrathea mcp` (ADR-0020).
- No secrets in telemetry. No email addresses or user names in labels by default.
- Supply Grafana dashboards, Prometheus alert rules and a local monitoring stack through Nix.

## Consequences

- Admins can monitor without a central collector. They can also use their existing collectors.
- Each node needs bounded ring buffers for logs and spans.
- Metrics for each device are optional, because of the cardinality.
- Refer to `plans/12-monitoring.md`.
