# IDEA-0009: Webhook notifications

- Status: Promoted to ADR-0068 / plan 41 (release 0.33)
- Date: 2026-11-24
- Related ADRs: ADR-0068 (promotes it), ADR-0002 (an outgoing connection with metadata: a high-risk setting), ADR-0023
  (monitoring already gives the metric of pending devices), ADR-0024 (no public web presence is necessary; a webhook is
  an outgoing connection only)

## Idea

The admin sets an HTTPS URL for each network. A server node sends a POST for events that need a human: a pending
device (approval mode `approval`), a change set that waits for a second admin, a security alert.

## Reason

Phase 2 has no web GUI and no Android app. The TUI shows a badge, the CLI lists pending devices first, and the
metric `magrathea_devices{state="pending"}` lets Prometheus send an alert (question 80). A webhook would reach a
chat directly, without Prometheus.

## Notes

- The URL is a high-risk setting: the receiver gets metadata (device names, users).
- Retry with backoff; only one node sends each event (Phase 3: more nodes).
- A signature over the body (HMAC with a secret in the state, or the node key) lets the receiver check it.
