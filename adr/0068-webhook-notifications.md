# ADR-0068: Webhook notifications

- Status: Accepted (amended by ADR-0070)
- Date: 2026-12-02

## Context

The events that need a human (a pending device, a change set that waits for a second admin, an access request, the
SCIM brake, security alerts) are in the frontends and in the metrics. An admin who does not watch a frontend and has
no Prometheus does not learn of them. IDEA-0009 proposes webhooks.

## Decision

- An owner sets a webhook for the network: an HTTPS URL, the events, and a secret. The setting is a change set of
  the risk class high: the receiver gets metadata (ADR-0002).
- The leader sends each event of the state after the commit, at least once; each event has an ID. A new leader sends
  the events of the last 15 minutes that have no record of their delivery. Retries with a backoff for 1 hour.
- An alert that only one node sees (a log that differs, S-45; an old voter; a signer that refuses) is sent by that
  node itself, with its node ID in the body.
- Each body has an HMAC-SHA-256 of the secret in a header. The body is one JSON format: the event, its ID, the time,
  the network, the objects with their IDs and names (question 285), and a field `text` with one line for a chat
  (question 286; other chat products through a relay of the admin).
- The webhook is an outgoing connection of the server nodes only; it adds no listener.
- The nodes refuse a loopback or link-local address of the receiver (for example 127.0.0.1 or the metadata service of
  a cloud, 169.254.169.254); the check is on the address of the connection, after DNS. Private ranges are permitted
  (question 292).

## Consequences

- An admin can get the events in a chat without Prometheus.
- The receiver and the network between it and the nodes see the metadata of the events; the setting has the risk
  class high, and the documentation says what each event contains.
- A compromised node can send false events or leak the secret: the secret is only for the receiver to check the
  sender, not a control of Magrathea.
- Attackers of plan 39: A6 (a node can send false events), A8 (the operator of the receiver sees the metadata).

## Related ideas

- IDEA-0009 (webhook notifications): promoted by this ADR.
