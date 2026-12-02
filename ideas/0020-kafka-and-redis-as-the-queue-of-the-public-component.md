# IDEA-0020: Kafka and Redis as the shared queue of the public component

- Status: Rejected (the owner, 2026-12-02: the replicas of the edge share the requests between them, ADR-0064;
  no external queue, also not NATS)
- Date: 2026-11-29
- Related ADRs: ADR-0064 (rejects this idea),
  ADR-0024 (the public web presence is optional, and no external service is necessary: the queue
  must stay an option), ADR-0004 (one Go module, one binary, no cgo: more difficult, each queue client is a
  dependency of the one binary, and the Go `plugin` package is not usable), ADR-0010 (the OCI image: a variant or
  a second image for a queue adapter), ADR-0027 (the queue sees the requests: a new trusted party)
- Also related: ADR-0054 (the edge has one replica in Phase 7; NATS is planned for more replicas)

## Idea

The public component of the Phase 7 design (the edge) has one replica in Phase 7. A later release adds more
replicas that share the requests through NATS (the design of Phase 7 has this; the Helm chart can deploy NATS).
This idea adds two more backends, only as a service that the organization supplies:
- **Kafka**
- **Redis** (or Valkey)

Their code is possibly not in the default binary, but in a plugin. We think that this is too much now (the user,
2026-11-29).

## Reason

Many organizations have Kafka or Redis and do not want one more system (NATS) only for the public component.

## Notes

- **What the queue must do** is small: give a request to a replica that a node polls, give the answer back by
  the request ID, and forget all after about 30 seconds. No history and no persistence are necessary.
- **The fit:** Redis needs a little more code than NATS (lists or streams with an expiry). Kafka is made for logs
  that stay and have an order: a short request with an answer to one waiting connection does not fit well, and its
  Go clients are large. We would support it because organizations have it, not because it fits.
- **A plugin, the simple way:** an adapter as a second process (a sidecar container). The public component speaks
  one small protocol to the adapter (possibly the NATS protocol itself), and the adapter speaks to Kafka or Redis.
  The dependencies of the adapter are then not in the `magrathea` binary and not in its vulnerability check. Other
  ways: a build tag with a second image (simple, but more release artifacts); the Go `plugin` package is not
  usable (cgo, ADR-0004); WebAssembly is not practical for network clients.
- An adapter in a second Go module is a change of ADR-0004 (one module): it needs a decision.
- **Without an external queue:** the replicas send the requests to each other (they must find each other, for
  example through a headless Service), or each replica has an embedded NATS server and the replicas make a
  cluster. The embedded server is a large dependency.
- **Security:** as for NATS, the queue sees each request, with the SCIM bearer tokens and the personal data. It
  needs TLS and authentication, and it must not keep the requests on disk. Kafka keeps its log on disk by its
  design: a short retention time is the least that is necessary, and this is one more reason against it.
- Depends on: the public component of Phase 7 and its NATS queue.
