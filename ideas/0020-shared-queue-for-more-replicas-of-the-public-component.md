# IDEA-0020: A shared queue for more than one replica of the public component

- Status: New
- Date: 2026-11-29
- Related ADRs: ADR-0024 (the public web presence is optional, and no external service is necessary: the queue
  must stay an option), ADR-0004 (one Go module, one binary, no cgo: more difficult, each queue client is a
  dependency of the one binary, and the Go `plugin` package is not usable), ADR-0010 (the OCI image: a variant or
  a second image for a queue adapter), ADR-0027 (the queue sees the requests: a new trusted party)

## Idea

The public component of the Phase 7 design (the edge) has one replica in Phase 7 (the user, 2026-11-29). A request
from the IdP or a browser must come to a replica from which a server node pulls. For more than one replica, the
replicas share the requests through a queue:
- **NATS** is the first backend. The Helm chart can also deploy it.
- **Kafka** and **Redis** (or Valkey) are backends only as a service that the organization supplies. Many
  organizations have Kafka or Redis and do not want one more system.
- The code for Kafka and Redis is possibly not in the default binary, but in a plugin.

## Reason

One replica is sufficient for a standard deployment: when it is down, only new logins through the public
component, the discovery by a domain and SCIM stop (the IdP tries again); the network operates. Some organizations
want no outage of these functions during an update or the loss of a Kubernetes node.

## Notes

- **What the queue must do** is small: give a request to a replica that a node polls, give the answer back by
  the request ID, and forget all after about 30 seconds. No history and no persistence are necessary.
- **Prepare in Phase 7:** the public component gets one internal interface for "keep this request until a node
  answers". Phase 7 has only the implementation in memory.
- **The fit of the backends:** NATS has request and reply with a timeout as its normal model, and its Go client
  is small. Redis needs a little more code (lists or streams with an expiry). Kafka is made for logs that stay and
  have an order: a short request with an answer to one waiting connection does not fit well, and its Go clients are
  large. We support it because organizations have it, not because it fits.
- **A plugin, the simple way:** an adapter as a second process (a sidecar container). The public component speaks
  one small protocol to the adapter (possibly the NATS protocol itself), and the adapter speaks to Kafka or Redis.
  The dependencies of the adapter are then not in the `magrathea` binary and not in its vulnerability check. Other
  ways: a build tag with a second image (simple, but more release artifacts); the Go `plugin` package is not
  usable (cgo, ADR-0004); WebAssembly is not practical for network clients.
- An adapter in a second Go module is a change of ADR-0004 (one module): it needs a decision.
- **Without an external queue:** the replicas send the requests to each other (they must find each other, for
  example through a headless Service), or each replica has an embedded NATS server and the replicas make a
  cluster. The embedded server is a large dependency.
- **Security:** the queue sees each request, with the SCIM bearer tokens and the personal data. It is a trusted
  party as the proxy that ends TLS. It needs TLS and authentication, and it must not keep the requests on disk;
  else the public component has data of a network on disk.
- Depends on: the public component of Phase 7.
