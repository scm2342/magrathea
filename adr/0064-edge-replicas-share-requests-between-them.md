# ADR-0064: More replicas of the edge share the requests between them, without an external queue

- Status: Accepted
- Date: 2026-12-02

## Context

The edge keeps the waiting requests in memory (ADR-0054, question 185). The server nodes poll the edge through the
Ingress or the load balancer, so a node polls one replica, and the client of a request (a browser, an IdP with SCIM,
a back-channel logout) reaches any replica. With two replicas, a request that comes to a replica without a poll of a
node waits and fails. ADR-0054 put more replicas into a later release, with NATS as the shared queue. NATS (or Kafka
and Redis, IDEA-0020) is one more system to operate, and it sees each request with the SCIM bearer tokens and the
personal data: one more trusted party. ADR-0024 says that the public parts need no external service.

## Decision

- The replicas of one edge share the requests directly. A replica finds the other replicas (its peers) through a
  DNS name with all their addresses (in Kubernetes, a headless Service) or a list (`magrathea edge -peers`).
- The request stays in the replica where its client waits (the replica of the request; the request ID names it).
  When that replica has no waiting poll of a node, it tells its peers. A peer with a waiting poll takes a lease of the
  request from the replica of the request and gives it to its node. The lease stays in the replica of the request, so
  a request goes to one node at a time, as today. The answer of the node goes back through the peer to the replica
  of the request, and from there to the client.
- The peers talk only to each other: TLS and a key that all replicas share (a Kubernetes Secret that the chart makes
  and keeps across upgrades; a file outside Kubernetes). The NetworkPolicy permits the peer port only between the
  replicas. A peer is not more trusted than its replica: the cluster checks each request and each answer as before.
- The default stays one replica. With one replica, the edge has no peers and works as today, and the chart makes no
  headless Service, no shared key and no rule for the peer port in the NetworkPolicy. Only `replicas` of 2 or more
  turns on the peers.
- No external queue: this ADR supersedes the part "more replicas with NATS later" of ADR-0054. IDEA-0020 (Kafka and
  Redis) is rejected.

Details: plan 38 §2.6, question 267.

## Consequences

- The edge can run with two or more replicas. The loss of one replica loses only the requests that wait in it; the
  clients retry (a login again, the IdP retries SCIM).
- No new system and no new trusted party. More code of our own in `internal/edge`, and tests with more replicas.
- The rate limits and the quotas of the edge apply in each replica: with N replicas, an attacker gets N times the
  limit. The documentation says this; the limits of the cluster (the relay rate limit of the nodes, the mass brake
  of SCIM) do not change.
- A peer port and a shared key are new configuration.

## Related ideas

- IDEA-0020 (Kafka and Redis as the shared queue of the public component): rejected by this ADR; an external queue is
  not necessary.
- IDEA-0005 (Kubernetes hosting of the public parts): easier; the chart can run more replicas.
