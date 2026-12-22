# ADR-0095: The identity of the caller for the backend of a service

- Status: Proposed
- Date: 2026-12-22

## Context

The proxy of a service (plan 61, ADR-0093) sends each connection to a local backend. The backend sees only the
loopback address, or the overlay address in the PROXY protocol header. A backend that decides by user or group must
trust a header that each local process can write (IDEA-0053). IDEA-0057 proposed an SDK in two variants: E, the
application embeds Nebula and an agent core; H, the host is connected and the proxy gives the identity. Plan 01 had
the non-goal "Magrathea is not an identity provider".

## Decision

Variant H (questions 537 to 541, plan 64):

1. The proxy of a service gives the verified identity of the caller (the kind, the device, the login, the profile,
   the groups of the audience of the service) to the backend, in a TLV of the PROXY protocol version 2.
2. The identity goes only to a backend on a unix socket. The backend checks the peer credentials: only the user of
   `magrathea-services` can send it. A loopback TCP backend gets no identity.
3. The identity comes from a table in the signed generation of the host, not only from the certificate. After a new
   generation, the proxy closes each open connection whose identity changed.
4. A Go package `pkg/serviceid` (only the standard library, API version 0) reads and checks the identity. A format
   page describes it for other languages.
5. The non-goal of plan 01 changes: "Magrathea gives the identity of its users and devices to the applications in
   its overlay. It is not an identity provider for other services: it does not issue tokens, and it is not an OIDC
   provider."

## Consequences

- A backend can decide by user and group without a login of its own, and without a header that another local
  process can write.
- The backend trusts its host: root on the host can write a false identity. A source behind a gateway or a bridge
  is not attributable.
- The table discloses the identities of the callers to the host of the service, only with the groups of its
  audience.
- The first public Go package of the repository; no API promise before 1.0.
- Plan 39: A5 (a local user) and A3 (a user with a device) get lines for the identity (plan 64 §10).
- The embedded SDK (variant E) is not built. A later design can add it.

## Related ideas

- IDEA-0057: this ADR promotes variant H. It makes variant E easier (the format of the identity and the Go package
  are the same for an embedded SDK), and it does not decide it.
- IDEA-0053: makes part 2 easier for Kubernetes (the same TLV); the proxy of Kubernetes does not change here.
- IDEA-0055: makes it easier: an application gets the identity of the user without X.509.
- IDEA-0031: no change.
