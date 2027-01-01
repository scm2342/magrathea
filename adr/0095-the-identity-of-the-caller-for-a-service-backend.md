# ADR-0095: The identity of the caller for the backend of a service

- Status: Accepted (2026-12-22, after the security review of plan 64 §11); superseded in item 3 by ADR-0104
- Date: 2026-12-22

## Context

The proxy of a service (plan 61, ADR-0093) sends each connection to a local backend. The backend sees only the
loopback address, or the overlay address in the PROXY protocol header. A backend that decides by user or group must
trust a header that each local process can write (IDEA-0053). IDEA-0057 proposed an SDK in two variants: E, the
application embeds Nebula and an agent core; H, the host is connected and the proxy gives the identity. Plan 01 had
the non-goal "Magrathea is not an identity provider".

## Decision

Variant H (questions 537 to 544, plan 64):

1. The proxy of a service gives the identity of the caller (the kind, the device, the login, the groups of the
   audience of the service) to the backend, in a TLV of the PROXY protocol version 2. The kinds are `device`, `node`
   and `unknown`.
2. The identity goes only to a backend on a unix socket, which only the frontends of the host set. The supervisor of
   the proxies connects to it, checks the uid of its owner, and passes the descriptor; a proxy can not open a unix
   socket. The backend checks that the sender is the user of `magrathea-services`.
3. The identity comes from a table in the generation of the host, and the certificate of the tunnel limits it: the
   certificate confirms the device, the key and the login, and the groups are the groups of the table that the
   certificate also has. The table can only remove rights. After a new generation, the proxy closes each open
   connection whose identity changed.
4. The identity is an option of a service or of an offer (off by default); on a device of a user it is on for the
   audience `own`.
5. A Go package `pkg/serviceid` (only the standard library, API version 0) reads and checks the identity. A format
   page describes it for other languages.
6. The non-goal of plan 01 changes: "Magrathea is not an identity provider for other services: it does not issue
   tokens, and it is not an OIDC provider. It gives the identity of its users and devices to the applications in its
   overlay."

## Consequences

- A backend can decide by user and group without a login of its own, and without a header that another local
  process can write.
- The backend trusts its host: root on the host can write a false identity. A source behind a gateway or a bridge
  is not a caller. One false server node can not add rights, but it can delay a close.
- A host with the option learns the logins and devices of the callers of its service, only with the groups of its
  audience.
- The first public Go package of the repository; no API promise before 1.0.
- Plan 39: rows for A3, A5, A6, A7a, A7b and a compromised proxy (plan 64 §10).
- The embedded SDK (variant E) is not built. A later design can add it.

## Related ideas

- IDEA-0057: this ADR promotes variant H. It makes variant E easier (the format of the identity and the Go package
  are the same for an embedded SDK), and it does not decide it.
- IDEA-0053: makes part 2 easier for Kubernetes (the same TLV); the proxy of Kubernetes does not change here.
- IDEA-0055: makes it easier: an application gets the identity of the user without X.509.
- IDEA-0031: no change.
- IDEA-0076 (the identity behind a shared gateway): more difficult; a signed token for each request needs a change of
  decision 6.
