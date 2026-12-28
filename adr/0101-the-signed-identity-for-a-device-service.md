# ADR-0101: The signed identity of the caller for a TCP backend of a device service

- Status: Accepted (2026-12-28, after the design review of plan 71)
- Date: 2026-12-27

## Context

ADR-0095 gives the identity of the caller only to a backend on a unix socket (decision 2), and ADR-0097 keeps this for
the services of a device (decision 7). A container behind a published port or in a user namespace can not use the
check of the peer credentials. The signed header of ADR-0097 solves the same problem in Kubernetes, but a service of a
device has no signing key (ADR-0093). The owner wants the signed header for the services of a device in release 0.57,
as an option.

## Decision

1. A backend on a loopback TCP port can get the identity of the caller in the signed header of ADR-0097. The host
   selects it for each port (`signed:<address>`). The unix socket stays the default and the recommendation.
2. A service identity can have an Ed25519 key that signs only the purpose `serviceid`. It is not a device key: the state
   machine accepts no signature of it. The device key of the host signs its record.
3. The signer issues the statement `ServiceIdKey` with the certificate of the identity, only with an entitlement of
   the voters that has this key (ADR-0052).
4. The field `service` of the signed header is the device name of the identity (`gitlab.web1`), not the label.
5. The option `identity` of the service or the offer is the permission, as for a unix socket (also the audience `own`).
6. The verifier gets a check of the signed destination and of the start of the backend, and the replay cache is always
   on for a loopback source: all processes of a host have the same source address, so the check of the source does not
   separate them (plan 71 §6a). The format of the header does not change.

This changes decision 2 of ADR-0095, decision 7 of ADR-0097, and the statement "it has no signing key" of ADR-0093.
The reason of that statement stays: no key of a service can sign for a user.

## Consequences

- One verifier and one format for a backend in Kubernetes and on a server.
- A local process without root can not write a valid identity, and can not use a copied header on the loopback address
  when the backend sets the destination and the start. Behind a published port of a container, it can relay a live
  header (plan 71 §7).
- The supervisor can not check the owner of a TCP port: a local process that takes the port of a stopped backend gets
  the connections and the identities of the callers. The unix socket does not have this problem.
- Only a program that verifies the signature has an advantage.
- One more key for each service that uses the option, and a change of the state behind a gate.
- Plan 39 gets the rows of plan 71 §7 (A3, A5, A6, a local process, a compromised proxy).

## Related ideas

- IDEA-0062 (one model for both kinds of services): this ADR promotes part 2. It makes part 3 easier: one difference
  between the two kinds (the signing key) becomes smaller.
- IDEA-0057 (an SDK for applications): no change; the format and the verifier stay the same.
- IDEA-0055 (X.509 client certificates for services): no change.
- IDEA-0070 (the signed header bound to a TLS session): it needs a separate TLS key; the signing key keeps its one
  purpose.
