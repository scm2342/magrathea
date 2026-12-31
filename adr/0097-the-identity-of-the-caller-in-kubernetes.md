# ADR-0097: The identity of the caller in Kubernetes: a signed TLV and a verifying sidecar

- Status: Accepted (2026-12-25, the owner; the design review of plan 66 §13 is in the text)
- Date: 2026-12-25

## Context

ADR-0095 gives the identity of the caller only to a backend on a unix socket of a device: the peer credentials prove
that the proxy wrote the header. The backend of a published Kubernetes Service (ADR-0085) is a TCP endpoint in the
cluster. Each pod and each node of the cluster can connect to it and write a header of the PROXY protocol (plan 59
§5). The owner wants the identity for these backends in release 0.54, with the same concepts as the services of a
device (questions 569 to 576; plan 66).

## Decision

1. The Kubernetes proxy writes the TLV `0xE0` of ADR-0095 with `"v":2`, and a second TLV `0xE1` with an Ed25519
   signature of the proxy over exact signed bytes: the time, the addresses of the TCP connection to the backend, and
   the hashes of `0xE0`, of the addresses of the caller and of the statement (plan 66 §5). A reader of version 0
   refuses `v` 2 and fails closed.
2. The anchor (question 573): with each certificate of a proxy, the signer issues a statement of the node key under
   the purpose `serviceid-key`, under the guard of the certificate (ADR-0052). The backend pins the network
   fingerprint and verifies the statement through the manifest chain.
3. The backend checks the source address and port of the connection against the signed ones; behind a NAT, a list
   of permitted prefixes with a replay cache; no switch that turns the check off (question 574).
4. A backend verifies with `pkg/serviceid` and the verifier package, with the C ABI library (ADR-0098), or through
   the sidecar in its pod. The sidecar is the supervisor of ADR-0095 in the pod: it verifies, and gives `0xE0` with
   `"v":1` on a unix socket. It has no Nebula key and is not a device; the model of one device for each Service
   (ADR-0085) stays.
5. The permission is the field `identity` of the namespace entry of the cluster object (question 576), as the offer
   of a device service; the annotation `magrathea.io/proxy-protocol: v2` requests it; both are necessary. The gate
   `k8s/identity` and the capability `device/service-identity-signed`.
6. The callers, the table, the confirmation by the certificate, the close after a change and the review text are the
   same concepts and the same code as for the services of a device.
7. Decision 2 of ADR-0095 stays for the services of a device.

## Consequences

- A pod or a node without the key of the proxy can not write a valid identity. A pod that is not on the path can not
  use a header again.
- The signature proves the header, not the stream: a pod on the path can change the bytes after the header. The
  documentation requires a CNI with a source address check, no `NET_RAW`, and a NetworkPolicy as a second control.
- A11 (plan 39) changes: the rows of plan 66 §12. A revoked proxy stays valid until its certificate ends (1 day by
  default).
- The cluster learns the audience of each permitted Service. The rows are not persisted in the Secret of the proxy:
  after a restart, the identity is `unknown` until the first agreed configuration (ADR-0002: the secure default).
- Follow-up: plan 66 §14.

## Related ideas

- IDEA-0053 (more sources of names and the identity of the client): this ADR promotes part 2; part 1 stays.
- IDEA-0055 (X.509 client certificates for services): no change; part 2 is not selected.
- IDEA-0057 (an SDK for applications): makes variant E easier: the same TLV and the same verifier.
- IDEA-0062 (one model for both kinds of services): makes it easier: the same callers, table, field and page.
- IDEA-0070 (the signed header bound to a TLS session): it would add a binding to the header; no change of this
  decision.
- IDEA-0072 (a cleanup release without the compatibility with old releases): it would remove the acceptance of the
  old version 2 of the signed value; no change of this decision.
- IDEA-0076 (the identity behind a shared gateway): more difficult; a Service of a gateway gets no identity.
