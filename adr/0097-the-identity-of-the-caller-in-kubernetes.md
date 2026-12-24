# ADR-0097: The identity of the caller in Kubernetes: a signed TLV and a verifying sidecar

- Status: Proposed (2026-12-25; Accepted after the security review of plan 66 §12 step a)
- Date: 2026-12-25

## Context

ADR-0095 gives the identity of the caller only to a backend on a unix socket of a device: the peer credentials prove
that the proxy wrote the header. The backend of a published Kubernetes Service (plan 56) is a TCP endpoint in the
cluster. Each pod and each node of the cluster can connect to it and write a header of the PROXY protocol (plan 59
§5). The owner wants the identity for these backends in release 0.54 (questions 569 to 572; plan 66).

## Decision

1. The Kubernetes proxy writes the TLV `0xE0` of ADR-0095 without a change, and a second TLV `0xE1` with a signature.
   The signature covers the value of `0xE0`, the time, the source and the destination of the TCP connection from the
   proxy to the backend, and a nonce (plan 66 §4).
2. A backend verifies `0xE1` before it uses `0xE0`: with `pkg/serviceid`, with the C ABI library (ADR-0098), or
   through the sidecar `magrathea-serviceid` in its pod. The sidecar verifies and gives the format of ADR-0095 on a
   unix socket (plan 66 §5).
3. The sidecar has no Nebula key and is not a device. The model of one device for each Service (ADR-0085) stays.
4. The identity is an option `identity` of a publication in the state, with the gate `k8s/identity`. An annotation
   does not turn it on (question 571).
5. The anchor of the signature key is question 573 (plan 66 §4). The recommendation: a statement of the signer that
   binds the device signing key of the proxy to its certificate and its publication; the backend pins the CA
   fingerprint.

## Consequences

- A pod or a node that does not have the key of the proxy can not write a valid identity. A pod that saw a header can
  not use it again: the source address, the port and a short time are in the signature.
- A11 (plan 39) changes: a node can send with the address of the proxy pod, within 30 seconds of a header that it
  saw; a person who can make a pod of the proxy can sign each identity for its publication.
- A reader of version 0 (0.52, 0.53) skips `0xE1`: on a TCP backend it gets the identity without a proof. The
  documentation says it.
- An address translation between the proxy and the backend breaks the check of the source (question 574).
- Follow-up: the statement of question 573, the reader of `0xE1`, the sidecar, the rows for the proxy, the spike for
  Envoy Gateway (plan 66 §7).

## Related ideas

- IDEA-0053 (more sources of names and the identity of the client): this ADR promotes part 2; part 1 (Ingress, a CRD)
  stays in the idea.
- IDEA-0055 (X.509 client certificates for services): no change; part 2 (a client certificate for a proxy) is not
  selected (plan 66 §4).
- IDEA-0057 (an SDK for applications): makes variant E easier: the same TLV and the same verifier.
