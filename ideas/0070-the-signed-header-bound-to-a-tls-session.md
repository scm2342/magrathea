# IDEA-0070: The signed header bound to a TLS session between the proxy and the sidecar

- Status: New
- Date: 2026-12-28
- Related ADRs: ADR-0097 (the signed TLV and the sidecar: no change of the decision), ADR-0101 (the signing key has
  the one purpose `serviceid`: this idea must not use it as a TLS key)

## Idea

The proxy opens a TLS 1.3 session to the sidecar (or to a verifier in the backend), and sends the signed header in
that session. The signed bytes get a new field: a value of the TLS exporter of the session (RFC 8446 §7.5). The reader
compares it with the exporter value of its own session. A relay on the path that keeps the header and starts its own
session has another exporter value, and the reader refuses the header.

This is option A of the report of 2026-12-28 (question 624). Option B (mTLS with the keys of both ends in the
statement) is also in this idea: it needs a new key and a new use of the signer; plan 66 did not select mTLS to the
backend.

## Reason

The signature covers the header, not the data after it (S-621). Today the protection is the pod network (a source
check, no `NET_RAW`, a NetworkPolicy) or a client authentication in the application. With this idea, a relay on the
path can no longer give its own data the identity of a caller.

## Notes

- With the controls of the pod network, the remaining attacker is root on a node. Root on the node of the proxy has its
  signing key, and root on the node of the backend has the backend. The gain is thus small; examine the idea when a
  user needs the identity on a pod network without these controls.
- The exporter binding alone proves the proxy to the reader. It does not stop a relay that acts as the sidecar and
  reads the data: that needs an authentication of the sidecar too (a key that the proxy knows).
- A new version of the header, a feature gate and a capability of the proxy; an old reader must refuse the new header.
  Changes in the proxy, the sidecar, the Go package and the C library.
- A TLS key of the proxy must be a separate key, not the signing key of ADR-0101.
- A backend on a unix socket needs no change. A backend with the form `signed:` on a host is exposed only to root and to
  a process that takes a free port.
