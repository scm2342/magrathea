# IDEA-0055: X.509 certificates for the services behind Magrathea (a client CA, client certificates)

- Status: New
- Date: 2026-12-18
- Related ADRs: ADR-0052 (makes it easier: the signer issues only with an entitlement of the voters; a new kind of
  entitlement), ADR-0014 (makes it easier: the backend checks the identity itself, not a header that another sender
  can write), ADR-0085 and ADR-0093 (make it easier: a publication is the
  object that gets a CA), ADR-0091 (no change: HTTPS,
  the server certificates, stay outside Magrathea), ADR-0092 (no change: a client CA is not a root that a device
  trusts; the agent installs no root), ADR-0097 (no change: plan 66 does not select part 2; the signed TLV is the
  proof of the proxy), ADR-0026 (makes it more difficult: "Magrathea is not an identity provider"
  is a non-goal of plan 01; this idea needs a new decision about that sentence)

## Idea

Magrathea issues X.509 certificates in addition to the Nebula certificates, for the applications behind it.

1. **A client CA for each service.** A publication (plan 56, IDEA-0054) gets a CA bundle. The backend uses it to
   check TLS client certificates (mutual TLS). The proxy or the agent of the service writes the bundle into a file
   and runs a reload hook after a change.
2. **A client certificate for the proxy.** The proxy of a publication gets a client certificate of that CA. The
   backend admits only connections with it. Then the proxy is the only sender, and the identity that the proxy
   passes (the PROXY protocol with TLVs, or HTTP headers; IDEA-0053 part 2) becomes a control.
3. **Client certificates for devices and users.** A device that the policy admits to the service asks for a client
   certificate of the CA of that service. The certificate has the user, the device and the groups, and a short
   lifetime. The application on the device (curl, psql, a browser) uses it for TLS to the backend.

The certificates are only for client authentication. Server certificates (HTTPS) stay outside Magrathea (ADR-0091).

## Reason

- The policy of Magrathea says which device reaches a port. The backend sees only an address. For a decision or a
  log entry by user, it needs the identity. The address in the PROXY header is not a control (plan 59 §5).
- Magrathea already has the parts: a signer on each node that issues only what the voters signed, short lifetimes
  with a renewal, device keys, the policy that says who can reach a service, and the operation without quorum.
- A client CA is not in the trust store of a device. Only backends trust it. Thus a fault of this CA does not let
  a person show a false web site to a user. This is the difference from a server CA (plan 60, IDEA-0052).

## Notes

### The limit of the purpose (to decide first)

- Plan 01 has the non-goal "Magrathea is not an identity provider". Parts 1 and 2 keep it: the certificate names a
  proxy, a host of Magrathea. Part 3 changes it: Magrathea says to an application who the user is. The owner must
  agree to a change of that sentence (the design rules), for example: "Magrathea gives the identity of its users
  and devices to the services of its overlay; it is not an identity provider for other services".
- Magrathea can not enforce where a backend uses the CA bundle. A backend that is also reachable from the internet
  and admits each certificate of the CA has Magrathea as its only control. The documentation must say: the client
  certificate is a second control behind the policy of the overlay, not a replacement.

### Revocation

- A backend does not get the blocklist of Magrathea. CRLs and OCSP are not practical for many backends. Thus the
  lifetime is the revocation: not longer than the Nebula certificate of the device, and short (hours). A revoked
  device has no path to the service in the overlay (Nebula refuses it); the X.509 certificate alone is then of use
  only for a backend that is reachable outside the overlay.
- A change of the policy that removes the access: the same. The certificate stays valid until its expiry.

### One CA for each service, and its form

- With one CA for the network, "has a certificate" means "is a member of the network". Many backends admit each
  certificate of their CA (`ssl_verify_client on`). With one CA for each service, and certificates only for the
  devices that the policy admits, "has a certificate" means "the policy admitted the device at the time of issue".
- Each node has its own Nebula CA (plan 02), and each node must issue without the others. Thus a service CA is a
  set of CA certificates, one for each node. Many TLS libraries accept only a self-signed certificate as the trust
  anchor (OpenSSL without `X509_V_FLAG_PARTIAL_CHAIN`), so the certificates of the set are self-signed, and the
  bundle changes when a node joins, leaves or rotates. The backend must read the bundle again. A spike must check
  nginx, Envoy, PostgreSQL and Go.
- The alternative is one set for the network and the service in the certificate (a URI in the subject alternative
  name). It has fewer keys, but a simple backend can not check the service.
- The voters sign the service CA certificates of each node (as the credential key, ADR-0078), and the proxy checks
  the statement before it writes the bundle. Else one compromised server process (A6) puts its own CA into a bundle.

### The entitlement

- The signer issues a client certificate only with an entitlement that the voters signed (ADR-0052). The right "this
  device reaches this service" comes from the policy. To decide: the voters sign a list of the admitted devices for
  each service (large, changes often), or the signer computes it from the policy that the voters signed.
- The signer gets only a public key and makes the certificate from a fixed template. It reads no certificate
  request (CSR) of a client: less parser surface.
- The issue log (ADR-0052, release 0.18) gets these certificates too.

### The client side of part 3

- The Nebula key is X25519 and can not sign. The Ed25519 key of the device is not accepted for TLS client
  certificates by the browsers. Thus a new key (ECDSA P-256) for each device, or for each device and service.
- Tools of the command line read files (`curl --cert`, `psql sslcert`, gRPC): the agent writes the certificate and
  the key into a directory of the user and renews them. This is simple.
- Browsers need the certificate in a store: NSS (Firefox; Chrome on Linux), the keychain of macOS, the store of
  Windows, KeyChain on Android (with a question to the user). This is work for each platform, as IDEA-0052. A
  client certificate does not change which servers the device trusts, so the objection of the owner to IDEA-0052
  (the trust store) applies less; but the agent must write into stores of the user.
- A key in a file of the user can be copied. A copy is good until the expiry, from each device that reaches the
  backend.

### An alternative for browsers: the proxy speaks for the client

- With part 2, the proxy is the only sender to the backend, and it passes the identity of the Nebula peer. No
  client has a new key, and all platforms operate. The limit: with TLS from the client to the backend, the proxy
  can not add an HTTP header; it can send PROXY TLVs before the TLS data (IDEA-0053).
- The trust: the backend trusts the proxy. A compromised cluster (A11) or a compromised service host controls the
  backend already, so this adds no new power for them.
- Check first that the package `service` of Nebula gives the certificate of the peer to the listener (IDEA-0053).

### Risks and the cost

- A second certificate format in the signer: more code in the most critical process. X.509 has many details
  (extensions, the key usage, encodings); Go has it in the standard library, without cgo (ADR-0004).
- A compromised node CA (A6 with the signer) can today make Nebula certificates. With this idea it can also make
  client certificates for each service: the identity of each user for each backend. The issue log and the service
  CA for each node (to remove one node CA from the bundles) are the answers.
- The order of the work: part 1 and 2 first (small, no change of the non-goal, a control in place of a header);
  part 3 for files of command line tools; browsers last or never.
- Not in this idea: server certificates and ACME in Magrathea. The state knows who owns each name, so an ACME
  server in the overlay that checks the Nebula identity in place of a challenge is possible. It needs a root that
  the devices trust, and ADR-0091 and ADR-0092 decided against that way for now. If it comes back, it is a new idea.
- IDEA-0057 (an SDK for applications): an SDK gives the identity without X.509 to the applications that embed it.
