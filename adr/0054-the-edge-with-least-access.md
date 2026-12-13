# ADR-0054: The edge: an optional public component with least access and a pull relay

- Status: Accepted; the part "more replicas with NATS later" is superseded by ADR-0064 (the replicas share the
  requests between them, without an external queue)
- Date: 2026-11-29

## Context

Some functions of Phase 7 need an HTTPS host that the public internet and the IdP can reach: the domain discovery
(`.well-known`, question 63), the HTTPS redirect URI of OIDC, back-channel logout, SCIM, Android App Links and
passkeys (question 139). ADR-0024 says that the public web presence is optional and that Magrathea must not depend
on a central service that we operate. The design of Phase 7 (plan 32, questions 183 to 185, 198, 199 and 204)
decided its form.

## Decision

- **`magrathea edge`**, a subcommand of the one binary (ADR-0004), the same OCI image. Each organization runs its
  own instance (or a provider runs one instance for each organization); one instance serves all networks and
  domains of its organization, and the network is in each path (`/n/<network>/…`).
- **Least access.** The edge keeps no secret of a network and makes no decision: no CA key, no signer, no
  credential key, no state, no Raft membership, no overlay certificate, no OIDC client secret, no PKCE verifier.
  It has the network fingerprints and the last published public bundle. Each message from the edge is untrusted
  input that the cluster checks. Three stated limits: the edge sees the SCIM bearer tokens and data in transit, its
  host is the origin of the Android passkeys, and it serves the landing page that reads a join token.
- **The pull relay.** The nodes poll the edge (long poll, outbound HTTPS only), sign each request with their node
  key, and check the TLS key of the edge; the edge knows the node keys from the manifest chain. The edge gives a
  request to one node (a lease); the request ID goes into the state command, so that a request applies only one
  time. The nodes publish the public bundle, signed. The relay listener and the relay URL are configurable.
- **Not on the path of a running network.** Enrollment and the overlay stay on the server nodes; when the edge is
  down, only new logins through it, SCIM and the domain discovery stop.
- **One replica** in Phase 7; more replicas with NATS later. Both the edge operator and the network admin must
  agree to each attachment (`magrathea edge network add`, `magrathea admin edge attach`, risk high).

## Consequences

- No inbound port in the cluster, and nodes behind NAT work.
- A compromised edge can delay logins, SCIM and logouts, and can forge SCIM requests with a stolen token (limited
  by the SCIM authority of question 164 and the mass brake), but it can not get a certificate or a session.
- A client without a fingerprint that uses the domain discovery trusts the web PKI at its first join (question 63).
- Hosting: `magrathea install`, a NixOS module, a Helm chart (an `HTTPRoute` or an `Ingress`), the OCI image, a
  second process on a server node, or static files only. Plans 03, 05, 09 and 32 follow.

## Related ideas

- IDEA-0005 (Kubernetes hosting of the public parts): the Helm chart of the edge realizes a part of it; an
  operator for many organizations stays the idea.
- IDEA-0018 (MCP and the catalogs on the public web presence): a public way to MCP; not part of Phase 7.
- IDEA-0019 (the invitation through the installation from an app store).
- IDEA-0020 (Kafka and Redis as the queue of more replicas; NATS was planned): rejected by ADR-0064.
- IDEA-0022 (Android App Links, "Continue in app" and passkeys through the edge; out of Phase 7, question 218).
- IDEA-0046 (a hosted edge for other organizations): easier, the edge has no data of a network; the accepted risks
  assume that the operator is the organization, and a provider needs a new statement.
