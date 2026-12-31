# IDEA-0076: The identity of the caller behind a shared gateway, by a lookup for each request

- Status: New
- Date: 2026-12-31
- Related ADRs: ADR-0085 (makes it easier: one proxy with one replica for each Service), ADR-0095 (makes it more
  difficult: Magrathea does not issue tokens; the identity goes to a backend on a unix socket), ADR-0097 (makes it
  more difficult: a Service of a gateway gets no identity)

## Idea

Many HTTP backends are behind one Envoy Gateway, and the Service of the gateway is published in the overlay. Today the
identity ends at the gateway. The proxy of that Service could keep the identity and answer a question of Envoy for
each request:

1. The proxy accepts a connection from the overlay and knows its caller. It makes a random IPv6 address for the
   connection and keeps the pair (random address, identity) in its memory.
2. The proxy connects to Envoy and writes a header of the PROXY protocol version 2. The source in the header is the
   random address, not the overlay address. The header has no TLV.
3. Envoy asks the proxy for each request (`ext_authz` with gRPC, `SecurityPolicy.extAuth` of Envoy Gateway). The
   question contains the source address of the connection and the host of the request.
4. The proxy finds the identity. It refuses an unknown address and a caller that has no permission for the host. If
   not, it answers with the identity for the backend, as a request header.

```text
device --nebula--> proxy --PROXY v2, source = random IPv6--> Envoy --HTTP--> backend
                     ^                                         |
                     +------------ ext_authz, each request ----+
```

## Reason

The spike `plans/spikes/envoy-gateway-identity.md` found no recipe, because Envoy Gateway drops the TLVs and each of
its extension points runs for each request. This idea needs no TLV, no `EnvoyPatchPolicy` and no code in Envoy. The
identity is confirmed one time for each connection, and each request is only a lookup.

## Notes

**The owner finds the design unusual (2026-12-31): no implementation, only this record.** The unusual part is the
source address: it is a secret handle of a connection, not an address.

**State of the facts.** From the source of Envoy 1.40.2 and Envoy Gateway 1.10.1; no test ran:

- `ext_authz` with gRPC gets the remote address of the connection, which the PROXY header sets
  (`check_request_utils.cc`). Test this first, with the VM test `k8s-https` and a stub.
- `ClientTrafficPolicy.proxyProtocol` has no option for the TLVs. The request for one is
  <https://github.com/envoyproxy/gateway/issues/10633>.
- The spike says that Lua gets only the address of the PROXY header. Lua in Envoy 1.40.2 also has
  `downstreamDirectRemoteAddress()`. The result of the spike does not change.

**Open points:**

- The policy of Nebula does not separate the backends: each caller of the gateway can send each host name. Thus the
  proxy must decide by caller and host. This is a new kind of permission.
- The groups in the table are the groups of the audience of the gateway. The answer must contain only the groups that
  the backend of the host needs.
- The PROXY header must be mandatory. Traffic that does not come from the overlay needs another listener or Gateway.
- A `SecurityPolicy` on a route replaces the policy of the Gateway by default. That route then skips the check of the
  host. Envoy must remove the identity header of the client on the full listener (`earlyRequestHeaders`), so that the
  route gets no identity and not a false one.
- The backend must know that the request came through the gateway. mTLS from Envoy needs a change in each backend. A
  NetworkPolicy alone is not sufficient (plan 66 §8). A short-lived signed token for each request, with the host as
  its audience, is easier for the backends, but it needs a change of decision 6 of ADR-0095.
- The logs of Envoy and `X-Forwarded-For` contain the random address. The answer must give the overlay address in its
  own header.
- The proxy gets a new port in the cluster, which only Envoy must reach (mTLS). Each request needs an answer of the
  proxy.
- A reader of the traffic between the proxy and Envoy gets a valid random address and can use it while the connection
  is open.
- A compromised Envoy can use the identity of each caller with an open connection.

**Alternatives:**

- A plain Envoy in the pod of one backend: the sidecar `magrathea-serviceid` verifies the header and connects to a
  unix socket of Envoy. A rule of the listener filter `proxy_protocol` puts `0xE0` into the metadata, and a Lua filter
  writes the request header. The permission of ADR-0097 stays as it is. It is for a few backends, not for a shared
  gateway. Envoy probably does not check the peer credentials of the socket. Not tested.
- Lua alone does not replace the sidecar: `verifySignature` of Envoy always uses a SHA hash, and the signature in
  `0xE1` is Ed25519.
- Envoy Gateway has a unix socket only for the connection to a backend (`Backend`, with `enableBackend`), not for a
  listener.
- Wait until the API of Envoy Gateway gives the TLVs (IDEA-0053).
