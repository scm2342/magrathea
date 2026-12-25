# Spike: the identity of the caller behind Envoy Gateway (plan 66 step f)

- Date: 2026-12-25
- Nebula version: 1.12.0 (not used: the spike is about Envoy Gateway and Envoy)
- Test: manual, an analysis on paper of the pinned versions of the VM test `k8s-https`: the manifest `install.yaml`
  of Envoy Gateway 1.10.1 (the CRDs and the configuration of the controller) and the strings of the binary of the
  image `docker.io/envoyproxy/envoy:distroless-v1.40.2` (the names of the extensions and of the callbacks). No VM
  test: the reason is in "Decision".

## Question

Can a recipe with Envoy Gateway give the verified identity of the caller (plan 66 §5) to an HTTP backend behind the
gateway, and meet all conditions of plan 66 §8?

1. The HTTP backend authenticates the gateway (mTLS, or the sidecar after the gateway); a NetworkPolicy alone is not
   sufficient.
2. One verification for each connection, bound to it, not a check of `time` for each request.
3. The verifier gets the direct remote address, not the address of the PROXY header.
4. Fail closed: no optional PROXY protocol, no `failure_mode_allow`, no header without verified metadata.
5. Envoy removes each request header of the same name that the client sent.

## Method

1. Read the CRDs of the pinned `install.yaml` (Envoy Gateway 1.10.1): `ClientTrafficPolicy`,
   `EnvoyExtensionPolicy`, `SecurityPolicy`, `BackendTLSPolicy`, `EnvoyProxy`, `EnvoyPatchPolicy`, and the
   configuration `envoy-gateway-config` of the controller.
2. Extract `/usr/local/bin/envoy` from the pinned Envoy image (a layer of the image tar in the Nix store) and search
   its strings for the features of the listener filter `proxy_protocol`, the formatters, the Lua API and the dynamic
   modules.
3. For each condition: find a mechanism of the API of Envoy Gateway (variant 1). Then find a mechanism outside the
   API (variant 2). Then decide whether a VM test can change the result.

## Result

**The facts of the pinned versions:**

- `ClientTrafficPolicy.spec.proxyProtocol` has only `optional` (default: a header is required) and
  `forwardProtoConfig` (and the deprecated `enableProxyProtocol`). It has no option for the TLVs: the API can not copy
  a TLV into metadata or filter state, and can not pass it on.
- Envoy 1.40.2 can do it: the listener filter `proxy_protocol` has `rules` (`on_tlv_present`: a TLV into the dynamic
  metadata of the connection) and stores TLVs in the filter state `envoy.network.proxy_protocol.tlv`; the Lua API has
  `connectionStreamInfo`; the formatter has `DOWNSTREAM_DIRECT_REMOTE_ADDRESS`. Envoy has network filters as dynamic
  modules, with the callbacks `network_filter_get_direct_remote_address`, `network_set_filter_state_bytes` and
  `network_filter_close`.
- `EnvoyExtensionPolicy` has `extProc`, `lua`, `wasm` and `dynamicModule`. Each one is an HTTP filter: it runs for
  each request. `SecurityPolicy.extAuth` is the HTTP filter `ext_authz` (each request; `failOpen` is false by
  default). No object of the API adds a network filter or a listener filter.
- After the listener filter `proxy_protocol`, the remote address of the connection is the address of the header.
  `ext_authz`, `ext_proc`, Lua and Wasm get that address. Only the HTTP callbacks of a dynamic module have
  `get_downstream_direct_remote_address`.
- `BackendTLSPolicy` and `EnvoyProxy.spec.backendTLS.clientCertificateRef` give TLS with a client certificate from
  Envoy to the backend. `ClientTrafficPolicy.spec.headers.earlyRequestHeaders` removes request headers of the client
  before the routes.
- `EnvoyPatchPolicy` changes the generated xDS resources with JSON patches, by the name of the resource. The
  configuration of the controller in `install.yaml` has `extensionApis: {}`: the patches are off by default.
- Magrathea gives no identity to a Service of a namespace of the kind `controller` (plan 66 §4, step (b)): the
  Service of a Gateway is in that namespace.

**Variant 1, only the API of Envoy Gateway:**

| Condition | Result | Reason |
|-----------|--------|--------|
| 1. The backend authenticates the gateway | yes | `BackendTLSPolicy` and the client certificate of `EnvoyProxy.spec.backendTLS`; the backend requires the certificate |
| 2. One verification for each connection | no | each extension point of the API is an HTTP filter and runs for each request; a keep-alive connection lives longer than the 30 seconds of `time` |
| 3. The direct remote address | no | `ext_authz`, `ext_proc`, Lua and Wasm get the address of the PROXY header; only own code in a dynamic module gets the direct address |
| 4. Fail closed | no | the required PROXY header and `failOpen: false` are possible, but `proxyProtocol` has no TLV option: Envoy drops `0xE0` and `0xE1`, so no filter can verify them |
| 5. Envoy removes the headers of the client | yes | `earlyRequestHeaders.remove` of a `ClientTrafficPolicy` on the Gateway |

**Variant 2, outside the API:** `EnvoyPatchPolicy` adds the TLV rules of the listener filter, and one of these:

- (a) the sidecar `magrathea-serviceid` as a second container of the Envoy pod (a patch of the Deployment through
  `EnvoyProxy`, the `targetPort` of the Service of the Gateway to the sidecar), Envoy on a unix socket (a patch of the
  generated listener), the TLV `0xE0` with `"v":1` into metadata, and a Lua filter that refuses a request without the
  metadata and sets the header from it;
- (b) own code in Envoy: a network filter as a dynamic module that verifies `0xE1` one time for each connection with
  the direct remote address, closes the connection on a failure, and sets the filter state for the HTTP filters.

On paper, variant 2 can meet the five conditions. These points are against it, and a VM test can not change them:

- The patches use the names and the structure of the generated xDS resources. Envoy Gateway does not keep them
  compatible between releases: each update of Envoy Gateway can break the recipe. The behavior of a patch that does
  not apply (the controller sends the rest of the configuration, or nothing) is a property of each release.
- The patches are off by default. When they are on, each person who can write an `EnvoyPatchPolicy` in the namespace
  of a Gateway controls all listeners, routes and clusters of its Envoy. This is a new right in the cluster: it makes
  the cluster weaker (ADR-0002: security first).
- (a) changes a pod and a Service that Envoy Gateway owns, and moves a listener of the Gateway API to a unix socket
  that the Gateway API does not know. (b) puts Magrathea code into the process of Envoy, with the ABI of the dynamic
  modules of exactly one Envoy release. That is not the library of ADR-0098.
- The scope of the permission: the admin permits the identity for the Services of a namespace (`identity=`, question
  576). The routes of other namespaces can attach to a Gateway (`allowedRoutes`), and their backends get the requests
  with the header. The permission then does not limit the backends that get the identity. A recipe needs a new design
  of the permission for a Gateway and its routes, and the end of the decision "a Service of a controller namespace
  gets no identity".
- After the gateway, the identity is an HTTP header on connections from Envoy that many callers share. A backend
  trusts each request of each route that the gateway sends to it.

## Decision

No recipe in release 0.54: the identity ends at the gateway. Variant 1 does not meet the conditions 2, 3 and 4.
Variant 2 can meet them only outside the API of Envoy Gateway, and it needs a new design of the permission. No VM
test ran, because a test of variant 2 can not remove these points.

The documentation says the limit: `doc/admin/kubernetes.md` (the table "How a backend gets the identity" and the
limits). An HTTP backend that needs the identity gets its own published Service with the sidecar, and does the TLS
itself.

A recipe becomes possible when Envoy Gateway has these features in its API: the TLVs of the PROXY protocol in the
filter state or in the metadata (`ClientTrafficPolicy`), and a network filter (for example a dynamic module) with the
direct remote address in `EnvoyExtensionPolicy`. It needs a decision of the owner on the scope of the permission
for a Gateway (IDEA-0053).

## Effect on ADRs and ideas

- ADR-0097: no change.
- IDEA-0053: the result of the spike and the conditions for a later recipe are in its notes.
- Plan 66 §8: the result; §14: step (f) done.
