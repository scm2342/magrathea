# IDEA-0053: More sources of names for Kubernetes, and the identity of the client for the backend

- Status: Part 2 promoted to plan 66 / ADR-0097 (release 0.54); part 1 and the identity behind a gateway (plan 66 §8)
  stay here
- Date: 2026-12-18
- Related ADRs: ADR-0091 (makes it easier: extra names with a source, and the PROXY protocol, are the base),
  ADR-0085 (no change), ADR-0014 (makes the second part more difficult: the backend must not trust a header that
  another pod can send)

## Idea

1. More sources for the extra names of a publication (plan 59 §3): the Ingress API (`spec.rules[].host` with the
   address of `status.loadBalancer`), and an own CRD for names without a route, with a status for each name.
2. The identity of the client for the backend: TLVs in the PROXY protocol header (the device, the user, the
   groups from the Nebula certificate of the peer), or HTTP headers (`Magrathea-User`, `Magrathea-Device`) on a port
   that the proxy reads as HTTP.

## Reason

1. Clusters without the Gateway API use the Ingress API. Plan 59 has only the annotation for them.
2. With plan 59 §5, the gateway gets only the overlay address. A rule or a log entry by user needs a lookup.

## Notes

- The owner decided on 2026-12-18 (question 499): no Ingress and no CRD in the first step.
- A provider for external-dns was examined and not selected (plan 59 §3.4).
- Part 2: check first that the package `service` of Nebula gives the certificate of the peer to the listener.
- HTTP headers need a proxy that reads HTTP; with TLS at the gateway, the proxy can not add them. Thus TLVs are the
  probable way, and the gateway must read them (Envoy can copy TLVs into metadata).
- IDEA-0057 (an SDK for applications): an SDK gives the identity of the client in the process, without a header. The
  check of part 2 (2026-12-22): a connection of `Service.Listen` has no certificate of the peer;
  `Control.GetCertByVpnIp` gives it by the remote overlay address.
- The spike of plan 66 step (f) (2026-12-25, `plans/spikes/envoy-gateway-identity.md`): no recipe for Envoy Gateway
  1.10.1. Its API has no option for the TLVs of the PROXY protocol, and its extension points (`ext_authz`, `ext_proc`,
  Lua, Wasm, dynamic modules) are HTTP filters: one check for each request, with the address of the header. A recipe
  with `EnvoyPatchPolicy` (off by default) is outside the API, and the routes of other namespaces would get the
  identity. The identity ends at the gateway. A later recipe needs: the TLVs in the filter state or the metadata
  (`ClientTrafficPolicy`), a network filter with the direct remote address in `EnvoyExtensionPolicy`, and a decision
  of the owner on the scope of the permission for a Gateway and its routes (the conditions of plan 66 §8 stay).
