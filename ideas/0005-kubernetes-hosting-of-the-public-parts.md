# IDEA-0005: Kubernetes hosting of the public parts

- Status: New (the chart of the edge and its test: plan 38, release 0.31; server nodes in Kubernetes and an
  operator stay here)
- Date: 2026-11-22
- Related ADRs: ADR-0024 (makes it easier: each public part is separate and optional), ADR-0019 (makes it easier:
  the landing page is static, and the admin can put it on a different web server), ADR-0027 (adds rules: the
  page must not load scripts from other hosts, and the operator of the page can read tokens), ADR-0006 (makes
  server nodes in Kubernetes more difficult: the CA key must not leave its node)
- Also related: ADR-0064 (more replicas of the edge, without an external queue),
  ADR-0054 (the edge: its Helm chart realizes a part of this idea; an operator for many
  organizations stays here)

## Idea

Supply the public web presence for organizations that use Kubernetes:
- A Helm chart (or a small operator) that serves the static landing page and `/.well-known/magrathea`.
- TLS through cert-manager and an Ingress or the Gateway API, instead of ACME in Magrathea.
- `magrathea admin public export` writes the landing page and the `.well-known` descriptor as files. A
  ConfigMap holds them. The chart updates them when the network changes (for example, new endpoints).

## Reason

Many organizations already have a Kubernetes cluster with an ingress, DNS and certificates. They do not want to
open ports on the lighthouses for HTTPS, or to run ACME on them.

## Notes

- The landing page reads the token from the URL fragment in the browser. The ingress never sees the fragment.
  But the ingress must not inject scripts (for example, analytics) into the page. The chart sets a strict
  Content Security Policy.
- The enrollment endpoint stays on the server nodes. Only the static parts move to Kubernetes. The descriptor
  contains the endpoints and pins of the nodes.
- Extension: run `magrathea server` nodes in Kubernetes (StatefulSet with `NET_ADMIN` and `/dev/net/tun`; the
  OCI image exists, ADR-0010). Open points: the CA key in a PVC or a Secret (ADR-0006), stable underlay
  addresses for `static_host_map`, and Raft placement across failure domains.
- Extension (2026-11-29, from the design of Phase 7): an operator for a provider that hosts the public component
  for many organizations. The decision is one instance of the public component for each organization (a fault
  in one instance does not go to another organization). The operator makes and updates one instance for each
  organization from a custom resource (the hosts, the networks with their fingerprints, the TLS certificates
  through cert-manager). We are not sure that we want this; without it, a provider uses one Helm release for each
  organization.
