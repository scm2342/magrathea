# ADR-0091: More names for a Kubernetes Service, and HTTPS outside Magrathea

- Status: Accepted (the owner, 2026-12-18)
- Date: 2026-12-18

## Context

A gateway controller in a cluster serves many web sites behind one Service. A publication of plan 56 has one
default name, one short name and one name directly in the zone. The owner wants the names as external-dns gives
them: from an annotation, or from the routes of the Gateway API (plan 59). The browsers need HTTPS for these sites.

A name in the zone is a right: a host that resolves it connects to the device behind it. The zone view of a host has
only the names that the host can reach, so a record that answers for many names (a wildcard) can answer for a name
that the host must not see.

## Decision

1. A publication has a list of extra names. Each name has a source: the Service (the annotation
   `magrathea.io/hostnames`) or a route of the Gateway API. The operator reads them; Magrathea has no provider for
   external-dns, no Ingress source and no own CRD (question 499).
2. The Gateway API is a switch of the cluster object (`gateway_api`, default `off`) and a value of the chart. The
   control is the cluster object (ADR-0014).
3. The source namespace decides the scope of a name: for a route, the namespace of the route; for a Service that a
   gateway controller made in its own namespace, the namespace of its Gateway (question 511). The link of a
   Gateway to a publication comes from the Service, never from an address in the status of the Gateway. An approval
   of a name is for the name and the source namespace.
4. The subtree `<namespace>.<cluster>` belongs to its namespace with each name template. Other names with more
   labels below the cluster label are only below a free label that the cluster object lists. No extra name is below
   a login, a device, a node or another cluster (question 512).
5. The zone gets wildcard names, for publications and for admin records. The right for a wildcard is separate and
   literal; a route never gives one. A wildcard owns its subtree: no name of another owner is at or below its
   parent, and no wildcard is directly below the zone, a cluster label, a login, a device or a node (question 507).
   Each operation that makes a name applies the rule.
6. The proxy can send the PROXY protocol version 2 to the backend (an annotation; question 502). The address in it
   is for logs. It is not a control, and it gives no access in Magrathea.
7. Magrathea has no part in TLS: the proxy sends TCP, and the gateway has the certificates. The supported way is
   cert-manager with a private CA (question 501): the root offline with name constraints for the zone, and an
   intermediate CA for each cluster, limited to the names of that cluster. Magrathea is no CA for web sites and has
   no ACME. Names outside the zone and more zones are not a part of this decision (question 500, IDEA-0051).

## Consequences

- Advantages: one gateway with many names; the names follow the routes without a person; no key of a web site in
  Magrathea; a wildcard name with a wildcard certificate needs no change of the state for a new route.
- The right to make a route in a namespace with `short_names` is a right in Magrathea, as the right to make a
  Service (ADR-0085). A namespace can have this right without the right to publish a Service.
- One policy for each gateway: a host name is not a control. A network that needs different access for two sites
  uses two Gateways.
- More changes of the replicated state from a cluster: a limit for each source namespace, `max_names`, a second
  rate limit for the changes of names.
- The operator gets read rights for the objects of the Gateway API in all namespaces. It depends on the labels of
  the gateway controller; the admin of the cluster must protect the namespace of the controller.
- cert-manager does not know the scope of Magrathea: a person who can make a Certificate in the namespace of the
  Issuer gets one for each name of the cluster.
- Disadvantages: the stub resolver of each platform must answer wildcards; an older agent does not get them; more
  fields in the cluster object (the kind of a namespace, free labels, wildcards).
- Security (plan 39): A11 (a compromised cluster) can take the names of all listed namespaces up to the limits; it
  can not take a name outside the scope without an approval. With an intermediate CA in the cluster, it can also
  make certificates for the names of the cluster. The author of a route or of a Gateway can not take a name or a
  group of another namespace. Each pod, each node and, with a wrong setup, each client can send a false PROXY
  header.
- Conflict of security and ease of use (ADR-0002): names without an approval. The default is `gateway_api: off` and
  no pattern; the admin opens the scope.
- The design had a security review on 2026-12-18 (plan 59 §12).

## Related ideas

- IDEA-0051 (names of a public domain in the overlay): no change; it would add certificates of a public CA.
- IDEA-0052 (the agent installs a root certificate): no change; plan 60 and ADR-0092 give the root to the users.
- IDEA-0053 (more sources of names, the identity of the client): easier; the list of extra names with sources is
  the base.
- IDEA-0006 (Kubernetes network integration): no change.
- IDEA-0054 (services of a device without Kubernetes): easier; it uses the name rules of this decision.
- IDEA-0055 (X.509 client certificates for services): no change; it has only client certificates, and the server
  certificates stay outside Magrathea.
