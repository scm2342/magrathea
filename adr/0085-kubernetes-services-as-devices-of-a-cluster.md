# ADR-0085: Kubernetes Services as devices of a cluster

- Status: Accepted (question 474)
- Date: 2026-12-14

## Context

The owner wants this: a Service with `type: LoadBalancer` in a Kubernetes cluster becomes available in the overlay
(plan 56). IDEA-0006 level 1 (a gateway with routes to the ClusterIPs) does not operate with more than one cluster:
the ClusterIP ranges are often the same. A route also has no groups and no name.

An operator in the cluster must publish a new Service without a person. A proposer (plan 43) can not do this: each
change set of a proposer needs a human approval. A token of Magrathea in the cluster is a long-lived secret.

## Decision

1. Each published Service is a device (question 460): a proxy pod with its own certificate and overlay address,
   which sends the ports of the Service to the ClusterIP. The device belongs to the profile of its cluster and to its
   publication: its name (`<svc>.<ns>.<cluster>`) and its address stay the same; an enrollment gives it only new
   keys. A proxy must only answer. Strict outbound on the proxy is not the control (ADR-0014). The control: the groups
   of a cluster are destination-only (no policy rule has them as a source, no user or other device has them), and a
   proxy is not a member of `any` as a source: its certificate has the group `mg:service`, not `mg:member` (question
   472). The invariants give `mg:service` only the API port of the server nodes.
2. A cluster is a new principal of Magrathea, with a scope that an `owner` or `admin` sets (`PutK8sCluster`,
   critical): the namespaces, each with its groups and its short names below the cluster label (question 470), the
   names in the zone without an approval, the maximum number of Services. Inside the scope, the operator publishes
   and removes Services without an approval (`publish: auto`, the default), or each publication is a proposal
   (`publish: approval`; question 464). Outside, the state machine refuses; a name directly in the zone becomes a
   proposal.
3. The cluster authenticates with its ServiceAccount tokens (question 461): bound tokens with the audience of the
   network, checked against the keys of the cluster that are pinned in the state. The operator gets a session for a
   key that it makes; a proxy enrolls only into the publication of its ServiceAccount. No secret of Magrathea is in
   the cluster. The voters sign the cluster object and each publication; the signer checks the token itself against
   the signed keys before it issues (question 471). Thus a node issues for the new key of an existing publication
   also without quorum (question 469). Magrathea does not fetch the keys of a cluster from a URL.
4. The names of the Services are in the overlay zone below the cluster label (question 462):
   `<svc>.<ns>.<cluster>.<zone>` by default, a short name below the cluster label by annotation, a name directly in the
   zone only from a list of the cluster object or with an approval. The devices resolve them from the replicated
   state, filtered by the policy as the names of devices. Magrathea does not forward queries to the cluster DNS.
5. One replica for each Service (question 463). The data model has a list of devices for each publication, so more
   replicas are an addition later.
6. The keys of a proxy are only in its memory by default, and the proxy enrolls again at each start
   (`proxy_keys: memory`); the admin can select a Secret of the cluster (`proxy_keys: secret`; question 466). The
   proxies run in the namespace of the operator (question 467).
7. The proxy uses the user-space stack of upstream Nebula: TCP first, without a patch; UDP when upstream has a UDP
   listener (question 465). No TUN mode. The proxy is one process: the two processes of ADR-0009 do not apply,
   because it has no network capabilities to separate.

## Consequences

- Advantages: the normal policy, names, groups, presence and topology for each Service; no route conflicts between
  clusters; no long-lived secret in the cluster; with the user-space stack, the proxy runs with the Pod Security
  Standard `restricted`.
- The meaning of `any` in the policy language changes (plan 17): as a source, it does not include the proxies.
- One compromised server process (A6) can take only the device of a proxy that enrolls at its node at that time.
- Disadvantages: the keys of a cluster with a public issuer must be pinned by hand (no fetch from a URL); one
  enrollment, one certificate and one address for each Service; a new image, a chart and an
  operator to maintain; a new kind of principal that changes the state without a person.
- Security (plan 39): a new attacker A11, a compromised cluster. It can publish Services of its listed namespaces
  with the groups of each namespace, receive the permitted traffic to them, and get the keys of its proxies (it can
  enroll as a proxy). With these keys, it reaches only the API port of the server nodes. It can
  not get names outside its scope without an approval, or change other objects. `proxy_keys: memory` protects the
  keys only against a person who can read the Secrets or the backups of the cluster.
- The right to make a Service in a listed namespace is a right in Magrathea: it puts a host into the groups of that
  namespace.
- Conflict of security and ease of use (ADR-0002): an automatic publication without an approval. The scope limits
  it, `PutK8sCluster` is critical, the default list of namespaces is empty, and the admin can select `approval`.
- Conflict of security and resilience (ADR-0002): with the default `proxy_keys: memory`, a restarted proxy needs a
  server node, but not the quorum. Without quorum, the old certificate is not on the blocklist until the quorum is
  back; the certificates of a cluster profile thus have a short lifetime. The admin can select `secret`. A new
  publication needs the quorum; the proxies that run continue without the server nodes and without the cluster DNS.
- Follow-up: plan 39 (A11), plan 15 (the tables, the device names of a cluster, the reserved label), plan 17 (the
  destination-only groups), plan 21 (service names in the zone view), plan 23 (the gate).

## Related ideas

- IDEA-0006 (Kubernetes network integration): easier; this decision replaces its levels 1 and 3 for Services.
  Level 2 (Cilium) and the API proxy stay in the idea.
- IDEA-0005 (Kubernetes hosting of the public parts): no change; the chart of this decision uses the same pattern as
  the chart of the edge.
- IDEA-0031 (a userspace mode without root): easier; the proxy uses the same user-space stack.
- IDEA-0032 (device keys without systemd): no change; the proxy keeps its keys in a Secret of the cluster.
- IDEA-0050 (WireGuard clients through a bridge): easier; one host represents devices without Nebula, as the
  proxies of this decision.
- IDEA-0053 (more sources of names, the identity of the client): easier; the publication and the proxy are the base.
- IDEA-0054 (services of a device without Kubernetes): easier; the publication, the proxy and the destination-only
  groups are the base, and the cluster object is the model of its scope.
- IDEA-0055 (X.509 client certificates for services): easier; a publication is the object that gets a client CA.
- IDEA-0057 (an SDK for applications): easier; the enrollment of a workload with a token of the cluster is the
  model for an SDK workload class.
- IDEA-0076 (the identity behind a shared gateway): easier; the proxy of a Service has one replica, so its table of
  connections needs no shared state.
