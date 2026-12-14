# ADR-0085: Kubernetes Services as devices of a cluster

- Status: Proposed
- Date: 2026-12-14

## Context

The owner wants this: a Service with `type: LoadBalancer` in a Kubernetes cluster becomes available in the overlay
(plan 56). IDEA-0006 level 1 (a gateway with routes to the ClusterIPs) does not operate with more than one cluster:
the ClusterIP ranges are often the same. A route also has no groups and no name.

An operator in the cluster must publish a new Service without a person. A proposer (plan 43) can not do this: each
change set of a proposer needs a human approval. A token of Magrathea in the cluster is a long-lived secret.

## Decision

1. Each published Service is a device (question 459): a proxy pod with its own certificate and overlay address,
   which sends the ports of the Service to the ClusterIP. The device belongs to the profile of its cluster. The
   profile must have strict outbound without outbound rules: a proxy only answers.
2. A cluster is a new principal of Magrathea, with a scope that an `owner` or `admin` sets (`PutK8sCluster`,
   critical): the namespaces, the groups, the names below the cluster label, the names in the zone without an
   approval, the maximum number of Services. Inside the scope, the operator publishes and removes Services without an
   approval (`publish: auto`, the default), or each publication is a proposal (`publish: approval`; question 463).
   Outside, the state machine refuses; a name directly in the zone becomes a proposal.
3. The cluster authenticates with its ServiceAccount tokens (question 460): bound tokens with the audience of the
   network, checked against the keys of the cluster that are pinned in the state. The operator gets a session for a
   key that it makes; a proxy enrolls only into the publication of its ServiceAccount. No secret of Magrathea is in
   the cluster.
4. The names of the Services are in the overlay zone below the cluster label (question 461):
   `<svc>.<ns>.<cluster>.<zone>` by default, a short name below the cluster label by annotation, a name directly in the
   zone only from a list of the cluster object or with an approval. The devices resolve them from the replicated
   state, filtered by the policy as the names of devices. Magrathea does not forward queries to the cluster DNS.
5. One replica for each Service (question 462). The data model has a list of devices for each publication, so more
   replicas are an addition later.
6. The keys of a proxy are only in its memory by default, and the proxy enrolls again at each start
   (`proxy_keys: memory`); the admin can select a Secret of the cluster (`proxy_keys: secret`; question 465). The
   proxies run in the namespace of the operator (question 466).
7. The proxy uses the user-space stack of upstream Nebula: TCP first, without a patch; UDP when upstream has a UDP
   listener (question 464). No TUN mode. The proxy is one process: the two processes of ADR-0009 do not apply,
   because it has no network capabilities to separate.

## Consequences

- Advantages: the normal policy, names, groups, presence and topology for each Service; no route conflicts between
  clusters; no long-lived secret in the cluster; with the user-space stack, the proxy runs with the Pod Security
  Standard `restricted`.
- Disadvantages: one enrollment, one certificate and one address for each Service; a new image, a chart and an
  operator to maintain; a new kind of principal that changes the state without a person.
- Security (plan 39): a new attacker A11, a compromised cluster. It can publish Services of its listed namespaces
  with its listed groups, and receive the permitted traffic to them. It can not open connections into the overlay
  (strict outbound), get names outside its scope without an approval, or change other objects. The device keys of
  the proxies are only in the memory of the proxies by default; with `proxy_keys: secret`, they are as safe as the
  Secrets of the cluster.
- Conflict of security and ease of use (ADR-0002): an automatic publication without an approval. The scope limits
  it, `PutK8sCluster` is critical, the default list of namespaces is empty, and the admin can select `approval`.
- Conflict of security and resilience (ADR-0002): with the default `proxy_keys: memory`, a restarted proxy needs a
  server node, and without quorum it waits. The admin can select `secret`. A new publication needs the quorum; the
  proxies that run continue without the server nodes and without the cluster DNS.
- Follow-up: plan 39 (A11), plan 15 (the tables), plan 21 (service names in the zone view), plan 23 (the gate).

## Related ideas

- IDEA-0006 (Kubernetes network integration): easier; this decision replaces its levels 1 and 3 for Services.
  Level 2 (Cilium) and the API proxy stay in the idea.
- IDEA-0005 (Kubernetes hosting of the public parts): no change; the chart of this decision uses the same pattern as
  the chart of the edge.
- IDEA-0031 (a userspace mode without root): easier; the proxy uses the same user-space stack.
- IDEA-0032 (device keys without systemd): no change; the proxy keeps its keys in a Secret of the cluster.
