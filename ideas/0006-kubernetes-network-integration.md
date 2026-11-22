# IDEA-0006: Kubernetes network integration (CNI, Cilium, Multus)

- Status: New
- Date: 2026-11-22
- Related ADRs: ADR-0016 (makes it easier: routes and gateways are the base), ADR-0027 (makes it more difficult:
  traffic from a site network into the overlay is off by default, gateways have minimal groups, and an exit node
  blocks its local networks), ADR-0014 (sets the rule: the controls must be on hosts that the client does not
  control), ADR-0009 (the two-process model applies also in a pod), ADR-0032 (makes tests easier: k3s in a VM test)

## Idea

Give devices in the overlay privileged access into a Kubernetes cluster (pods, services, the API server), with
access control by the groups of Magrathea. Three levels, from simple to deep:

1. **Gateway in the cluster.** A Magrathea agent runs in the cluster (Deployment or DaemonSet) as a subnet
   gateway. It announces the pod CIDR and the service CIDR as routes (`route:k8s-pods`, `route:k8s-services`).
   This already operates with ADR-0016. Problem: with NAT, the cluster sees only the IP of the gateway. Thus,
   policies in the cluster cannot see who sends the traffic.
2. **Cilium identities from Magrathea groups.** The gateway routes without NAT, so the cluster sees the Nebula
   IPs. A controller syncs one `CiliumCIDRGroup` for each Magrathea group (the Nebula IPs of its devices).
   `CiliumNetworkPolicy` rules can then use the groups of Magrathea (`fromCIDRSet` with `cidrGroupRef`). The
   cluster needs a return route for the overlay CIDR through the gateway (native routing in Cilium).
3. **Pods in the overlay (Multus).** A CNI plugin (`magrathea-cni`) gives selected pods a second interface in the
   overlay through Multus. Each pod is a service device with its own certificate (profile token, ADR-0007
   lifetimes). The Nebula firewall then applies to each pod directly. No gateway is in the path.

Possible addition: access to the Kubernetes API from the overlay. An authenticating proxy maps the overlay
identity (certificate groups, user) to Kubernetes impersonation headers.

## Reason

Admins and services in the overlay need access into clusters (debugging, databases, the API server). Today, this
needs a VPN to the cluster network or a bastion host, without the policies and the audit of Magrathea.

## Notes

- Level 2 trusts the source IP after the gateway. The gateway and the cluster network must prevent false source
  IPs (ADR-0014). The CIDR groups must update quickly after a revocation.
- Level 2 needs the opt-in for traffic in both directions for the route (ADR-0027, plan 10).
- Level 3: many short-lived pods give many enrollments and certificates. Check the rate limits, the IP pool
  leases and the size of the CA bundle. One Nebula process for each pod, or one for each node with a shared
  TUN, is an open point.
- The API proxy must not make Magrathea an identity provider (plan 01, non-goals). It only passes the identity of
  the overlay.
- Cilium has its own WireGuard and ClusterMesh. Compare: Magrathea gives access from devices outside the
  cluster, not between clusters.
