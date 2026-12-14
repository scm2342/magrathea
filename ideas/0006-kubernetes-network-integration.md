# IDEA-0006: Kubernetes network integration (CNI, Cilium, Multus)

- Status: Partly planned (plan 56, ADR-0085 Proposed: Services as devices, in place of levels 1 and 3 for Services;
  level 2 and the API proxy stay here)
- Date: 2026-11-22
- Related ADRs: ADR-0016 (makes it easier: routes and gateways are the base), ADR-0027 (makes it more difficult:
  traffic from a site network into the overlay is off by default, gateways have minimal groups, and an exit node
  blocks its local networks), ADR-0014 (sets the rule: the controls must be on hosts that the client does not
  control), ADR-0009 (the two-process model applies also in a pod), ADR-0032 (makes tests easier: k3s in a VM test),
  ADR-0038 (makes it easier: the same gateway function also on server nodes), ADR-0062 (makes it more difficult:
  the device keys are in systemd credentials, and a container has no systemd), ADR-0085 (realizes levels 1 and 3 for
  Services in a different way)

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

## Examination (2026-12-06)

### Level 1: the design is complete, the packaging is missing

- The routes, the rules `route:<name>` with `local_cidr` on the gateway, NAT (masquerade), the block of new
  connections from the site and more gateways for each route exist (plan 24, plan 27, the VM test `routing`).
- Thus, level 1 already gives the access control by the groups of Magrathea: the gateway enforces
  `allow from group:dev to route:k8s-svc-db tcp/5432`. NAT only removes the source identity in the cluster.
- A narrow route gives fine control without Cilium: a route can be the ClusterIP of one service (`/32`). A
  ClusterIP stays the same while the service exists.
- These parts are missing:
  - **An image for the agent.** The OCI image is only for `magrathea server` (plan 09). The agent needs systemd: the
    two processes (ADR-0009) and the device keys in systemd credentials (ADR-0062). A container has no systemd. The
    same problem is in IDEA-0032 (device keys without systemd). A solution for one helps the other.
  - **One identity for each replica.** Each gateway needs its own certificate. Thus, use a StatefulSet with one
    declarative join for each replica and a volume for its state, not a Deployment.
  - **A Helm chart** `magrathea-gateway`, next to the chart of the edge (`contrib/helm/magrathea-edge`).
  - **A VM test** `gateway-k3s`, with the structure of the VM test `edge-k3s`.
  - **A page for the admin** with the pattern of the narrow routes.

### Level 2: more difficult than the idea says

- **False source IPs.** Without NAT, the gateway pod sends packets with source IPs that are not its own. The
  protection against false source IPs in Cilium drops them for a pod. Thus, the gateway must use `hostNetwork` on
  dedicated nodes, or the cluster needs a special configuration of Cilium. This changes the operation of the
  cluster.
- **The return route.** The cluster needs a stable route for the overlay CIDR through the gateway. Pod IPs change.
  This also points to gateways with `hostNetwork`.
- **ADR-0014.** The cluster trusts the source IP. This is safe only when the gateway and the cluster network
  prevent false source IPs.
- **The reuse of IPs** is the real risk after a revocation. Nebula already stops the tunnel of a revoked device.
  But when the IP pool gives the IP to a new device before the controller updates the CIDR group, the new device
  gets the groups of the old device. The controller must remove the IP before the IP pool can give it again.
- **The advantage** is small next to level 1 with narrow routes: rules for each pod or namespace, and the real
  source IP in the logs of the cluster.

### Level 3: a sidecar before a CNI plugin

- A sidecar container with `NET_ADMIN` runs the agent and Nebula in the network namespace of the pod. This is
  much simpler than a CNI plugin for Multus, and it uses the same image as level 1.
- The sidecar is good for workloads with a long life (databases, StatefulSets) and profile tokens. Short-lived
  pods put load on the rate limits of the enrollment, the IP pool leases and the size of the CA bundle. This stays
  an open point.

### The API proxy

- Through a gateway with NAT, the proxy cannot see the identity of the overlay. The proxy must be a Nebula host
  itself (level 3), or it must trust the source IP (level 2).
- The simpler way: route the API server through level 1, and let Kubernetes use the IdP of the organization
  through OIDC. Then Magrathea is not an identity provider (plan 01).

### A possible order

1. Level 1 as a supported function: the image of the agent without systemd, the chart with a StatefulSet, the VM
   test `gateway-k3s`, the page for the admin.
2. Level 3 as a sidecar, with the same image.
3. Level 2 and the API proxy stay in this idea. Before a decision, a spike in a k3s VM with Cilium examines the
   protection against false source IPs, gateways with `hostNetwork` and the sync of the CIDR groups.

## Plan 56 (2026-12-14)

The owner wants Services with `type: LoadBalancer` in the overlay. Plan 56 does this with one device for each Service
(a proxy pod) and an operator, not with a gateway and routes: the ClusterIP ranges of clusters are often the same
(question 460). The names come from the overlay zone below a cluster label (question 462). Level 2 (Cilium) and the
API proxy stay in this idea.
