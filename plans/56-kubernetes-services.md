# 56 – Kubernetes Services in the overlay: the operator

Status: draft, no release. Questions 459 to 467 decided. ADR-0085 (Proposed).
Related: IDEA-0006 (this plan is a new way for its levels 1 and 3), IDEA-0005, IDEA-0031, IDEA-0032.

## 1. Goal and scope

The admin of a Kubernetes cluster writes a Service with `type: LoadBalancer` and
`loadBalancerClass: magrathea.io/lb`. Then the Service is in the overlay: it has an overlay address, a DNS name in the
zone and groups, and the policy of Magrathea controls who can reach it.

| In this plan | Not in this plan |
|--------------|------------------|
| Services with `type: LoadBalancer` and the class `magrathea.io/lb` (TCP ports; UDP when upstream Nebula has it, §9.2) | pods that connect into the overlay (egress) |
| one operator for each cluster, one proxy for each Service | the names of all Services of a cluster (a forward to CoreDNS, §7.5) |
| a cluster as a new object of Magrathea, with a scope | the Kubernetes API through the overlay (IDEA-0006) |
| the enrollment with ServiceAccount tokens | Cilium identities from groups (IDEA-0006 level 2) |
| the names of the Services in the overlay zone | server nodes in Kubernetes (IDEA-0005) |

## 2. Facts of the current code

- A device belongs to a user or to a profile (plan 15). The policy selects devices by `group:`, `user:`, `device:` and
  `node:` (plan 17). Strict outbound is a flag of a profile (plan 02, plan 26).
- An IdP (plan 32 §11.1) has an issuer; a credential node fetches its discovery document and its JWKS through HTTPS.
  The `enroll` rules give the mode and the profile of a new device of a **user**; the enrollment with OIDC makes or
  finds a user (command 40 `EnrollOidcDevice`). A device of a profile can not enroll with OIDC.
- A proposer (plan 43 §6) can only propose: each change set of a proposer needs the approval of a human. This does
  not fit an operator that must publish a new Service without a person.
- Admin records (plan 21) are in the zone view of **all** hosts. The names of devices are only in the view of the
  hosts that can reach them.
- The enrollment with a profile token operates without quorum (plan 03): the node uses its IP pool lease.
- Nebula 1.12 (upstream, not a patch of ADR-0040) has the package `service`: Nebula with the user-space TCP/IP stack
  of gvisor, without a TUN device (IDEA-0031). `Listen` accepts only TCP (`"only tcp is supported"`); `Dial` has TCP
  and UDP. Magrathea does not use the package today.
- The edge has a Helm chart (`contrib/helm/magrathea-edge`), an image on ghcr.io (question 455) and the VM test
  `edge-k3s` (k3s in a NixOS VM).
- The agent keeps the device keys in systemd credentials (ADR-0062). A container has no systemd.

## 3. The model: one device for each Service (question 459)

```
 device in the overlay                 Kubernetes cluster "prod"
 ┌──────────────┐  Nebula   ┌────────────────────────────────────────────────────┐
 │ alice-laptop │──────────▶│ proxy pod (namespace magrathea-system)             │
 │ group:dev    │           │  device k8s-prod-tools-gitlab, 10.87.4.12          │──▶ ClusterIP of tools/gitlab
 └──────────────┘           │  Nebula (user space) + forwarder, one process      │
                            └────────────────────────────────────────────────────┘
                            ┌────────────────────────────────────────────────────┐
                            │ operator (Deployment): watches the Services,       │
                            │ makes the proxies, publishes them in Magrathea     │
                            └────────────────────────────────────────────────────┘
```

- **The operator** runs one time in each cluster (a Deployment in the namespace `magrathea-system`, one active replica
  with a leader lease). It watches the Services with the class `magrathea.io/lb`. For each Service, it makes a
  ServiceAccount and a StatefulSet of the proxy in its own namespace, and a **publication** in Magrathea (§6).
- **The proxy** is a device of the profile of the cluster. It has its own certificate and overlay address. It sends
  each port of the Service from its overlay address to the ClusterIP of the Service. The Nebula firewall of the proxy
  enforces the inbound rules of the policy (ADR-0014: the proxy is not a host of the client).
- **The status of the Service** gets the overlay address and the name: `status.loadBalancer.ingress` has
  `ip: 10.87.4.12` and `hostname: gitlab.tools.prod.acme.internal`. `kubectl get svc` shows the address as
  `EXTERNAL-IP`.
- **The policy** is the normal policy: `allow from group:dev to group:k8s-prod-db tcp/5432`, or
  `allow from group:ops to device:k8s-prod-tools-gitlab tcp/443`.
- **The proxy only answers.** The profile of a cluster must have strict outbound and no outbound rules (§5.2). Thus a
  proxy can not open connections into the overlay, also when its pod is compromised.

Why not a gateway with routes (IDEA-0006 level 1): the ClusterIP ranges of clusters are often the same (the default
`10.96.0.0/12`), so two clusters give the same routes. A gateway with virtual overlay addresses avoids this, but a
Service is then only a route, without groups, a name and a presence.

## 4. The cluster in Magrathea

A new object type, `k8s_cluster`. One object for each Kubernetes cluster.

| Field | Content | Default |
|-------|---------|---------|
| `name` | the cluster label: a DNS label, unique in the network; the subdomain of its names (§7) | – |
| `issuer` | the `iss` of the ServiceAccount tokens of the cluster | – |
| `jwks` | the public keys of the cluster (JSON Web Key Set), pinned in the state (§5.1) | – |
| `jwks_url` | optional: fetch the keys from this HTTPS URL (web PKI) in addition to the pinned keys | none |
| `audience` | the `aud` that the tokens must have | `magrathea:<network ID>` |
| `operator` | the ServiceAccount of the operator | `magrathea-system/magrathea-operator` |
| `proxy_namespace` | the namespace of the proxies | `magrathea-system` |
| `profile` | the profile of the proxy devices | – |
| `namespaces` | the namespaces whose Services the cluster can publish (names or `*`) | none |
| `groups` | the groups that a Service can ask for (§8) | none |
| `name_template` | the form of the names below the cluster label (§7.1) | `{svc}.{ns}` |
| `zone_names` | the names directly in the zone that the cluster can use without an approval (§7.3) | none |
| `max_services` | the maximum number of publications | 100 |
| `publish` | `auto`: a publication inside the scope applies at once; `approval`: each publication is a proposal (§6) | `auto` |
| `proxy_keys` | `memory`: the keys of a proxy only in memory; `secret`: in a Secret of the cluster (§9.3) | `memory` |

- The operations `PutK8sCluster` (**critical**: a new principal that makes devices without a person) and
  `RemoveK8sCluster` (**high**: it revokes all devices of the cluster and removes its names). Roles: `owner` or
  `admin`. Behind the feature gate (plan 23).
- `PutK8sCluster` refuses a profile without strict outbound, a profile with outbound rules, and a profile that has
  devices of users or of another cluster.
- The frontends (plan 55): `magrathea admin k8s cluster put|list|show|remove`, the web GUI (Advanced, "Kubernetes"),
  the TUI and MCP. `admin k8s cluster show <name>` prints the values for the Helm chart of the operator (the network
  ID, the endpoints, the pins, the audience).
- The network document of plan 43 gets the object type `k8s_clusters`.

## 5. The authentication with ServiceAccount tokens (question 460)

### 5.1 The keys of the cluster

- Kubernetes signs the ServiceAccount tokens with the keys of its API server. `kubectl get --raw /openid/v1/jwks`
  gives the public keys, `kubectl get --raw /.well-known/openid-configuration` gives the issuer.
- **Pinned keys** (technical default, decided by the agent): the admin puts the JWKS into the cluster object. The
  server nodes do not need access to the API server of the cluster, and a fault of the web PKI has no effect. The
  pinned keys are in the state, so each node checks the tokens with the keys of its replica.
- **Optional `jwks_url`** for a cluster with a public issuer (for example EKS and GKE): a node fetches the keys as the
  keys of an IdP (at most 1 hour in memory; again at an unknown `kid`). The pinned keys stay valid.
- **The rotation of the keys:** the admin puts the new JWKS with the old and the new key, and removes the old key
  after the rotation in the cluster. A token with an unknown `kid` is refused; the operator reports it in its
  status and in the logs, and the server node makes a metric and an audit event.

### 5.2 The tokens

- Only bound tokens with an expiry: the projected volume `serviceAccountToken` with the audience of the cluster object
  and an expiry of 10 minutes (the minimum of Kubernetes). A node refuses a token with a lifetime above 1 hour, a
  token without `exp`, and a token of another audience or issuer.
- The node checks the signature, `iss`, `aud`, `exp`, `nbf` and the claim `kubernetes.io` (the namespace, the
  ServiceAccount with its UID, the pod with its UID). The audit event has the pod and the node of Kubernetes.
- A token is good for one call: the node keeps the hash of each used token until its expiry (in memory; a token
  that two nodes accept gives two attempts at most, because the state machine accepts one enrollment for each slot).

### 5.3 The operator

- The operator sends its token and a new Ed25519 public key to `K8sService.Login` on a server node (the API port, the
  TLS pins of the manifest chain, as a proposer). The node accepts only the ServiceAccount `operator` of the cluster
  object. The answer is a session of 1 hour for this key. After that, the operator signs each request (plan 16)
  with this key; a new token gives a new session.
- The operator has no long-lived secret: no token of Magrathea, no key on a disk.
- The operator can call only the procedures of §6 and read the publications of its cluster.

### 5.4 The proxy

- The proxy sends its token, its new device keys and the name of its publication to `K8sService.EnrollProxy`. The
  node accepts the token only when the ServiceAccount (name and UID) is the ServiceAccount of the publication (§6)
  and the namespace is `proxy_namespace`.
- The node makes the node-signed command `EnrollK8sProxy`: a device of the profile of the cluster, with the groups of
  the publication and an address from the IP pool lease of the node. The state machine accepts the command only for a
  publication of the cluster that has a free place (§9.4).
- Thus the operator decides **which** Service gets a device, and the cluster proves **which pod** holds it. The
  operator does not make a token for a proxy: Kubernetes puts the token into the pod.
- Change of decision 460 (technical, decided by the agent): question 460 said "a CEL identity rule maps the
  ServiceAccount to a profile and groups". The cluster object and the publication bind the ServiceAccount to the
  profile and the groups in the same way, without CEL. The IdPs and their rules (plan 32) stay for users.

## 6. Publications

A publication is the place of one Service in Magrathea.

| Field | Content |
|-------|---------|
| `cluster` | the cluster object |
| `namespace`, `service`, `service_uid` | the Service in Kubernetes |
| `service_account`, `service_account_uid` | the ServiceAccount of its proxy |
| `ports` | the ports of the Service (protocol and number) |
| `names` | the names in the zone (§7) |
| `groups` | the groups of its devices (§8) |
| `replicas` | the number of devices; 1 in this plan (question 462) |
| `devices` | the devices of the publication |

- `PublishService` and `UnpublishService`, called by the operator. Outside the scope of the cluster object (the
  namespace in `namespaces`, the names below the cluster label or in `zone_names`, the groups in `groups`, at most
  `max_services`), the state machine refuses the publication; only a name directly in the zone becomes a proposal
  (§7.3). Inside the scope (question 463):
  - with `publish: auto` (the default), the state machine applies the publication without an approval;
  - with `publish: approval`, each new publication and each change of its names, groups or ports is a proposal of the
    cluster (risk class medium; the review shows the cluster, the namespace and the Service). Until the approval, the
    Service has the condition `Pending` with the reason `approval`. `UnpublishService` never needs an approval
    (less access).
- `UnpublishService` revokes the devices of the publication, removes its names and frees the addresses.
- The operator compares its publications with the Services at its start and each 5 minutes. It removes a publication
  without a Service, and it makes a publication again when the UID of the Service changed.
- Without quorum, a new publication waits: the operator tries again, and the Service has the condition `Pending` with
  the reason. The proxies that exist continue: their keys and certificates are local, and the renewal is the renewal
  of a profile device (plan 08).
- The audit events: `k8s.published`, `k8s.unpublished`, `k8s.proxy_enrolled`, with the cluster, the namespace, the
  Service and the pod.

## 7. Names (question 461)

### 7.1 The default names

- The cluster label is a subdomain of the zone: `prod.acme.internal`. The label is reserved: no device, node or admin
  record can have this name.
- The default name of a Service is `<svc>.<ns>.<cluster>.<zone>`, for example `gitlab.tools.prod.acme.internal`. The
  part `svc.cluster.local` of the cluster DNS is never in the name: it has no information.
- The admin can set the form for each cluster with `name_template`: `{svc}.{ns}` (the default), `{ns}-{svc}`, or
  `{svc}`. Only the cluster object sets it, not the cluster. With `{svc}`, two Services of the same name in two
  namespaces have a conflict (§7.4).

### 7.2 A short name below the cluster label

- The annotation `magrathea.io/hostname: gitlab` gives `gitlab.prod.acme.internal` in addition to the default name.
  It is inside the scope of the cluster: no approval.

### 7.3 A name directly in the zone

- The annotation `magrathea.io/zone-name: gitlab` asks for `gitlab.acme.internal`. This name is outside the cluster
  label, and two clusters can ask for it.
- When the name is in `zone_names` of the cluster object (a name, or a pattern such as `*-prod`), the state machine
  applies it without an approval. Else the publication applies without this name, and the name becomes a proposal of
  the cluster (risk class medium, as `PutDNSRecord`). An `owner` or `admin` approves it.
- Until the approval, the Service has the condition `NamePending`.

### 7.4 The rules of the names

- The names of a publication are **service names**: A and AAAA records to the overlay addresses of the devices of the
  publication. A device sees a service name in its zone view only when it can reach a device of the publication (as
  the name of a device, plan 21), not as an admin record.
- A name that is the name of a device, a node, an admin record or another publication is refused (no `hides`). Inside
  a cluster, the first publication wins; the second Service gets the condition `NameConflict`.
- The names come from the replicated state, so a device resolves them from its zone cache. No query goes to the
  cluster. The names resolve also when the cluster is not available.

### 7.5 Not in this plan: the cluster DNS

A forward of `*.svc.cluster.local` to CoreDNS gives the names of all Services, also the Services that are not
published. The answers are ClusterIPs that the overlay can not reach, the names are not filtered by the policy, and
the forward needs the cluster. If an admin needs it, it is a separate feature: conditional forwarding of a domain to
a DNS server behind a route.

## 8. Groups

- Each device of a cluster has the groups of the profile of the cluster (for example `k8s-prod`).
- The annotation `magrathea.io/groups: db,internal-web` adds groups (question 467). Each group must be in `groups` of
  the cluster object; else the state machine refuses the publication, and the Service has the condition
  `GroupNotPermitted`.
- A group gives inbound access to the proxy (the rules that name the group as the destination). Because the proxy has
  strict outbound without rules, a group gives the proxy no access to other hosts.

## 9. The proxy

### 9.1 The process

- The binary `magrathea` with the subcommand `k8s proxy` (and `k8s operator` for the operator); the image
  `ghcr.io/scm2342/magrathea-k8s`, made by Nix as the image of the edge.
- One process: the agent part (the enrollment, the renewal, the configuration) and Nebula in the same process. The
  two processes of ADR-0009 separate the network capabilities from the agent. With the user-space stack (§9.2), the
  proxy has no network capabilities, so the separation gives nothing. ADR-0085 writes this down.

### 9.2 The data path (question 464)

- Nebula with the user-space stack (the package `service` of upstream Nebula; question 464). The proxy accepts the
  connections to the ports of the Service on its overlay address and opens a connection to the ClusterIP and the
  port. A spike first measures the throughput of the stack.
- TCP only, without a patch of Nebula. A UDP port of the Service gets the condition `ProtocolNotSupported`; the TCP
  ports of the same Service operate. A UDP listener for the package goes upstream. When upstream has it, the proxy
  also sends UDP (one flow for each source address and port, closed after 60 s without packets). A patch of
  ADR-0040 only if upstream does not take it. No TUN mode: a proxy is never a privileged pod.
- The pod needs no `NET_ADMIN` and no `/dev/net/tun`: it can run with the Pod Security Standard `restricted`
  (`runAsNonRoot`, `readOnlyRootFilesystem`, no capabilities).
- The backend sees the address of the proxy pod as the source. The identity of the client is not passed in this plan.
  Later: the PROXY protocol, or HTTP headers (`Magrathea-User`, `Magrathea-Device`) for an HTTP port.

### 9.3 The device keys (question 465)

The setting `proxy_keys` of the cluster object:

- `memory` (the default): the keys only in the memory of the proxy, never on a disk or in the API of Kubernetes. At
  each start, the proxy enrolls again with its ServiceAccount token, and the state machine revokes the old device of
  the same pod ordinal in the same command. The posture report says `key_protection: memory`. A person who can read
  the Secrets of the cluster or its etcd backups does not get the keys. The cost: a restarted proxy needs a server
  node; without quorum, it waits (the rules of plan 03 for an enrollment without quorum apply), and the Service is
  not available until then. A device enrollment for each restart also uses the rate limits of the enrollment.
- `secret`: a Secret for each proxy in `proxy_namespace` (the keys and the certificate), readable only by the
  ServiceAccount of this proxy (a Role with `resourceNames`). A restart needs no server node. The posture report says
  `key_protection: k8s-secret`. The protection is the protection of the Secrets of the cluster (RBAC, the encryption
  of etcd, the backups of etcd).
- This is a conflict of security and resilience (ADR-0002): the default is the secure option (`memory`); the admin
  can select `secret`.

### 9.4 Replicas (question 462)

- One replica: a StatefulSet with `replicas: 1`. Kubernetes starts the pod again on another node after a fault.
- The publication has a list of devices and the number `replicas`, and a service name has the addresses of all
  devices. More replicas later only add devices (each replica its own ServiceAccount token, device and address) and
  an annotation `magrathea.io/replicas`; the data model stays the same.
- A new enrollment for a publication with no free place (a restart with `proxy_keys: memory`, or a lost Secret)
  replaces the device of the same pod ordinal: the state machine revokes the old device in the same command.

### 9.5 Health

- The proxy is ready when it has a certificate and a lighthouse answers. The operator copies the state into the
  conditions of the Service (`Ready`, `Pending`, `NamePending`, `NameConflict`, `GroupNotPermitted`,
  `ProtocolNotSupported`).

## 10. The operator in the cluster

- The Helm chart `contrib/helm/magrathea-k8s` (as the chart of the edge): the namespace, the operator, its
  ServiceAccount, the RBAC, the values of `admin k8s cluster show`.
- RBAC of the operator: `get`, `list`, `watch` of Services in all namespaces (or only in the namespaces of the
  values); `update` of `services/status`; in `proxy_namespace` only: ServiceAccounts, StatefulSets, Secrets, Roles,
  RoleBindings. No rights in the namespaces of the Services.
- The operator ignores each Service of another class. It never changes the `spec` of a Service.

## 11. Security

New attacker for plan 39: **A11 – a compromised cluster** (its API server, its signing keys, or the namespace
`magrathea-system`).

| A11 can | A11 can not |
|---------|-------------|
| publish Services of the listed namespaces, and answer for their names | get a name outside its cluster label, except `zone_names`, without an approval |
| give its Services the listed groups | give other groups, or roles |
| read the device keys of its proxies | open connections into the overlay from a proxy (strict outbound without rules) |
| receive the traffic that the policy permits to its proxies | change the policy, other devices, users or other clusters |

- A namespace admin can publish each Service of the own namespace, when the namespace is in `namespaces`. The default
  is no namespace (ADR-0002: secure first); the admin lists the namespaces or sets `*`.
- A stolen token of a proxy: bound to the audience, 10 minutes, one use, and only for the publication of its
  ServiceAccount (§5.2, §5.4).
- With `proxy_keys: memory` (the default), A11 gets the keys of a proxy only from the memory of a running proxy pod
  (the node of Kubernetes). With `secret`, the protection is the protection of the Secrets of the cluster.
- `RemoveK8sCluster` stops all of it at once.

## 12. Tests

- Unit tests: the check of the tokens (signature, `iss`, `aud`, lifetime, the claim `kubernetes.io`, replay); the
  scope checks of the state machine (namespaces, groups, names, the limit); the name templates and the conflicts;
  the zone view with service names.
- The VM test `k8s-services` (k3s in a NixOS VM, as `edge-k3s`): a network, the cluster object, the operator, a
  Service with the class; a device with a rule resolves the name and connects; a device without a rule does not see
  the name and can not connect; a name directly in the zone waits for the approval; the deletion of the Service
  revokes the device; the proxy runs with the Pod Security Standard `restricted`.

## 13. Documentation

- A new page `doc/admin/kubernetes.md`: the cluster object, the chart, the class, the annotations, the names, the
  groups and the policy, the rotation of the keys, the limits.
- `doc/concepts.md`: a short section with a link.

## 14. Steps

- (a) The state: the cluster object, the publications, the service names in the zone view; the operations; the gate.
- (b) The token check and the RPCs `Login`, `PublishService`, `UnpublishService`, `EnrollProxy`.
- (c) The proxy: the spike of the throughput, the user-space data path (TCP), the keys, the health; the UDP listener
  as a pull request to upstream Nebula.
- (d) The operator, the chart and the image.
- (e) The frontends (CLI, web GUI, TUI, MCP), the VM test `k8s-services`, the documentation, plan 39 (A11).

## 15. Open questions

None. A new question goes into 06.

## 16. Related

- ADR-0085 (this design), ADR-0002, ADR-0009, ADR-0014, ADR-0040, ADR-0054, ADR-0062.
- IDEA-0006: this plan replaces its levels 1 and 3 for Services. Level 2 and the API proxy stay in the idea.
- IDEA-0031: the same user-space stack. IDEA-0032: §9.3 gives two ways for keys without systemd in a container.
