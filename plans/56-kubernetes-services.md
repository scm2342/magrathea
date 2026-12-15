# 56 – Kubernetes Services in the overlay: the operator

Status: release 0.47 (question 473: all steps of §14). Questions 460 to 476 decided (469 to 472 after the review of
2026-12-14, §15; 473 to 476 for the release). ADR-0085 (Accepted, question 474).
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
  `node:` (plan 17). `any` is each device with an operational certificate (the group `mg:member`, plan 02).
- Strict outbound is a flag of a profile. The compiler makes the outbound rules of the host from the inbound rules of
  its peers. It protects only the device itself (plan 02, ADR-0014): the Nebula of the device enforces it.
- An IdP (plan 32 §11.1) has an issuer; a credential node fetches its discovery document and its JWKS through HTTPS.
  The `enroll` rules give the mode and the profile of a new device of a **user**; the enrollment with OIDC makes or
  finds a user (command 40 `EnrollOidcDevice`). A device of a profile can not enroll with OIDC.
- A proposer (plan 43 §6) can only propose: each change set of a proposer needs the approval of a human. This does
  not fit an operator that must publish a new Service without a person.
- Admin records (plan 21) are in the zone view of **all** hosts. The names of devices are only in the view of the
  hosts that can reach them. The names are `<device>.<login>.<zone>` (a device of a user), `<device>.<zone>` (a device
  of a profile) and `<node>.<zone>`.
- An address becomes free only when all certificates with this address have expired (plan 15, "no early reuse").
  `RotateDeviceKeys` gives a device new keys with the same address; the old certificates go to the blocklist.
- The signer issues a certificate only with an entitlement that a majority of the voters signed (ADR-0052). Without
  quorum, it issues for a new device only with the proof of a profile token that the voters signed.
- Nebula 1.12 (upstream, not a patch of ADR-0040) has the package `service`: Nebula with the user-space TCP/IP stack
  of gvisor, without a TUN device (IDEA-0031). `Listen` accepts only TCP (`"only tcp is supported"`); `Dial` has TCP
  and UDP. Magrathea does not use the package today.
- The edge has a Helm chart (`contrib/helm/magrathea-edge`), an image on ghcr.io (question 455) and the VM test
  `edge-k3s` (k3s in a NixOS VM).
- The agent keeps the device keys in systemd credentials (ADR-0062). A container has no systemd.

## 3. The model: one device for each Service (question 460)

```
 device in the overlay                 Kubernetes cluster "prod"
 ┌──────────────┐  Nebula   ┌────────────────────────────────────────────────────┐
 │ alice-laptop │──────────▶│ proxy pod (namespace magrathea-system)             │
 │ group:dev    │           │  device gitlab.tools.prod, 10.87.4.12              │──▶ ClusterIP of tools/gitlab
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
  `ip: 10.87.4.12`, `hostname: gitlab.tools.prod.acme.internal` and `ipMode: Proxy` (Kubernetes 1.30 or newer; then
  kube-proxy does not answer for the overlay address in the cluster). `kubectl get svc` shows the address as
  `EXTERNAL-IP`.
- **The policy** is the normal policy: `allow from group:dev to group:k8s-prod-db tcp/5432`, or
  `allow from group:ops to device:gitlab.tools.prod tcp/443`.
- **A proxy must only answer** (§11.1). The control is not on the proxy: the groups of a cluster are destination-only,
  so no inbound rule of another host admits a proxy by its groups.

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
| `audience` | the `aud` that the tokens must have; it must start with `magrathea:` | `magrathea:<network ID>` |
| `operator` | the ServiceAccount of the operator | `magrathea-system/magrathea-operator` |
| `proxy_namespace` | the namespace of the proxies | `magrathea-system` |
| `profile` | the profile of the proxy devices | – |
| `namespaces` | the scope: for each namespace (a name, or `*`) its groups and its short names (§7.2, §8; question 470) | none |
| `name_template` | the form of the names below the cluster label (§7.1) | `{svc}.{ns}` |
| `zone_names` | the names directly in the zone that the cluster can use without an approval (§7.3) | none |
| `max_services` | the maximum number of publications; the publications and the addresses of revoked proxies that wait for their release: at most two times `max_services` (S-342) | 100 |
| `publish` | `auto`: a publication inside the scope applies at once; `approval`: each publication is a proposal (§6) | `auto` |
| `proxy_keys` | `memory`: the keys of a proxy only in memory; `secret`: in a Secret of the cluster (§9.3) | `memory` |

- The operations `PutK8sCluster` (**critical**: a new principal that makes devices without a person) and
  `RemoveK8sCluster` (**high**: it revokes all devices of the cluster and removes its names). Roles: `owner` or
  `admin`. Behind the feature gate (plan 23): the operations 97 and 98. Technical defaults (decided by the agent):
  the name and the profile of a cluster do not change after the first `PutK8sCluster`; MCP can propose both
  operations, as an IdP (a person approves them, plan 55 §3); the undo of `PutK8sCluster` is the cluster before.
- **The groups of a cluster** are the groups of its profile and all groups of `namespaces`. They are
  **destination-only**: `PutK8sCluster` refuses a group that a policy rule uses as a source or that a user, a device
  of another profile or a node has; a policy change that uses a group of a cluster as a source is refused; a
  membership of a user in such a group is refused (§11.1).
- `PutK8sCluster` also refuses a profile that has devices of users or of another cluster, and a profile without strict
  outbound (it protects an honest proxy against its own errors; it is not the control, §11.1). The rule stays after
  each change set (technical default, decided by the agent): the profile of a cluster is not deleted, has strict
  outbound, is no lighthouse, relay or gateway, has no token that is not revoked, and has only the proxies of the
  cluster. The identity rules (plan 32) do not give a group of a cluster.
- **The cluster label** is refused when it is the login of a user (also a removed login), the name of a device, the
  name of a node or the label directly below the zone of an admin record (`prod` and `www.prod`). After that, the
  label is reserved: the state machine refuses these names, and the automatic login of a new OIDC user (plan 32
  §11.3) takes the next free one.
- **A smaller scope** (a namespace, a group or a short name removed; another `name_template`): the state machine
  removes in the same change the publications, the groups and the names that are outside the new scope. The review
  shows them as effects (plan 11).
- **The review** of `PutK8sCluster` and of each policy change shows the rules that admit clients to the groups of the
  cluster ("who reaches a new Service").
- The frontends (plan 55): `magrathea admin k8s cluster put|list|show|remove` and
  `magrathea admin k8s service list|show|remove`, the web GUI (the page "Kubernetes" in the group
  Network, next to the routes and the exit nodes; technical default, decided by the agent), the TUI and MCP. MCP has
  no tool for the approval of a waiting Service: it applies the `PublishService` of the operator, and the guard rail of
  MCP refuses it (plan 55 §3; technical default, decided by the agent).
  `admin k8s cluster show <name>` prints the values for the Helm chart of the operator (the network ID, the
  endpoints, the pins, the audience) and the warnings of §5.1. The device lists and the topology view show a proxy
  with the kind `service` and have a filter for it.
- The network document of plan 43 gets the object type `k8s_clusters`, as the key `k8sClusters` (the keys of the
  document are in camelCase). Technical defaults (decided by the agent): the fields of `PutK8sCluster`, the profile
  and the groups by name; a default value is not in the canonical form, but the audience is always in it (its default
  has the network ID); the published Services are not in the document. The export of all types has `k8sClusters`
  only when the network has a cluster. A document, a proposer and a managed scope with the type need the gate
  `config/document-k8s` (a node of release 0.46 refuses the unknown key, a newer node would apply it). The removal
  from the document is a deletion of plan 43 §5.1; another profile is an error of the plan.

## 5. The authentication with ServiceAccount tokens (question 461)

### 5.1 The keys of the cluster

- Kubernetes signs the ServiceAccount tokens with the keys of its API server. `kubectl get --raw /openid/v1/jwks`
  gives the public keys, `kubectl get --raw /.well-known/openid-configuration` gives the issuer.
- **Pinned keys** (technical default, decided by the agent): the admin puts the JWKS into the cluster object. The
  server nodes do not need access to the API server of the cluster, and a fault of the web PKI has no effect. The
  pinned keys are in the state, so each node checks the tokens with the keys of its replica.
- Only RS256 (RSA from 2048 bits) and ES256 keys. Each other algorithm is refused, also `none` and each HMAC.
- **No fetch of the keys from a URL** (technical default, decided by the agent, a result of question 471): the
  signer checks the tokens against keys that the voters signed (§5.5), and it does not fetch keys. A first draft had
  an optional `jwks_url` for clusters with a public issuer (EKS, GKE); it is not in this plan. The web PKI and the
  operator of such a host thus can not make tokens of the cluster.
- **The rotation of the keys:** the admin puts the new JWKS with the old and the new key, and removes the old key
  after the rotation in the cluster. A token with an unknown `kid` is refused; the server node makes a metric and an
  audit event.
- **A warning before the fault:** some hosted clusters rotate the keys without the admin. Each hour, the operator
  compares the key IDs of its cluster with the pinned ones (`K8sService.GetCluster`) and reports each key that is not
  pinned. `admin k8s cluster show` and the health page show "the cluster has a signing key that is not pinned". The
  report is only a hint: the operator can not change the pinned keys. The node keeps the last report of each cluster
  in its memory (technical default, decided by the agent): the report is not in the state, and the operator calls
  each node in turn. A query without key IDs keeps the last report.

### 5.2 The tokens

- Only bound tokens with an expiry: the projected volume `serviceAccountToken` with the audience of the cluster object
  and an expiry of 10 minutes (the minimum of Kubernetes). A node refuses a token with a lifetime above 1 hour, a
  token without `exp`, and a token of another audience or issuer. The audience starts with `magrathea:`, so that the
  API server of the cluster never accepts such a token and Magrathea never accepts a token for the API server.
- The node checks the signature, `iss`, `aud`, `exp`, `nbf` and the claim `kubernetes.io` (the namespace, the
  ServiceAccount with its UID, the pod with its UID). The audit event has the pod and the node of Kubernetes.
- A token is good for one call: the node keeps the hash of each used token until its expiry (in memory).
- The rate limits (technical defaults): 30 refused calls in a minute for each source address (a valid call does not
  count, S-340); after the check, for each cluster on each node 120 calls of the operator in an hour, and for each
  publication 6 enrollments in an hour (a proxy in a crash loop waits; the operator shows the condition
  `EnrollLimited`).

### 5.3 The operator

- The operator sends its token and a new Ed25519 public key to `K8sService.Login` on a server node (the API port, the
  TLS pins of the manifest chain, as a proposer). The node accepts only the ServiceAccount `operator` of the cluster
  object. The answer is a session of 1 hour for this key. After that, the operator signs each request (plan 16)
  with this key; a new token gives a new session.
- **The signer signs the session** (S-333 of SR-2026-12-15): the server process gives the token and the session to
  the signer (`AttestK8s`). The signer checks the token against the entitlement of the cluster that a majority of the
  voters signed (kind `k8s-cluster`: the issuer, the audience, the pinned keys and the ServiceAccount of the
  operator) and the session against the token (this node, its clock, at most 1 hour, the pod), and then signs it
  (purpose `k8s-session`). The node key does not sign this purpose through `Sign`: a compromised server process can
  not make a session without a token of the operator.
- The operator has no long-lived secret: no token of Magrathea, no key on a disk.
- The operator can call only the procedures of §6 and read the cluster object and the publications of its cluster.
- The procedures (technical default, decided by the agent): `Login`; `GetCluster` (a query signed by the key of the
  session, purpose `k8s-query`; the answer has the cluster object, the publications with their devices, addresses and
  names, the requests that wait, and the key report); `Submit` (a `K8sRequest` with a `PublishService` or an
  `UnpublishService`, signed by the key of the session); `EnrollProxy` (§5.4). The node checks the session, the
  signatures and the rate limits before the log; the state machine checks them again.

### 5.4 The proxy

- The proxy sends its token, its new device keys and the name of its publication to `K8sService.EnrollProxy`. The
  node accepts the token only when the ServiceAccount (name and UID) is the ServiceAccount of the publication (§6)
  and the namespace is `proxy_namespace`.
- The device of a publication exists from `PublishService` (§6): its name, its address and its groups. The
  enrollment only gives it keys (the node-signed command `EnrollK8sProxy`). A second enrollment of the same device is
  a change of the keys, as `RotateDeviceKeys`: the same device, name and address; the old certificates go to the
  blocklist. Thus the address and the name of a Service stay the same after each restart of its proxy.
- **The state machine checks the statement of the signer** (S-331 of SR-2026-12-15; before: the command had the
  token, and each node could read it in the log while it was valid): the signer of the node that gets the call
  checks the token (§5.5) and signs a statement `K8sEnrollment` (purpose `k8s-enrollment`: the publication, the keys,
  the hash of the signed part of the token, its `iat`, the ServiceAccount and the pod). `EnrollK8sProxy` has the
  statement, not the token. The state machine checks the signature of an active node, the publication, its
  ServiceAccount and the keys. Thus a compromised server process can not put its own key into the state without a
  token of the proxy. The state keeps the hash and the `iat` of the token of the last enrollment, and refuses the
  same token and an older token (S-332); the same keys again change nothing (a proxy with its keys in a Secret, or a
  command of the queue). The command has no freshness rule (S-337): a queued command applies also after hours.
- **The configuration of a proxy** (S-334 of SR-2026-12-15): as the agent (ADR-0043), the proxy applies a new
  configuration only with the agreement of a second node (unless the manifest has one node or the agreement is off),
  never an older version, and `CheckDevice` refuses an inbound wildcard. The configuration of the enrollment is the
  first one, as at the join of an agent.
- **The ServiceAccount of a proxy** (S-333): the state machine accepts only `mg-<publication>` (the name of the
  objects of the proxy, made by the operator), never another ServiceAccount, for example the operator's.
- Thus the operator decides **which** Service gets a device, and the cluster proves **which pod** holds it. The
  operator does not make a token for a proxy: Kubernetes puts the token into the pod.
- Change of decision 461 (technical, decided by the agent): question 461 said "a CEL identity rule maps the
  ServiceAccount to a profile and groups". The cluster object and the publication bind the ServiceAccount to the
  profile and the groups in the same way, without CEL. The IdPs and their rules (plan 32) stay for users.

### 5.5 The signer checks the token (questions 469 and 471)

The server process and the signer check the token. With a check only by the server process, one compromised server
process gets the device of each publication, and a restart of a proxy needs the quorum.

- The voters sign the cluster object (the issuer, the pinned keys, the audience, `proxy_namespace`) and each
  publication (the ServiceAccount with its UID, the name, the address and the groups of its device), as they sign a
  profile token and an IP pool lease (ADR-0052).
- For `EnrollProxy`, the server process gives the token and the new public keys to the signer (`AttestK8s`). The
  signer checks the token itself, against the signed keys and the signed publication, and signs the statement of the
  enrollment for these keys (§5.4). Then it issues the certificate with the content of the signed publication, only
  for the Nebula key of the statement. It keeps the hashes of the used tokens, each bound to one key.
- **A compromised server process (A6; question 471):** it can not get a certificate for a publication without a valid
  token of the ServiceAccount of that publication. The limit: a server process that receives the token of a proxy can
  use it with its own key in place of the key of the proxy (a ServiceAccount token can not carry the key). Thus A6
  can take the device of a proxy that enrolls at this node, at that time; it can not take other publications.
- **A restart without quorum (question 469):** the signer needs no new signature of the voters for the new key of an
  existing publication. Thus a node can issue for a restarted proxy without quorum. The blocklist entry of the old
  certificates and the new key in the state follow when the quorum is back (the node keeps the command, as an
  enrollment without quorum, plan 07). Until then, a copy of the old key stays valid; the certificates of a cluster
  profile thus have a short lifetime (§9.3).
- A new publication always needs the quorum (the voters sign it). The first enrollment of its proxy also needs the
  quorum (technical default, decided by the agent): it makes the device in the state. A later enrollment without quorum
  goes into the local queue of the node (as an enrollment without quorum); until the replay, the node knows the new
  keys from its overlay (the agent API of the device, the configuration).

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
| `replicas` | the number of devices; 1 in this plan (question 463) |
| `devices` | the devices of the publication: made with the publication, each with its name and its address (§5.4) |

- `PublishService` and `UnpublishService`, called by the operator. Outside the scope of the cluster object (the
  namespace, its groups and its short names in `namespaces`, the names below the cluster label or in `zone_names`,
  at most `max_services`), the state machine refuses the publication; only a name directly in the zone becomes a
  proposal (§7.3). Inside the scope (question 464):
  - with `publish: auto` (the default), the state machine applies the publication without an approval;
  - with `publish: approval`, each new publication and each change of its names, groups or ports is a proposal of the
    cluster (risk class medium; the review shows the cluster, the namespace and the Service). Until the approval, the
    Service has the condition `Pending` with the reason `approval`. `UnpublishService` never needs an approval
    (less access).
- The operator sends the two in the command `K8S_REQUEST` (61): the signer of the node that checked its token signs a
  session for the key of the operator (at most 1 hour; §5.3); the operator signs each request with the key; the time
  of a request must be
  later than the last request of the cluster (no replay). `UnpublishService` (100) is also an operation of an owner or
  admin. **A proposal of the cluster** (technical default, decided by the agent): a request that needs an approval
  (`publish: approval`, or a name directly in the zone outside `zone_names`) waits in the state, one for each Service (a
  newer request replaces it); the state machine checks it before it waits. An owner or admin approves it with a change
  set with the same `PublishService` (operation 99, risk class medium); the frontends make this change set from the
  request. With a name directly in the zone, the publication applies at once without the name. A name that a person
  approved stays approved for its publication. A request that is equal to the applied publication changes nothing. The
  operator sends a request only for a difference from the applied publication, and a refused request again after 5
  minutes (technical default, decided by the agent in step d: one request for each Service each 5 minutes is above
  the rate limit of §5.2 with 100 Services).
- **The reservation** (technical default, decided by the agent): `PublishService` reserves the name and the lowest free
  address of the device of the publication, as the fixed address of a token (plan 07). The first enrollment of the proxy
  makes the device with them (§5.4); before it, the publication has no device and its names have no address. A reserved
  address without a device is free at once after `UnpublishService`. A refusal names the condition of §9.5
  (`NameConflict`, `NamePending`, …), so that the operator can copy it into the Service.
- `UnpublishService` revokes the devices of the publication and removes its names. The addresses become free by the
  rule of plan 15 (after the expiry of the certificates).
- The operator compares its publications with the Services at its start and each 5 minutes. It removes a publication
  without a Service, and it makes a publication again when the UID of the Service changed.
- **A publication without an operator** (the chart removed, the cluster deleted): the publication and its names stay.
  `admin k8s service list` marks a publication as stale when none of its devices was connected for 24 hours (plan
  33). An `owner` or `admin` removes it with `admin k8s service remove` (the risk class of a device revocation).
- Without quorum, a new publication waits: the operator tries again, and the Service has the condition `Pending` with
  the reason. The proxies that run continue: their keys and certificates are local, and the renewal is the renewal
  of a profile device (plan 08). A restart without quorum: §5.5.
- The audit events: `k8s.published`, `k8s.unpublished`, `k8s.proxy_enrolled`, with the cluster, the namespace, the
  Service and the pod.

## 7. Names (question 462)

### 7.1 The default names

- The cluster label is a subdomain of the zone: `prod.acme.internal`. The label is reserved (§4).
- The default name of a Service is `<svc>.<ns>.<cluster>.<zone>`, for example `gitlab.tools.prod.acme.internal`. The
  part `svc.cluster.local` of the cluster DNS is never in the name: it has no information.
- **The device name** of a proxy is always `<svc>.<ns>.<cluster>` (relative to the zone; in the policy
  `device:gitlab.tools.prod`), also with another `name_template`. It is below the cluster label, it is unique (the
  namespace and the name of a Service are one label each), and each label has at most 63 characters. A name such as
  `k8s-prod-tools-gitlab.<zone>` is not used: it is directly in the zone, it is ambiguous (`a-b` and `c`, or `a` and
  `b-c`), and it can be too long. Plan 15 gets the rule: only a device of a cluster has a name with three labels.
- The admin can set the form of the service name for each cluster with `name_template`: `{svc}.{ns}` (the default),
  `{ns}-{svc}`, or `{svc}`. Only the cluster object sets it, not the cluster. With `{svc}`, two Services of the same
  name in two namespaces have a conflict (§7.4). A name with a label above 63 characters is refused (`NameTooLong`).

### 7.2 A short name below the cluster label

- The annotation `magrathea.io/hostname: gitlab` gives `gitlab.prod.acme.internal` in addition to the default name.
- All namespaces of a cluster share the names below the cluster label. Thus a short name is in the scope only when
  the entry of the namespace in `namespaces` lists it (a name, or a pattern such as `gitlab*` or `*`; question 470).
  The default is no short name. A cluster of one team has one entry `*` with the short names `*`.
  Else the publication applies without the short name, and the Service has the condition `NameNotPermitted`. This
  prevents that the users of one namespace take the name of a Service of another namespace.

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
- The annotation `magrathea.io/groups: db,internal-web` adds groups (question 468). Each group must be in the entry
  of the namespace of the Service in `namespaces` (question 470: the list is for each namespace, so that one
  namespace can not put its Service into the group of another one); else the state machine refuses the publication,
  and the Service has the condition `GroupNotPermitted`.
- A group of a cluster is destination-only (§4): it gives clients the access to the proxy (the rules that name the
  group as the destination). It never gives the proxy access to another host.

## 9. The proxy

### 9.1 The process

- The binary `magrathea` with the subcommand `k8s proxy` (and `k8s operator` for the operator); the image
  `ghcr.io/scm2342/magrathea-k8s`, made by Nix as the image of the edge.
- One process: the agent part (the enrollment, the renewal, the configuration) and Nebula in the same process. The
  two processes of ADR-0009 separate the network capabilities from the agent. With the user-space stack (§9.2), the
  proxy has no network capabilities, so the separation gives nothing. ADR-0085 writes this down.
- The configuration is a YAML file (`-config`, default `/etc/magrathea/proxy.yaml`; the operator writes it into a
  ConfigMap): the network fingerprint, the endpoints and the TLS pins of the server nodes, the publication ID, the
  path of the projected token (default `/var/run/secrets/magrathea/token`), the backend (the ClusterIP or the DNS
  name of the Service), the ports with their target ports, `keys` (`memory` or `secret`) with the name of the Secret,
  and the address of the health endpoints (default `:8081`). An unknown key is an error.
- The proxy verifies the manifest chain of the answer from the network fingerprint, and the certificate against its
  own key. The Nebula configuration is the configuration of the node for a device (ADR-0043), with the CA bundle of
  the verified manifest, without the control socket and the interface.
- The renewal: `AgentService.Renew` with the device key (no token, no limit of the enrollments) after 25 % of the
  lifetime, as the agent; when no server node answers it, a new `EnrollProxy` with a fresh token. The proxy
  long-polls `WatchConfig` and reloads Nebula at a change.

### 9.2 The data path (question 465)

- Nebula with the user-space stack (the package `service` of upstream Nebula; question 465). The proxy accepts the
  connections to the ports of the Service on its overlay address and opens a connection to the ClusterIP and the
  port. No spike before it (question 476): a measurement of the throughput can follow later.
- TCP only, without a patch of Nebula. A UDP port of the Service gets the condition `ProtocolNotSupported`; the TCP
  ports of the same Service operate. No pull request for a UDP listener in 0.47 (question 475); UDP is a later step.
  When upstream has a UDP listener, the proxy also sends UDP (one flow for each source address and port, closed
  after 60 s without packets). A patch of ADR-0040 only if upstream does not take it. No TUN mode: a proxy is never a
  privileged pod.
- The pod needs no `NET_ADMIN` and no `/dev/net/tun`: it can run with the Pod Security Standard `restricted`
  (`runAsNonRoot`, `readOnlyRootFilesystem`, no capabilities).
- The backend sees the address of the proxy pod as the source. The identity of the client is not passed in this plan.
  Later: the PROXY protocol, or HTTP headers (`Magrathea-User`, `Magrathea-Device`) for an HTTP port.

### 9.3 The device keys (question 466)

The setting `proxy_keys` of the cluster object:

- `memory` (the default): the keys only in the memory of the proxy, never on a disk or in the API of Kubernetes. At
  each start, the proxy enrolls again with its ServiceAccount token and gets new keys for the same device (§5.4).
  The posture report says `key_protection: memory`. The cost: a restarted proxy needs one server node; it does not
  need the quorum (§5.5, question 469). Restarts are normal in Kubernetes (a node drain, an update), so the server
  nodes are then a part of the availability of each Service.
- `secret`: a Secret for each proxy in `proxy_namespace` (the keys and the certificate), readable only by the
  ServiceAccount of this proxy (a Role with `resourceNames`). The operator makes the Secret empty; the proxy writes
  `nebula.key` (X25519), `signing.key` (the Ed25519 seed) and `state.pb` (the last answer of the enrollment with the
  current certificate). At a restart with a valid certificate, the proxy starts Nebula from `state.pb` and verifies
  the manifest chain and the certificate again. A restart needs no server node. The posture report says
  `key_protection: k8s-secret`. The protection is the protection of the Secrets of the cluster (RBAC, the encryption
  of etcd, the backups of etcd).
- **What `memory` protects, and what not.** It protects against a person who can only read: the Secrets of the
  cluster (many tools have this right for all namespaces), etcd or its backups. It does not protect against a person
  who can make a pod or a token of a ServiceAccount in `proxy_namespace`: that person enrolls as the proxy and gets
  its device. The documentation says it.
- This is a conflict of security and resilience (ADR-0002): the default is the secure option (`memory`); the admin
  can select `secret`.
- The certificates of the devices of a cluster have a short lifetime (technical default: the outage budget of the
  cluster profile is 1 day, as a laptop; the admin can change it): a key that is not in use any more expires soon.

### 9.4 Replicas (question 463)

- One replica: a StatefulSet with `replicas: 1`. Kubernetes starts the pod again on another node after a fault.
- The publication has a list of devices and the number `replicas`, and a service name has the addresses of all
  devices. More replicas later only add devices (each replica its own ServiceAccount token, device and address) and
  an annotation `magrathea.io/replicas`; the data model stays the same.

### 9.5 Health

- The proxy is ready when it has a certificate and a lighthouse answers (`/readyz`; `/healthz` answers while the
  process runs; the port of the configuration, default 8081). The operator copies the state into the
  conditions of the Service (technical default, decided by the agent in step d):
  - `Ready`: `True` when the publication applies, the proxy enrolled and its pod is ready. Else `False` with the
    reason `Pending` (a request waits: the approval, the quorum, the next reconcile), `NameConflict`, `NameTooLong`,
    `GroupNotPermitted`, `Refused` (another refusal of the state machine) or `ProxyNotReady`.
  - The warnings, each a condition with the status `True`: `NamePending`, `NameNotPermitted`, `NodePorts`,
    `ProtocolNotSupported`. A warning that goes away gets the status `False`.
  - `EnrollLimited` is not a condition: the operator does not see the answers to the proxy. The Service has `Ready`
    `False` with `ProxyNotReady`, and the log of the proxy has the limit.
  - The address in `status.loadBalancer.ingress`: the IPv4 address of the device with `ipMode: Proxy` (kube-proxy
    does not take the address for the cluster) and the first name as `hostname`.

### 9.6 The underlay

- A proxy pod sends to the server nodes (the API port, for the enrollment and the renewal) and Nebula packets (UDP)
  to the lighthouses and to the peers. A cluster that limits the egress must permit them.
- A pod is behind the address translation of its node or of a NAT gateway of the cloud. Nebula tries the direct path
  first (plan 36); with a symmetric NAT, the tunnel of a client goes through a relay. Thus the traffic of the Services
  can be a new load on the relays. The live paths (plan 34) show it. A fixed UDP port of the node for a proxy
  (`hostPort`) is a possible later option; it does not fit the Pod Security Standard `restricted` of all clusters.

## 10. The operator in the cluster

- The Helm chart `contrib/helm/magrathea-k8s` (as the chart of the edge): the namespace, the operator, its
  ServiceAccount, the RBAC, the values of `admin k8s cluster show`.
- RBAC of the operator: `get`, `list`, `watch` of Services in all namespaces (or only in the namespaces of the
  values); with `proxy_keys: secret`, `get` and `list` of the EndpointSlices in `default` only (the API server for the
  NetworkPolicy below; S-354); `update` of `services/status`; in `proxy_namespace`
  only: ServiceAccounts, StatefulSets, NetworkPolicies, and with `proxy_keys: secret` also Secrets, Roles and
  RoleBindings. No rights in the namespaces of the Services.
- The operator ignores each Service of another class. It never changes the `spec` of a Service.
- **A NetworkPolicy for each proxy** (in `proxy_namespace`, where the cluster enforces NetworkPolicies): TCP egress
  only to the backends of its Service and to the server nodes, UDP egress to each address (Nebula and DNS), no
  ingress. Thus a compromised proxy reaches no TCP port of the other pods of the cluster; it can send UDP to each
  address (S-355; a value for the CIDRs of the cluster, to limit the UDP egress, is in the backlog of plan 30).
- The backends must accept the proxy: a NetworkPolicy in the namespace of a Service that permits only its own
  namespace stops the traffic. The documentation has the rule for `magrathea-system`.
- **Node ports.** Kubernetes gives each Service of the type LoadBalancer a node port by default. The Service is then
  also reachable on each node of the cluster, without the policy of Magrathea. The documentation tells the admin to
  set `allocateLoadBalancerNodePorts: false`; the operator sets the condition `NodePorts` (a warning) on a Service
  that has node ports.

### 10.1 The operator process (technical defaults, decided by the agent in step d)

- `magrathea k8s operator -config <file>` (default `/etc/magrathea/operator.yaml`, from the chart): the network ID,
  the fingerprint, the endpoints and the TLS pins of the server nodes, the ID of the cluster object, the path of its
  projected token (default `/var/run/secrets/magrathea/token`), the namespaces of the Services (empty: all), the image
  and the resources of the proxies, the health address (default `:8081`), and the resync (default 5 minutes).
- The session key is new at each login and only in memory. The operator logs in again 5 minutes before the end of the
  session, and when a node refuses the session. It tries the next server node when a node does not answer.
- The loop: a watch of the Services starts a reconcile (the events of 2 seconds together); a reconcile also runs each
  resync, and each minute while a Service is not ready. One reconcile compares all Services. `GetCluster` runs at most
  once in a minute (and only after a request or when a Service is not ready), else at the resync; the key report
  (`/openid/v1/jwks` of the API server) once in an hour. Thus the operator stays below the limit of §5.2.
- The objects of a proxy in `proxy_namespace` have the name `mg-<publication ID in lower case>` (for example
  `mg-k8p-01j…`). The ServiceAccount has the labels of the publication, the namespace and the Service, and the UID of
  the Service as an annotation; it owns the other objects (the garbage collector of Kubernetes removes them with it).
  The operator writes the objects with a server-side apply (field manager `magrathea-operator`), only after a change
  and at the resync. A restarted operator finds the ID of a waiting request in the labels of the ServiceAccount.
- The StatefulSet: one replica, the Pod Security Standard `restricted` (user 65532, no capabilities, a read-only root
  file system, `RuntimeDefault`), the projected token with the audience of the cluster and 600 seconds, no token of
  the API server with `proxy_keys: memory`, the probes on port 8081, an annotation with the hash of the configuration
  (a new configuration restarts the pod).
- The NetworkPolicy of a proxy: the egress to the backends by the selector of the Service (S-346: a Service without
  a selector is not published, the condition `SelectorRequired`) on the target ports; to the addresses of the server nodes (the operator resolves the host names) on
  their API ports; with `proxy_keys: secret`, to the API server (the EndpointSlice `default/kubernetes`); UDP to each
  address (Nebula, and DNS). The ingress only to the health port 8081 (the probes of the kubelet).
- The RBAC of §10 changes: `patch` of `services/status` (the server-side apply), `get` and `list` of the pods in
  `proxy_namespace` (the readiness of the proxies), and the ClusterRole `system:service-account-issuer-discovery`
  (the key report).

## 11. Security

New attacker for plan 39: **A11 – a compromised cluster** (its API server, its signing keys, or the namespace
`magrathea-system`).

### 11.1 What a proxy can reach

- A compromised proxy has its keys. It can run a Nebula without the outbound rules of its configuration. Thus strict
  outbound on the proxy is not a control (ADR-0014; plan 02: "protects only the device itself").
- The control is the inbound firewall of the other hosts. They admit a proxy only by a rule whose source matches its
  certificate:
  - its groups: not possible, the groups of a cluster are destination-only (§4);
  - its device name: a rule `from device:<svc>.<ns>.<cluster>` is refused in the same way;
  - `any`: not possible (question 472). The certificate of a proxy has the system group `mg:service` and not
    `mg:member`. As a source, `any` is `mg:member`, so a rule with `from any` does not admit a proxy. As a
    destination, `any` includes the proxies: `allow from group:ops to any` reaches them. Plan 17 gets this rule.
- The invariants (plan 08, G7) give `mg:service` only the API port of the server nodes (the renewal, the
  configuration, the presence). A proxy can also ask the lighthouses for underlay addresses, as each device.
- Thus a person with the keys of a proxy can answer for its Service and reach the server nodes, and no other host.

### 11.2 A11

| A11 can | A11 can not |
|---------|-------------|
| publish Services of the listed namespaces, and answer for their names | get a name outside its cluster label, except `zone_names`, without an approval |
| give its Services the groups of their namespaces | give other groups, or roles |
| get the keys of its proxies (enroll as a proxy; read a Secret or the memory of a pod) | reach a host of the overlay, except the API port of the server nodes (§11.1) |
| receive the traffic that the policy permits to its proxies | change the policy, other devices, users or other clusters |
| make changes of the state up to the rate limits (§5.2) | publish more than `max_services` |

- **The right to make a Service is a right in Magrathea.** A person who can make a Service in a listed namespace puts
  a host into the groups of that namespace: each client that a rule admits to these groups reaches it. The default is
  no namespace (ADR-0002: secure first). Between namespaces, the scope of each namespace limits the groups and the
  short names (§7.2, §8).
- A stolen token of a proxy: bound to the audience, 10 minutes, one use, and only for the device of its
  ServiceAccount (§5.2, §5.4).
- The keys of the proxies: §9.3.
- A compromised server process (A6): §5.5.
- `RemoveK8sCluster` stops all of it at once.

## 12. Tests

- Unit tests: the check of the tokens (signature, the algorithms, `iss`, `aud`, lifetime, the claim `kubernetes.io`,
  replay, the rate limits); the scope checks of the state machine (namespaces, groups for each namespace, short
  names, the limit, a smaller scope); the destination-only groups (a rule with such a source, a membership of a
  user); the reserved cluster label (a login, a device, a record); the name templates, the lengths and the conflicts;
  the zone view with service names; a second enrollment keeps the address.
- The VM test `k8s-services` (k3s in a NixOS VM, as `edge-k3s`): a network, the cluster object, the operator, a
  Service with the class; a device with a rule resolves the name and connects; a device without a rule does not see
  the name and can not connect; a short name of a namespace without the right is refused; a name directly in the zone
  waits for the approval; after the deletion of the proxy pod, the Service has the same address and name; a process
  with the keys of a proxy can not connect to a device; the deletion of the Service revokes the device; the proxy
  runs with the Pod Security Standard `restricted`.

## 13. Documentation

- A new page `doc/admin/kubernetes.md`: the cluster object, the chart, the class, the annotations, the names, the
  groups and the policy, the rotation of the keys, the node ports, the NetworkPolicies, the egress and the relays,
  what the two key modes protect, the limits.
- `doc/concepts.md`: a short section with a link.

## 14. Steps

- (a) The state: the cluster object, the publications with their devices, the destination-only groups, the reserved
  label, the service names in the zone view; the operations; the gate.
- (b) The token check and the RPCs `Login`, `GetCluster`, `Submit` (`PublishService`, `UnpublishService`),
  `EnrollProxy`; the signatures of the voters and the check by the signer, also without quorum (§5.5); the group
  `mg:service`.
- (c) The proxy: the user-space data path (TCP), the keys, the health (no spike before it, no UDP; questions 475 and
  476).
- (d) The operator, the chart (with the NetworkPolicies) and the image.
- (e) The frontends (CLI, web GUI, TUI, MCP), the VM test `k8s-services`, the documentation, plan 39 (A11).

## 15. The review of 2026-12-14 and the open questions

The review found two wrong statements and some gaps. The corrections are in the text above.

| Finding | Correction |
|---------|------------|
| "The proxy only answers" by strict outbound: not a control | destination-only groups, a proxy is not in `any` (§4, §11.1); question 472 |
| A new device and address at each restart with `proxy_keys: memory` | the device belongs to the publication; an enrollment changes only the keys (§5.4) |
| A restart without quorum was not specified | §5.5; question 469 |
| One namespace can take the short name or the group of another one | the scope for each namespace (§7.2, §8); question 470 |
| The device name was a name directly in the zone | `<svc>.<ns>.<cluster>` (§7.1) |
| The cluster label and a login can be the same | the reserved label (§4) |
| Node ports open the Service without the policy | the condition `NodePorts`, the documentation (§10) |
| The token check had no rules for algorithms, the audience, limits, `jwks_url` | §4, §5.1, §5.2 |
| A compromised server process can enroll a proxy | §5.5; question 471 |
| The protection of `memory` was not exact | §9.3 |
| No limit of a compromised proxy in the cluster | a NetworkPolicy for each proxy (§10) |
| Publications without an operator stay | `admin k8s service list|remove`, stale (§6) |
| A smaller scope, rate limits, the key rotation of hosted clusters, `ipMode`, the relays, the frontends | §4, §5.2, §5.1, §3, §9.6 |

Decided after the review (the owner, 2026-12-14): 469 (a restart without quorum: a node issues), 470 (the scope for
each namespace), 471 (the signer checks the token), 472 (a proxy is not a member of `any`). For the release (the
owner, 2026-12-14): 473 (all of the plan in 0.47), 474 (ADR-0085 Accepted), 475 (TCP only, no pull request now), 476
(no spike gate). No open question.

## 16. Related

- ADR-0085 (this design), ADR-0002, ADR-0009, ADR-0014, ADR-0040, ADR-0052, ADR-0054, ADR-0062.
- IDEA-0006: this plan replaces its levels 1 and 3 for Services. Level 2 and the API proxy stay in the idea.
- IDEA-0031: the same user-space stack. IDEA-0032: §9.3 gives two ways for keys without systemd in a container.
