# 59 – More names for a Kubernetes Service: annotations, the Gateway API, wildcards, HTTPS

Status: draft (2026-12-18), for release 0.51 (question 508). Questions 499 to 502, 507, 508, 511 and 512 decided
(511 and 512 after the security review of the design, §12). ADR-0091 (Accepted).
This plan adds to plan 56; it does not change a decision of ADR-0085.
Related: plan 60 (the root certificate of a private CA goes to the devices), IDEA-0051, IDEA-0053.

## 1. Goal and scope

A cluster has a gateway controller (for example Envoy Gateway). The admin publishes the Service of the gateway
with the class `magrathea.io/lb` (plan 56). The gateway serves many web sites, so its publication needs many names.
The names come from an annotation or from the objects of the Gateway API, as external-dns gives them to a DNS
provider. The browsers of the users need HTTPS; cert-manager in the cluster makes the certificates.

| In this plan | Not in this plan |
|--------------|------------------|
| a list of names in an annotation of the Service | the Ingress API and an own CRD as a source (IDEA-0053) |
| the names of the routes of the Gateway API, with a switch | a provider for external-dns (§3.5) |
| wildcard names in the zone (also for admin records) | names outside the zone, more zones (IDEA-0051) |
| the PROXY protocol from the proxy to the backend, for logs | the identity of the client in TLVs or HTTP headers (IDEA-0053) |
| HTTPS with cert-manager: the documentation and a test | a CA in Magrathea; ACME in Magrathea |
| | the trust of the devices in a private CA (plan 60) |

## 2. Facts of the current code

- A publication (plan 56 §6) has the default name, at most one short name below the cluster label (the annotation
  `magrathea.io/hostname`, the field `short_name`) and at most one name directly in the zone (`magrathea.io/zone-name`,
  the field `zone_name`).
- The entry of a namespace in the cluster object has `short_names`: names or patterns of one label (`gitlab*`, `*`).
  The cluster object has `zone_names` for the names directly in the zone.
- The device name of a proxy is always `<svc>.<ns>.<cluster>`, with each `name_template`. It resolves as the name of a
  device.
- The state machine refuses the full request when one name is outside the scope; the operator sends it again
  without the name. An approval of a name is kept for the name and the publication. One request waits for each
  Service; a newer request replaces it. The limit is 120 requests of a cluster in one hour on each node.
- A service name is an A and an AAAA record. A host gets it in its zone view only when it can reach a device of the
  publication (plan 56 §7.4).
- The zone has no wildcard records. `zone.Parse` of the agent refuses a name with `*`.
- The proxy sends TCP to the ClusterIP. The backend sees the address of the proxy pod as the source (plan 56 §9.2).
  The proxy does not read the data, so TLS ends at the backend.
- The operator reads only Services in the namespaces of the users. Its other rights are in `proxy_namespace`, and the
  rights of plan 56 §10.1 (the status of the Services, the key report, the EndpointSlice of the API server).
- Envoy Gateway (version 1.10, checked on 2026-12-18): by default it makes one Service for each Gateway in its own
  namespace (`envoy-gateway-system`), with labels that name the Gateway and its namespace. It copies
  `spec.infrastructure.annotations` of the Gateway to that Service. `spec.addresses` of a Gateway goes into its
  status. The "Gateway Namespace Mode" puts the Service into the namespace of the Gateway; it is not the default.
- cert-manager (version 1.22, checked on 2026-12-18): a `CA` issuer signs each name without a validation, and it
  does not check the name constraints of its CA. With `config.gatewayAPI.enabled`, the annotation
  `cert-manager.io/issuer` on a Gateway makes one Certificate for each Secret that the listeners name (a `hostname`,
  `tls.mode: Terminate`, a `certificateRefs` Secret in the namespace of the Gateway). It does not use the host names
  of the routes. `nameConstraints` of a Certificate is on by default.

## 3. The names of a publication

### 3.1 The model

- A publication gets a list of **extra names**, in addition to its default name. An extra name is a name in the
  zone, written relative to the zone (`wiki.prod`, `shop.apps.prod`, `*.apps.prod`, `gitlab`).
- Each extra name has a **source**: the kind (`service`, `route`), the namespace and the name of the object in
  Kubernetes. The **source namespace** decides the scope (§3.6).
- The short name and the zone name of plan 56 are extra names with the source `service`. The annotations
  `magrathea.io/hostname` and `magrathea.io/zone-name` stay. A technical default (decided by the agent):
  `PublishService` gets the field `names` (the name, the kind, the namespace and the object of the source); the
  fields `short_name` and `zone_name` stay for the operators of release 0.47 to 0.50, and the state machine makes
  extra names from them.
- An extra name is a service name (plan 56 §7.4): the same records, the same zone view, the same conflict rule (the
  first publication wins; no `hides`).
- **A result for each name.** The state machine applies the request with the names that are in the scope. The
  publication keeps, for each name, the result: applied, waiting (an approval), or refused with a reason. The
  operator reads the results; it does not send the request again without a name.
- **The limits** (technical defaults, decided by the agent): at most 64 extra names of one source namespace in one
  publication, and at most `max_names` for each cluster (a new field of the cluster object, default 500). At a
  limit, the names that are applied stay; of the new names, the state machine takes them in the order of the
  alphabet. Thus the names of one namespace can not push out the names of another one.
- **The rate.** Each change of the names is one change of the replicated state and a new zone view of the hosts
  that reach the publication. The operator collects the changes of the names of a publication for 30 seconds. A
  request that changes only names counts against a second limit of the cluster (60 in one hour on each node), so
  that the changes of routes do not use the budget of the Services (plan 56 §5.2).

### 3.2 The source namespace of a Service (question 511)

A gateway controller makes the Service of a Gateway, often in the namespace of the controller. The annotations of
that Service come from the Gateway of a user. Without a rule, each author of a Gateway gets the names and the
groups of the namespace of the controller.

- The entry of a namespace in the cluster object gets the field `kind`: `services` (the default), `routes` or
  `controller`.
  - `services`: the namespace can publish Services, and its routes can give names (plan 56, and §3.4).
  - `routes`: only the routes of the namespace give names. It can not publish a Service. Thus a team gets names on
    a shared gateway without the right to put a host into a group.
  - `controller`: the namespace has the Services of a gateway controller. A Service there has the scope of the
    namespace of **its Gateway**: the names, the wildcards and the groups. The entry itself has no groups and no
    names.
- The operator finds the Gateway of a Service through the labels of the gateway controller. The chart has the keys
  of the two labels (the default: the labels of Envoy Gateway). In a `controller` namespace, a Service without
  the labels is not published (the condition `GatewayRequired`).
- The operator trusts these labels only in a `controller` namespace. The admin of the cluster must give the right to
  write Services there only to the gateway controller. The documentation says this.
- In the "Gateway Namespace Mode", the Service is in the namespace of the Gateway. No `controller` entry is
  necessary.
- `PublishService` has the source namespace of the publication. The state machine refuses a publication from a
  `controller` namespace whose source namespace is not an entry of the kind `services`.

### 3.3 Source 1: the annotation of the Service

- `magrathea.io/hostnames: wiki.prod.acme.internal, *.apps.prod.acme.internal`: a list of full names, with a comma
  between them. The form is the form of external-dns and of the Gateway API, so that a person can copy a name.
- A name outside the zone is not published. The Service gets the condition `NameOutsideZone` (a warning).
- The owner of a Gateway sets the annotation in `spec.infrastructure.annotations`. The scope is the scope of the
  namespace of the Gateway (§3.2).

### 3.4 Source 2: the Gateway API

- **The switch.** The cluster object gets the field `gateway_api`: `off` (the default) or `on`. With `off`, the
  state machine refuses an extra name with the source `route`, and a change to `off` removes these names in the same
  change. The chart has the value `gatewayAPI.enabled`: only then the operator has the rights for the objects of
  the Gateway API and reads them. Both must be on. The control is the cluster object: it is on the server nodes
  (ADR-0014).
- **Which Gateway belongs to which publication.** The link comes from the Service: the labels of the gateway
  controller (§3.2), in a `controller` namespace or in the namespace of the Gateway. For another controller, the
  annotation `magrathea.io/gateway: <name>` on the Service names a Gateway of the same namespace. The operator does
  not use `status.addresses`: the author of a Gateway can set an address there (`spec.addresses`), and then the names
  of the routes would go to the publication of another owner.
- **Which names.** The operator takes a route when all of these are true: the route names the Gateway as a parent;
  the status of the route has this parent with `Accepted: True` for the current generation, from the controller of
  the GatewayClass of the Gateway. The names are the host names of the route that match a listener of the Gateway;
  with a wildcard on one side, the name is the more specific one. A route without host names gives the host name of
  its listener when that is not a wildcard. The controller of the Gateway decides which route it accepts
  (`allowedRoutes`); the operator does not decide it again.
- **A route never gives a wildcard name.** A wildcard host name of a route is ignored (the Event `WildcardInRoute`).
  A wildcard listener gives no name alone. A wildcard name comes only from the annotation of §3.3, with the
  wildcard right of §4.
- The kinds: `HTTPRoute`, `GRPCRoute` and `TLSRoute`. A technical default (decided by the agent): the operator
  reads a kind only when the cluster has its CRD in the version `v1` (`TLSRoute` from Gateway API 1.5). A route
  whose parent is a ListenerSet is ignored in this plan; the documentation says it.
- The source of a name from a route is the route: its namespace decides the scope, not the namespace of the Gateway.
  The namespace of the route must have an entry in the cluster object (each kind except `controller`).
- The operator can not write a condition into a route: `status.parents` belongs to the gateway controller. It
  writes a Kubernetes Event to the route. The Event has only these reasons: `NameNotPermitted` (also for each
  conflict with a name that is not of the own namespace), `NameOutsideZone`, `NamePending`, `WildcardInRoute`,
  `LimitReached`. Thus the author of a route can not test which users and devices the network has (as S-351). The
  Service of the gateway gets the same warnings as conditions, with the number of the names.
- The rights of the operator with `gatewayAPI.enabled`: `get`, `list`, `watch` of `gatewayclasses`, `gateways`,
  `httproutes`, `grpcroutes` and `tlsroutes` in all namespaces (or the namespaces of the values), and `create` and
  `patch` of `events`. It never changes an object of the Gateway API.

### 3.5 Why the operator, and not a provider of external-dns

external-dns has a webhook interface for providers. A provider of Magrathea would get all sources of external-dns
without code. We do not use it, for these reasons:

- The provider gets records. The namespace of the source is only in a label of the record, by a convention and not
  by a contract; records that external-dns merges keep one label. The scope of §3.6 must not depend on it.
- external-dns would be a second principal of the cluster, with its own session and its own rate limits.
- The operator has the conditions of the Service and the results of each name. A provider has only an error.

### 3.6 The scope (the control against name squatting)

The state machine checks each extra name against the cluster object. The operator sends the source namespace; a
compromised cluster (A11) can send a false namespace, but only a namespace of the cluster object.

**The name space below the cluster label (question 512).** For each `name_template`:

| The label directly below the cluster label | Who can have a name with it or below it |
|---------------------------------------------|------------------------------------------|
| the name of a namespace of the cluster object (`tools`) | only this namespace: the device names `<svc>.tools`, and the extra names below `tools` that its `short_names` permit |
| a **free label** (`apps`): the new field `free_labels` of the cluster object | the namespaces whose `short_names` permit the name (`shop.apps`, `*.apps`) |
| another label | a name of exactly one label (`wiki`), when `short_names` of the source namespace permits it, as plan 56 §7.2 |

- A free label must not be the name of a namespace of the cluster object, and the state machine refuses a
  publication from a namespace with the name of a free label. Thus a name such as `gitlab.tools.prod` (the device
  name of `tools/gitlab`) is never free for another namespace, also before the Service exists and with each template.
- The device name and the reserved name of a proxy count as names of its publication in each conflict check.
- With the templates `{ns}-{svc}` and `{svc}`, a default name has one label. A namespace with a matching pattern of
  one label can take it first. This is the rule of plan 56 §7.2 (the admin gives the patterns); it does not change.

**The names elsewhere in the zone.**

| The name | In the scope when | Else |
|----------|-------------------|------|
| directly in the zone (`gitlab`) | `zone_names` of the source namespace, or of the cluster object, has it | a proposal of the cluster (`NamePending`), as plan 56 §7.3 |
| with more labels (`shop.web`) | the same, and its first label below the zone is free or is a label of admin records | refused |
| below a login (also a removed one), a device, a node, another cluster label | never, also not with an approval | refused |
| not in the zone | never | `NameOutsideZone` |

- A name with more labels reserves its label directly below the zone, as an admin record does (plan 56 §4): no
  login, device, node or cluster gets this label later.
- `zone_names` of the cluster object is for all its namespaces (plan 56). The entry of a namespace gets its own
  `zone_names`; a shared gateway uses these.
- **An approval is for the name and the source namespace**, not for the publication. A route of another namespace
  does not get a name that an admin approved for the first one.
- **Patterns with more labels.** A pattern of `short_names` and of `zone_names` can have more than one label:
  `*.apps`, `wiki`, `team-*.web`. A pattern matches label by label; the number of the labels must be equal. A
  pattern never matches a wildcard name (§4). The patterns of plan 56 (one label) keep their meaning.
- **The removal of a name** needs no approval, also with `publish: approval` (less access, as `UnpublishService`).
- With `publish: approval`, each new name is a proposal. This is the purpose of that mode; a cluster with many
  routes uses `auto` with a narrow scope. A request that waits has only the names of one source namespace, so the
  routes of one namespace do not replace the waiting request of another one.
- A smaller scope removes the names outside it in the same change, as plan 56 §4.

### 3.7 The state of step (a) (technical defaults, decided by the agent)

- `PublishService` gets `names` (each with the name relative to the zone and the source: the kind `service` or
  `route`, the namespace, the object) and `source_namespace` (empty: the namespace of the Service). A request with
  `names` has no `short_name` and no `zone_name`. A request of an operator of release 0.47 to 0.50 (only
  `short_name` and `zone_name`) keeps the rules of plan 56, with one more check when the gate is open: a short name
  is not the name of another namespace of the cluster object, and not a free label.
- A name with `*` is refused in step (a) (`NameNotPermitted`); step (b) adds the wildcards.
- The state keeps the result of each name of the last request (`k8s_name_results`): `applied`, `waiting` or
  `refused`, with the reason (`NameNotPermitted`, `NameConflict`, `NamePending`, `LimitReached`, `NameTooLong`).
  `GetCluster` and `ListK8sClusters` give the results. `NameOutsideZone` stays in the operator: the state machine
  gets only names in the zone.
- The names that wait for an approval are one waiting request for each publication and source namespace
  (`k8s_pending_names`): the `PublishService` with the names of that source namespace that wait. The approval is
  operation 99 with this request, as before. It records an approval for each name and its source namespace
  (`k8s_name_approvals`), and applies the last request of the operator again. An approval goes when no publication
  of the cluster asks for the name from that source namespace.
- The order at a limit: first the names that the publication has, then the new names in the order of the alphabet.
  The limit of a cluster (`max_names`) counts the extra names of all its publications.
- A change of the cluster object (`PutK8sCluster`) removes the extra names that are now refused, without an approval.
  It does not apply a waiting name; the next request of the operator does.
- The gate `k8s/names` opens: `names` and `source_namespace` of `PublishService`; `gateway_api`, `max_names` and
  `free_labels` of the cluster object; `kind` and `zone_names` of a namespace entry; a pattern with more than one
  label.
- The frontends: the entry of a namespace has the options `kind=` and `zone-names=` at the end
  (`web::*.apps:kind=routes`, `docs:::zone-names=docs,help`), in the CLI, the web GUI and MCP. The admin client sorts
  the lists of an entry. A change of a cluster keeps `gateway_api`, `max_names` and `free_labels` only when the gate
  is open (a node of release 0.50 refuses `keep` of them); without the gate a form sends no default of them. The TUI
  has no page of the clusters (as in plan 56); its command palette runs the CLI.
- The network document: `gatewayApi`, `maxNames`, `freeLabels`, and `kind` and `zoneNames` of a namespace. A document
  with one of these keys needs the gate `k8s/names` (`useDocument`).
- The approval of waiting names selects the waiting request by the Service (`<namespace>/<service>`). In step (a) a
  publication has at most one waiting request (the source namespace of the annotation is the namespace of the
  Service). Step (c): a Service can have a waiting request for each source namespace (routes of other namespaces).
  The hash of the request (S-343) selects one; the list shows each request with its source namespace and its hash.
  Without a hash and with more than one request, the admin client refuses the approval and names the source
  namespaces (technical default, decided by the agent).

### 3.8 The state of step (c) (technical defaults, decided by the agent)

- The configuration of the operator has `gateway.api` (the chart value `gatewayAPI.enabled`) and the two labels
  (`gatewayAPI.labels.name`, `gatewayAPI.labels.namespace`; the default: the labels of Envoy Gateway). The labels
  also count with `gateway.api` off: a Service of a controller namespace needs them for its source namespace.
- The operator reads the routes one time in each comparison, only when a Service has a Gateway. It reads a kind only
  when the discovery of `gateway.networking.k8s.io/v1` has it, and the Gateway API only when the discovery has
  `gateways` and `gatewayclasses`. When it reads the routes the first time, it starts the watches of the Gateways and
  of the kinds of the routes.
- When the operator can not read the routes or the Gateway, the Service gets `Pending` and the operator sends no
  request: a request without the routes would remove their names.
- A route attaches to the listeners that its parent names (`sectionName`, `port`) with a protocol of its kind
  (`HTTPRoute`, `GRPCRoute`: `HTTP`, `HTTPS`; `TLSRoute`: `TLS`). A listener wildcard matches one or more labels.
- Of two routes with the same name, the older route gives it (then the namespace, the kind and the name); a name of
  the annotation comes before a route. The other route gets the Event `NameNotPermitted`.
- A request has at most 1024 names (the limit of the state machine); a route name over it gets `LimitReached`.
- The operator writes an Event (type `Warning`, component `magrathea-operator`) to a route at most one time in an hour
  for the same reason and names. An Event that the API server refuses is only logged.
- The VM test `k8s-names` uses the CRDs of Gateway API 1.7.0 (`standard-install.yaml`, pinned by its hash) and no
  gateway controller.

## 4. Wildcard names

- A wildcard name is `*.<parent>`, for example `*.apps.prod`. The `*` is the full first label. It has A and AAAA
  records, no CNAME.
- The stub resolver of the agent answers by the rules of RFC 4592: a name below the parent that does not exist gets
  the records of the wildcard, also with more labels. A name with a record wins, and a name that only has names
  below it (an empty non-terminal) gets no answer of the wildcard.
- **Who can have one:** a publication (only the annotation of §3.3) and an admin record (`PutDNSRecord` with the
  name `*.apps`). An admin record with a wildcard is useful for a reverse proxy that is not in Kubernetes.
- **The right is separate and literal.** The entry of a namespace gets the field `wildcards`: a list of parents
  below the cluster label (`apps`, `team-a.apps`). No pattern gives a wildcard. The parent is a free label, or below
  a free label, or below the label of the own namespace. A wildcard elsewhere in the zone is always a proposal
  (class medium, as `PutDNSRecord`); the review shows "a wildcard: all names below `<parent>`".
- **A wildcard owns its subtree (question 507).** The parent and all names below it belong to the owner of the
  wildcard (one publication, or the admin records). The state machine refuses:
  - a wildcard whose parent, or a name below the parent, is the name of another owner;
  - a new name of another owner at or below the parent of a wildcard;
  - a wildcard directly below the zone (`*`), directly below a cluster label (`*.prod`), and below the login of a
    user or the name of a device or a node.
- **The reason.** The zone view of a host has only the names that the host can reach. A host that reaches the
  gateway but not the Service `db.tools.prod` does not have that name. A wildcard `*.prod` would then answer for
  `db.tools.prod` with the address of the gateway. With the rule, no name of another owner is below a wildcard.
- **Each operation that makes a name must apply the rule.** One missed place brings the attack back. Step (b) has
  one function for "is this name free" and a test for each of these: a login (also the automatic login of an OIDC
  user), a device name, a node name, a cluster label, a free label, a WireGuard peer and a bridge (plan 58), an
  admin record, an extra name, the device name and the reserved name of a proxy, another `name_template`.
- With the template `{svc}.{ns}`, a wildcard `*.tools.prod` takes the subtree of the default names of the namespace
  `tools`: the state machine refuses it while another Service of `tools` is published. The documentation tells the
  admin to use a free label (`*.apps.prod`).
- A publication without an operator (plan 56 §6, stale) keeps its wildcard and the subtree until an admin removes
  it. `admin k8s service list` shows the wildcards.
- A search domain (plan 24) below the parent of a wildcard makes each name of one label resolve to the gateway. The
  state machine refuses a wildcard whose subtree has a search domain, and the opposite.
- **Older agents.** `zone.Parse` of an older agent refuses the `*`. The server node sends a wildcard record only to
  a host whose agent has the version of this feature (the versions of plan 33). The frontends show the hosts that
  do not get it. The feature gate `dns/wildcard` (plan 23) covers the server nodes.

### 4.1 The state of step (b) (technical defaults, decided by the agent)

- The function "is this name free" for the names of hosts and users is `hostNameFree` (`internal/fsm/names.go`): a
  login, the name of a device (also of a device of a user, an unmanaged client), a node and a WireGuard peer. It
  checks the cluster labels and the names of Kubernetes Services, the devices, the nodes and the peers, and with the
  gate `check/login-names` (question 520) the logins. The callers check the other logins: an admin can give a removed
  login to a new user again (as before); the automatic login of an OIDC or SCIM user skips a removed login.
- With the gate, a node name is also not the name of a peer (before: only of a device).
- The wildcards (gate `dns/wildcard`): the field `wildcards` of a namespace entry, and the option `wildcards=` of
  the entry in the frontends and `wildcards` in the network document. `internal/fsm/wildcards.go` has the rules:
  `wildcardOver` (a wildcard of another owner covers a name; with a name that owns its subtree, also a parent below
  it) is called by each check of a name: `hostNameFree`, the cluster label, the names of a publication and the
  reserved name of its proxy, the extra names, the admin records. `wildcardSubtreeTaken` checks a new wildcard: the
  names of other publications and proxies, the admin records (for a publication), other wildcards, and the search
  domains. The admin records are one owner: an admin wildcard and admin records below it go together. An admin
  wildcard has only A and AAAA records.
- A wildcard of a publication and the other names of the same publication go together (one owner).
- The older agents: the agent reports the capability `device/dns-wildcard` (as `device/wireguard-bridge`, not a
  feature of the gate: an older agent does not have to update). The server node puts a wildcard record only into the
  zone view of a host that reports it, and of a server node (the gate `dns/wildcard`). The view of a WireGuard peer
  has a wildcard only when the host of its bridge reports it. This replaces "the versions of plan 33" of §4: the
  capability is the same check, and the agent of each platform (also the Android core) reports it.
- The stub resolver (`internal/zone`): an index with an empty entry for each empty non-terminal, so that such a
  name gets NODATA (before: NXDOMAIN) and no answer of a wildcard; the wildcard of the closest encloser answers
  with the name of the query (RFC 4592), also for the target of a CNAME.

## 5. The PROXY protocol

- The annotation `magrathea.io/proxy-protocol: v2` on the Service. The proxy then sends a header of the PROXY
  protocol version 2 at the start of each connection to the backend: the overlay address and the port of the
  client, and the overlay address and the port of the publication. The default is no header.
- A technical default (decided by the agent): the header is for all TCP ports of the Service. A list of ports
  (`v2:443,8443`) comes when someone needs it. Version 1 (text) is not supported.
- The setting is only in the cluster: the operator writes it into the configuration of the proxy. It is not in the
  replicated state, because it gives no access in Magrathea.
- **The address is for logs. It is not a control.** These senders can give a false address:
  - a pod of the cluster, or a person on a node of the cluster (a node port, `kubectl port-forward`, the traffic of
    the node itself, which many NetworkPolicies permit);
  - a client of the overlay, when the backend accepts the header but the proxy does not send it (the annotation is
    missing or removed): the client then writes its own header.
  An overlay address also goes to another device after the old certificates expired (plan 15).
- The documentation gives the order: first the annotation, then the listener that requires the header; the opposite
  order to turn it off. It gives a NetworkPolicy for the gateway. It says that a rule of the gateway by the address
  is a control only when the proxy is the only sender to the listener: an own port, no node ports, a policy that
  also applies to the traffic of the nodes.
- The operator sets the condition `ProxyProtocolNodePorts` (a warning) on a Service with the annotation and node
  ports.
- The identity of the client in the header is IDEA-0053.
- The state of step (d) (technical defaults, decided by the agent): `overlayproxy.Port` has `ProxyProtocol`; the
  forwarder writes the header after the connection to the backend, before the data of the client (the command LOCAL
  when the two addresses are not of one family). The proxy configuration has `proxy_protocol: v2`. The value of the
  annotation is not case sensitive; another value gives no header and the warning `ProtocolNotSupported`. The
  services of a device (plan 61) use the same field of the forwarder.

## 6. HTTPS

### 6.1 What Magrathea does: nothing in the data path

- The proxy sends TCP. The gateway has the certificates and the keys. Magrathea does not see them.
- No public CA issues a certificate for a zone such as `acme.internal`, and HTTP-01 can not reach a Service that is
  only in the overlay. Two ways operate without code in Magrathea:
  1. **A private CA** (the way of this plan): cert-manager with a `CA` issuer. It needs no public domain and no
     internet. The devices must trust the root certificate (plan 60).
  2. **A public CA with DNS-01**: only when the zone of the network is below a public domain of the organization
     (`n.example.org`). cert-manager writes the TXT records at the public DNS provider. The names of the
     certificates are public in the Certificate Transparency logs; a wildcard certificate shows only the wildcard.
     A network with another zone needs IDEA-0051.

### 6.2 The recipe for the private CA (documentation)

The key of a CA in a cluster is in a Secret, and many tools can read Secrets (plan 56 §9.3). Thus the root is not in
a cluster:

1. The admin makes the **root** on an own computer (`openssl` or `step`), with the limits of plan 60 §3.3: the
   names of the zone, no other use. The key of the root stays offline. The root certificate goes to the users (plan
   60).
2. Each cluster gets an **intermediate CA** that the root signs, with name constraints for `<cluster>.<zone>` (and
   the free names that the cluster needs). Its key and certificate are a Secret in the namespace of the Gateway.
3. An `Issuer` of the type `CA` in that namespace uses the intermediate. A namespaced `Issuer` is the
   recommendation: with a `ClusterIssuer`, each person who can make a Certificate in the cluster gets one.
4. The Gateway has the annotation `cert-manager.io/issuer` and listeners with a `hostname`, `tls.mode: Terminate`
   and a `certificateRefs` Secret. A wildcard listener with a wildcard certificate and a wildcard name (§4) is the
   simple setup: a new route needs no new certificate and no change in Magrathea.

- A leaf has no common name, or a common name in the zone: GnuTLS and Windows refuse a common name of free text
  under the limits of the root (the spike ca-trust, plan 60 §5.1). A web site for Windows has a DNS name, not only an
  IP address.
- **cert-manager does not know the scope of Magrathea.** Each person who can make a Gateway, a Certificate or a
  CertificateRequest in the namespace of the Issuer gets a certificate for each name that the intermediate
  permits, also for a name that Magrathea refused. The documentation recommends the approval policy of cert-manager
  (`approver-policy`) with the same names as `short_names`.
- A person who reads the Secret of the intermediate can make certificates for the names of that cluster. With the
  root in the cluster (the simple recipe of cert-manager: a `SelfSigned` issuer makes the root), the same person
  can make them for the full zone. The documentation names this variant only for a test.
- A compromised cluster (A11) is then also a risk for the web sites of its part of the zone in the browsers. Plan
  39 gets this line for A11.

### 6.3 Limits that the documentation states

- **One policy for each gateway.** The policy of Magrathea selects devices. Each client that reaches the gateway on
  port 443 reaches all routes of it; a host name is not a control. The pattern: one Gateway (one Service, one
  publication, own groups) for each level of trust. The address of §5 does not make a finer control.
- **Names are visible.** Each host that reaches the gateway gets all its names in the zone view.
- **All web sites of the zone are one site for cookies.** A zone such as `acme.internal` is not in the public
  suffix list of the browsers: each web site of the zone can set a cookie for all of them.
- **No HTTP/3.** The proxy has no UDP (plan 56 §9.2).
- **Node ports** stay a risk as in plan 56 §10: the gateway controller makes the Service, so the admin sets
  `allocateLoadBalancerNodePorts: false` in the settings of the controller.

## 7. Security

| Attacker (plan 39) | Attack | Control | What stays |
|--------------------|--------|---------|------------|
| the author of a Gateway | names and groups of the namespace of the controller, through `infrastructure.annotations` | the scope of the namespace of the Gateway (§3.2) | a controller namespace where other persons can write Services |
| the author of a Gateway | to bind own routes to the publication of another owner (`spec.addresses`) | the link comes from the Service, not from an address (§3.4) | – |
| the author of a route | the name of a Service of another namespace | the name space below the cluster label (§3.6); the scope of the namespace of the route | a name of one label that the admin permitted to two namespaces: the first one wins |
| the author of a route | a name that an admin approved for another namespace | the approval is for the name and the source namespace | – |
| the author of a route | a name below a user, a device, a node or another cluster | never in the scope (§3.6) | – |
| the author of a route | to learn which users and devices exist | one neutral reason in the Events | – |
| the author of a route | many changes, to use the budget of the cluster | 30 seconds, the second limit, the limit for each source namespace | a slow update of the names of the same namespace |
| a user with a wildcard | to answer for a name that a host can not see | the literal right; a wildcard owns its subtree, checked in each operation that makes a name (§4) | – |
| A11, a compromised cluster | names of all listed namespaces, up to `max_names` | the cluster object: the scope, `gateway_api`, the limits; `zone_names` or an approval outside the label | as plan 56 §11.2; with a CA in the cluster also §6.2 |
| a pod, a node, a client of the overlay | a false PROXY header | none in Magrathea: the address is for logs (§5) | a rule of the gateway by the address |
| a person with the key of a CA | certificates for names of the zone | the root offline; an intermediate for each cluster; the limits (§6.2, plan 60) | the web sites of that cluster, for a person who is also in the path |

- The right to make a route in a namespace with `short_names` is a right in Magrathea: it puts a name into the zone
  for the hosts that reach the gateway. Plan 56 §11.2 says the same of a Service.
- `gateway_api: on`, `free_labels`, a `controller` entry and `wildcards` are parts of `PutK8sCluster` (critical). The
  review shows the patterns and the wildcards of each namespace.

## 8. The frontends, the network document, the gates

- `admin k8s cluster put` gets `-gateway-api on|off`, `-max-names` and `-free-labels`; the namespace entries get the
  kind, `wildcards`, `zone_names` and the new patterns. `admin k8s service show` lists each name with its source and
  its result. The web GUI, the TUI and MCP have the same (plan 55).
- The network document (plan 43): the same new keys in `k8sClusters`. The extra names are not in the document, as
  the publications.
- The feature gates (plan 23): `k8s/names` (the field `names` with the results, the new fields of the cluster
  object, the patterns with more labels) and `dns/wildcard` (§4). A document with the new keys needs `k8s/names`.
- The audit event `k8s.published` gets the names with their sources.

## 9. Tests

- Unit tests: the patterns with more labels; the table of the name space below the cluster label with each
  template; the names elsewhere in the zone (below a login, a device, a node, another cluster; the reserved label);
  the limits and the order at a limit; the result of each name; the approval for a source namespace; the source
  `route` with `gateway_api: off`, and the change to `off`; the kinds of a namespace entry; the removal without an
  approval; a smaller scope; the wildcard rules (each refusal of §4, the subtree in both orders, each operation of
  the list); the stub resolver with wildcards (an exact name wins, more labels, an empty non-terminal, NODATA, the
  zone view of an older agent); the names of the operator from Gateways and routes (accepted or not, an old
  generation, another controller, the match of the wildcards, a route without host names, a Gateway that sets the
  address of another publication, a Service with false labels outside a controller namespace); the PROXY header
  (IPv4, IPv6).
- The VM test `k8s-names` (k3s, as `k8s-services`): the CRDs of the Gateway API, a Gateway and routes whose status
  the test writes (no gateway controller); a controller namespace with the labels; the names of two namespaces with
  their scope; a name outside the scope gives an Event; a wildcard name resolves on a device with a rule and not on
  a device without it; a backend reads the PROXY header.
- The VM test `k8s-https`: cert-manager and Envoy Gateway from pinned images, the recipe of §6.2; a device makes a
  request with `curl --cacert` and the root; a certificate for a name outside the limits fails at the client. When
  the images are too large for `check`, the test runs only with `vm-test`, and the documentation says it.

## 10. Documentation

- `doc/admin/kubernetes.md`: the annotation, the Gateway API with the switch and the rights, the kinds of a
  namespace entry and the controller namespace, the scope, the free labels, the wildcards, the PROXY protocol with
  its limits, the limits of §6.3.
- A new page `doc/admin/https.md`: the two ways of §6.1, the recipe with the offline root, the approval policy, the
  limits of the CA; a link to the page of the documents for the root certificate (plan 60). The page is also for a
  web server that is not in Kubernetes.
- `doc/admin/dns.md`: wildcard records.
- Plan 39: the new lines of A11 (§6.2) and the authors of Gateways and routes.

## 11. Steps

- (a) The state: extra names with their sources and results, the name space below the cluster label, the kinds of
  a namespace entry, `gateway_api`, the limits, the gate `k8s/names`; the operator and the frontends with the
  annotation `magrathea.io/hostnames`.
- (b) Wildcards: the function "is this name free" in each operation, the state machine, the zone view, the stub
  resolver on all platforms, admin records, the gate.
- (c) The Gateway API in the operator, the controller namespace, the chart values, the Events; the VM test
  `k8s-names`.
- (d) The PROXY protocol in the proxy.
- (e) The documentation with the recipe; the VM test `k8s-https`.

### 11.1 The state of step (e) (technical defaults, decided by the agent)

- The page `doc/admin/https.md` has the recipe of §6.2 with the commands of OpenSSL 3 (the intermediate with
  `extendedKeyUsage=serverAuth` as the root of plan 60), the `Issuer`, the Gateway with a wildcard listener, the
  `EnvoyProxy` with the class of Magrathea, a web server outside Kubernetes, the security notes of §6.2 and the limits
  of §6.3. `kubernetes.md` and `consent.md` link to it.
- The VM test `k8s-https` uses cert-manager 1.22.0 (the static manifest; the flag `--enable-gateway-api`) and Envoy
  Gateway 1.10.1 (`install.yaml`, with the CRDs of Gateway API 1.6.1) with the Envoy image of that release
  (`distroless-v1.40.2`). The five images (about 570 MB) come from `dockerTools.pullImage` with digests
  (`legacyPackages.k8sHttpsImages`). The `EnvoyProxy` names the Envoy image without the digest, so that k3s uses the
  imported image.
- The test is in `slowChecks`, not in `check`: the images come from external registries, and the VM has 6 GiB.
  `vm-test k8s-https` runs it; the release procedure runs it before each release (`release/README.md`, step 1).
- The name outside the limits: a second listener of the Gateway for `evil.home.internal`. cert-manager issues its
  certificate (it does not check the name constraints of the intermediate); curl refuses it with "permitted subtree
  violation", and Magrathea does not publish the name (outside the scope of the namespace).

## 12. The security review of 2026-12-18 and the questions

A Fable agent reviewed the design of commit 6a629030 against the code and the base plans (R-01 to R-20; the
findings of plan 60 are in its §11). The corrections are in the text above.

| Finding | Correction |
|---------|------------|
| R-02 (high): the author of a Gateway gets the scope of the namespace of the controller | the source namespace of a Service, the kind `controller` (§3.2); question 511 |
| R-05: the match through `status.addresses` is under the control of the author of a Gateway | the link from the Service (§3.4); a limit for each source namespace (§3.1) |
| R-06: an approval and `zone_names` were for the publication or the cluster | the approval for the source namespace; `zone_names` of a namespace (§3.6) |
| R-07: the rule "the form of a default name" was too narrow and refused the own example | the name space below the cluster label, free labels (§3.6); question 512 |
| R-08: a wildcard from a route or not; one pattern for names and for the wildcard; no list of the operations | no wildcard from a route (§3.4); the literal right, the list (§4); question 512 |
| R-09: a name with more labels below a user, a device or another cluster | never in the scope; the reserved label; neutral Events (§3.4, §3.6) |
| R-10: the PROXY header as a control | for logs only; the senders, the order, the condition (§5, §6.3) |
| R-11: the key of the root in a namespace of the cluster; cert-manager without the scope | the offline root, an intermediate for each cluster, the approval policy, A11 (§6.2) |
| R-14: one bad name refuses the request; the rate | a result for each name, 30 seconds, a second limit (§3.1) |
| R-17: a namespace only for routes; `gateway_api: off`; ListenerSets; the controller and the generation; stale wildcards | §3.2, §3.4, §4 |
| R-18: not RFC 4592 as written; search domains | §4 |
| R-20: one site for cookies | §6.3 |
| wrong facts: one Certificate for each listener; the rights of the operator; external-dns and the namespace; `TLSRoute` `v1` | §2, §3.4, §3.5 |

Decided (the owner, 2026-12-18): 499 (the sources: the annotation and the Gateway API with a switch, in the
operator), 500 (no more zones in this plan), 501 (HTTPS without code in Magrathea: cert-manager with a private CA),
502 (wildcards and the PROXY protocol in this plan), 507 (a wildcard owns its subtree), 508 (release 0.51, with
plan 60). After the review (the owner, 2026-12-18): 511 (the source namespace of a gateway Service), 512 (the name
space below the cluster label, free labels, the wildcard right). No open question.

## 13. Related

- ADR-0091 (this design), ADR-0085, ADR-0014, ADR-0027 (names and squatting).
- Plan 60 and ADR-0092: the root certificate as an attachment of a document.
- IDEA-0051 (names of a public domain), IDEA-0052 (the agent installs a root), IDEA-0053 (more sources, the
  identity of the client).
