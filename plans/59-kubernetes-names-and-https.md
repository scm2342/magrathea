# 59 – More names for a Kubernetes Service: annotations, the Gateway API, wildcards, HTTPS

Status: draft (2026-12-18), for release 0.51 (question 508). Questions 499 to 502, 507 and 508 decided.
ADR-0091 (Proposed). This plan adds to plan 56; it does not change a decision of ADR-0085.
Related: plan 60 (the root certificate of a private CA goes to the devices), IDEA-0051, IDEA-0053.

## 1. Goal and scope

A cluster has a gateway controller (for example Envoy Gateway). The admin publishes the Service of the gateway
with the class `magrathea.io/lb` (plan 56). The gateway serves many web sites, so its publication needs many names.
The names come from an annotation or from the objects of the Gateway API, as external-dns gives them to a DNS
provider. The browsers of the users need HTTPS; cert-manager in the cluster makes the certificates.

| In this plan | Not in this plan |
|--------------|------------------|
| a list of names in an annotation of the Service | the Ingress API and an own CRD as a source (IDEA-0053) |
| the names of the routes of the Gateway API, with a switch | a provider for external-dns (§3.4) |
| wildcard names in the zone (also for admin records) | names outside the zone, more zones (IDEA-0051) |
| the PROXY protocol from the proxy to the backend | the identity of the client in TLVs or HTTP headers (IDEA-0053) |
| HTTPS with cert-manager: the documentation and a test | a CA in Magrathea; ACME in Magrathea |
| | the trust of the devices in a private CA (plan 60) |

## 2. Facts of the current code

- A publication (plan 56 §6) has the default name, at most one short name below the cluster label (the annotation
  `magrathea.io/hostname`, the field `short_name`) and at most one name directly in the zone (`magrathea.io/zone-name`,
  the field `zone_name`).
- The entry of a namespace in the cluster object has `short_names`: names or patterns of one label (`gitlab*`, `*`).
  The cluster object has `zone_names` for the names directly in the zone.
- A service name is an A and an AAAA record. A host gets it in its zone view only when it can reach a device of the
  publication (plan 56 §7.4).
- The zone has no wildcard records. `zone.Parse` of the agent refuses a name with `*`.
- The proxy sends TCP to the ClusterIP. The backend sees the address of the proxy pod as the source (plan 56 §9.2).
  The proxy does not read the data, so TLS ends at the backend.
- The operator reads only Services. It has no rights for other objects outside `proxy_namespace`.
- cert-manager (checked on 2026-12-18): a `CA` issuer signs each name without a validation. With
  `config.gatewayAPI.enabled`, the annotation `cert-manager.io/issuer` on a Gateway makes one Certificate for each
  listener with a `hostname`, `tls.mode: Terminate` and a `certificateRefs` Secret in the namespace of the Gateway.
  cert-manager does not use the host names of the routes.

## 3. The names of a publication

### 3.1 The model

- A publication gets a list of **extra names**, in addition to its default name. An extra name is a name in the
  zone, written relative to the zone (`wiki.prod`, `app.web.prod`, `*.apps.prod`, `gitlab`).
- Each extra name has a **source**: the kind (`service`, `route`), the namespace and the name of the object in
  Kubernetes. The namespace of the source decides the scope (§3.5).
- The short name and the zone name of plan 56 are extra names with the source `service`. The annotations
  `magrathea.io/hostname` and `magrathea.io/zone-name` stay. A technical default (decided by the agent):
  `PublishService` gets the field `names` (the name, the kind, the namespace and the object of the source); the
  fields `short_name` and `zone_name` stay for the operators of release 0.47 to 0.50, and the state machine makes
  extra names from them.
- An extra name is a service name (plan 56 §7.4): the same records, the same zone view, the same conflict rule (the
  first publication wins; no `hides`).
- The limits (technical defaults, decided by the agent): at most 64 extra names for each publication, and at most
  `max_names` for each cluster (a new field of the cluster object, default 500). Each change of the names is one
  change of the replicated state and a new zone view of the hosts that reach the publication.

### 3.2 Source 1: the annotation of the Service

- `magrathea.io/hostnames: wiki.prod.acme.internal, *.apps.prod.acme.internal`: a list of full names, with a comma
  between them. The form is the form of external-dns and of the Gateway API, so that a person can copy a name.
- A name outside the zone is not published. The Service gets the condition `NameOutsideZone` (a warning).
- Envoy Gateway copies `spec.infrastructure.annotations` of a Gateway to its Service. Thus the owner of a Gateway
  sets this annotation in the Gateway.

### 3.3 Source 2: the Gateway API

- **The switch.** The cluster object gets the field `gateway_api`: `off` (the default) or `on`. With `off`, the
  state machine refuses an extra name with the source `route`. The chart has the value `gatewayAPI.enabled`: only
  then the operator has the rights for the objects of the Gateway API and reads them. Both must be on. The control is
  the cluster object: it is on the server nodes (ADR-0014).
- **Which Gateway belongs to which publication.** The operator compares `status.addresses` of each Gateway with the
  overlay addresses and the names of its publications. This is the method of external-dns. It does not depend on
  the gateway controller. A Gateway without such an address is ignored.
- **Which names.** For each route that the Gateway accepted (`status.parents` of the route has the Gateway with
  `Accepted: True`), the operator takes the host names of the route that match a listener of the Gateway. The match
  is the rule of the Gateway API (a wildcard of the listener or of the route). A route without host names gives the
  host name of its listener when that is not a wildcard. The controller of the Gateway decides which route it
  accepts (`allowedRoutes`); the operator does not decide it again.
- The kinds: `HTTPRoute`, `GRPCRoute` and `TLSRoute` (they have `hostnames`). A technical default (decided by the
  agent): the operator reads the version `v1` of the Gateway API and reads a kind only when its CRD is installed.
- **A listener gives no name alone.** A wildcard listener (`*.apps.prod.acme.internal`) becomes a wildcard name only
  through the annotation of §3.2. Thus a wildcard is always a decision of the owner of the Service.
- The source of a name from a route is the route: its namespace decides the scope, not the namespace of the Gateway
  (§3.5).
- The operator can not write a condition into a route: `status.parents` belongs to the gateway controller. It
  writes a Kubernetes Event to the route (`NameNotPermitted`, `NameConflict`, `NameOutsideZone`, `NamePending`). The
  Service of the gateway gets the same warnings as conditions, with the number of the names.
- The rights of the operator with `gatewayAPI.enabled`: `get`, `list`, `watch` of `gateways`, `httproutes`,
  `grpcroutes` and `tlsroutes` in all namespaces (or the namespaces of the values), and `create` and `patch` of
  `events`. It never changes an object of the Gateway API.

### 3.4 Why the operator, and not a provider of external-dns

external-dns has a webhook interface for providers. A provider of Magrathea would get all sources of external-dns
without code. We do not use it, for these reasons:

- The provider gets records (a name and a target address). It does not get the namespace of the source as a value
  that we can use for the scope of §3.5.
- external-dns would be a second principal of the cluster, with its own session and its own rate limits.
- The operator has the conditions of the Service and the waiting requests. A provider has only an error.

### 3.5 The scope (the control against name squatting)

The state machine checks each extra name against the cluster object. The operator sends the namespace of the
source; a compromised cluster (A11) can send a false namespace, but only a namespace of the cluster object.

| The name | In the scope when | Else |
|----------|-------------------|------|
| below the cluster label (`wiki.prod`, `app.web.prod`) | `short_names` of the namespace of the source has it | the condition `NameNotPermitted`; the publication applies without the name |
| elsewhere in the zone (`gitlab`, `app.web`) | `zone_names` of the cluster object has it | a proposal of the cluster (`NamePending`), as plan 56 §7.3 |
| not in the zone | never | `NameOutsideZone` |

- **Patterns with more labels.** A pattern of `short_names` and of `zone_names` can have more than one label:
  `*.apps`, `wiki`, `team-*.web`. A pattern matches label by label; the number of the labels must be equal. The
  patterns of plan 56 (one label) keep their meaning.
- **A name with the form of a default name belongs to its namespace.** With the template `{svc}.{ns}`, an extra name
  with two labels below the cluster label is permitted only when its last label is the namespace of the source. Else
  a namespace takes `gitlab.tools.prod` before the namespace `tools` has the Service.
- **The removal of a name** needs no approval, also with `publish: approval` (less access, as `UnpublishService`).
- With `publish: approval`, each new name is a proposal. This is the purpose of that mode; a cluster with many
  routes uses `auto` with a narrow scope.
- A smaller scope removes the names outside it in the same change, as plan 56 §4.

## 4. Wildcard names

- A wildcard name is `*.<parent>`, for example `*.apps.prod`. The `*` is the full first label. It has A and AAAA
  records, no CNAME.
- The stub resolver of the agent answers as RFC 4592: a name below the parent that has no record gets the records of
  the wildcard, also with more labels (`a.b.apps.prod`). A name with a record wins.
- **Who can have one:** a publication (the annotation of §3.2, or a wildcard host name of a route) and an admin
  record (`PutDNSRecord` with the name `*.apps`). An admin record with a wildcard is useful for a reverse proxy that
  is not in Kubernetes.
- **A wildcard owns its subtree (question 507).** The parent and all names below it belong to the owner of the
  wildcard (one publication, or the admin records). The state machine refuses:
  - a wildcard whose parent, or a name below the parent, is the name of another owner;
  - a new name of another owner below the parent of a wildcard;
  - a wildcard directly below the zone (`*`), directly below a cluster label (`*.prod`), and below the login of a
    user or the name of a device or a node.
- **The reason.** The zone view of a host has only the names that the host can reach. A host that reaches the
  gateway but not the Service `db.tools.prod` does not have that name. A wildcard `*.prod` would then answer for
  `db.tools.prod` with the address of the gateway. With the rule, no name of another owner is below a wildcard.
- With the template `{svc}.{ns}`, a wildcard `*.tools.prod` takes the subtree of the default names of the namespace
  `tools`: the state machine refuses it while another Service of `tools` is published. The documentation tells the
  admin to use a label for the purpose (`*.apps.prod`).
- **The scope.** A wildcard `*.apps` below the cluster label is in the scope when `short_names` has the pattern
  `*.apps`. The pattern `*` does not permit a wildcard (the third refusal above). A wildcard elsewhere in the zone
  follows `zone_names`, else it is a proposal. The review of the proposal and of `PutDNSRecord` shows "a wildcard:
  all names below `<parent>`".
- **Older agents.** `zone.Parse` of an older agent refuses the `*`. The server node sends a wildcard record only to
  a host whose agent has the version of this feature (the versions of plan 33). The frontends show the hosts that
  do not get it. The feature gate `dns/wildcard` (plan 23) covers the server nodes.

## 5. The PROXY protocol

- The annotation `magrathea.io/proxy-protocol: v2` on the Service. The proxy then sends a header of the PROXY
  protocol version 2 at the start of each connection to the backend: the overlay address and the port of the
  client, and the overlay address and the port of the publication. The default is no header.
- A technical default (decided by the agent): the header is for all TCP ports of the Service. A list of ports
  (`v2:443,8443`) comes when someone needs it. Version 1 (text) is not supported.
- The setting is only in the cluster: the operator writes it into the configuration of the proxy. It is not in the
  replicated state, because it gives no access in Magrathea.
- **The backend must accept the header only from the proxy.** A pod of the cluster that reaches the backend can
  send a false header with an overlay address. The documentation gives a NetworkPolicy for the gateway that permits
  only the proxy pods on these ports. The header is an information for logs and for rules of the gateway; the
  control of the access stays the Nebula firewall of the proxy.
- The gateway gets the address, not the user. A rule of the gateway by address is only as good as the address plan
  of the admin (IP pools, plan 07). The identity of the client in the header is IDEA-0053.

## 6. HTTPS

### 6.1 What Magrathea does: nothing in the data path

- The proxy sends TCP. The gateway has the certificates and the keys. Magrathea does not see them.
- No public CA issues a certificate for a zone such as `acme.internal`, and HTTP-01 can not reach a Service that is
  only in the overlay. Two ways operate without code in Magrathea:
  1. **A private CA in the cluster** (the way of this plan): cert-manager with a `CA` issuer. It needs no public
     domain and no internet. The devices must trust the root certificate (plan 60).
  2. **A public CA with DNS-01**: only when the zone of the network is below a public domain of the organization
     (`n.example.org`). cert-manager writes the TXT records at the public DNS provider. The names of the
     certificates are public in the Certificate Transparency logs; a wildcard certificate shows only the wildcard.
     A network with another zone needs IDEA-0051.

### 6.2 The recipe for the private CA (documentation)

1. A `SelfSigned` issuer signs one root certificate (`isCA: true`) with `nameConstraints`: critical, the DNS names
   only below the zone, and no IP address outside the overlay. Plan 60 needs these limits.
2. An `Issuer` of the type `CA` in the namespace of the Gateway uses the root. A namespaced `Issuer` is the
   recommendation: with a `ClusterIssuer`, each person who can make a Certificate gets one for each name.
3. The Gateway has the annotation `cert-manager.io/issuer` and one listener with a `hostname`, `tls.mode: Terminate`
   and a `certificateRefs` Secret. A wildcard listener with a wildcard certificate and a wildcard name (§4) is the
   simple setup: a new route needs no new certificate and no change in Magrathea.
4. The admin gives the root certificate to the users (plan 60), or installs it with the device management.

- A better variant for a large network: the root is made offline, and the cluster gets only an intermediate CA with
  the same limits. The documentation names it.
- The key of the CA is in a Secret of the cluster. A person who reads it can make a certificate for each name that
  the limits permit. The limits make this a risk for the names of the zone only.

### 6.3 Limits that the documentation states

- **One policy for each gateway.** The policy of Magrathea selects devices. Each client that reaches the gateway on
  port 443 reaches all routes of it; a host name is not a control. The pattern: one Gateway (one Service, one
  publication, own groups) for each level of trust. A finer rule is a rule of the gateway (with the address of §5).
- **Names are visible.** Each host that reaches the gateway gets all its names in the zone view.
- **No HTTP/3.** The proxy has no UDP (plan 56 §9.2).
- **Node ports** stay a risk as in plan 56 §10: the gateway controller makes the Service, so the admin sets
  `allocateLoadBalancerNodePorts: false` in the settings of the controller.

## 7. Security

| Attacker (plan 39) | Attack | Control | What stays |
|--------------------|--------|---------|------------|
| a user of one namespace | to take the name of a Service of another namespace with a route | the scope of the namespace of the route (§3.5); the form of a default name | a name that the admin permitted to two namespaces: the first one wins |
| a user of one namespace | to point an own name at the Service of another namespace (a false `status.addresses`) | the name must be in the scope of the own namespace | the name resolves to that Service, as a CNAME of an admin |
| a user with a wildcard | to answer for a name that a host can not see | a wildcard owns its subtree (§4) | – |
| A11, a compromised cluster | names of all listed namespaces, up to `max_names` | the cluster object: the scope, `gateway_api`, the limits; `zone_names` or an approval outside the label | as plan 56 §11.2 |
| a pod of the cluster | a false PROXY header | a NetworkPolicy of the backend (§5); the header gives no access in Magrathea | a cluster without NetworkPolicies |
| a person with the key of the private CA | certificates for names of the zone | the name constraints (§6.2, plan 60) | the web sites of the zone, for a person who is also in the path |

- The right to make a route in a namespace with `short_names` is a right in Magrathea: it puts a name into the zone
  for the hosts that reach the gateway. Plan 56 §11.2 says the same of a Service.
- `gateway_api: on` is a part of `PutK8sCluster` (critical). The review shows the patterns of each namespace.

## 8. The frontends, the network document, the gates

- `admin k8s cluster put` gets `-gateway-api on|off` and `-max-names`; the namespace entries accept the new patterns.
  `admin k8s service show` lists each name with its source. The web GUI, the TUI and MCP have the same (plan 55).
- The network document (plan 43): `gatewayApi` and `maxNames` in `k8sClusters`. The extra names are not in the
  document, as the publications.
- The feature gates (plan 23): `k8s/names` (the field `names`, `gateway_api`, `max_names`, the patterns with more
  labels) and `dns/wildcard` (§4). A document with the new keys needs `k8s/names`.
- The audit event `k8s.published` gets the names with their sources.

## 9. Tests

- Unit tests: the patterns with more labels; the form of a default name; the limits; the source `route` with
  `gateway_api: off`; the removal without an approval; a smaller scope; the wildcard rules (each refusal of §4, the
  subtree in both orders); the stub resolver with wildcards (an exact name wins, more labels, NODATA, the zone view
  of an older agent); the names of the operator from Gateways and routes (accepted or not, the match of the
  wildcards, a route without host names, a Gateway of another address); the PROXY header (IPv4, IPv6).
- The VM test `k8s-names` (k3s, as `k8s-services`): the CRDs of the Gateway API, a Gateway and routes whose status
  the test writes (no gateway controller); the names of two namespaces with their scope; a name outside the scope
  gives an Event; a wildcard name resolves on a device with a rule and not on a device without it; a backend reads
  the PROXY header.
- The VM test `k8s-https`: cert-manager and Envoy Gateway from pinned images, the recipe of §6.2; a device makes a
  request with `curl --cacert` and the root; a certificate for a name outside the limits fails at the client. When
  the images are too large for `check`, the test runs only with `vm-test`, and the documentation says it.

## 10. Documentation

- `doc/admin/kubernetes.md`: the annotation, the Gateway API with the switch and the rights, the scope, the
  wildcards, the PROXY protocol with the NetworkPolicy, the limits of §6.3.
- A new page `doc/admin/https.md`: the two ways of §6.1, the recipe, the limits of the CA; a link to the page of the
  documents for the root certificate (plan 60). The page is also for a web server that is not in Kubernetes.
- `doc/admin/dns.md`: wildcard records.

## 11. Steps

- (a) The state: extra names with their sources, the patterns, `gateway_api`, `max_names`, the gate `k8s/names`;
  the operator and the frontends with the annotation `magrathea.io/hostnames`.
- (b) Wildcards: the state machine, the zone view, the stub resolver on all platforms, admin records, the gate.
- (c) The Gateway API in the operator, the chart value, the Events; the VM test `k8s-names`.
- (d) The PROXY protocol in the proxy.
- (e) The documentation with the recipe; the VM test `k8s-https`.

## 12. Decided and open questions

Decided (the owner, 2026-12-18): 499 (the sources: the annotation and the Gateway API with a switch, in the
operator), 500 (no more zones in this plan), 501 (HTTPS without code in Magrathea: cert-manager with a private CA),
502 (wildcards and the PROXY protocol in this plan), 507 (a wildcard owns its subtree), 508 (release 0.51, with
plan 60). No open question.

## 13. Related

- ADR-0091 (this design), ADR-0085, ADR-0014, ADR-0027 (names and squatting).
- Plan 60 and ADR-0092: the root certificate as an attachment of a document.
- IDEA-0051 (names of a public domain), IDEA-0052 (the agent installs a root), IDEA-0053 (more sources, the
  identity of the client).
