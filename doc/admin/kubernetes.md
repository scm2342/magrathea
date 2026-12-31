# Kubernetes Services

A Kubernetes cluster can put its Services into the overlay. Each Service with the class `magrathea.io/lb` gets its own
device: a name in the overlay zone, an overlay address, and groups. The policy of Magrathea controls which devices and
users reach it. The pods of the cluster do not join the overlay.

> **Tested only with k3s.** A VM test runs the chart in a k3s cluster with one node (Flannel, the Pod Security
> Standard `restricted`). In the test, a Service gets its device and its address, a device reaches it through a
> relay, a new proxy pod keeps the address, and the deletion of the Service unpublishes it. Other distributions and
> hosted clusters are not tested.

## The parts

- **The cluster object** in Magrathea: the name of the cluster, its public signing keys, its scope (the namespaces,
  their groups and their names), and the profile of its devices. An owner or admin makes it with `magrathea admin k8s
  cluster put`.
- **The operator** in the cluster (the Helm chart `magrathea-k8s`): it watches the Services of the class, publishes
  them in Magrathea, makes a proxy for each Service, and writes the state into the status of the Service.
- **One proxy for each Service** (a StatefulSet with one pod): the device of the Service. It runs Nebula without a
  network interface (a user-space network stack). It accepts TCP connections to the ports of the Service on its
  overlay address and connects them to the Service in the cluster. It needs no capability and runs with the Pod
  Security Standard `restricted`. As each agent, it applies a new configuration only when a second server node gives
  the same configuration, and never an older version (refer to [Server nodes](server-nodes.md)). A proxy has at most
  1024 open connections (all ports together). A connection without data in both directions for 30 minutes ends.

The diagram shows how a Service gets into the overlay, and where each check is:

```mermaid
sequenceDiagram
    participant A as Admin
    participant M as Server nodes (with the signers)
    participant O as Operator
    participant P as Proxy pod
    A->>M: Cluster object: public signing keys, scope, profile
    Note over M: The voters sign the cluster object
    O->>M: Log in with the ServiceAccount token (TLS: the pins of the chart)
    Note over M: Check the token against the keys of the cluster object<br/>The signer checks it again
    O->>M: Publish a Service: names, ports, groups
    Note over M: Not in the scope of the namespace: refuse (a name: the operator sends the Service again without it)<br/>The mode approval, or a name directly in the zone outside the scope: wait for an admin<br/>The voters sign the publication
    O->>P: Make the proxy with its own ServiceAccount
    P->>M: Enroll: the token and new keys (TLS: the pins of the chart)
    Note over M: The signer checks the token against the cluster object<br/>and the publications that the voters signed
    M-->>P: Certificate, configuration, manifest chain<br/>(with the identity of the caller: the statement of the signing key)
    Note over P: Verify the manifest chain from the network fingerprint<br/>Apply a configuration only when a second server node gives the same
```

The operator and the proxies authenticate with ServiceAccount tokens of the cluster. They have no long-lived secret of
Magrathea.

- The server nodes check each token against the keys of the cluster object, so they need no access to the cluster.
- Before the signer of the server node signs the session of the operator or the enrollment of a proxy, it checks the
  token again. It checks against the cluster object and the publications that a majority of the voters signed.
- The token stays on the server node that gets it. The other server nodes get only the statement of its signer.
- The operator can log in after the voters signed a new cluster object (normally a few seconds).
- Each proxy has its own ServiceAccount `mg-<publication>`, which the operator makes. The server nodes accept no other
  ServiceAccount for a proxy.
- The value `pins` of the chart is only for the first connection. Then the operator and the proxies verify the
  manifest of the network from its fingerprint, follow it, and use the TLS pins of its server nodes. Thus a removed
  server node loses their trust, and the proxies know a new CA.

## Make the cluster object

1. Get the issuer and the public keys of the cluster:

   ```sh
   kubectl get --raw /.well-known/openid-configuration   # the value "issuer"
   kubectl get --raw /openid/v1/jwks > prod-jwks.json
   ```

   Magrathea accepts RS256 keys (RSA, 2048 bits or more) and ES256 keys.

2. Make a group and a profile for the devices of the cluster. The profile must have strict outbound and no other
   devices: no token and no enrollment through an IdP can use it.

   ```sh
   magrathea admin group create k8s-prod
   magrathea admin profile put -name k8s-prod -groups k8s-prod -strict-outbound -outage-budget 24h
   ```

3. Make the cluster object:

   ```sh
   magrathea admin k8s cluster put -name prod -issuer https://kubernetes.default.svc \
     -jwks-file prod-jwks.json -profile k8s-prod -namespace 'tools:db:gitlab*'
   ```

| Flag | Content | Default |
|------|---------|---------|
| `-name` | the cluster label: a DNS label, unique in the network; the subdomain of the names of its Services. It does not change. | – |
| `-issuer` | the `iss` of the ServiceAccount tokens | – |
| `-jwks-file` | the public signing keys of the cluster | – |
| `-profile` | the profile of the devices of the Services. It does not change. | – |
| `-namespace` | the scope: `<namespace>[:<group>,…[:<short name>,…]][:kind=<kind>][:zone-names=<name>,…][:wildcards=<parent>,…][:identity=<service>,…]`; `*` for each other namespace. Repeat it. Refer to [The entries of the namespaces](#the-entries-of-the-namespaces). | none: no Service |
| `-zone-name` | a name or pattern in the zone, outside the cluster label, that each namespace of the cluster can use without an approval. Repeat it. | none |
| `-free-label` | a label below the cluster label that the namespaces share (refer to [Names](#names)). Repeat it. | none |
| `-gateway-api` | `on`: the cluster can publish names with the source `route` (the routes of the Gateway API); `off` | `off` |
| `-max-names` | the maximum number of extra names of all Services of the cluster (1 to 10000) | 500 |
| `-audience` | the audience of the tokens; it starts with `magrathea:` | `magrathea:<network ID>` |
| `-operator` | the ServiceAccount of the operator | `magrathea-system/magrathea-operator` |
| `-proxy-namespace` | the namespace of the operator and the proxies | `magrathea-system` |
| `-name-template` | the names below the cluster label: `{svc}.{ns}`, `{ns}-{svc}` or `{svc}` | `{svc}.{ns}` |
| `-publish` | `auto`: a Service in the scope is published at once; `approval`: each one waits for an admin | `auto` |
| `-proxy-keys` | `memory` or `secret` (refer to [The keys of the proxies](#the-keys-of-the-proxies)) | `memory` |
| `-max-services` | the maximum number of Services (1 to 1000); with the addresses of removed proxies that wait for their release, at most two times this number | 100 |

- `-namespace`, `-zone-name` and `-free-label` replace the list (`-no-namespaces`, `-no-zone-names`,
  `-no-free-labels`: an empty list). The other flags change only their value.
- `-free-label`, `-gateway-api`, `-max-names`, the options `kind=` and `zone-names=` of a namespace, and patterns with
  more than one label need release 0.51 on all server nodes (the feature gate `k8s/names`). The option `wildcards=`
  needs the feature gate `dns/wildcard` too. The option `identity=` needs the feature gate `k8s/identity` (refer to
  [The identity of the caller](#the-identity-of-the-caller)).
- The change set of a change has only the given values. Its field `keep` names the fields that stay as they are in the
  replicated state.
- The change set is critical, because a cluster makes devices without a person.
- A smaller scope removes the Services, the groups and the names outside it.
- The cluster label is reserved: no user, device, node, WireGuard peer or admin record can have it.

The network document has the clusters in `k8sClusters`, with the same fields, and the profile and the groups by name
(refer to [The network configuration as a document](config.md)). The export does not have the fields with a default:

```yaml
k8sClusters:
  prod:
    issuer: https://kubernetes.default.svc
    jwks: '{"keys":[…]}'
    audience: magrathea:net_…
    profile: k8s-prod
    namespaces:
      tools:
        groups: [db]
        shortNames: [gitlab*]
```

The other fields are `operator`, `proxyNamespace`, `nameTemplate`, `maxServices`, `publish`, `proxyKeys`,
`zoneNames`, `freeLabels`, `gatewayApi` and `maxNames` (the flags of the table above). The entry of a namespace can
also have `kind`, `zoneNames`, `wildcards` and `identity`. A document with `freeLabels`, `gatewayApi`, `maxNames`, or
the `kind`, the `zoneNames` or the `wildcards` of a namespace needs the feature gate `k8s/names`; the `identity` of a
namespace needs the feature gate `k8s/identity`. The published Services are not in the document: the operator
publishes them.

## Install the operator

`magrathea admin k8s cluster show prod` prints the cluster, the key report and the values of the Helm chart. The
values are the network ID, the fingerprint, the endpoints and the TLS pins of the server nodes, the ID of the cluster,
and the audience. The network values come from the agent of your device (it checked the manifest chain), not from the
server node that answers. A server node of another network is refused. The web GUI in the Android app does not show
the values. Put them into a values file, and install the chart into the proxy namespace:

```sh
magrathea admin k8s cluster show prod     # copy the values at the end into values.yaml
git clone --branch v<version> https://github.com/scm2342/magrathea   # the chart: contrib/helm/magrathea-k8s
minisign -Vm magrathea-k8s-image-<version>.digest -P RWTKfJh+BtQAflNta1hU8IbuOMJnuGvONiFbWCAJ+yUZm9lJAkMUpGHu
helm install magrathea-k8s magrathea/contrib/helm/magrathea-k8s -n magrathea-system --create-namespace \
  -f values.yaml --set image.digest=$(cat magrathea-k8s-image-<version>.digest)
```

- The chart is in the git tag of the release (`contrib/helm/magrathea-k8s`).
- The digest is the content of the file `magrathea-k8s-image-<version>.digest` of the release. `minisign -Vm` checks
  that the release key signed it (the file `.minisig` is next to it; the key is in
  [Installation](../installation.md)).
- Without a digest, the chart renders only with `image.unpinned=true`. Then the cluster trusts the registry, not the
  release key.
- The proxies use the same image as the operator. The image is only for `linux/amd64`: the operator and the proxies
  need nodes of that platform.

Other values of the chart:

| Value | Content | Default |
|-------|---------|---------|
| `namespaces` | the namespaces of the Services: empty is all (a ClusterRole), else a Role in each namespace. With `proxyKeys: secret` the operator also reads the EndpointSlices in `default` (the API server), nothing else there. | `[]` |
| `proxyKeys` | the value `-proxy-keys` of the cluster object | `memory` |
| `resources`, `proxyResources` | the resources of the operator and of each proxy | small |
| `networkPolicy.enabled` | the NetworkPolicy of the operator (ingress only to its health port 8081) | `true` |
| `networkPolicy.egressTo` | limit the egress of the operator to these peers (the API server, the server nodes) | no limit |
| `gatewayAPI.enabled` | the operator reads the Gateways, the GatewayClasses and the routes, and writes Events to the routes (refer to [The Gateway API](#the-gateway-api)) | `false` |
| `gatewayAPI.labels.name`, `gatewayAPI.labels.namespace` | the labels of the gateway controller on the Service of a Gateway | the labels of Envoy Gateway |

When the namespace of the operator is not the proxy namespace of the cluster object, the operator does nothing. It
logs the error at each comparison. After 15 minutes without a good comparison, its pod is not ready.

### Update the operator

Update the server nodes first. Then update the chart and the image to the same release, with the same values file:

```sh
git clone --branch v<version> https://github.com/scm2342/magrathea   # the chart of the new release
helm upgrade magrathea-k8s magrathea/contrib/helm/magrathea-k8s -n magrathea-system \
  -f values.yaml --set image.digest=$(cat magrathea-k8s-image-<version>.digest)
```

- The operator gives the new image to each proxy. A proxy with `memory` enrolls again (new keys, the same device, name
  and address); a short interruption of each Service.
- The proxies of the older image operate with the updated server nodes until the update. A feature of the new
  release that needs the new proxy waits for it (for example the identity of the caller: `on (waits: the proxy
  version without the capability device/service-identity-signed)`).

## Publish a Service

```yaml
apiVersion: v1
kind: Service
metadata:
  name: gitlab
  namespace: tools
  annotations:
    magrathea.io/hostname: gitlab          # optional: gitlab.prod.<zone>
    magrathea.io/groups: db                # optional: more groups
    magrathea.io/zone-name: git            # optional: git.<zone>
    # optional: full names in the zone, with a comma between them
    magrathea.io/hostnames: wiki.prod.acme.internal, docs.acme.internal
spec:
  type: LoadBalancer
  loadBalancerClass: magrathea.io/lb
  allocateLoadBalancerNodePorts: false
  selector:
    app: gitlab
  ports:
    - port: 443
      targetPort: https
```

- The operator ignores each Service of another class. It never changes the `spec` of a Service.
- Only TCP ports operate. A UDP or SCTP port gets the condition `ProtocolNotSupported`; the TCP ports of the same
  Service operate.
- Only a Service with a selector is published. A Service without a selector gets `Ready` `False` with the reason
  `SelectorRequired`, because its EndpointSlices can name each address, also outside its namespace.
- The proxy connects to the ClusterIP and the port of the Service. The backend sees the address of the proxy pod as
  the source (the address of the client: refer to [The PROXY protocol](#the-address-of-the-client-the-proxy-protocol)).
- When the proxy is ready, the status of the Service has the overlay address (`status.loadBalancer.ingress`) and the
  condition `Ready`.

### The conditions of a Service

| Condition | Meaning |
|-----------|---------|
| `Ready` `True` | the Service is in the overlay: published, the proxy enrolled, its pod is ready |
| `Ready` `False`, reason `Pending` | a request waits: an approval, the quorum of the server nodes, or the next comparison |
| `Ready` `False`, reason `NameConflict`, `NameTooLong`, `GroupNotPermitted` or `Refused` | Magrathea refused the publication; the message has the reason |
| `Ready` `False`, reason `ProxyNotReady` | the proxy has not enrolled yet, or its pod is not ready (refer to its log) |
| `Ready` `False`, reason `SelectorRequired` | the Service has no selector: it is not published |
| `Ready` `False`, reason `GatewayRequired` | the Service is in a namespace of the kind `controller` and has not the labels of its Gateway: it is not published |
| `NamePending` | a name outside the scope of the namespace waits for the approval of an admin; the message has the names |
| `NameNotPermitted` | a name is not in the scope of the namespace, or it is not free: the Service is published without it; the message has the names |
| `NameOutsideZone` | a name of `magrathea.io/hostnames` or of a route is not in the zone: it is not published |
| `LimitReached` | a name is over the limit of the names (refer to [Names](#names)) |
| `NodePorts` | the Service has node ports (refer to [Node ports](#node-ports)) |
| `ProtocolNotSupported` | a port that is not TCP, or a value of `magrathea.io/proxy-protocol` that is not `v2` |
| `ProxyProtocolNodePorts` | the Service has `magrathea.io/proxy-protocol` and node ports: a pod or a node can send a false header there |
| `Identity` `True`, reason `Active` | the backend gets the signed identity of each caller (refer to [The identity of the caller](#the-identity-of-the-caller)) |
| `Identity` `False`, reason `WaitsForGate`, `WaitsForCapability`, `WaitsForProxyProtocol` or `WaitsForLimit` | the namespace entry permits the identity of the caller, and it waits; the message has the reason |
| `Identity` `False`, reason `Off` | the namespace entry permitted the identity of the caller before, and it does not permit it now |
| `IdentityWaitsForProxyProtocol` | the namespace entry permits the identity of the caller, and the Service has not the annotation `magrathea.io/proxy-protocol: v2` |

## Names

- The device name of a Service is `<service>.<namespace>.<cluster>`, for example `gitlab.tools.prod`. In the policy:
  `device:gitlab.tools.prod`.
- The default name in the zone comes from the name template: `gitlab.tools.prod.<zone>`.
- `magrathea.io/hostname: gitlab` gives `gitlab.prod.<zone>`. The entry of the namespace must permit the short name
  (`-namespace 'tools::gitlab*'`). Else the Service is published without it.
- `magrathea.io/zone-name: git` asks for `git.<zone>`. A name in `-zone-name` of the cluster applies at once; each
  other name waits for an admin. `magrathea admin k8s service show prod tools/gitlab` shows the waiting request and
  its hash. `magrathea admin k8s service approve -request <hash> prod tools/gitlab` approves exactly this request.
- A name that another device, node, WireGuard peer, admin record or Service has is refused (`NameConflict`). The
  message does not tell what has the name. A name directly in the zone that waits for an approval is checked at the
  approval.

### More names: the annotation magrathea.io/hostnames

`magrathea.io/hostnames` has full names in the zone, with a comma between them, for example
`wiki.prod.acme.internal, docs.acme.internal`. Each name is an **extra name** of the Service. When the Service has
this annotation, the operator sends also `magrathea.io/hostname` and `magrathea.io/zone-name` as extra names. Each
extra name has a source: the kind (`service`), the namespace and the name of the Service.

The scope of an extra name, below the cluster label (`prod`):

| The label directly below the cluster label | Who can have a name with it or below it |
|--------------------------------------------|------------------------------------------|
| the name of a namespace of the cluster object (`tools`) | only this namespace, when its short names permit the name (`wiki.tools`) |
| a free label (`-free-label apps`) | each namespace whose short names permit the name (`shop.apps`) |
| another label | a name of exactly one label (`wiki`), when the short names of the namespace permit it |

- A pattern of short names can have more than one label: `*.apps`, `team-*.web`. It matches label by label; the
  number of the labels must be equal. A pattern of one label (`gitlab*`) permits only names of one label.
- A free label must not be the name of a namespace of the cluster object.

The scope of an extra name elsewhere in the zone:

| The name | Applies at once when | Else |
|----------|----------------------|------|
| directly in the zone (`docs`) | `-zone-name` of the cluster, or `zone-names=` of the namespace, permits it | it waits for an approval (`NamePending`) |
| with more labels (`shop.web`) | the same, and its first label is free or is the label of admin records | it waits for an approval |
| below a login, a device, a node, a WireGuard peer, another cluster label or a workload class | never | refused (`NameNotPermitted`) |

- A name without a pattern and without an approval waits (`NamePending`) before the other checks, so that the result
  does not tell whether a login, a device or a node has the name. The approval then refuses such a name
  (`NameNotPermitted`), and the approval does not stay.
- A name with more labels reserves its first label, as an admin record does: no login, device, node or cluster can
  get this label later.
- An approval is for the name and the namespace of the source. `magrathea admin k8s service show` shows the waiting
  names with their sources, and the hash of the request.
- An approval goes when no Service of the cluster asks for the name from this namespace, or when the namespace is
  no longer in the scope. `magrathea admin k8s service remove` also removes the approvals of the names of the
  Service: when the operator publishes the Service again, its names wait for a new approval.
- The removal of a name needs no approval.
- An extra name that is the default name of the same Service (from the name template) is `applied`: it is the same
  name. One name never refuses the request: the other names of the Service stay.
- `magrathea admin k8s service show prod tools/wiki` shows each extra name with its source and its result:
  `applied`, `waiting` or `refused`, with the reason. The operator writes the conditions of the names that are not
  applied.
- The limits: at most 64 extra names of one namespace in one Service, and at most `-max-names` for each cluster. At
  a limit, the names that the Service has stay; the new names are taken in the order of the alphabet.
- A full name with the zone has at most 253 characters, and each label at most 63. A longer name is refused
  (`NameTooLong`).
- The operator collects the changes of the names of a Service for 30 seconds, and sends one request. At each full
  comparison (5 minutes) it sends the request of a Service with a waiting or refused name again, so that a larger
  scope applies it.

### Wildcard names

A Service can have a wildcard name in `magrathea.io/hostnames`, for example `*.apps.prod.acme.internal` for an ingress
controller or a gateway. Each name below the parent without a record of its own resolves to the Service (refer to
[Wildcard records](dns.md#wildcard-records) for the rules of the answer).

- Below the cluster label, only the parents in `wildcards=` of the namespace get a wildcard. The list is literal: no
  pattern of short names gives a wildcard. A parent is below a free label or below the label of the namespace.
- Elsewhere in the zone, a wildcard always waits for the approval of an admin. Never `*.<cluster>`, and never below a
  login, a device, a node, a WireGuard peer, another cluster or a workload class. A name of one label directly in the
  zone (of another Service, or of a service of a device) owns its label: a wildcard below it is refused
  (`NameConflict`).
- A wildcard owns its subtree: no other Service, admin record, device or login can have a name at or below the
  parent, in both orders. With the template `{svc}.{ns}`, `*.tools.prod` takes the default names of the namespace
  `tools`: it is refused while another Service of `tools` is published. Use a free label (`*.apps.prod`).
- A Service that is stale keeps its wildcard and the subtree until an admin removes it. `magrathea admin k8s service
  list` shows the wildcards; `show` shows the number of devices with an older agent, which do not get the name.

### The entries of the namespaces

An entry of `-namespace` has these parts: the namespace (or `*`), the groups, the short names, and the options
`kind=`, `zone-names=`, `wildcards=` and `identity=` at the end. Examples:

- `tools:db:gitlab*,*.apps`: the namespace `tools` with the group `db` and two patterns of short names.
- `docs:::zone-names=docs,help`: the namespace `docs` can have `docs.<zone>` and `help.<zone>` without an approval.
- `web::*.apps:kind=routes`: an entry of the kind `routes`.
- `web::*.apps:wildcards=apps`: the namespace `web` can have the wildcard name `*.apps.<cluster>.<zone>`.
- `tools:db:gitlab*:identity=gitlab`: the backend of the Service `tools/gitlab` can get the identity of the caller
  (refer to [The identity of the caller](#the-identity-of-the-caller)).

The kinds:

| Kind | Content |
|------|---------|
| `services` (the default) | the namespace can publish Services |
| `routes` | for the routes of the Gateway API: a Service in this namespace is not published |
| `controller` | for the Services of a gateway controller: the entry has no groups and no names |
- A device sees the name of a Service only when the policy lets it reach the Service. The names come from the
  replicated state, so they resolve also when the cluster is not available.

### The Gateway API

A gateway controller (for example Envoy Gateway) makes a Service for each Gateway. When you publish this Service, the
host names of the routes of the Gateway can be extra names of the Service. Each name has the source `route`: the
namespace of the route and `<kind>/<name>` of the route.

Three things must be on:

1. The cluster object: `magrathea admin k8s cluster put -name prod -gateway-api on`. With `off`, Magrathea refuses each
   name of a route, and the change to `off` removes these names.
2. The chart: `gatewayAPI.enabled: true`. The operator then gets these rights: `get`, `list` and `watch` of
   `gateways`, `httproutes`, `grpcroutes` and `tlsroutes` (in all namespaces, or in the namespaces of `namespaces`),
   and of `gatewayclasses`; `create` and `patch` of `events`. It never changes an object of the Gateway API. With
   `namespaces`, add the namespaces of the Gateways and of the routes to the list.
3. The cluster: the CRDs of the Gateway API in the version `v1`. The operator reads a kind of route only when the
   cluster has it in `v1` (`TLSRoute` from Gateway API 1.5).

**The Gateway of a Service.** The operator does not use the addresses of a Gateway (`spec.addresses`,
`status.addresses`): the author of a Gateway can set them.

- The labels of the gateway controller name the Gateway and its namespace (the chart value `gatewayAPI.labels`; the
  default is the labels of Envoy Gateway). The operator trusts them only in a namespace of the kind `controller`, and
  when they name a Gateway in the namespace of the Service (the "Gateway Namespace Mode" of Envoy Gateway).
- For another controller, the annotation `magrathea.io/gateway: <name>` names a Gateway in the namespace of the
  Service.

**The namespace of the controller.** Envoy Gateway puts the Services of all Gateways into its own namespace (default
`envoy-gateway-system`). Make an entry of the kind `controller` for it:
`-namespace 'envoy-gateway-system:::kind=controller'`.

- A Service in this namespace has the scope of the namespace of its Gateway: the names, the wildcards and the groups
  of that entry. The namespace of the Gateway must have an entry of the kind `services`.
- The author of a Gateway sets the annotations of its Service in `spec.infrastructure.annotations` of the Gateway
  (`magrathea.io/hostnames`, `magrathea.io/groups`, the class of the load balancer).
- A Service without the labels is not published (`GatewayRequired`).
- **Give the right to write Services in this namespace only to the gateway controller.** Each person who can write a
  Service there can set the labels, and get the scope of each namespace with an entry of the kind `services`.

**Which names.** The operator takes a route when all of these are true:

- the route names the Gateway as a parent (`parentRefs`);
- the status of the route has this parent with the condition `Accepted` `True` for the current generation of the
  route, from the controller of the GatewayClass of the Gateway.

The names are the host names of the route that match a listener of the Gateway with a protocol of the route
(`HTTPRoute` and `GRPCRoute`: `HTTP`, `HTTPS`; `TLSRoute`: `TLS`). With a wildcard on one side, the name is the more
specific one. A route without host names gives the host name of its listener when that is not a wildcard. The
controller of the Gateway decides which route it accepts (`allowedRoutes`); the operator does not decide it again.

- A route never gives a wildcard name. A wildcard name comes only from `magrathea.io/hostnames`.
- A route whose parent is a ListenerSet gives no name.
- The namespace of the route decides the scope of its names, not the namespace of the Gateway. The namespace must
  have an entry of the kind `services` or `routes`.
- When two routes have the same name, the older route gets it. A name of `magrathea.io/hostnames` comes before the
  name of a route.

**The Events of a route.** The operator can not write a condition into a route, because the status belongs to the
gateway controller. It writes a Kubernetes Event (type `Warning`) to the route, at most one time in an hour for the
same names. The reasons:

| Reason | Meaning |
|--------|---------|
| `NameNotPermitted` | the names are not in the scope of the namespace of the route, or are not free (also a name of another route) |
| `NameOutsideZone` | the names are not in the zone |
| `NamePending` | the names wait for the approval of an admin |
| `WildcardInRoute` | the route has a wildcard host name: it gives no name |
| `LimitReached` | the names are over the limit of the names |

The Event does not tell why a name is not free, so that the author of a route can not find which users and devices
the network has. The Service of the gateway gets the same conditions, with the number of the names.

```sh
kubectl -n team-a get events --field-selector involvedObject.kind=HTTPRoute
```

**The approval.** With `-publish approval`, or for a name directly in the zone, the names of each namespace of a
route wait in their own request. `magrathea admin k8s service show prod envoy-gateway-system/<service>` shows each
waiting request with its source namespace and its hash. `approve -request <hash>` approves the request of that
namespace.

**HTTPS.** The gateway has the certificates; Magrathea sends only TCP. For certificates of a private CA with
cert-manager, refer to [HTTPS for the web sites](https.md).

## The address of the client: the PROXY protocol

The backend sees the address of the proxy pod as the source. With the annotation `magrathea.io/proxy-protocol: v2`,
the proxy sends a header of the PROXY protocol version 2 at the start of each connection to the backend, on all TCP
ports of the Service. The header has the overlay address and the port of the client, and the overlay address and
the port of the Service. Version 1 (text) is not supported. The setting is only in the cluster: it gives no access
in Magrathea.

**The address is for logs. It is not a control.** These senders can give a false address:

- a pod of the cluster, or a person on a node of the cluster: through a node port, `kubectl port-forward`, or the
  traffic of the node itself, which many NetworkPolicies permit;
- a client of the overlay, when the backend accepts the header but the proxy does not send it (the annotation is
  missing or removed): the client then writes its own header.

An overlay address can also go to another device later, after the old certificates expired.

The order of the changes:

1. To turn it on: first the annotation, then the listener of the backend that requires the header.
2. To turn it off: first the listener, then the annotation.

A rule of the backend by the address is a control only when the proxy is the only sender to its listener: an own
port for the proxy, no node ports (`spec.allocateLoadBalancerNodePorts: false`), and a policy that also applies to
the traffic of the nodes. A NetworkPolicy for the backend (the pods of the proxies have the label
`app.kubernetes.io/name: magrathea-proxy` in the proxy namespace):

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: only-magrathea
  namespace: team-a
spec:
  podSelector:
    matchLabels: { app: gateway }
  policyTypes: [Ingress]
  ingress:
    - from:
        - namespaceSelector:
            matchLabels: { kubernetes.io/metadata.name: magrathea-system }
          podSelector:
            matchLabels: { app.kubernetes.io/name: magrathea-proxy }
      ports:
        - { port: 8443, protocol: TCP }
```

A NetworkPolicy does not stop the traffic of a node itself with many network plugins: check your plugin.

## The identity of the caller

The option `identity=` of a namespace entry gives an admin permission: the backends of these Services (names or
patterns with `*`, as the short names) can get the identity of the caller (the device, the login and the groups),
as the services of a device (refer to [The identity of the caller](services.md#the-identity-of-the-caller)). Only an
admin sets it, with `magrathea admin k8s cluster put` (critical). The cluster can not set it. An annotation alone does
not turn it on.

- Only an entry of the kind `services` can have it. A Service of a controller namespace gets no identity.
- It needs all server nodes with the feature gate `k8s/identity`.
- The review says: the cluster learns the logins and devices of each source that the policy admits to the groups of
  these Services, also after a later change of the policy. It names the groups that the namespace can select, and the
  number of the devices in the tables of the callers now.
- The callers of a Service are the sources that the inbound rules of its device admit, also a rule to `any`. The
  groups of a caller are the source groups of those rules. A CIDR source, the identity of a service of a device and
  another proxy are not callers.
- A Service has at most 2000 callers. The review refuses a change that gives a Service more callers. When the callers
  increase without a change (for example, new devices), the Service gets no table, and its state shows `waits`.
- Each change of the field writes the audit event `k8s.identity` with the cluster, the namespace, and the list before
  and after the change.
- `magrathea admin k8s service show` shows the state in the line `Identity:`: `on (active)`, `on (waits: <reason>)`
  or `off`. The reasons: the feature gate `k8s/identity`; the proxy version without the capability
  `device/service-identity-signed`; the Service without the annotation `magrathea.io/proxy-protocol: v2`; more callers
  than the limit. The web GUI (the page Kubernetes), the TUI (the device tab) and MCP (`list_k8s_clusters`) show the
  same state. The operator sets the conditions `Identity` and `IdentityWaitsForProxyProtocol` on the Service (refer to
  [The conditions of a Service](#the-conditions-of-a-service)).
- The proxy sends a status report to a server node at each start and after each renewal of its certificate: the
  capability `device/service-identity-signed`, the protection of its keys (`memory` or `k8s-secret`, refer to
  [The keys of the proxies](#the-keys-of-the-proxies)) and the annotation. A server node records the report of a
  proxy only with the feature gate `k8s/identity`. A proxy is not an active device of the device features.
- Only with the annotation and the table, the proxy writes the signed header. With the annotation and without the
  table (the state `off` or `waits`), the header has only the addresses.
- The proxy does not keep the table in its Secret (`proxy_keys: secret`). After a restart, each caller is `unknown`
  until the proxy has the first configuration that a second server node confirms. This is the secure option.
- When a new configuration changes the identity of a caller (a removed row, other groups), the proxy closes the open
  connections of that caller, also when the reload of Nebula fails.
- With each certificate of the proxy (the enrollment and each renewal), and only when a namespace entry permits the
  identity for its Service (`identity=`), the server node gives the statement of the signing key of the proxy (refer
  to [the format page](service-identity.md#the-signed-header-on-a-tcp-port)). At a renewal, the signer of the server
  node signs it only when a majority of the voters signed the entitlement of the proxy with its signing key and its
  field `service`. At an enrollment, the keys come with the ServiceAccount token of the proxy: the signer signs the
  statement for the keys of the first use of a valid token of the publication.
- **One compromised server node can sign each identity for the backend of a publication.** It must get the token of
  the proxy at an enrollment of the proxy at that node. Then it can get the certificate and the statement for its own
  keys.
- Without a statement, the proxy gets its certificate. A renewal without a statement keeps the old statement until
  its end (the end of the earlier certificate), and the proxy asks again each 10 minutes (each minute when no server
  node answers). Without a valid statement, the proxy writes the header with only the addresses.
- A backend accepts only a statement of a server node of the newest manifest. After `magrathea admin node
  rotate-keys` or the removal of the server node that signed the statement, each backend with the identity refuses all
  connections of the Service (`bad-chain`) until the proxy has a statement of the new manifest and the backend has the
  new chain. This is the secure option: a backend does not accept a key that the admin rotated or removed. The time:
  - The proxy sees the new manifest version in its next answer of the configuration (some seconds), gets the new
    manifest at once, and renews at once for a new statement.
  - While a ConfigMap `magrathea-identity` exists, the operator asks for a new manifest each 2 minutes, and writes
    the new chain at once.
  - The kubelet brings the changed file of the ConfigMap into the pod (usually within 1 minute). After a refusal with
    `bad-chain`, the sidecar reads the chain file again at once (at most once in 2 seconds).

  The interruption is at most about 4 minutes. The counter `magrathea_serviceid_connections_total` of the sidecar
  shows it (`bad-chain`), and its end (`accepted`). Do the rotation of the node keys at a time when this is
  acceptable, except after a suspected compromise.
- When the identity turns on for a Service, the proxy renews at once for its first statement.
- The operator writes the ConfigMap `magrathea-identity` in each namespace with a Service whose identity is `on`
  (refer to [The sidecar](#the-sidecar)). It removes the ConfigMap when no Service of the namespace has the identity.
- The operator sees a change of the namespace entry at its next full comparison (each 5 minutes; each 2 minutes while
  a ConfigMap `magrathea-identity` exists): the conditions and the ConfigMap can come some minutes after
  `magrathea admin k8s service show` shows the new state.

### How a backend gets the identity

The proxy writes the signed header of [the format page](service-identity.md#the-signed-header-on-a-tcp-port): the TLV
`0xE0` and the signature `0xE1`. A backend must verify it. Each pod and each node of the cluster can
connect to the backend and write a header.

The diagram shows one connection through the sidecar (the default), and where each check is:

```mermaid
sequenceDiagram
    participant C as Client device
    participant P as Proxy pod
    participant S as Sidecar (pod of the backend)
    participant B as Backend (pod of the backend)
    Note over S: At the load of the chain file (each 10 s):<br/>verify the chain from the pinned fingerprint
    C->>P: Nebula tunnel and TCP connection
    Note over P: Check the certificate of the client (Nebula)<br/>Check the policy (Nebula firewall)
    P->>S: TCP connection through the Kubernetes Service
    Note over P: Compare the certificate with the table of the callers
    P->>S: Signed header (0xE0, 0xE1)<br/>without the table or a valid statement: only the addresses
    Note over S: Statement: signed by a server node of the newest manifest<br/>Signature: made with the key of the statement<br/>Network, service, time and source address agree
    alt a check fails (also a header with only the addresses)
        S--xP: Close the connection (reason code in the log)
    else all checks pass
        S->>B: Connect to the unix socket
        Note over S: Check: the listener has the uid of the backend
        Note over B: Check: the peer has the uid of the sidecar
        S->>B: Header (0xE0 v 1)
        Note over B: Decide by user or by group
        C->>B: Data, through the proxy and the sidecar
    end
```

| The backend | Use |
|-------------|-----|
| Each backend that can read the header on a unix socket (Go, C, Python, Rust) | the sidecar `magrathea-serviceid` in the pod of the backend (the default) |
| A Go backend on a TCP port | the package `pkg/serviceid/signed` ([Go](service-identity.md#go-1)) |
| One process in C, Python or Rust on a TCP port (threads or an event loop; no fork after the load) | the C library [libmagrathea-serviceid](service-identity-library.md) on Linux with glibc |
| A backend without a reader of the TLV (for example nginx) | nothing: it gets no useful identity. Do not turn on the identity for it. |
| An HTTP backend behind a gateway controller (for example Envoy Gateway) | nothing: the identity ends at the gateway. The Service of a gateway gets no identity, and the gateway can not give a verified identity to its backends. Publish the backend as its own Service with the sidecar, and do the TLS in the backend ([Envoy and other proxies in front of the backend](#envoy-and-other-proxies-in-front-of-the-backend)). |

The diagram shows one connection to a backend that verifies the header itself (the Go package or the C library), and
where each check is:

```mermaid
sequenceDiagram
    participant C as Client device
    participant P as Proxy pod
    participant O as Operator
    participant B as Backend pod (verifier)
    O->>B: ConfigMap magrathea-identity (the chain file, as a volume)
    Note over B: Load the chain file again (for example each 10 s)<br/>Verify it from the pin in the pod template
    C->>P: Nebula tunnel and TCP connection
    Note over P: Check the certificate of the client (Nebula)<br/>Check the policy (Nebula firewall)<br/>Compare the certificate with the table of the callers
    P->>B: TCP connection through the Kubernetes Service
    P->>B: Signed header (0xE0, 0xE1)<br/>without the table or a valid statement: only the addresses
    Note over B: Statement: a server node of the newest manifest signed it<br/>Signature: made with the key of the statement<br/>Network, service and time agree<br/>src is the address of the proxy pod<br/>No check of dst (the backend sees its own address)
    alt a check fails (also a header with only the addresses)
        B--xP: Close the connection (reason code in the log)
    else all checks pass
        Note over B: Decide by user or by group
        C->>B: Data, through the proxy
    end
```

The order of the changes:

1. To turn it on: first the annotation `magrathea.io/proxy-protocol: v2`, then the sidecar (or the backend that
   verifies the signature), then the field `identity=` of the namespace entry. Between the steps 2 and 3, the Service
   has no backend that answers: the pod with the sidecar (and each pod that reads the ConfigMap
   `magrathea-identity`) does not start until the operator writes the ConfigMap after step 3.
2. To turn it off: the opposite order.

### Envoy and other proxies in front of the backend

The signed header is for the connection from the proxy pod to the reader. A proxy between them (a gateway, a load
balancer, the proxy of a service mesh) changes the source of the connection, or ends it. The diagram shows the
possible paths with Envoy, and where the identity ends:

```mermaid
flowchart TD
    P["Proxy pod<br/>writes the signed header"]
    GW["Envoy Gateway<br/>ends the connection of the caller"]
    SC["Backend pod: sidecar magrathea-serviceid<br/>then the backend on a unix socket"]
    L4["Envoy Deployment that only forwards the bytes<br/>its own Service with the identity"]
    LIB["Backend pod: the Go package or the C library<br/>the policy permits the addresses of the Envoy pods"]
    B["Backend pod<br/>no identity"]
    P -->|"the Service of the gateway"| GW -->|"HTTP routes"| B
    P -->|"the Service of the backend (recommended)"| SC
    P -->|"not tested"| L4 --> LIB
```

- **Envoy Gateway and other gateway controllers.** A Service in a namespace of the kind `controller` (the Services of
  Envoy Gateway) gets no identity. Also with the identity, the gateway ends the TCP connection of the caller and sends
  the requests of many callers through its own connections to the backends. The identity ends at the gateway. To give
  a backend the identity, also publish it as its own Service with the sidecar, beside the routes of the gateway. Its
  clients in the overlay use the name of that Service. The backend does the TLS for that Service.
- **An Envoy that only forwards the bytes** (a `tcp_proxy` without TLS and without the PROXY protocol on its listener),
  published as its own Service with the identity: the proxy pod signs for the Service of Envoy, and the field
  `service` of the policy of the backend is the name of that Service. Envoy gives the signed header to the backend
  without a change, but the backend sees the address of an Envoy pod, not the signed source. The sidecar refuses this
  (`src-mismatch`): it has no setting for a permitted source prefix. A backend with the Go package or the C library
  can permit the addresses of the Envoy pods as source prefixes; the reader then accepts each header one time. Pod
  addresses change: a prefix that covers them can also cover other pods, and each pod in the prefix that gets a header
  can use it one time at the backend. This is not tested. Use the Service of the backend when you can.
- **The proxy of a service mesh in the pod of the backend** (for example the Envoy of Istio) gets the connection before
  the sidecar `magrathea-serviceid`, and then connects to it from its own address: the sidecar refuses it
  (`src-mismatch`). Exclude the port of the sidecar from the inbound capture of the mesh (for Istio, the pod annotation
  `traffic.sidecar.istio.io/excludeInboundPorts`), so that the connection of the proxy pod goes directly to the
  sidecar. This is not tested.
- A proxy that reads the PROXY header and writes a new one must copy the address block and both TLVs byte for byte,
  because the signature covers them. This is not tested (refer to
  [Another proxy in front of the backend](service-identity.md#another-proxy-in-front-of-the-backend)).

### The pod network

The signature proves the header, not the data after it. Thus the identity is only as strong as the pod network
between the proxy and the backend: a pod or a node on that path can send the signed header of a caller without a
change, and then change the data after it. Before you turn on the identity for a Service:

- Use a network plugin (CNI) that checks the source address of each pod: a pod can not send packets with the address
  of another pod, or answer ARP and NDP requests for it. A plain bridge (for example flannel with `cni0`) does not
  stop a pod with `NET_RAW` on the same node as the backend or the proxy.
- Remove `NET_RAW` from all pods in the namespace of the backend and in the proxy namespace: use the Pod Security
  Standard `restricted` (the label `pod-security.kubernetes.io/enforce: restricted` on the namespace), which permits
  no capability except `NET_BIND_SERVICE`.
- Give the port of the sidecar a NetworkPolicy that admits only the proxies of the Services of this namespace (refer
  to [A Deployment with the sidecar](#a-deployment-with-the-sidecar)). This is a second control: the other pods can
  not send headers, and they can not take the places of the connections that wait for their header.
- When the data after the header needs protection on the pod network, use TLS from the client to the backend. The
  proxy forwards TCP, and the backend does the TLS.
- **TLS with only a server certificate does not protect the identity.** A pod or a node on the path can send the
  signed header of a caller, and then start its own TLS session in place of the TLS of the client. The backend then
  gives the requests of that session to the caller. Only the controls above stop this, or a client authentication
  in the TLS or in the application (a client certificate, a login). For a backend where a false caller does much
  damage, use such a client authentication too.

### The sidecar

The sidecar is the command `magrathea-serviceid sidecar` in the image `magrathea-k8s` (the image of the operator and
the proxies, `/bin/magrathea-serviceid`). The image is only for `linux/amd64`, and the release has no other build of
`magrathea-serviceid`: a pod with the sidecar needs a node of that platform (for example
`nodeSelector: { kubernetes.io/arch: amd64 }` in the pod template). It runs in the pod of the backend:

- It listens on the TCP port that the Service sends to (the `targetPort`).
- For each connection, it verifies the signed header. A header that is not valid closes the connection: the backend
  does not get it. After all checks pass, it connects to the unix socket of the backend, checks that the uid of the
  listener (the peer credentials) is `-backend-uid`, writes the header of a unix socket (without `0xE1`) with the
  identity, and copies the data in both directions.
- The backend reads the header as on a host (refer to
  [The check of the sender](service-identity.md#the-check-of-the-sender)). It admits only the uid of the sidecar.
- The sidecar does not start when its own uid is the uid of the backend: the backend could not tell the sidecar from
  itself.

| Flag | Content | Default |
|------|---------|---------|
| `-listen` | the TCP address that the Service sends to, for example `:8443` | necessary |
| `-backend` | the unix socket of the backend: `unix:<absolute path>` | necessary |
| `-backend-uid` | the uid of the backend: the sidecar writes only to a listener of this uid | necessary |
| `-network` | the network fingerprint (64 hex digits): the pin. Write it into the pod template (refer to the item after the table) | necessary |
| `-service` | the field `service`, `<service>.<namespace>.<cluster>`. Write it into the pod template | necessary |
| `-chain` | the chain file: the key `chain` of the ConfigMap, as a volume | necessary |
| `-health` | the address of the health port: `/healthz` for the probes of the kubelet, `/metrics` for the counters | none |
| `-max-pending` | the maximum number of connections that wait for their header; one source address gets at most a quarter of them. A connection over a limit is closed at once | `256` |

- The header must come within 10 seconds after the connect, else the sidecar closes the connection (`bad-header`).
- Each 10 seconds, and at once after a refusal with `bad-chain` (at most once in 2 seconds), the sidecar reads the
  chain file again. When the file changed, it verifies the new chain from the pin. A chain that is not valid does not
  replace the old chain: the log has the error.
- With a loopback address in `-listen` (a sidecar [on the host of the proxy](service-identity.md#the-sidecar)), the
  sidecar also refuses a header for another address and a header from before its start.
- The sidecar has no setting for permitted source prefixes: in the pod, the source of the connection is the proxy
  pod.
- The log line of a refused connection has the reason code (refer to
  [The checks of the reader](service-identity.md#the-checks-of-the-reader)), the remote address, and for `clock` the
  skew, for `src-mismatch` the signed source. It never has a field of the TLV `0xE0`. The log has at most 5 lines of
  one reason in a minute; the next line gives the number of the lines that were left out (`not_logged`).
- `/metrics` has the counter `magrathea_serviceid_connections_total` with the label `result`: `accepted`, each reason
  code, `limit` (more connections than `-max-pending`, or than a quarter of it from one source address: many of them
  from one address that is not a proxy are a sign of an attack), `backend-unavailable` (no connect to the socket),
  `backend-uid` (the listener has another uid) and `chain-refused` (a new chain file that is not valid).

- The values of `-network` and `-service` are literal in the pod template. Do not take them from a ConfigMap or from
  another object that a person can change without the right to change the pod template: the sidecar verifies the
  chain with the pin. A person who can set the pin can also set an own chain, and the sidecar then accepts each
  identity of that person. `magrathea admin k8s service show` prints the block with the two values. The fingerprint
  comes from the agent of your device (it checked the manifest chain), the same value as `fingerprint` of
  `magrathea admin k8s cluster show`.

The ConfigMap `magrathea-identity` in the namespace of the Service has only the key `chain` (the chain file). The
operator writes it after each change of the manifests or of the Services, and again at each resync. Each Service with
the identity owns it: Kubernetes removes it with the last of them. The ClusterRole (or the Role of each namespace) of
the operator permits `get`, `patch`, `update` and `delete` on this ConfigMap only, and `create` on ConfigMaps
(Kubernetes can not limit `create` to a name). The sidecar verifies the chain from the pin in the pod template: a person
who changes the ConfigMap can only cause a refusal, or give an older chain. The pin is a part of the configuration of
the backend: keep the pod template under the same control as the backend.

### A Deployment with the sidecar

`magrathea admin k8s service show prod tools/gitlab` prints the block of the sidecar with the values of the Service,
when its namespace entry permits the identity. This Deployment is an example (tested on k3s). Replace `<fingerprint>`
with the network fingerprint (`fingerprint` of `magrathea admin k8s cluster show prod`):

```yaml
apiVersion: v1
kind: Service
metadata:
  name: gitlab
  namespace: tools
  annotations:
    magrathea.io/proxy-protocol: v2
spec:
  type: LoadBalancer
  loadBalancerClass: magrathea.io/lb
  allocateLoadBalancerNodePorts: false
  selector:
    app: gitlab
  ports:
    - port: 443
      targetPort: 8443        # the sidecar, not the backend
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: gitlab
  namespace: tools
spec:
  selector:
    matchLabels: { app: gitlab }
  template:
    metadata:
      labels: { app: gitlab }
    spec:
      automountServiceAccountToken: false
      securityContext:
        fsGroup: 10001
      volumes:
        - name: magrathea-socket
          emptyDir: { medium: Memory, sizeLimit: 1Mi }
        - name: magrathea-identity
          configMap:
            name: magrathea-identity
            items: [{ key: chain, path: chain }]
      initContainers:
        - name: magrathea-serviceid
          # the digest: the content of magrathea-k8s-image-<version>.digest of the release
          image: ghcr.io/scm2342/magrathea-k8s@sha256:<digest>
          restartPolicy: Always
          command: [/bin/magrathea-serviceid, sidecar]
          args:
            - -listen=:8443
            - -backend=unix:/run/magrathea/app/magrathea.sock
            - -backend-uid=10002
            - -network=<fingerprint>
            - -service=gitlab.tools.prod
            - -chain=/etc/magrathea-identity/chain
            - -health=:8444
          ports:
            - { name: magrathea-id, containerPort: 8443 }
          readinessProbe: { httpGet: { path: /healthz, port: 8444 } }
          livenessProbe: { httpGet: { path: /healthz, port: 8444 } }
          securityContext:
            runAsUser: 10001
            runAsGroup: 10001
            runAsNonRoot: true
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: { drop: [ALL] }
            seccompProfile: { type: RuntimeDefault }
          resources:
            requests: { cpu: 10m, memory: 32Mi }
            limits: { cpu: 500m, memory: 64Mi }
          volumeMounts:
            - { name: magrathea-socket, mountPath: /run/magrathea }
            - { name: magrathea-identity, mountPath: /etc/magrathea-identity, readOnly: true }
      containers:
        - name: gitlab
          image: registry.example.com/gitlab-frontend:1.0   # a backend that reads the header (below)
          securityContext:
            runAsUser: 10002
            runAsGroup: 10002
            runAsNonRoot: true
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: { drop: [ALL] }
            seccompProfile: { type: RuntimeDefault }
          resources:
            limits: { cpu: "1", memory: 512Mi }
          volumeMounts:
            - { name: magrathea-socket, mountPath: /run/magrathea }
```

- The sidecar has a fixed uid that is not `65532`: many distroless images of backends use `65532`.
- The sidecar is a native sidecar (`initContainers` with `restartPolicy: Always`, Kubernetes 1.29 or later): it
  starts before the backend and stops after it.
- Only the two containers mount the volume `magrathea-socket` (in memory). The backend makes the folder
  `/run/magrathea/app` with the mode `0750` and the group `10001` (the `fsGroup`), and its socket in it. Thus only
  the backend can write the folder, and the sidecar can get to the socket.
- The backend listens on no TCP port. The sidecar has no capabilities, a read-only root, and no ServiceAccount token.
- Use the image digest of the release: then the cluster pulls only the signed image.

The NetworkPolicy for the port of the sidecar (refer to [The pod network](#the-pod-network); tested on k3s). It admits
only the proxies of the Services of the namespace `tools`. The kubelet sends the probes from the node: on k3s they
pass without a rule. With another network plugin, check that the pod stays ready.

<!-- example: sidecar-networkpolicy -->
```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: gitlab-sidecar
  namespace: tools
spec:
  podSelector:
    matchLabels: { app: gitlab }
  policyTypes: [Ingress]
  ingress:
    - from:
        - namespaceSelector:
            matchLabels: { kubernetes.io/metadata.name: magrathea-system }
          podSelector:
            matchLabels:
              app.kubernetes.io/name: magrathea-proxy
              magrathea.io/namespace: tools   # the namespace of the Service
      ports:
        - { protocol: TCP, port: 8443 }
```

The backend in Go:

```go
dir := "/run/magrathea/app"
if err := os.Mkdir(dir, 0o750); err != nil && !errors.Is(err, fs.ErrExist) {
	log.Fatal(err)
}
if err := os.Chown(dir, -1, 10001); err != nil { // the group of the sidecar (the fsGroup)
	log.Fatal(err)
}
if err := os.Chmod(dir, 0o750); err != nil {
	log.Fatal(err)
}
_ = os.Remove(dir + "/magrathea.sock") // a socket of an earlier start
l, err := serviceid.Listen(dir+"/magrathea.sock", serviceid.Policy{
	ProxyUID: 10001, // the uid of the sidecar
	Network:  "<fingerprint>",
	Service:  "gitlab.tools.prod", // -service of the sidecar
})
if err != nil {
	log.Fatal(err)
}
```

Then the backend serves on `l` as in [Go](service-identity.md#go).

### Test a backend

`magrathea-serviceid probe` sends headers that a correct backend refuses. Run it from a pod that can connect to the
backend (with the NetworkPolicy of the sidecar: before you apply it, or with a rule for the probe pod), for example
with the image `magrathea-k8s`:

```sh
kubectl -n tools run probe --rm -it --restart=Never --image=ghcr.io/scm2342/magrathea-k8s@sha256:<digest> \
  --command -- /bin/magrathea-serviceid probe -network <fingerprint> -service gitlab.tools.prod <pod IP>:8443
```

```
The probe of 10.244.2.9:8443 (the service gitlab.tools.prod):
  a header without the TLV 0xE1: refused (correct)
  a bad signature: refused (correct)
  an old time (10 minutes): refused (correct)
  a statement that no server node signed: refused (correct)
The backend refused each false header.
```

- For each header, the probe reports `refused (correct)` when the backend closes the connection within the wait time
  (`-wait`, default 3 seconds), else `ACCEPTED: the backend does not verify`. The exit code is 0 when the backend
  refused each header, 1 when it accepted one, 2 for an error.
- The caller in the headers of the probe is the device `magrathea-probe` of the login `magrathea-probe`. A backend
  that accepts a header logs this identity.
- The probe has no key of the network. A verifier checks the chain first, so the sidecar counts the header without
  `0xE1` as `no-signature` and the other three as `bad-chain`.
- Magrathea can not see from outside whether a backend verifies the header: only the probe in the cluster can show
  it.

`magrathea-serviceid testheader -out <folder>` writes headers for the tests of a backend or of a reader, with the
keys of a test network:

| File | Content |
|------|---------|
| `chain` | the chain file of the test network |
| `NN-<name>` | one header for each case: a valid header, and a header for each reason code except `replay` |
| `cases.json` | the network, the service, the time, and for each case its name, its file, the reason code that a reader gives (`""` for a valid header) and the remote address of the connection |

- The keys of the test network are public. A reader accepts the test network only with an explicit test setting (in
  Go: `TestAnchor` of `signed.Policy`). Do not use it for a real backend.
- The headers are valid for 30 seconds: write them just before the test.
- `magrathea-serviceid` is only in the image `magrathea-k8s` (amd64). To run `testheader` on a workstation or in a
  CI job with Docker (not tested):

  ```sh
  mkdir headers
  docker run --rm --user "$(id -u)" -v "$PWD/headers:/out" --entrypoint /bin/magrathea-serviceid \
    ghcr.io/scm2342/magrathea-k8s@sha256:<digest> testheader -out /out
  ```

## Groups and the policy

- Each device of a cluster has the groups of its profile and the groups of the annotation `magrathea.io/groups`. The
  entry of the namespace must permit each group (else `GroupNotPermitted`).
- The groups of a cluster are **only destinations**. A rule with such a group as a source is refused, and a user can
  not be a member of one. Thus a group gives clients access to a Service, but never gives a Service access to other
  hosts.
- The certificate of a proxy has the system group `mg:service`, not `mg:member`. `from any` does not include a proxy;
  `to any` includes it. A proxy reaches only the API port of the server nodes.
- Example: `allow from group:developers to device:gitlab.tools.prod tcp/443`, or `allow from group:ops to group:db
  tcp/5432`.

## The keys of the proxies

- `memory` (the default): the keys of a proxy are only in its memory. At each start, the proxy enrolls again with its
  token and gets new keys for the same device, name and address. A restart needs one server node that answers.
- `secret`: the keys and the last certificate are in a Secret of the proxy in the proxy namespace. Only the proxy (a
  Role with the name of the Secret) and the operator, which makes the Secret, can read it. A restart with a valid
  certificate needs no server node.
- `memory` protects against a person who can only read the Secrets of the cluster, etcd, or its backups. It does not
  protect against a person who can make a pod or a ServiceAccount token in the proxy namespace: that person can
  enroll as the proxy. Protect the proxy namespace.
- The certificates of a cluster have a short lifetime (the outage budget of its profile).

## The signing keys of the cluster

Some hosted clusters change their signing keys without the admin. Each hour, the operator reports the key IDs of the
cluster to one server node. Only that node keeps the report, in its memory. `magrathea admin k8s cluster show prod`
shows the report of the node that answers ("none on this node" on another node, and after a restart). It shows a
warning when the cluster has a key that is not pinned. The node then also increases the metric
`magrathea_security_alerts_total` with the label `k8s_unpinned_key` (a token with an unknown key: `k8s_unknown_key`).
Pin the new keys before the old key goes away:

```sh
kubectl get --raw /openid/v1/jwks > prod-jwks.json
magrathea admin k8s cluster put -name prod -jwks-file prod-jwks.json
```

A token with an unknown key is refused: the operator and the proxies can not log in and enroll until the keys are
pinned.

## Node ports

By default, Kubernetes gives each Service of the type `LoadBalancer` a node port. The Service is then also reachable
on each node of the cluster, without the policy of Magrathea. Set `allocateLoadBalancerNodePorts: false`. The operator
sets the condition `NodePorts` on a Service with node ports.

## NetworkPolicies and the network

- The operator gives each proxy a NetworkPolicy. It permits:
  - TCP only to the backends of its Service (the pods of the selector of the Service in its namespace), to the API
    port of the server nodes, and with `proxyKeys: secret` also to the API server of the cluster;
  - UDP to each address (Nebula and DNS; a proxy can send UDP to other pods);
  - ingress only to the health port 8081.

  The policy has an effect only in a cluster that enforces NetworkPolicies.
- The backends must accept the proxy. A NetworkPolicy in the namespace of a Service that permits only its own
  namespace stops the traffic. Permit only the proxies of the Services of this namespace (the label
  `magrathea.io/namespace`), not the proxies of all Services:

  ```yaml
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: magrathea-system
          podSelector:
            matchLabels:
              app.kubernetes.io/name: magrathea-proxy
              magrathea.io/namespace: tools   # the namespace of the Service
  ```

- A cluster that limits the egress must permit the API port of the server nodes and UDP to the lighthouses and the
  peers.
- A pod is behind the address translation of its node or of a NAT gateway. Nebula tries a direct path first. Many
  clusters (for example k3s) give each destination another port (a symmetric NAT). Then the traffic must go through
  a relay. Select a server node as a relay: `magrathea admin node relay <node> on`. The live paths of the topology
  view show the path.
- The ServiceLB of k3s also writes the status of a Service of the class `magrathea.io/lb` when its pods change (the
  event "There are no available nodes for LoadBalancer"). Then the address goes from the status for approximately one
  second, until the operator writes it again. The overlay address does not change. A script that reads the address
  must wait for it, or start k3s with `--disable=servicelb`.

## The Services in Magrathea

```sh
magrathea admin k8s cluster list
magrathea admin k8s service list [prod]
magrathea admin k8s service show prod tools/gitlab
magrathea admin k8s service remove prod tools/gitlab     # unpublish: revokes the device (high)
magrathea admin k8s service approve -request <hash> prod tools/gitlab
                                                         # approve the waiting request that show printed (medium)
magrathea admin k8s cluster remove prod                  # revokes all devices of the cluster (high)
```

The review of an approval shows what it publishes: the Service, the names, the ports, the groups and the
ServiceAccount. When the operator sends a newer request after `show`, the approval with the old hash is refused. The
web GUI does the same with the request on its page.

The device of a Service has the kind `service`. The device lists show its cluster and its Service. The filter
`service` (`magrathea admin device list -state service`, the state filter of the web GUI and the TUI) shows only
these devices. The topology view lists them under "Kubernetes Services". The Service gives the name and the groups of
its device, so these changes are refused: a rename of the device, a change of its groups, and a change of the device
members of a group that adds or removes it.

A publication stays when the operator goes away (the chart removed, the cluster deleted). `service list` marks a
publication as stale when its device was last connected more than 24 hours ago. A device that was never connected is
not stale. Remove a stale publication with `service remove`.

`service remove` does not stop the operator: it publishes each Service of the class `magrathea.io/lb` again. To
unpublish a Service for good, delete the Service in the cluster or change its type to `ClusterIP`.

The web GUI has the same functions on the page Kubernetes, and the TUI in its command palette. MCP has
`list_k8s_clusters` and the proposals `propose_k8s_cluster_put`, `propose_k8s_cluster_remove` and
`propose_k8s_service_remove`. MCP does not approve a waiting request: a person does it.

## Rate limits and alerts

- Each server node counts the refused calls of each source address: after 30 in a minute, it answers
  `ResourceExhausted`. Calls with a valid token or session do not count, so a pod with bad tokens does not stop the
  operator behind the same address.
- The operator of a cluster has 120 calls in an hour on each server node. A request that changes only the extra names
  of a Service counts against a second limit: 60 in an hour on each server node. Each publication has 6 enrollments
  in an hour.
- A token is good for one key: the same token with the same keys again is a retry; with other keys it is refused.
- Each refused token increases the metric `magrathea_k8s_tokens_refused_total` (label `cluster`) and writes the audit
  event `k8s.token_refused`. A token with a key ID that the cluster object does not pin writes the alert
  `alert.k8s_unknown_key` (refer to [The signing keys of the cluster](#the-signing-keys-of-the-cluster)). Each server
  node writes at most 10 events of each kind in an hour for each cluster.
- A cluster has at most `-max-services` requests that wait for an approval. The key report of the operator has at
  most 16 key IDs; a cluster with more signing keys gets no key report.
- Each request of the operator for a Service writes the audit event `k8s.published` with the namespace, the
  Service and the extra names with their sources. When the names do not fit into the event (4096 bytes), the event
  has the first names, `names_total` (the number of the names), `names_sha256` and `names_cut`. `names_sha256` is
  the SHA-256 of the full list: each name in the form `<name> (<kind> <namespace>/<object>)`, with a line feed
  between the names. `magrathea admin k8s service show` shows the full list of the last request.

## Limits

- One replica for each Service.
- Only TCP.
- Without [the identity of the caller](#the-identity-of-the-caller), the backend does not see the device or the user
  of a client: the PROXY protocol gives only the overlay address.
- The identity of the caller is only as strong as the pod network between the proxy and the backend (refer to
  [The pod network](#the-pod-network)).
- The identity ends at a gateway: a backend behind a gateway controller (for example Envoy Gateway) does not get it
  (refer to [How a backend gets the identity](#how-a-backend-gets-the-identity)).
- The cluster DNS (`*.svc.cluster.local`) is not in the overlay; only the published Services are.
