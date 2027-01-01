# More names for a Kubernetes Service

This page tells which names a published Kubernetes Service can have: the scope of each namespace, more names with
`magrathea.io/hostnames`, wildcard names and the names of the routes of the Gateway API. It is for the network admin
and the cluster admin. The basic names are in [Kubernetes Services](kubernetes.md#names).

## The entries of the namespaces

The flag `-namespace` of `magrathea admin k8s cluster put` gives the scope of each namespace. An entry has these
parts: the namespace (or `*`), the groups, the short names, and the options `kind=`, `zone-names=`, `wildcards=`,
`identity=` and `identity-strict=` at the end. Examples:

- `tools:db:gitlab*,*.apps`: the namespace `tools` with the group `db` and two patterns of short names.
- `docs:::zone-names=docs,help`: the namespace `docs` can have `docs.<zone>` and `help.<zone>` without an approval.
- `web::*.apps:kind=routes`: an entry of the kind `routes`.
- `web::*.apps:wildcards=apps`: the namespace `web` can have the wildcard name `*.apps.<cluster>.<zone>`.
- `tools:db:gitlab*:identity=gitlab`: the backend of the Service `tools/gitlab` can get the identity of the caller
  (refer to [The identity of the caller](kubernetes-caller-identity.md#the-identity-of-the-caller)).
- `tools:db:gitlab*:identity=gitlab:identity-strict=gitlab`: the same, but only from the table of the callers (refer
  to [identity: strict](service-identity-modes.md#identity-strict)).

The flag replaces the list: give all entries in each change. Only the option `identity-strict=` is different: an entry
without it keeps its current value, and `identity-strict=` without a Service removes it.

The kinds:

| Kind | Content |
|------|---------|
| `services` (the default) | the namespace can publish Services |
| `routes` | for the routes of the Gateway API: a Service in this namespace is not published |
| `controller` | for the Services of a gateway controller: the entry has no groups and no names |

## More names: the annotation magrathea.io/hostnames

`magrathea.io/hostnames` has full names in the zone, with a comma between them, for example
`wiki.prod.acme.internal, docs.acme.internal`. Each name is an **extra name** of the Service.

- When the Service has this annotation, the operator also sends `magrathea.io/hostname` and `magrathea.io/zone-name`
  as extra names.
- Each extra name has a source: the kind (`service`), the namespace and the name of the Service.
- `magrathea admin k8s service show prod tools/wiki` shows each extra name with its source and its result: `applied`,
  `waiting` or `refused`, with the reason. The operator writes the conditions of the names that are not applied.

### The scope below the cluster label

The label directly below the cluster label (`prod`) decides who can have an extra name:

| The label directly below the cluster label | Who can have a name with it or below it |
|--------------------------------------------|------------------------------------------|
| the name of a namespace of the cluster object (`tools`) | only this namespace, when its short names permit the name (`wiki.tools`) |
| a free label (`-free-label apps`) | each namespace whose short names permit the name (`shop.apps`) |
| another label | a name of exactly one label (`wiki`), when the short names of the namespace permit it |

- A pattern of short names can have more than one label: `*.apps`, `team-*.web`. It matches label by label; the
  number of the labels must be equal. A pattern of one label (`gitlab*`) permits only names of one label.
- A free label must not be the name of a namespace of the cluster object.

### The scope elsewhere in the zone

| The name | Applies at once when | Else |
|----------|----------------------|------|
| directly in the zone (`docs`) | `-zone-name` of the cluster, or `zone-names=` of the namespace, permits it | it waits for an approval (`NamePending`) |
| with more labels (`shop.web`) | the same, and its first label is free or is the label of admin records | it waits for an approval |
| below a login, a device, a node, a WireGuard peer, another cluster label or a workload class | never | refused (`NameNotPermitted`) |

- A name without a pattern and without an approval waits (`NamePending`) before the other checks. Thus the result
  does not tell whether a login, a device or a node has the name. The approval then refuses such a name
  (`NameNotPermitted`), and the approval does not stay.
- A name with more labels reserves its first label, as an admin record does: no login, device, node or cluster can
  get this label later.

### The approval of a name

- An approval is for the name and the namespace of the source. `magrathea admin k8s service show` shows the waiting
  names with their sources, and the hash of the request.
- An approval goes when no Service of the cluster asks for the name from this namespace, or when the namespace is
  no longer in the scope.
- `magrathea admin k8s service remove` also removes the approvals of the names of the Service. When the operator
  publishes the Service again, its names wait for a new approval.
- The removal of a name needs no approval.

### The limits of the names

- An extra name that is the default name of the same Service (from the name template) is `applied`: it is the same
  name.
- One name never refuses the request: the other names of the Service stay.
- At most 64 extra names of one namespace in one Service, and at most `-max-names` for each cluster. At a limit, the
  names that the Service has stay; the new names are taken in the order of the alphabet (`LimitReached`).
- A full name with the zone has at most 253 characters, and each label at most 63. A longer name is refused
  (`NameTooLong`).
- The operator collects the changes of the names of a Service for 30 seconds, and sends one request.
- At each full comparison (5 minutes), the operator sends the request of a Service with a waiting or refused name
  again. Thus a larger scope applies it.

## Wildcard names

A Service can have a wildcard name in `magrathea.io/hostnames`, for example `*.apps.prod.acme.internal` for an ingress
controller or a gateway. Each name below the parent without a record of its own resolves to the Service (refer to
[Wildcard records](dns.md#wildcard-records) for the rules of the answer).

- Below the cluster label, only the parents in `wildcards=` of the namespace get a wildcard. The list is literal: no
  pattern of short names gives a wildcard. A parent is below a free label or below the label of the namespace.
- Elsewhere in the zone, a wildcard always waits for the approval of an admin.
- A wildcard is never `*.<cluster>`, and never below a login, a device, a node, a WireGuard peer, another cluster or a
  workload class.
- A name of one label directly in the zone (of another Service, or of a service of a device) owns its label: a
  wildcard below it is refused (`NameConflict`).
- A wildcard owns its subtree: no other Service, admin record, device or login can have a name at or below the
  parent, in both orders.
- With the template `{svc}.{ns}`, `*.tools.prod` takes the default names of the namespace `tools`. It is refused while
  another Service of `tools` is published. Use a free label (`*.apps.prod`).
- A Service that is stale keeps its wildcard and the subtree until an admin removes it.
- `magrathea admin k8s service list` shows the wildcards. `show` shows the number of devices with an older agent,
  which do not get the name.

## The Gateway API

A gateway controller (for example Envoy Gateway) makes a Service for each Gateway. When you publish this Service, the
host names of the routes of the Gateway can be extra names of the Service. Each name has the source `route`: the
namespace of the route and `<kind>/<name>` of the route.

### Turn on the Gateway API

Three things must be on:

1. Turn it on in the cluster object. With `off`, Magrathea refuses each name of a route, and the change to `off`
   removes these names.

   ```sh
   magrathea admin k8s cluster put -name prod -gateway-api on
   ```

2. Set `gatewayAPI.enabled: true` in the values of the chart. With `namespaces`, add the namespaces of the Gateways
   and of the routes to the list.
3. Install the CRDs of the Gateway API in the version `v1` in the cluster. The operator reads a kind of route only
   when the cluster has it in `v1` (`TLSRoute` from Gateway API 1.5).

For Envoy Gateway, also make an entry for the namespace of the controller (refer to
[The namespace of the controller](#the-namespace-of-the-controller)).

With `gatewayAPI.enabled: true`, the operator gets these rights:

- `get`, `list` and `watch` of `gateways`, `httproutes`, `grpcroutes` and `tlsroutes` (in all namespaces, or in the
  namespaces of `namespaces`), and of `gatewayclasses`;
- `create` and `patch` of `events`.

It never changes an object of the Gateway API.

### The Gateway of a Service

The operator does not use the addresses of a Gateway (`spec.addresses`, `status.addresses`): the author of a Gateway
can set them. It finds the Gateway of a Service in one of these ways:

- The labels of the gateway controller name the Gateway and its namespace (the chart value `gatewayAPI.labels`; the
  default is the labels of Envoy Gateway). The operator trusts them only in a namespace of the kind `controller`, and
  when they name a Gateway in the namespace of the Service (the "Gateway Namespace Mode" of Envoy Gateway).
- For another controller, the annotation `magrathea.io/gateway: <name>` names a Gateway in the namespace of the
  Service.

### The namespace of the controller

Envoy Gateway puts the Services of all Gateways into its own namespace (default `envoy-gateway-system`). Make an entry
of the kind `controller` for it: `-namespace 'envoy-gateway-system:::kind=controller'`.

**Give the right to write Services in this namespace only to the gateway controller.** Each person who can write a
Service there can set the labels, and get the scope of each namespace with an entry of the kind `services`.

- A Service in this namespace has the scope of the namespace of its Gateway: the names, the wildcards and the groups
  of that entry. The namespace of the Gateway must have an entry of the kind `services`.
- The author of a Gateway sets the annotations of its Service in `spec.infrastructure.annotations` of the Gateway
  (`magrathea.io/hostnames`, `magrathea.io/groups`, the class of the load balancer).
- A Service without the labels is not published (`GatewayRequired`).

### Which names

The operator takes a route when all of these are true:

- the route names the Gateway as a parent (`parentRefs`);
- the status of the route has this parent with the condition `Accepted` `True` for the current generation of the
  route, from the controller of the GatewayClass of the Gateway.

The names are the host names of the route that match a listener of the Gateway with a protocol of the route
(`HTTPRoute` and `GRPCRoute`: `HTTP`, `HTTPS`; `TLSRoute`: `TLS`).

- With a wildcard on one side, the name is the more specific one.
- A route without host names gives the host name of its listener when that is not a wildcard.
- The controller of the Gateway decides which route it accepts (`allowedRoutes`); the operator does not decide it
  again.
- A route never gives a wildcard name. A wildcard name comes only from `magrathea.io/hostnames`.
- A route whose parent is a ListenerSet gives no name.
- The namespace of the route decides the scope of its names, not the namespace of the Gateway. The namespace must
  have an entry of the kind `services` or `routes`.
- When two routes have the same name, the older route gets it. A name of `magrathea.io/hostnames` comes before the
  name of a route.

### The Events of a route

The operator can not write a condition into a route, because the status belongs to the gateway controller. It writes
a Kubernetes Event (type `Warning`) to the route, at most one time in an hour for the same names. To see them:

```sh
kubectl -n team-a get events --field-selector involvedObject.kind=HTTPRoute
```

| Reason | Meaning |
|--------|---------|
| `NameNotPermitted` | the names are not in the scope of the namespace of the route, or are not free (also a name of another route) |
| `NameOutsideZone` | the names are not in the zone |
| `NamePending` | the names wait for the approval of an admin |
| `WildcardInRoute` | the route has a wildcard host name: it gives no name |
| `LimitReached` | the names are over the limit of the names |

**The Event does not tell why a name is not free.** Thus the author of a route can not find which users and devices
the network has. The Service of the gateway gets the same conditions, with the number of the names.

### The approval of the names of a route

With `-publish approval`, or for a name directly in the zone, the names of each namespace of a route wait in their
own request. `magrathea admin k8s service show prod envoy-gateway-system/<service>` shows each waiting request with
its source namespace and its hash. `approve -request <hash>` approves the request of that namespace.

### HTTPS

The gateway has the certificates; Magrathea sends only TCP. For certificates of a private CA with cert-manager, refer
to [HTTPS for the web sites](https.md).
