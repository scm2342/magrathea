# Kubernetes Services

A Kubernetes cluster can put its Services into the overlay. Each Service with the class `magrathea.io/lb` gets its own
device: a name in the overlay zone, an overlay address, and groups. The policy of Magrathea controls which devices and
users reach it. The pods of the cluster do not join the overlay.

This page is for the network admin and the cluster admin. Two pages give more details:

- [More names for a Kubernetes Service](kubernetes-names.md): the scope of the namespaces, more names, wildcard names
  and the Gateway API.
- [The identity of the caller in Kubernetes](kubernetes-caller-identity.md): the address and the identity of the
  client for the backend of a Service. It is for the developer of a backend too.

## The parts

- **The cluster object** in Magrathea: the name of the cluster, its public signing keys, its scope (the namespaces,
  their groups and their names), and the profile of its devices. An owner or admin makes it with `magrathea admin k8s
  cluster put`.
- **The operator** in the cluster (the Helm chart `magrathea-k8s`): it watches the Services of the class, publishes
  them in Magrathea, makes a proxy for each Service, and writes the state into the status of the Service.
- **One proxy for each Service** (a StatefulSet with one pod): the device of the Service. It accepts TCP connections
  to the ports of the Service on its overlay address and connects them to the Service in the cluster.

The proxy:

- runs Nebula without a network interface (a user-space network stack);
- needs no capability and runs with the Pod Security Standard `restricted`;
- applies a new configuration only when a second server node gives the same configuration, and never an older
  version, as each agent (refer to [Server nodes](server-nodes.md));
- has at most 1024 open connections (all ports together);
- ends a connection without data in both directions for 30 minutes.

The diagram shows how a Service gets into the overlay, and where each check is:

```mermaid
sequenceDiagram
    participant A as Admin
    participant M as Server nodes (with the signers)
    participant O as Operator
    participant P as Proxy pod
    A->>M: Cluster object: signing keys, scope, profile
    Note over M: The voters sign the cluster object
    O->>M: Log in with the ServiceAccount token (TLS: the pins of the chart)
    Note over M: Check the token against the cluster keys<br/>The signer checks it again
    O->>M: Publish a Service: names, ports, groups
    Note over M: Outside the scope: refuse or wait for an admin<br/>The voters sign the publication
    O->>P: Make the proxy with its own ServiceAccount
    P->>M: Enroll: the token and new keys (TLS: the pins of the chart)
    Note over M: The signer checks the token<br/>against the signed cluster object and publications
    M-->>P: Certificate, configuration, manifest chain
    Note over P: Verify the manifest chain<br/>Apply a configuration that two server nodes give
```

The operator and the proxies authenticate with ServiceAccount tokens of the cluster. **They have no long-lived secret
of Magrathea.**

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

You must be an owner or an admin, and you need `kubectl` access to the cluster.

1. Get the issuer and the public keys of the cluster. Magrathea accepts RS256 keys (RSA, 2048 bits or more) and ES256
   keys.

   ```sh
   kubectl get --raw /.well-known/openid-configuration   # the value "issuer"
   kubectl get --raw /openid/v1/jwks > prod-jwks.json
   ```

2. Make a group and a profile for the devices of the cluster. The profile must have strict outbound and no other
   devices: no token and no enrollment through an IdP can use it.

   ```sh
   magrathea admin group create k8s-prod
   magrathea admin profile put -name k8s-prod -groups k8s-prod -strict-outbound -outage-budget 24h
   ```

3. Make the cluster object. The change set is critical, because a cluster makes devices without a person.

   ```sh
   magrathea admin k8s cluster put -name prod -issuer https://kubernetes.default.svc \
     -jwks-file prod-jwks.json -profile k8s-prod -namespace 'tools:db:gitlab*'
   ```

   - `-name`: the cluster label. It is a DNS label, unique in the network, and the subdomain of the names of its
     Services. It does not change.
   - `-issuer`: the `iss` of the ServiceAccount tokens. `-jwks-file`: the public signing keys of the cluster.
   - `-profile`: the profile of the devices of the Services. It does not change.
   - `-namespace`: the scope, one entry for each namespace. Without it, the cluster publishes no Service. The
     entry `tools:db:gitlab*` lets the namespace `tools` use the group `db` and the short names `gitlab*`. Refer to
     [The entries of the namespaces](kubernetes-names.md#the-entries-of-the-namespaces).

4. Check the result. The output has the cluster, the key report and the values of the Helm chart:

   ```sh
   magrathea admin k8s cluster show prod
   ```

### The settings of a cluster object

| Flag | Content | Default |
|------|---------|---------|
| `-name` | the cluster label: a DNS label, unique in the network; the subdomain of the names of its Services. It does not change. | – |
| `-issuer` | the `iss` of the ServiceAccount tokens | – |
| `-jwks-file` | the public signing keys of the cluster | – |
| `-profile` | the profile of the devices of the Services. It does not change. | – |
| `-namespace` | the scope: `<namespace>[:<group>,…[:<short name>,…]][:kind=<kind>][:zone-names=<name>,…][:wildcards=<parent>,…][:identity=<service>,…][:identity-strict=<service>,…]`; `*` for each other namespace. Repeat it. Refer to [The entries of the namespaces](kubernetes-names.md#the-entries-of-the-namespaces). | none: no Service |
| `-zone-name` | a name or pattern in the zone, outside the cluster label, that each namespace of the cluster can use without an approval. Repeat it. | none |
| `-free-label` | a label below the cluster label that the namespaces share (refer to [More names](kubernetes-names.md#more-names-the-annotation-magratheaiohostnames)). Repeat it. | none |
| `-gateway-api` | `on`: the cluster can publish names with the source `route` (the routes of the Gateway API); `off` | `off` |
| `-max-names` | the maximum number of extra names of all Services of the cluster (1 to 10000) | 500 |
| `-audience` | the audience of the tokens; it starts with `magrathea:` | `magrathea:<network ID>` |
| `-operator` | the ServiceAccount of the operator | `magrathea-system/magrathea-operator` |
| `-proxy-namespace` | the namespace of the operator and the proxies | `magrathea-system` |
| `-name-template` | the names below the cluster label: `{svc}.{ns}`, `{ns}-{svc}` or `{svc}` | `{svc}.{ns}` |
| `-publish` | `auto`: a Service in the scope is published at once; `approval`: each one waits for an admin | `auto` |
| `-proxy-keys` | `memory` or `secret` (refer to [The keys of the proxies](#the-keys-of-the-proxies)) | `memory` |
| `-max-services` | the maximum number of Services (1 to 1000); with the addresses of removed proxies that wait for their release, at most two times this number | 100 |

- `-namespace`, `-zone-name` and `-free-label` replace the list. `-no-namespaces`, `-no-zone-names` and
  `-no-free-labels` set an empty list. The other flags change only their value.
- Some settings need a feature gate on all server nodes. `-free-label`, `-gateway-api`, `-max-names`, the options
  `kind=` and `zone-names=` of a namespace, and patterns with more than one label need `k8s/names`. The option
  `wildcards=` needs `k8s/names` and `dns/wildcard`. The option `identity=` needs `k8s/identity` (refer to
  [The identity of the caller](kubernetes-caller-identity.md#the-identity-of-the-caller)). The option
  `identity-strict=` needs `services/identity-cert`.
- The change set of a change has only the given values. It is critical.
- A smaller scope removes the Services, the groups and the names outside it.
- The cluster label is reserved: no user, device, node, WireGuard peer or admin record can have it.

### The cluster object in the network document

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

- The other fields are `operator`, `proxyNamespace`, `nameTemplate`, `maxServices`, `publish`, `proxyKeys`,
  `zoneNames`, `freeLabels`, `gatewayApi` and `maxNames` (the flags of the table above).
- The entry of a namespace can also have `kind`, `zoneNames`, `wildcards`, `identity` and `identityStrict` (the
  option `identity-strict=`).
- A document with `freeLabels`, `gatewayApi`, `maxNames`, or the `kind`, the `zoneNames` or the `wildcards` of a
  namespace needs the feature gate `k8s/names`. The `identity` of a namespace needs the feature gate `k8s/identity`,
  and `identityStrict` needs `services/identity-cert`.
- An entry without `identityStrict` has no strict Service: the plan of the document removes the option of the
  entry.
- The published Services are not in the document: the operator publishes them.

## Install the operator

You need the cluster object, and `git`, `helm`, `kubectl` and `minisign` on your workstation.

1. Show the values of the chart. Copy the values at the end of the output into `values.yaml`. Use the CLI: the web
   GUI in the Android app does not show the values.

   ```sh
   magrathea admin k8s cluster show prod
   ```

2. Download the image digest of the release and its signature from
   [the releases](https://github.com/scm2342/magrathea/releases):

   ```sh
   curl -LO https://github.com/scm2342/magrathea/releases/download/v<version>/magrathea-k8s-image-<version>.digest
   curl -LO https://github.com/scm2342/magrathea/releases/download/v<version>/magrathea-k8s-image-<version>.digest.minisig
   ```

3. Check that the release key signed the digest (the key is also in [Installation](../installation.md)):

   ```sh
   minisign -Vm magrathea-k8s-image-<version>.digest -P RWTKfJh+BtQAflNta1hU8IbuOMJnuGvONiFbWCAJ+yUZm9lJAkMUpGHu
   ```

4. Get the chart from the git tag of the release (`contrib/helm/magrathea-k8s`):

   ```sh
   git clone --branch v<version> https://github.com/scm2342/magrathea
   ```

5. Install the chart into the proxy namespace:

   ```sh
   helm install magrathea-k8s magrathea/contrib/helm/magrathea-k8s -n magrathea-system --create-namespace \
     -f values.yaml --set image.digest=$(cat magrathea-k8s-image-<version>.digest)
   ```

6. Check that the pod of the operator is ready:

   ```sh
   kubectl -n magrathea-system get pods
   ```

The values of the network (the network ID, the fingerprint, the endpoints and the TLS pins of the server nodes) come
from the agent of your device, which checked the manifest chain. They do not come from the server node that answers.
A server node of another network is refused. The values also have the ID of the cluster and the audience.

- Without a digest, the chart renders only with `image.unpinned=true`. **Then the cluster trusts the registry, not the
  release key.**
- The proxies use the same image as the operator. The image is only for `linux/amd64`: the operator and the proxies
  need nodes of that platform.
- When the namespace of the operator is not the proxy namespace of the cluster object, the operator does nothing. It
  logs the error at each comparison. After 15 minutes without a good comparison, its pod is not ready.

### Other values of the chart

| Value | Content | Default |
|-------|---------|---------|
| `namespaces` | the namespaces of the Services: empty is all (a ClusterRole), else a Role in each namespace. With `proxyKeys: secret` the operator also reads the EndpointSlices in `default` (the API server), nothing else there. | `[]` |
| `proxyKeys` | the value `-proxy-keys` of the cluster object | `memory` |
| `resources`, `proxyResources` | the resources of the operator and of each proxy | small |
| `networkPolicy.enabled` | the NetworkPolicy of the operator (ingress only to its health port 8081) | `true` |
| `networkPolicy.egressTo` | limit the egress of the operator to these peers (the API server, the server nodes) | no limit |
| `gatewayAPI.enabled` | the operator reads the Gateways, the GatewayClasses and the routes, and writes Events to the routes (refer to [The Gateway API](kubernetes-names.md#the-gateway-api)) | `false` |
| `gatewayAPI.labels.name`, `gatewayAPI.labels.namespace` | the labels of the gateway controller on the Service of a Gateway | the labels of Envoy Gateway |

### Update the operator

Update the server nodes first. Then update the chart and the image to the same release, with the same values file:

1. Download and check the digest of the new release (steps 2 and 3 of [Install the operator](#install-the-operator)).
2. Get the chart of the new release, and upgrade:

   ```sh
   git clone --branch v<version> https://github.com/scm2342/magrathea
   helm upgrade magrathea-k8s magrathea/contrib/helm/magrathea-k8s -n magrathea-system \
     -f values.yaml --set image.digest=$(cat magrathea-k8s-image-<version>.digest)
   ```

- The operator gives the new image to each proxy. A proxy with `memory` enrolls again (new keys, the same device, name
  and address): each Service has a short interruption.
- The proxies of the older image operate with the updated server nodes until the update. A feature of the new
  release that needs the new proxy waits for it. An example is the identity of the caller: `on (waits: the proxy
  version without the capability device/service-identity-signed)`.

## Publish a Service

Give the Service the type `LoadBalancer` and the class `magrathea.io/lb`. The annotations are optional:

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

When the proxy is ready, the status of the Service has the overlay address (`status.loadBalancer.ingress`) and the
condition `Ready`.

- The operator ignores each Service of another class. It never changes the `spec` of a Service.
- Only TCP ports operate. A UDP or SCTP port gets the condition `ProtocolNotSupported`; the TCP ports of the same
  Service operate.
- Only a Service with a selector is published. A Service without a selector gets `Ready` `False` with the reason
  `SelectorRequired`, because its EndpointSlices can name each address, also outside its namespace.
- The proxy connects to the ClusterIP and the port of the Service. The backend sees the address of the proxy pod as
  the source. To give the backend the address of the client, refer to
  [The PROXY protocol](kubernetes-caller-identity.md#the-address-of-the-client-the-proxy-protocol).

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
| `LimitReached` | a name is over the limit of the names (refer to [More names](kubernetes-names.md#more-names-the-annotation-magratheaiohostnames)) |
| `NodePorts` | the Service has node ports (refer to [Node ports](#node-ports)) |
| `ProtocolNotSupported` | a port that is not TCP, or a value of `magrathea.io/proxy-protocol` that is not `v2` |
| `ProxyProtocolNodePorts` | the Service has `magrathea.io/proxy-protocol` and node ports: a pod or a node can send a false header there |
| `Identity` `True`, reason `Active` | the backend gets the signed identity of each caller (refer to [The identity of the caller](kubernetes-caller-identity.md#the-identity-of-the-caller)) |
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
- A device sees the name of a Service only when the policy lets it reach the Service. The names come from the
  replicated state, so they resolve also when the cluster is not available.

For more names with `magrathea.io/hostnames`, wildcard names and the scope of each namespace, refer to
[More names for a Kubernetes Service](kubernetes-names.md).

## The Gateway API

A gateway controller (for example Envoy Gateway) makes a Service for each Gateway. When you publish this Service, the
host names of the routes of the Gateway can be extra names of the Service. Refer to
[The Gateway API](kubernetes-names.md#the-gateway-api).

## The identity of the caller

The backend of a Service can get the address of the client (the PROXY protocol) and the signed identity of the caller
(the device, the login and the groups). Only an admin permits the identity, with the option `identity=` of a namespace
entry. Refer to [The identity of the caller in Kubernetes](kubernetes-caller-identity.md).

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
- `memory` protects against a person who can only read the Secrets of the cluster, etcd, or its backups. **It does not
  protect against a person who can make a pod or a ServiceAccount token in the proxy namespace: that person can
  enroll as the proxy. Protect the proxy namespace.**
- The certificates of a cluster have a short lifetime (the outage budget of its profile).

## The signing keys of the cluster

Some hosted clusters change their signing keys without the admin. Pin the new keys before the old key goes away:

```sh
kubectl get --raw /openid/v1/jwks > prod-jwks.json
magrathea admin k8s cluster put -name prod -jwks-file prod-jwks.json
```

A token with an unknown key is refused: the operator and the proxies can not log in and enroll until the keys are
pinned.

To see the keys that the cluster uses:

- Each hour, the operator reports the key IDs of the cluster to one server node. Only that node keeps the report, in
  its memory.
- `magrathea admin k8s cluster show prod` shows the report of the node that answers. On another node, and after a
  restart, it shows "none on this node".
- It shows a warning when the cluster has a key that is not pinned. The node then also increases the metric
  `magrathea_security_alerts_total` with the label `k8s_unpinned_key`. A token with an unknown key gives the label
  `k8s_unknown_key`.

## Node ports

By default, Kubernetes gives each Service of the type `LoadBalancer` a node port. **The Service is then also reachable
on each node of the cluster, without the policy of Magrathea.** Set `allocateLoadBalancerNodePorts: false`. The
operator sets the condition `NodePorts` on a Service with node ports.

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

- The review of an approval shows what it publishes: the Service, the names, the ports, the groups and the
  ServiceAccount. When the operator sends a newer request after `show`, the approval with the old hash is refused. The
  web GUI does the same with the request on its page.
- The web GUI has the same functions on the page Kubernetes, and the TUI in its command palette. MCP has
  `list_k8s_clusters` and the proposals `propose_k8s_cluster_put`, `propose_k8s_cluster_remove` and
  `propose_k8s_service_remove`. MCP does not approve a waiting request: a person does it.

The device of a Service has the kind `service`:

- The device lists show its cluster and its Service. The filter `service` (`magrathea admin device list -state
  service`, the state filter of the web GUI and the TUI) shows only these devices.
- The topology view lists them under "Kubernetes Services".
- The Service gives the name and the groups of its device. Thus these changes are refused: a rename of the device, a
  change of its groups, and a change of the device members of a group that adds or removes it.

### Unpublish a Service

- `service remove` does not stop the operator: it publishes each Service of the class `magrathea.io/lb` again. To
  unpublish a Service for good, delete the Service in the cluster or change its type to `ClusterIP`.
- A publication stays when the operator goes away (the chart removed, the cluster deleted). `service list` marks a
  publication as stale when its device was last connected more than 24 hours ago. A device that was never connected
  is not stale. Remove a stale publication with `service remove`.

## Rate limits and alerts

The limits:

- Each server node counts the refused calls of each source address: after 30 in a minute, it answers
  `ResourceExhausted`. Calls with a valid token or session do not count, so a pod with bad tokens does not stop the
  operator behind the same address.
- The operator of a cluster has 120 calls in an hour on each server node. A request that changes only the extra names
  of a Service counts against a second limit: 60 in an hour on each server node.
- Each publication has 6 enrollments in an hour.
- A token is good for one key: the same token with the same keys again is a retry; with other keys it is refused.
- A cluster has at most `-max-services` requests that wait for an approval.
- The key report of the operator has at most 16 key IDs; a cluster with more signing keys gets no key report.

The alerts and the audit events:

- Each refused token increases the metric `magrathea_k8s_tokens_refused_total` (label `cluster`) and writes the audit
  event `k8s.token_refused`.
- A token with a key ID that the cluster object does not pin writes the alert `alert.k8s_unknown_key` (refer to
  [The signing keys of the cluster](#the-signing-keys-of-the-cluster)).
- Each server node writes at most 10 events of each kind in an hour for each cluster.
- Each request of the operator for a Service writes the audit event `k8s.published` with the namespace, the Service
  and the extra names with their sources. `magrathea admin k8s service show` shows the full list of the last request.
- When the names do not fit into the event (4096 bytes), the event has the first names, `names_total` (the number of
  the names), `names_sha256` and `names_cut`. `names_sha256` is the SHA-256 of the full list: each name in the form
  `<name> (<kind> <namespace>/<object>)`, with a line feed between the names.

## Limits

- One replica for each Service.
- Only TCP.
- Without [the identity of the caller](kubernetes-caller-identity.md#the-identity-of-the-caller), the backend does not
  see the device or the user of a client: the PROXY protocol gives only the overlay address.
- The identity of the caller is only as strong as the pod network between the proxy and the backend (refer to
  [The pod network](kubernetes-caller-identity.md#the-pod-network)).
- The identity ends at a gateway: a backend behind a gateway controller (for example Envoy Gateway) does not get it
  (refer to [How a backend gets the identity](kubernetes-caller-identity.md#how-a-backend-gets-the-identity)).
- The cluster DNS (`*.svc.cluster.local`) is not in the overlay; only the published Services are.
- **Tested only with k3s.** A VM test runs the chart in a k3s cluster with one node (Flannel, the Pod Security
  Standard `restricted`). It checks the device and the address of a Service, a connection through a relay, a new
  proxy pod with the same address, and the unpublish after the deletion of the Service. Other distributions and
  hosted clusters are not tested.

## Networks with older server nodes

- `-free-label`, `-gateway-api`, `-max-names`, the options `kind=` and `zone-names=` of a namespace, and patterns with
  more than one label need release 0.51 or later on all server nodes (the feature gate `k8s/names`).
