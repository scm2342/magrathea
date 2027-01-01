# The identity of the caller in Kubernetes

This page tells how the backend of a published Kubernetes Service gets the address of the client and the signed
identity of the caller. It is for the admin of the network and for the developer and the admin of a backend. How to
publish a Service is in [Kubernetes Services](kubernetes.md).

## The address of the client: the PROXY protocol

The backend sees the address of the proxy pod as the source. To give the backend the address of the client, set the
annotation `magrathea.io/proxy-protocol: v2` on the Service.

- The proxy then sends a header of the PROXY protocol version 2 at the start of each connection to the backend, on all
  TCP ports of the Service.
- The header has the overlay address and the port of the client, and the overlay address and the port of the Service.
- Version 1 (text) is not supported.
- The setting is only in the cluster: it gives no access in Magrathea.

**The address is for logs. It is not a control.** These senders can give a false address:

- a pod of the cluster, or a person on a node of the cluster: through a node port, `kubectl port-forward`, or the
  traffic of the node itself, which many NetworkPolicies permit;
- a client of the overlay, when the backend accepts the header but the proxy does not send it (the annotation is
  missing or removed): the client then writes its own header.

An overlay address can also go to another device later, after the old certificates expired.

The order of the changes:

1. To turn it on: first the annotation, then the listener of the backend that requires the header.
2. To turn it off: first the listener, then the annotation.

A rule of the backend by the address is a control only when the proxy is the only sender to its listener:

- an own port for the proxy;
- no node ports (`spec.allocateLoadBalancerNodePorts: false`);
- a policy that also applies to the traffic of the nodes.

A NetworkPolicy for the backend (the pods of the proxies have the label `app.kubernetes.io/name: magrathea-proxy` in
the proxy namespace):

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

The backends of a Service can get the identity of the caller: the device, the login and the groups. It is the same
identity as for the services of a device (refer to
[The identity of the caller](services.md#the-identity-of-the-caller)).

**The option `identity=` of a namespace entry is an admin permission.** Only an admin sets it, with `magrathea admin
k8s cluster put` (critical). The cluster can not set it. An annotation alone does not turn it on.

- The option has the names of the Services, or patterns with `*` (as the short names).
- Only an entry of the kind `services` can have it. A Service of a controller namespace gets no identity.
- It needs all server nodes with the feature gate `k8s/identity`.
- The option `identity-strict=` of the entry has the Services (names or patterns) that get the identity only from the
  table of the callers, never from the certificate of the tunnel. It needs the option `identity=`. Refer to
  [identity: strict](service-identity-modes.md#identity-strict).

### Turn on the identity

You need a backend that verifies the signed header (refer to
[How a backend gets the identity](#how-a-backend-gets-the-identity)). Do the steps in this order:

1. Set the annotation `magrathea.io/proxy-protocol: v2` on the Service.
2. Add the sidecar to the pod of the backend (refer to [A Deployment with the sidecar](#a-deployment-with-the-sidecar)),
   or deploy the backend that verifies the signature.
3. As an admin, add the option `identity=` to the namespace entry. `-namespace` replaces the list: give all entries.

   ```sh
   magrathea admin k8s cluster put -name prod -namespace 'tools:db:gitlab*:identity=gitlab'
   ```

4. Check the state. The line `Identity:` shows `on (active)`:

   ```sh
   magrathea admin k8s service show prod tools/gitlab
   ```

5. Check that the backend refuses false headers (refer to [Test a backend](#test-a-backend)).

Between the steps 2 and 3, the Service has no backend that answers. The pod with the sidecar (and each pod that reads
the ConfigMap `magrathea-identity`) does not start until the operator writes the ConfigMap after step 3.

To turn it off, do the steps in the opposite order.

### The review and the callers

**The review says: the cluster learns the logins and devices of each source that the policy admits to the groups of
these Services, also after a later change of the policy.** It names the groups that the namespace can select, and the
number of the devices in the tables of the callers now.

- The callers of a Service are the sources that the inbound rules of its device admit, also a rule to `any`.
- The groups of a caller are the source groups of those rules.
- A CIDR source, the identity of a service of a device and another proxy are not callers.
- A Service has at most 2000 rows. In the mode `table`, each caller is a row: the review refuses a change that gives
  a Service more callers, and shows a warning for a change that gives it 80 % of the limit or more. In the mode
  `certificate`, only the changed callers and the server nodes are rows, and the review only shows the warning. A
  strict Service is always in the mode `table`. When the rows increase without a change (for example, new devices),
  the Service gets no table, and its state shows `waits`.
- Each change of the field writes the audit event `k8s.identity` with the cluster, the namespace, and the list before
  and after the change.

### The state of the identity

`magrathea admin k8s service show` shows the state in the line `Identity:`: `on (active)`, `on (waits: <reason>)` or
`off`. The reasons for `waits`:

- the feature gate `k8s/identity`;
- the proxy version without the capability `device/service-identity-signed`;
- the Service without the annotation `magrathea.io/proxy-protocol: v2`;
- more callers than the limit.

The mode of the identity is `certificate`, `table` or `strict`, with the reason of the mode `table` (refer to
[The identity of the caller: a row or the certificate](service-identity-modes.md)). MCP shows it in
`list_k8s_clusters` (`identity_mode`, `identity_mode_reason`, `identity_cert_from`).

The web GUI (the page Kubernetes), the TUI (the device tab) and MCP (`list_k8s_clusters`) show the same state. The
operator sets the conditions `Identity` and `IdentityWaitsForProxyProtocol` on the Service (refer to
[The conditions of a Service](kubernetes.md#the-conditions-of-a-service)).

The operator sees a change of the namespace entry at its next full comparison: each 5 minutes, or each 2 minutes while
a ConfigMap `magrathea-identity` exists. Thus the conditions and the ConfigMap can come some minutes after
`magrathea admin k8s service show` shows the new state.

### What the proxy does

- The proxy sends a status report to a server node at each start and after each renewal of its certificate. The
  report has the capabilities `device/service-identity-signed` and `device/service-identity-cert`, the protection of
  its keys (`memory` or `k8s-secret`, refer to [The keys of the proxies](kubernetes.md#the-keys-of-the-proxies)) and
  the annotation.
- A server node records the report of a proxy only with the feature gate `k8s/identity`. A proxy is not an active
  device of the device features.
- The proxy writes the signed header only with the annotation and the table. With the annotation and without the
  table (the state `off` or `waits`), the header has only the addresses.
- The proxy does not keep the table in its Secret (`proxy_keys: secret`). The stored state always has the mode
  `table` with no rows, also when the proxy had the mode `certificate`. After a restart, each caller is `unknown`
  until the proxy has the first configuration that a second server node confirms. This is the secure option.
- In the mode `certificate`, a caller without a row gets the identity of the certificate of its tunnel (refer to
  [The mode certificate](service-identity-modes.md#the-mode-certificate)).
- When a new configuration changes the identity of a caller (a removed row, other groups), the proxy closes the open
  connections of that caller, also when the reload of Nebula fails.
- When the identity turns on for a Service, the proxy renews at once for its first statement.

### The statement of the signing key

The proxy signs the header with its own signing key. A statement of a server node certifies this key (refer to
[the format page](service-identity.md#the-signed-header-on-a-tcp-port)).

- The server node gives the statement with each certificate of the proxy (the enrollment and each renewal), and only
  when a namespace entry permits the identity for its Service (`identity=`).
- At a renewal, the signer of the server node signs it only when a majority of the voters signed the entitlement of
  the proxy with its signing key and its field `service`.
- At an enrollment, the keys come with the ServiceAccount token of the proxy. The signer signs the statement for the
  keys of the first use of a valid token of the publication.
- **One compromised server node can sign each identity for the backend of a publication.** It must get the token of
  the proxy at an enrollment of the proxy at that node. Then it can get the certificate and the statement for its own
  keys.
- Without a statement, the proxy gets its certificate. A renewal without a statement keeps the old statement until
  its end (the end of the earlier certificate). The proxy asks again each 10 minutes, or each minute when no server
  node answers.
- Without a valid statement, the proxy writes the header with only the addresses.

### After a rotation of the node keys

A backend accepts only a statement of a server node of the newest manifest. After `magrathea admin node rotate-keys`,
or after the removal of the server node that signed the statement, each backend with the identity refuses all
connections of the Service (`bad-chain`). This continues until the proxy has a statement of the new manifest and the
backend has the new chain. This is the secure option: a backend does not accept a key that the admin rotated or
removed.

The time:

- The proxy sees the new manifest version in its next answer of the configuration (some seconds), gets the new
  manifest at once, and renews at once for a new statement.
- While a ConfigMap `magrathea-identity` exists, the operator asks for a new manifest each 2 minutes, and writes the
  new chain at once.
- The kubelet brings the changed file of the ConfigMap into the pod (usually within 1 minute). After a refusal with
  `bad-chain`, the sidecar reads the chain file again at once (at most once in 2 seconds).

The interruption is at most about 4 minutes. The counter `magrathea_serviceid_connections_total` of the sidecar shows
it (`bad-chain`), and its end (`accepted`). Do the rotation of the node keys at a time when this is acceptable, except
after a suspected compromise.

## How a backend gets the identity

The proxy writes the signed header of [the format page](service-identity.md#the-signed-header-on-a-tcp-port): the TLV
`0xE0` and the signature `0xE1`. **A backend must verify it. Each pod and each node of the cluster can connect to the
backend and write a header.**

| The backend | Use |
|-------------|-----|
| Each backend that can read the header on a unix socket (Go, C, Python, Rust) | the sidecar `magrathea-serviceid` in the pod of the backend (the default) |
| A Go backend on a TCP port | the package `pkg/serviceid/signed` ([Go](service-identity.md#go-1)) |
| One process in C, Python or Rust on a TCP port (threads or an event loop; no fork after the load) | the C library [libmagrathea-serviceid](service-identity-library.md) on Linux with glibc |
| A backend without a reader of the TLV (for example nginx) | nothing: it gets no useful identity. Do not turn on the identity for it. |
| An HTTP backend behind a gateway controller (for example Envoy Gateway) | nothing: the identity ends at the gateway. The Service of a gateway gets no identity, and the gateway can not give a verified identity to its backends. Publish the backend as its own Service with the sidecar, and do the TLS in the backend ([Envoy and other proxies in front of the backend](#envoy-and-other-proxies-in-front-of-the-backend)). |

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
    Note over P: Compare the certificate with the row of the source<br/>no row, the mode certificate: check the certificate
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
    Note over P: Check the certificate of the client (Nebula)<br/>Check the policy (Nebula firewall)<br/>Compare the certificate with the row of the source<br/>no row, the mode certificate: check the certificate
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

## The sidecar

The sidecar is the command `magrathea-serviceid sidecar` in the image `magrathea-k8s` (the image of the operator and
the proxies, `/bin/magrathea-serviceid`). It runs in the pod of the backend.

- The image is only for `linux/amd64`, and the release has no other build of `magrathea-serviceid`. A pod with the
  sidecar needs a node of that platform (for example `nodeSelector: { kubernetes.io/arch: amd64 }` in the pod
  template).
- It listens on the TCP port that the Service sends to (the `targetPort`).
- For each connection, it verifies the signed header. A header that is not valid closes the connection: the backend
  does not get it.
- After all checks pass, it connects to the unix socket of the backend and checks that the uid of the listener (the
  peer credentials) is `-backend-uid`. Then it writes the header of a unix socket (without `0xE1`) with the identity,
  and copies the data in both directions.
- The backend reads the header as on a host (refer to
  [The check of the sender](service-identity.md#the-check-of-the-sender)). It admits only the uid of the sidecar.
- The sidecar does not start when its own uid is the uid of the backend: the backend could not tell the sidecar from
  itself.

**The values of `-network` and `-service` are literal in the pod template.** Do not take them from a ConfigMap or from
another object that a person can change without the right to change the pod template. The sidecar verifies the chain
with the pin. A person who can set the pin can also set an own chain, and the sidecar then accepts each identity of
that person.

- `magrathea admin k8s service show` prints the block with the two values.
- The fingerprint comes from the agent of your device (it checked the manifest chain). It is the same value as
  `fingerprint` of `magrathea admin k8s cluster show`.

| Flag | Content | Default |
|------|---------|---------|
| `-listen` | the TCP address that the Service sends to, for example `:8443` | necessary |
| `-backend` | the unix socket of the backend: `unix:<absolute path>` | necessary |
| `-backend-uid` | the uid of the backend: the sidecar writes only to a listener of this uid | necessary |
| `-network` | the network fingerprint (64 hex digits): the pin. Write it into the pod template | necessary |
| `-service` | the field `service`, `<service>.<namespace>.<cluster>`. Write it into the pod template | necessary |
| `-chain` | the chain file: the key `chain` of the ConfigMap, as a volume | necessary |
| `-health` | the address of the health port: `/healthz` for the probes of the kubelet, `/metrics` for the counters | none |
| `-max-pending` | the maximum number of connections that wait for their header; one source address gets at most a quarter of them. A connection over a limit is closed at once | `256` |

The checks of the sidecar:

- The header must come within 10 seconds after the connect, else the sidecar closes the connection (`bad-header`).
- Each 10 seconds, and at once after a refusal with `bad-chain` (at most once in 2 seconds), the sidecar reads the
  chain file again. When the file changed, it verifies the new chain from the pin. A chain that is not valid does not
  replace the old chain: the log has the error.
- With a loopback address in `-listen` (a sidecar [on the host of the proxy](service-identity.md#the-sidecar)), the
  sidecar also refuses a header for another address and a header from before its start.
- The sidecar has no setting for permitted source prefixes: in the pod, the source of the connection is the proxy
  pod.

The log and the metrics:

- The log line of a refused connection has the reason code (refer to
  [The checks of the reader](service-identity.md#the-checks-of-the-reader)) and the remote address. For `clock` it
  has the skew, and for `src-mismatch` the signed source. It never has a field of the TLV `0xE0`.
- The log has at most 5 lines of one reason in a minute. The next line gives the number of the lines that were left
  out (`not_logged`).
- `/metrics` has the counter `magrathea_serviceid_connections_total` with the label `result`:
  - `accepted`, and each reason code;
  - `limit`: more connections than `-max-pending`, or than a quarter of it from one source address. Many of them from
    one address that is not a proxy are a sign of an attack;
  - `backend-unavailable`: no connect to the socket;
  - `backend-uid`: the listener has another uid;
  - `chain-refused`: a new chain file that is not valid.

### The ConfigMap magrathea-identity

The operator writes the ConfigMap `magrathea-identity` in each namespace with a Service whose identity is `on`. It has
only the key `chain` (the chain file).

- The operator writes it after each change of the manifests or of the Services, and again at each resync.
- Each Service with the identity owns it: Kubernetes removes it with the last of them. The operator also removes it
  when no Service of the namespace has the identity.
- The ClusterRole (or the Role of each namespace) of the operator permits `get`, `patch`, `update` and `delete` on
  this ConfigMap only, and `create` on ConfigMaps. Kubernetes can not limit `create` to a name.
- **The sidecar verifies the chain from the pin in the pod template. A person who changes the ConfigMap can only cause
  a refusal, or give an older chain.** The pin is a part of the configuration of the backend: keep the pod template
  under the same control as the backend.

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

### The NetworkPolicy of the sidecar

This NetworkPolicy admits only the proxies of the Services of the namespace `tools` to the port of the sidecar (refer
to [The pod network](#the-pod-network); tested on k3s). The kubelet sends the probes from the node: on k3s they pass
without a rule. With another network plugin, check that the pod stays ready.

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

### The backend in Go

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

## The pod network

**The signature proves the header, not the data after it.** Thus the identity is only as strong as the pod network
between the proxy and the backend: a pod or a node on that path can send the signed header of a caller without a
change, and then change the data after it. Before you turn on the identity for a Service:

- Use a network plugin (CNI) that checks the source address of each pod: a pod can not send packets with the address
  of another pod, or answer ARP and NDP requests for it. A plain bridge (for example flannel with `cni0`) does not
  stop a pod with `NET_RAW` on the same node as the backend or the proxy.
- Remove `NET_RAW` from all pods in the namespace of the backend and in the proxy namespace: use the Pod Security
  Standard `restricted` (the label `pod-security.kubernetes.io/enforce: restricted` on the namespace), which permits
  no capability except `NET_BIND_SERVICE`.
- Give the port of the sidecar a NetworkPolicy that admits only the proxies of the Services of this namespace (refer
  to [The NetworkPolicy of the sidecar](#the-networkpolicy-of-the-sidecar)). This is a second control: the other pods
  can not send headers, and they can not take the places of the connections that wait for their header.
- When the data after the header needs protection on the pod network, use TLS from the client to the backend. The
  proxy forwards TCP, and the backend does the TLS.

**TLS with only a server certificate does not protect the identity.** A pod or a node on the path can send the signed
header of a caller, and then start its own TLS session in place of the TLS of the client. The backend then gives the
requests of that session to the caller. Only the controls above stop this, or a client authentication in the TLS or in
the application (a client certificate, a login). For a backend where a false caller does much damage, use such a
client authentication too.

## Envoy and other proxies in front of the backend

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
- **An Envoy that only forwards the bytes** (a `tcp_proxy` without TLS and without the PROXY protocol on its
  listener), published as its own Service with the identity. This is not tested. Use the Service of the backend when
  you can.
  - The proxy pod signs for the Service of Envoy, and the field `service` of the policy of the backend is the name of
    that Service.
  - Envoy gives the signed header to the backend without a change, but the backend sees the address of an Envoy pod,
    not the signed source. The sidecar refuses this (`src-mismatch`): it has no setting for a permitted source prefix.
  - A backend with the Go package or the C library can permit the addresses of the Envoy pods as source prefixes; the
    reader then accepts each header one time.
  - Pod addresses change: a prefix that covers them can also cover other pods. Each pod in the prefix that gets a
    header can use it one time at the backend.
- **The proxy of a service mesh in the pod of the backend** (for example the Envoy of Istio) gets the connection before
  the sidecar `magrathea-serviceid`, and then connects to it from its own address: the sidecar refuses it
  (`src-mismatch`). Exclude the port of the sidecar from the inbound capture of the mesh (for Istio, the pod annotation
  `traffic.sidecar.istio.io/excludeInboundPorts`), so that the connection of the proxy pod goes directly to the
  sidecar. This is not tested.
- A proxy that reads the PROXY header and writes a new one must copy the address block and both TLVs byte for byte,
  because the signature covers them. This is not tested (refer to
  [Another proxy in front of the backend](service-identity.md#another-proxy-in-front-of-the-backend)).

## Test a backend

`magrathea-serviceid probe` sends headers that a correct backend refuses. Run it from a pod that can connect to the
backend, for example with the image `magrathea-k8s`. With the NetworkPolicy of the sidecar, run it before you apply
the policy, or add a rule for the probe pod.

```sh
kubectl -n tools run probe --rm -it --restart=Never --image=ghcr.io/scm2342/magrathea-k8s@sha256:<digest> \
  --command -- /bin/magrathea-serviceid probe -network <fingerprint> -service gitlab.tools.prod <pod IP>:8443
```

The output:

```
The probe of 10.244.2.9:8443 (the service gitlab.tools.prod):
  a header without the TLV 0xE1: refused (correct)
  a bad signature: refused (correct)
  an old time (10 minutes): refused (correct)
  a statement that no server node signed: refused (correct)
The backend refused each false header.
```

- For each header, the probe reports `refused (correct)` when the backend closes the connection within the wait time
  (`-wait`, default 3 seconds), else `ACCEPTED: the backend does not verify`.
- The exit code is 0 when the backend refused each header, 1 when it accepted one, 2 for an error.
- The caller in the headers of the probe is the device `magrathea-probe` of the login `magrathea-probe`. A backend
  that accepts a header logs this identity.
- The probe has no key of the network. A verifier checks the chain first, so the sidecar counts the header without
  `0xE1` as `no-signature` and the other three as `bad-chain`.
- **Magrathea can not see from outside whether a backend verifies the header.** Only the probe in the cluster can show
  it.

### Test headers for a backend or a reader

`magrathea-serviceid testheader -out <folder>` writes headers for the tests of a backend or of a reader, with the
keys of a test network:

| File | Content |
|------|---------|
| `chain` | the chain file of the test network |
| `NN-<name>` | one header for each case: a valid header, and a header for each reason code except `replay` |
| `cases.json` | the network, the service, the time, and for each case its name, its file, the reason code that a reader gives (`""` for a valid header) and the remote address of the connection |

- **The keys of the test network are public.** A reader accepts the test network only with an explicit test setting
  (in Go: `TestAnchor` of `signed.Policy`). Do not use it for a real backend.
- The headers are valid for 30 seconds: write them just before the test.
- `magrathea-serviceid` is only in the image `magrathea-k8s` (amd64). To run `testheader` on a workstation or in a
  CI job with Docker (not tested):

  ```sh
  mkdir headers
  docker run --rm --user "$(id -u)" -v "$PWD/headers:/out" --entrypoint /bin/magrathea-serviceid \
    ghcr.io/scm2342/magrathea-k8s@sha256:<digest> testheader -out /out
  ```
