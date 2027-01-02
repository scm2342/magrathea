# Workload classes

A workload class is a group of instances of one application, each with Nebula and a small agent in its own process.
Each instance is a device of the class: it has its own overlay address, keys and certificate, and it only accepts
connections. The application needs no root, no TUN device and no agent on its host. There are two ways to run an
instance:

- [The C library libmagrathea-embed](workload-library.md) in the process of the application: for a server that
  accepts its own connections.
- [magrathea workload run](workload-run.md): for an executable or a script. The command starts one process of it for
  each connection, with the identity of the caller in its environment.

An owner or admin makes the class and the tokens with which new instances enroll.
Use a class when the application can not run with the agent on its host. Else use a
[service of a device](services.md), or for a Kubernetes Service, [Kubernetes Services](kubernetes.md).

## The parts

- **The class**: its name, the profile of its instances, the maximum number of instances, the longest lifetime of
  its tokens, the option `identity`, and the state (`active` or `suspended`).
- **The profile of the class**: make a new profile for each class. It gives the groups, the certificate lifetime and
  the outage budget of the instances.
- **The groups of the profile are destination-only**: a policy rule can admit callers to them, but not use them as
  a source.
- **The tokens of the class**: a token is a secret with which an instance enrolls. A class token is not a join
  token.

[The rules of a class](#the-rules-of-a-class) has all limits.

## Make a class

You need the role owner or admin.

1. Make a group and a profile for the instances. The profile must have strict outbound:

   ```sh
   magrathea admin group create app
   magrathea admin profile put -name app -groups app -strict-outbound -outage-budget 24h
   ```

2. Make the class. It has the [risk class](changes.md#risk-classes-and-approvals) critical: the class makes devices
   without a person.

   ```sh
   magrathea admin workload class put -name app -profile app -max-instances 10
   ```

3. Admit the callers in the policy, with a group of the class as the destination:

   ```text
   allow from group:staff to group:app tcp/443
   ```

4. Make a token for the instances (refer to [Tokens](#tokens)). A class with a Kubernetes ServiceAccount needs no
   token (refer to [Enroll with a Kubernetes ServiceAccount](#enroll-with-a-kubernetes-serviceaccount)).
5. Check the result: `magrathea admin workload class list` shows the class with the state `active`.

The flags of `magrathea admin workload class put`:

| Flag | Content | Default |
|------|---------|---------|
| `-name` | the name of the class, a DNS label. It does not change. | – |
| `-profile` | the profile of the instances. It does not change. | – |
| `-max-instances` | the maximum number of instances that are not revoked, 1 to 1000 | 10 |
| `-token-lifetime` | the longest lifetime of a token of the class, at most `30d` | `24h` |
| `-identity` | `on`: the library gives the identity of the caller to the application | `off` |
| `-identity-strict` | `on`: [`identity: strict`](service-identity-modes.md#identity-strict), the identity only from the table of the callers; needs `-identity on`. `-identity off` turns it off too. | `off` |
| `-k8s-cluster`, `-k8s-namespace`, `-k8s-service-account`, `-k8s-service-account-uid` | a Kubernetes ServiceAccount whose tokens enroll instances (all four, or none) | none |
| `-no-k8s` | remove the binding to a ServiceAccount | – |

A change gives only the flags that change: the class keeps the other values.

## Tokens

```sh
magrathea admin workload token create app
```

The command prints the join text with the token (with the API endpoints of all server nodes). Give it to the
application, and keep it secret. The defaults: one use, and the token lifetime of the class.

- `-uses N`: the number of enrollments (1 to 1000). A token with more uses is a long-lived secret: each person who
  has it can enroll an instance until the end of the token or the maximum of the class. The review of such a token is
  high; with one use it is medium.
- `-instance <name>`: a fixed name of the instance (a slot). Each enrollment with the token enrolls into the same
  device with new keys, and the old keys of the device end: the application can enroll again after the loss of its
  key directory. When an instance with this name exists, the holder of the token takes its name, its address and its
  groups: the review is high and says it.
- `-valid <duration>`: a shorter validity than the token lifetime of the class.

When the token waits for an approval, the value stays on the device that made it. After the approval, `magrathea
admin token show <token ID>` on that device gives the join text. MCP proposes a token the same way: the AI never gets
the value.

`magrathea admin workload class show app` lists the open tokens (not revoked, not expired, not used up).
`magrathea admin workload token revoke app <token ID>` revokes one (risk low).

## Enroll with a Kubernetes ServiceAccount

The instances of a class with a ServiceAccount enroll with their ServiceAccount token, not with a token of the class.

You need a Kubernetes cluster of the network (refer to [Kubernetes Services](kubernetes.md)). The namespace must not
be the namespace of the proxies, and the ServiceAccount must not be the operator. A cluster that a class names can
not be removed.

1. Bind the class to the ServiceAccount with the four flags `-k8s-cluster`, `-k8s-namespace`, `-k8s-service-account`
   and `-k8s-service-account-uid` of `magrathea admin workload class put`.
2. Make the join text of the class, and put it into the configuration of the application:

   ```sh
   magrathea admin workload class join -out app.mgjoin app
   ```

**In the ServiceAccount mode, one compromised server node can enroll an instance of the class with a key of its
own, and get the traffic to the shared name of the class.** The reason: one server node checks the ServiceAccount
token, and the other nodes trust its signed statement of the check. With a token of the class, one node can not do
this: the state has only the hash of the token, and all nodes check the proof of the token.

The join text:

- It has no token and is not a secret.
- It names the API endpoints of all server nodes, so that a pod enrolls also while one node is stopped. An instance
  tries the endpoints of its join text first, then the other nodes of the verified network.
- The default validity is `365d` (`-valid`, at most 3 years). After its end, a new instance does not enroll: the
  library gives the error "the join text ended at <time>". Put a new join text into the configuration before the
  end.
- An instance with a valid certificate in its key directory does not need the join text to start.
- The server nodes record each join text in the audit log.
- A class without a ServiceAccount has no join text: its instances join with a token of the class.
- The agent of a device refuses the join text of a class.

The ServiceAccount mode is not tested in a Kubernetes cluster: only the unit tests of the server nodes check it. The
test of the library in a VM uses a token of the class.

## What the application sees

Each instance runs Nebula in the process of the application, also without the option `identity`. At each tunnel
Nebula gets the certificate of the caller (the device name with the login, and all groups of the device) and the
underlay address of the caller (its public IP address and port, or the address of a relay). **The operator of the
application can read them, as on each other Nebula host.** The option only adds the identity through the API of the
library (and the table of the admitted users before a connection). The privacy page says this for the users.

With `-identity on`, `magrathea admin workload class list` shows the effective identity of the caller after the
option: `on (active; …)`, or `on (waits: more callers than the limit; …)` when an instance has more than 2000 rows
and gets no table (refer to [The state of the identity](service-identity.md#the-state-of-the-identity)). The
mode follows the state, for example `on (active; mode certificate)`.

After the [warm-up](service-identity-modes.md#when-a-host-gets-the-mode-certificate) of the network, an instance with
the capability `device/service-identity-cert` gets the mode `certificate`: it has rows only for the changed callers
and the server nodes, and it takes the identity of each other caller from the certificate of the tunnel. The option
`-identity-strict on` keeps the mode `table` with a row for each caller. Refer to
[The identity of the caller: a row or the certificate](service-identity-modes.md).

## The enrollment

An instance enrolls through the API of a server node, and the state machine on all voters checks the enrollment
again. The diagram shows where each check is:

```mermaid
sequenceDiagram
    participant A as Application with the library
    participant N as Server node
    participant R as Voters (Raft, quorum)
    participant S as Signer of the node
    A->>A: verify the manifest chain from the fingerprint, and the join text
    A->>N: the enrollment: the new keys, and a class token with its proof or a ServiceAccount token
    N->>N: check the token, its proof and the rate limits (ServiceAccount: a token of the ServiceAccount of the class)
    N->>R: ENROLL_WORKLOAD (ServiceAccount: with the statement of the signer of the node)
    R->>R: check again: the class is active, the token is open, its uses, the maximum of instances
    R-->>N: the device of the instance
    N->>S: the certificate (the signer needs the signatures of the voters on the entitlement)
    S-->>N: the certificate
    N-->>A: the certificate, the manifests and the configuration
    A->>A: check the certificate (the key, the CA, the time), then start Nebula
```

The enrollment needs the quorum: no server node queues it. An unknown class token does not go into the Raft log.
The state machine checks the class, the token and the maximum again, and the signer of a node signs the certificate
only with the signatures of the voters on the entitlement of the instance.

## The shared name

`<class>.<zone>` has the addresses of at most 16 instances of each family (IPv4 and IPv6): the instances with the
newest certificate. An instance that does not renew goes out of the name first. Each instance also has its own name
`<instance>.<class>.<zone>`. A device gets only the addresses of the instances that its rules reach.

- The resolvers of Magrathea (the server nodes, the agents and the Android app) give the addresses in another order
  in each answer (round robin).
- The name is not a load balancer, and it does not know which instances run. A client can sort the addresses itself
  (glibc sorts them as in RFC 6724), and caches keep an answer for its TTL. A client that tries an address of an
  instance that stopped waits for its connect timeout, then tries the next address.
- An instance that stopped without `leave` stays in the name until its end:
  - Keys only in memory: the end of its last certificate, plus the outage budget of the profile, plus one hour.
  - A key directory: the end of its last certificate, plus one more certificate lifetime.

## Suspend, resume and remove

- `magrathea admin workload class suspend app` (risk low): no new instance enrolls, and no instance gets a new
  certificate (no renewal, and no other path). The current certificates of the instances stay valid until their end.
  When the class stays suspended, the instances end as an instance that stopped (above). After a resume, they must
  enroll again. The review says when the first and the last instance go.
- `magrathea admin workload class resume app` (risk high).
- `magrathea admin workload class remove app` (risk critical): it revokes all instances and removes the tokens of the
  class. The profile and the groups stay. The review shows the number of the instances and their names (at most 20).

An instance removes itself with `magrathea_embed_leave` of the library or with `magrathea workload leave`: its device
is removed, and it leaves the shared name.

To revoke one instance, revoke its device (`magrathea admin device revoke <name>`). The revocation lasts:

- An instance of the ServiceAccount mode: its pod does not enroll again with its ServiceAccount token. A new pod of
  the same ServiceAccount enrolls. To stop the application, stop its pods or suspend the class.
- The open tokens with the fixed name of the instance are revoked too.
- The class token that enrolled the instance is revoked too, when it is still open (a token without a fixed name
  with uses left). The other instances of that token keep their certificates; the review says how many there are.

The web GUI has the same functions on the page **Workloads**, and MCP has the tools `list_workload_classes` and
`propose_workload_class_put` to `propose_workload_token_revoke` (refer to [MCP](mcp.md)).

## Monitoring

The device lists of all frontends show each instance with its class and the place of its keys (`memory`, `file` or
`encrypted`); the state filter `service` selects the instances. The column "last seen" and the live paths show an
instance as each other device. `magrathea admin topology`, the page Topology of the web GUI and MCP `get_topology`
list the instances of each class.

Each server node gives the instances, the maximum and the uses left of the open tokens of each class as metrics
(refer to [Monitoring](monitoring.md)). The alert `MagratheaWorkloadClassFull` starts when a class has its maximum
of instances for 15 minutes. The alert `MagratheaWorkloadTokenUsedUp` starts when a valid token with more than one use
is used up and no other open token of the class has uses left. A used token with one use is the usual case and gives
no alert. Refer to the runbook [A workload class is full or its token is used
up](runbooks-devices.md#a-workload-class-is-full-or-its-token-is-used-up).

## The network document

The network document has the classes in `workloadClasses`, with the profile and the cluster by name (refer to
[The network configuration as a document](config.md)). The defaults (`maxInstances: 10`, `tokenLifetime: 24h`,
`identity: false`) are not in the document:

```yaml
workloadClasses:
  app:
    profile: app
    maxInstances: 3
  billing:
    profile: billing
    identity: true
    kubernetes: {cluster: prod, namespace: billing, serviceAccount: api, serviceAccountUid: 6f1c2d34-1b2a-4c5d-9e8f-0a1b2c3d4e5f}
```

- `identityStrict: true` is the option `identity: strict` of the class (refer to
  [identity: strict](service-identity-modes.md#identity-strict)). A class without the key is not strict.
- The tokens and the state (`active` or `suspended`) are not in the document: make and revoke tokens, and suspend
  and resume a class, with the commands above.
- A class that is not in `workloadClasses` is removed (a deletion): its instances are revoked.

## The rules of a class

Magrathea refuses a change that breaks one of these rules.

- **The name**: the name of the class is a label of the overlay zone (refer to [The shared name](#the-shared-name)).
  No user, device, server node or other name can have it, and no name of a Kubernetes Service is at or below it. A
  new class can not take the label of a name of a Kubernetes Service.
- **The profile**: it must have strict outbound, and no lighthouse, relay or gateway flag. It has no join token and
  no device that is not an instance of the class.
- **The groups of the profile**: no user, other device, server node, other profile or IdP can have them.
- **The instances**: the class gives the name and the groups of each instance. An instance has no device groups. A
  change set that gives it device groups, a group membership or another name is refused. An instance is not the host
  of a service of a device or of a WireGuard bridge.
- **The tokens**: the enrollment of a device refuses a class token, and the enrollment of an instance refuses a join
  token. The state keeps only the hash of the value. The join text of a token starts with `MGJ1:`, as the join text
  of a device.

## Networks with older server nodes

- A document with `workloadClasses` needs release 0.58 or later on all server nodes. A document with the key
  `identityStrict` needs the feature gate `services/identity-cert`.
- The revocation of the class token with an instance needs all server nodes with release 0.59.
