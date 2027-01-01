# The identity of the caller: a row or the certificate

The proxy of a service of a device gives the backend the [identity of the caller](service-identity.md). The proxy of
a [Kubernetes Service](kubernetes-caller-identity.md) and the library in an instance of a
[workload class](workloads.md) do the same. Each finds the identity on one of two paths: a row of the configuration of
the host, or the certificate of the tunnel. The mode of the service selects whether the second path is open. Read this
page to understand the mode of a service, the warm-up, and the option `identity: strict`.

The flowchart shows the decision for one connection, and where each check is:

```mermaid
flowchart TD
    R{Rows for the source address?} -- one row --> C{The certificate agrees with the row: name, key, login?}
    C -- yes --> I1[The identity of the row: its groups that the certificate also has]
    C -- no --> U[kind unknown]
    R -- two or more --> U
    R -- none --> M{The mode certificate?}
    M -- no --> U
    M -- yes --> K{The checks of the certificate}
    K -- all pass --> I2[The identity of the certificate: its groups of the audience]
    K -- one fails --> U
```

## The mode table

The host gets one row for each caller that a rule of the service admits, with its Nebula key. Each caller without a
row is `unknown`. The list has at most 2000 rows (refer to [The limit](service-identity.md#the-limit)).

## The mode certificate

The host gets rows only for these sources:

- a caller whose rights became smaller: a removed group, another name or login, another key, a removal, a revocation,
  a suspension, a lapse or a restriction of the device. The row stays until each old certificate of the caller has
  ended: approximately 3 days with the defaults, approximately 31 days with `max_replica_staleness` off. A removed
  group gives a row only in the services whose audience has the group;
- each server node, each unmanaged device and each device with an unsafe network (a subnet gateway or an exit node);
- a host number of an IP pool lease of a server node that no device holds now.

A row is the row of the mode `table` for its address. A source that the mode `table` has no row for gets a row with
only its address: it is `unknown`. Thus a row never gives more than the mode `table`.

A caller without a row gets its identity from the certificate of the tunnel only when all of these checks pass:

- The certificate has the group `mg:member`, and no other system group (`mg:`).
- The name of the certificate is `<device>.<login>.<zone>` with exactly one group `u:<login>`, or `<device>.<zone>`
  without `u:`. The zone is the zone of the network.
- The source address is an address of the certificate, not an address of its unsafe networks.
- The host number of the source is not in an IP pool lease of a server node.
- A rule of the service admits the certificate: a rule with a group of the certificate, with its name, or to `any`. A
  source that only a rule with a CIDR admits stays `unknown`.
- For the audience `own` without the option `identity`: the login of the certificate is the login of the host.

The groups of the identity are the groups of the certificate that the audience of the service names.

These sources stay `unknown` in the mode `certificate`:

- A device that a server node enrolled from its IP pool lease (the local queue, without a quorum). After the server
  nodes record it, it has a row with its key until its first certificate has ended.
- A source behind a subnet gateway or a WireGuard bridge.

**The key.** On the path of the certificate, the proxy does not compare the key of the certificate with a recorded
key. A person with the key of a CA of a server node can make a certificate for each login and each group of the
audience. The firewall of each host has the same trust in that certificate. For a service with a high damage, use
[`identity: strict`](#identity-strict).

## When a host gets the mode certificate

A host gets the mode `certificate` for a service only when all of these are true:

- All server nodes have the feature of the gate `services/identity-cert`.
- The warm-up after the gate has ended (below).
- The host reports the capability `device/service-identity-cert`: the agent of the host, the proxy of a Kubernetes
  Service, or the library in an instance of a workload class.
- The service is not strict ([`identity: strict`](#identity-strict)).

Else the host gets the mode `table`. An agent, a proxy or a library without the capability ignores the mode, and it
uses the rows as a table: each caller without a row is `unknown`. This is the safe direction.

- A workload class has one mode for each instance. The class shows the mode `certificate` only when each instance has
  it, else the mode `table` with the reason of an instance.
- The proxy of a Kubernetes Service and an instance of a workload class do not keep the rows and the mode in their
  stored state. After a restart without a server node, they use the mode `table` with no rows: each caller is
  `unknown` until the first configuration that a second server node confirms.

**The warm-up.** The state of the network does not show each old certificate from before the gate. Thus the hosts
keep the mode `table` until each certificate from before the gate has ended: approximately 31 days plus the longest
lifetime of a certificate of a device with an agent, after the gate. A restore from a backup starts a new warm-up of
the same length. During the warm-up, a service over the limit stays `on (waits: more callers than the limit)`.

A network with only unmanaged devices gets no gain from the mode `certificate`: an unmanaged device always has a row.

## See the mode

MCP shows these fields: `list_services` for each identity of a service, `list_k8s_clusters` for each Service, and
`list_workload_classes` for each class:

| Field | Content |
|-------|---------|
| `identity_mode` | `certificate`, `table` or `strict` (empty: off) |
| `identity_mode_reason` | the reason of the mode `table`: `gate` (a server node lacks `services/identity-cert`), `warm-up` or `capability` (the agent, the proxy or the library of an instance is too old) |
| `identity_cert_from` | the end of the warm-up |

## identity: strict

The option `identity: strict` gives the host the mode `table` for the service, also after the warm-up and with the
capability. Each caller then needs a row with its key. Use it for a service with a small audience and a high damage.
These objects have the option:

| Object | Where | Needs |
|--------|-------|-------|
| a service of an admin | `identity_strict` of `PutService` in the admin API | the option `identity` |
| an offer | `identity_strict` of `PutServiceOffer` in the admin API | the option `identity` or the audience `own` |
| a workload class | `identity_strict` of `PutWorkloadClass` in the admin API | the option `identity` |
| a namespace entry of a Kubernetes cluster | the option `identity-strict=<service>,…` of the entry (`magrathea admin k8s cluster put -namespace`) | the option `identity=` |

- Each needs the feature of the gate `services/identity-cert`.
- A service of a device is strict when one offer of its host is strict.
- A Kubernetes Service is strict when a name or a pattern of `identity-strict=` of its namespace entry matches it. An
  entry without the option `identity-strict=` in `magrathea admin k8s cluster put` keeps its current value; an empty
  option (`identity-strict=`) removes it.
- The review text says that the host learns the logins, the devices and the keys of each source.
- The review refuses a change set that gives a strict service more callers than the limit: a service that becomes
  strict, or a change that adds callers to a strict service.
- MCP shows the option: `identity_strict` in `list_services`, `list_k8s_clusters` and `list_workload_classes`.
- A change of a workload class with `magrathea admin workload class put` keeps the option. `-identity off` removes it.

To stop it, set the option `identity_strict` to false in a new `PutService`, `PutServiceOffer` or `PutWorkloadClass`,
or give the namespace entry without a Service in `identity-strict=`.
