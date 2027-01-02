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

- The certificate has the group `mg:member`, and no other system group (`mg:`) except one group `mg:epoch-<n>` of
  an [identity epoch](#the-identity-epoch).
- The name of the certificate is `<device>.<login>.<zone>` with exactly one group `u:<login>`, or `<device>.<zone>`
  without `u:`. The zone is the zone of the network.
- The source address is an address of the certificate, not an address of its unsafe networks.
- The host number of the source is not in an IP pool lease of a server node.
- A rule of the service admits the certificate: a rule with a group of the certificate, with its name, or to `any`. A
  source that only a rule with a CIDR admits stays `unknown`. The group of an epoch entry counts only when the
  certificate has the epoch of the entry or a higher one.
- For the audience `own` without the option `identity`: the login of the certificate is the login of the host.

The groups of the identity are the groups of the certificate that the audience of the service names, without the
group of each epoch entry whose epoch the certificate does not have.

These sources stay `unknown` in the mode `certificate`:

- A device that a server node enrolled from its IP pool lease (the local queue, without a quorum). After the server
  nodes record it, it has a row with its key until its first certificate has ended.
- A source behind a subnet gateway or a WireGuard bridge.

**The key.** On the path of the certificate, the proxy does not compare the key of the certificate with a recorded
key. A person with the key of a CA of a server node can make a certificate for each login and each group of the
audience. The firewall of each host has the same trust in that certificate. For a service with a high damage, use
[`identity: strict`](#identity-strict).

## The identity epoch

A removal of a group from many devices (for example SCIM removes a group from 3,000 users) gives a row for each of
these devices. When the rows of a service in the mode `certificate` are more than the limit, the server nodes start an
identity epoch of the group. The sequence diagram shows the start and the renewals:

```mermaid
sequenceDiagram
    participant L as Leader
    participant S as State of the server nodes
    participant A as Agent of a device that keeps the group
    participant P as Proxy of the service
    L->>S: start an epoch of the group (at most one each round)
    S->>S: check the condition with the state, take the next epoch number N
    S->>A: the groups of the certificate now have mg:epoch-N
    S->>P: one entry "the group only from a row or with an epoch of N or higher" in place of the rows
    P->>P: close the open connections whose identity changed
    A->>S: a new certificate after a random delay of up to 10 minutes
```

**The condition.** The state of the server nodes checks it, not the leader. It counts only the reductions of the group
after the start of its last epoch. It accepts the epoch when one of these is true:

- the group has 500 or more of these reductions;
- the group has the most of these reductions of all groups (then the first name), and more than 1,000 devices, tokens
  or leases have a reduction.

There is no second epoch of the same group in one hour. All times are the time of the state.

**The devices.** Each device with an agent that keeps the group gets the epoch N: the system group `mg:epoch-N` in its
certificate. A device that gets the group while the entry is there gets N too. Unmanaged devices, the devices of
Kubernetes Services and the instances of a workload class get no epoch: they always have their rows, or they are never
a caller on the path of the certificate. A device keeps its largest epoch, also after the end of the entry. The group
editors do not show `mg:epoch-` groups, and no rule of the policy can name one.

**The entry.** The configuration of the host has the entry only while the rows are more than the limit without it.
The entry replaces only the rows of the reductions of the group from before the start of its epoch. A device that
loses the group after the start gets its own row. When these new rows are more than the limit again, the server nodes
can start the next epoch after one hour. The entry ends with the last reduction that it replaces, and not before one
hour after its start.

**The record.** No person starts an epoch. The state of the server nodes writes the audit event `identity.epoch`: the
node that started it, the group, the number N, the devices that keep the group (they renew), the reductions that the
entry replaces, and the end of the entry. The metric `magrathea_identity_epochs_total{group}` counts the epochs.

**The gap until the renewal.** From the start of an epoch until its renewal, a device that keeps the group is a caller
without the group: its certificate does not have the epoch yet. An open connection of such a device closes at the
start; a connection that it opens before its renewal keeps "no group" until the connection closes, also after the
renewal. The proxy gets no signal of a new certificate of a peer, so it checks the identity of an open connection
again only after a new configuration. An agent renews at most 10 minutes after the start.

**A reduction of whole devices** (for example many revocations, the idle limit or a deadline of a document) has no
entry. The identity waits (`on (waits: more callers than the limit)`) until the rows end.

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
lifetime of a certificate of a device with an agent, after the gate. During the warm-up, a service over the limit stays
`on (waits: more callers than the limit)`.

**The warm-up after a restore.** A restore from a backup, and a recovery without the other voters (`magrathea server
recover -from-local`), start a new warm-up. When the network permits [unmanaged devices](unmanaged-clients.md), it is
longer: approximately 31 days plus the longest lifetime of an unmanaged device (for example 121 days with a lifetime
of 90 days). The restored state does not have an unmanaged device that an admin authorized after the backup, so this
device has no row, but its certificate stays valid. The warm-up uses the lifetime of the setting in the backup. When an
admin turned the setting on or made it longer after the backup, refer to
[the runbook](runbooks-backups-and-services.md#after-a-restore-from-a-backup).

A network with only unmanaged devices gets no gain from the mode `certificate`: an unmanaged device always has a row.

## See the mode

The lists show the mode after the state of the identity:

| Frontend | Where |
|----------|-------|
| the CLI | `magrathea admin service list` and `show` for each identity of a service, `magrathea admin k8s service show` for a Kubernetes Service, `magrathea admin workload class list` and `show` for a class |
| the web GUI | the details of each identity of a service on the page Services, the state of each Kubernetes Service on the page Kubernetes, and the details of each class on the page Workloads |
| the TUI | the commands of the CLI above in the palette |
| MCP | `list_services` for each identity of a service, `list_k8s_clusters` for each Service, `list_workload_classes` for each class |

The text of the lists, for example:

| Text | Meaning |
|------|---------|
| `on (active; mode certificate)` | the identity from the certificate of the tunnel, and rows only for the changed callers |
| `on (active; mode table: waits for the warm-up until 2027-02-03T04:05:06Z)` | the table of all callers until the end of the warm-up |
| `on (active; mode table: waits for the gate services/identity-cert)` | a server node lacks the feature of the gate |
| `on (active; mode table: waits for the capability device/service-identity-cert of the agent of the host)` | the agent, the proxy or the library of an instance is too old |
| `on (active; mode strict: only the table of the callers)` | the option [`identity: strict`](#identity-strict) |

MCP has the same data in fields:

| Field | Content |
|-------|---------|
| `identity_mode` | `certificate`, `table` or `strict` (empty: off) |
| `identity_mode_reason` | the reason of the mode `table`: `gate` (a server node lacks `services/identity-cert`), `warm-up` or `capability` (the agent, the proxy or the library of an instance is too old) |
| `identity_cert_from` | the end of the warm-up |

## identity: strict

The option `identity: strict` gives the host the mode `table` for the service, also after the warm-up and with the
capability. Each caller then needs a row with its key. Use it for a service with a small audience and a high damage.
These objects have the option:

| Object | The CLI | Needs |
|--------|---------|-------|
| a service of an admin | `magrathea admin service put -identity-strict` | the option `identity` |
| an offer | `magrathea admin service offer -identity-strict` | the option `identity` or the audience `own` |
| a workload class | `magrathea admin workload class put -identity-strict on` | the option `identity` |
| a namespace entry of a Kubernetes cluster | the option `identity-strict=<service>,…` of the entry (`magrathea admin k8s cluster put -namespace`) | the option `identity=` |

- Each needs the feature of the gate `services/identity-cert`.
- The web GUI has the option in the forms of a service, an offer, a workload class and a cluster (the field of the
  namespaces). The TUI has the flags of the CLI in its palette.
- The network document has the key `identityStrict` of each object (refer to
  [The network configuration as a document](config.md#object-types-that-are-not-always-in-the-export)). An object
  without the key is not strict.
- MCP shows the option (`identity_strict` in `list_services`, `list_k8s_clusters` and `list_workload_classes`). A
  proposal of MCP keeps the value of the object; only the entry of a namespace in `propose_k8s_cluster_put` can
  change it (the entry has each option).
- A change without the option keeps its value: `put` and `offer` without `-identity-strict`, a class without
  `-identity-strict`, and a namespace entry without `identity-strict=` in `magrathea admin k8s cluster put`. To stop
  it, give `-identity-strict=false` (a service, an offer), `-identity-strict off` (a class), or the entry with an
  empty `identity-strict=`. The option `identity` off turns it off too.
- A service of a device is strict when one offer of its host is strict.
- A Kubernetes Service is strict when a name or a pattern of `identity-strict=` of its namespace entry matches it.
- The review text says that the host learns the logins, the devices and the keys of each source.
- The review refuses a change set that gives a strict service more callers than the limit: a service that becomes
  strict, or a change that adds callers to a strict service.
