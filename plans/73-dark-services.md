# 73. Dark services: Nebula and an agent core in the process of an application (a C library)

Status: accepted (2026-12-28, ADR-0102); questions 625 to 632 are decided (the owner, 2026-12-28). Step a (the spike) is
done (`plans/spikes/dark-service.md`). Release: 0.58, all steps (question 630, changed after the spike). Step b:
ADR-0102 (Proposed), A12 in plan 39 and the design review (§11; questions 631 and 632) are done. Next: step c. No
implementation before the ADR and the design review. Plan 74 (one format of the identity) comes before step c.
Related: IDEA-0057 (variant E, the embedded SDK; this plan promotes its part for a listener), ADR-0085 (a Kubernetes
Service as a device: the model of this plan), ADR-0093 (services of a device), ADR-0095 and ADR-0097 (the identity of
the caller), ADR-0098 (cgo only for a C ABI library), ADR-0040 (the patches of Nebula), ADR-0007 (the lifetimes),
ADR-0014, ADR-0052 (the signer and the entitlements), plan 56 (Kubernetes Services), plan 64 and plan 66 (the identity
of the caller), plan 39 (the threat model), question 537 (H and E), question 538 (the identity for applications).

## 1. The goal

An application contains Nebula in user space and a small agent core, through a C library. The application is its own
host in the overlay:

- **Dark:** it has no TCP listener and no unix socket on the host. The only socket is the UDP socket of Nebula on a
  random port, and it answers only a valid certificate of the CA of the network (the spike; each member, also
  `mg:bootstrap`, gets a handshake answer, and the lighthouses give the addresses of the instance to the members). Only
  callers that the policy admits reach the application (DR-12).
- **Without root and without an agent:** no TUN device, no capability, no installation on the host. It runs in a
  container without a sidecar, on a PaaS, or as a program that other people install.
- **Only a listener** (the owner, 2026-12-28): the library accepts connections. It does not open connections into the
  overlay.
- **The identity of the caller** comes from the Nebula handshake in the same process: no header, no hop to a backend
  (thus no limit of S-621).

The owner wants it for both cases: own deployments and programs for other people (2026-12-28). The first artifact is
the C library (the owner, 2026-12-28); a Go package can come later (§10).

Not in the scope: `Dial` (the library as a client); UDP; more than one Nebula in one process; Windows and macOS (Linux
first, as `libmagrathea-serviceid`); a load balancer with health checks (the shared name of §2 gives all instances).

## 2. The model: a workload class (question 625)

The model of ADR-0085, without a cluster:

- A **workload class** is a new principal in the state. An `owner` or `admin` makes it (critical): its name, its
  groups, the maximum number of instances, the way of the enrollment (§3), the lifetime of the tokens, and the option
  `identity` (the library gives the identity of the caller to the application).
- Each **instance** of an application is a device of the class, with its own address, keys and certificate. The
  voters sign the class; the signer issues only with the entitlement of the class (ADR-0052).
- **The names** (question 628, the owner: one shared name from the start): the name of the class `<class>.<zone>`
  gives the addresses of all instances of the class; the name `<instance>.<class>.<zone>` gives one instance (for a
  diagnosis). The data model of ADR-0085 §5 has a list of devices for each publication; the class uses the same
  model. Technical defaults (decided by the agent; the design review examines them):
  - The shared name has the instances that are active (enrolled, not suspended or revoked), at most the maximum number
    of instances of the class. The policy filters the names as the names of devices: a caller gets the name only when
    it can reach a group of the class.
  - No filter by the presence in the first step: the configuration of each caller would change at each connect or
    disconnect of an instance. A caller that gets no answer tries the next address (the normal behavior of TCP
    clients with several addresses). New: the stub resolvers of the agent and of the Android app rotate the order of
    the addresses of a name with more than one instance.
  - The TTL of the shared name is the TTL of the zone. The end of an instance: question 631 and §11 (DR-1).
- The groups of a class are **destination-only**: no policy rule has them as a source, and no user or other device has
  them. The certificate of an instance has `mg:service`, not `mg:member`: it is not a member of `any` as a source. The
  invariants of ADR-0085 apply.
- The callers reach an instance through the normal policy: a rule with a group of the class as the destination.

## 3. The enrollment without root (question 626)

The application gets two values from its operator: the **join descriptor** (the network fingerprint and the
endpoints of the server nodes, as `.mgjoin`) and a **credential** for the first enrollment:

1. **A token of the class**, the way for each host outside Kubernetes (a VM, a container, a PaaS, a host of another
   person). An admin makes it (`magrathea admin workload token …`): a number of uses, an end, and
   optionally a fixed instance name. The state keeps only its hash, as the enrollment tokens of devices. The token is
   used only at the first enrollment: after it, the instance renews with its own key.
2. **A Kubernetes ServiceAccount token**, an addition for a pod without a sidecar and without a stored secret: a token
   of a cluster that the network already pins (ADR-0085 §3). The class names the cluster, the namespace and the
   ServiceAccount.
3. Later, not in the first step: the OIDC tokens of a workload of a cloud (GitHub Actions, GCP, AWS, Azure) and
   SPIFFE, against keys that the admin pins (Magrathea does not fetch keys from a URL; ADR-0085).

## 4. The keys of an instance (question 627)

- **The default: a key directory** that the application gives (`magrathea_embed_config_set_state_dir`). The library
  refuses a directory that another user can open (the owner and the mode 0700, as the hardened files of the agent), and
  writes the keys with the mode 0600.
- **Encrypted** when the application gives a wrapping key: from `$CREDENTIALS_DIRECTORY` of a systemd service (also a
  user service), or as 32 bytes through the API (the application has a key store). The format of ADR-0062 (AES-256-GCM,
  the file name as the additional data).
- **Only in memory** (as `proxy_keys: memory`): the instance enrolls again at each start. Only with a Kubernetes
  ServiceAccount token, because a token of a class with many uses is a long-lived secret.
- The key of an instance is in the memory of the application. Thus an instance has the limits of a Kubernetes proxy
  (§2), not the rights of a device. The status of the instance reports the protection of its keys (`memory`, `file`,
  `encrypted`), as the devices do.

## 5. The agent core in the library

The core of `internal/k8sproxy` without the forward to a ClusterIP:

- the enrollment (§3), the renewal (the lifetimes of the outage budget, ADR-0007), the new configuration with the
  agreement of a second server node (S-334), the last-known-good state, the blocklist of Nebula;
- the user-space stack of upstream Nebula (`service.New`, `Service.Listen`, TCP);
- the status report of the instance (its version, its capabilities, the protection of its keys), so that the feature
  gate knows old library versions.

**The Nebula configuration of an instance** (technical defaults, decided by the agent):

- **No outbound rules.** The replies of an accepted connection use its conntrack entry. Without outbound rules, upstream
  Nebula also stops a flow after the removal of its rule (patch 0001 is not necessary for this; the library has it
  anyway, because the repository builds it). The traffic to the lighthouses and relays does not go through the
  firewall.
- `listen.port: 0` (a random UDP port; the instance reaches the lighthouses and relays from inside) and
  `listen.send_recv_error: never`: Nebula then sends no answer to a packet with an unknown index. The spike (§9 step a)
  shows it: with `never`, Nebula answers no packet without a valid certificate of its CA; with the default `always`, a
  header with an unknown index gets a RecvError of 16 bytes.
- `punchy` and relays as on a device behind a NAT.
- **The close after a change**, as the proxy of plan 64: after each new configuration, the library closes the open
  connections of a caller whose access or identity changed.

## 6. The identity of the caller

- For each accepted connection, the library looks up the caller in the caller table of its bundle and confirms it with
  the certificate of the peer (`Control.GetCertByVpnIp`), as the proxy of plan 64 (`callertable.Lookup`; DR-6). It gives
  the identity in the format of `pkg/serviceid` (the one version of plan 74, question 634; the kind, the device or the
  node, the login, the groups of the audience of the class, `service` = the name of the class (question 633),
  `network`), as JSON (question 636).
- Only with the option `identity` of the class (§2): the server sends the caller table only then. Without it, the kind
  is `unknown`. The option is a control of the honest path only: Nebula is in the process of the application, so a
  compromised application (A12) gets the certificate (name, login, all groups) and the underlay address of each caller,
  and can ask the lighthouses for each host (DR-5).
- The privacy notice and the review name the classes with the option, as the services with `identity` (plan 64).
- The limits of IDEA-0057: the groups of the issue time; a caller behind a gateway or a bridge is not attributable.

## 7. The C API (question 629)

A new library `libmagrathea-embed` (the soname `.so.0`, the API version 0 before 1.0; ADR-0098: cgo only for the C
libraries). It is separate from `libmagrathea-serviceid`, because it contains Nebula (much larger) and runs
goroutines.

```c
magrathea_embed_config *c = magrathea_embed_config_new();
magrathea_embed_config_set_join(c, join_descriptor);      /* the .mgjoin text */
magrathea_embed_config_set_token(c, token);               /* only for the first enrollment */
magrathea_embed_config_set_state_dir(c, "/var/lib/app/magrathea");
magrathea_embed *e;
magrathea_embed_start(c, &e);                              /* enrollment or keys from the directory; background */
magrathea_listener *l;
magrathea_embed_listen(e, 443, &l);
for (;;) {
    int fd; char *identity_json;
    magrathea_listener_accept(l, &fd, &identity_json);     /* blocks; or with a timeout */
    /* fd: one end of a socketpair; the library copies the data of the overlay connection to it */
}
```

- **A connection is a file descriptor**: one end of a `socketpair` (AF_UNIX, not bound to a name: no other process can
  open it). The application uses `read`, `write`, `poll` and its TLS library as with a TCP socket. The library copies
  between the socket pair and the Nebula connection. Cost: one copy of the data in the process.
- `magrathea_embed_leave`: the instance removes its own device (a scale-down), as `LeaveNetwork` of a device.
- The status (`magrathea_embed_status`: enrolled, the certificate, the end, the protection of the keys, the last error)
  and a log callback.
- The rules of ADR-0098: the Go runtime in the process, no `fork()` without `exec` after the start, no unload.
- Bindings for other languages are not in the first step; the header and an example in C and in Python (ctypes).

## 8. Security (to write into plan 39 in step b)

- A new attacker **A12, a compromised application with the library** (plan 39): it can receive the permitted traffic
  of its instance, get its keys, and learn the certificates and underlay addresses of its callers. It can not be a
  source (destination-only groups, `mg:service`), and the signer issues only for its class (§11 DR-2).
- A token of a class with many uses is a long-lived secret: the review of a token says it; the default is one use.
- The application gets the logins and devices of its callers (the option `identity`), as a backend of plan 64.
- Old library versions: the feature gate and the capabilities of the status report.

## 9. The steps

The order and the release: question 630.

| Step | Content |
|------|---------|
| a | The spike (`spikes/`, not part of Magrathea): the user-space Nebula in a C program through `c-shared`, without root; the silence of an instance (a scan of its UDP port with packets without a certificate, with `send_recv_error: never`); the size of the library; the stop of a flow after the removal of its rule without outbound rules on upstream Nebula; the socket pair and its throughput. **Done** (2026-12-28): all positive; 19 MiB stripped; approximately 45 MiB/s for one connection, also through the socket pair (`plans/spikes/dark-service.md`). |
| b | The ADR (Proposed), the design review, plan 39 (A12). |
| c | The state: the workload class, its tokens, the entitlement, the feature gate; all frontends and the network document (plan 55: each function in the CLI, the web GUI, the TUI and MCP). |
| d | The core from `internal/k8sproxy` (a shared package for the proxy and the library), the enrollment of §3. |
| e | The C library, its derivation and checks (as `libmagrathea-serviceid`), the example, the release files. **Done** (2026-12-29, §14). |
| f | The VM test: a C program without root as an instance; a device of a user connects; the identity; the removal of the rule closes the connection; the removal of the class; a restart with the key directory. **Done** (2026-12-29): the VM test `embed` (§15). |
| g | The docs: a new page for the authors of an application, the admin guide (the classes and tokens), the limits. **Done** (2026-12-29): `doc/admin/workload-library.md`, `doc/admin/workloads.md`, the runbook, the privacy page, `CHANGELOG.md`; the README status and the presentation go into the status commit of 0.58. |

## 10. Later

- A Go package (the same core, a second Go module, ADR-0075): with upstream Nebula and without outbound rules it needs
  no patch (§5); it needs a public API.
- `Dial` (the library as a client): it needs outbound rules, and then patch 0001 matters again.
- The cloud OIDC tokens and SPIFFE (§3 item 3).
- A filter of the shared name by the presence, or health checks.

## 11. The design review (2026-12-28)

A reviewer (Fable) examined the plan, ADR-0102 and A12 against the code. Questions 631 and 632 are the decisions of the
owner; the other decisions are technical defaults of the agent. Each item changes the sections above and the steps.

| Finding | Decision |
|---------|----------|
| DR-1 (high): instances never go away; each restart without a key directory makes a new device | Question 631: the state machine removes an instance whose certificate ended without a renewal (keys only in memory: at the end of the certificate; a key directory: after two lifetimes). A removed instance leaves the shared name and the count of the maximum. **Slots:** a token with a fixed instance name (or, in the ServiceAccount mode, the slot of the class) enrolls again into the same device: new keys, the same name and address, the old certificate on the blocklist, at most 6 enrollments in an hour for each slot. The maximum counts the instances that are not revoked or removed; the name of a removed instance is free again. |
| DR-2 (high): "the entitlement of the class" binds no key | Two models, as the code has them. A class token: the device model; the token has a proof key (mandatory for a class token), the node has only the hash, and the voters sign an entitlement for each instance with its key, its name `<instance>.<class>.<zone>` and its groups with `mg:service`. A ServiceAccount token: the proxy model; the class entitlement has the cluster, the namespace and the ServiceAccount (name and UID), and a new binding kind `workload`; "a token not older than the last one" for each instance. A6 gets less with a class token than with a ServiceAccount token. |
| DR-3 (high): the maximum and the uses under a race without quorum | Question 632: the first enrollment of an instance and each enrollment into a slot need the quorum. The state machine serializes the uses and the maximum. A renewal and a start with a key directory need no quorum. A rollout without a key directory can not start without quorum (ADR-0002: the secure default; the docs say it). |
| DR-4 (high): a class token in the table `tokens` makes a normal device | A separate table of class tokens. The device enrollment (`applyEnrollDevice`, `enrollQueued`, the public calls) refuses it: a test that fails first. The destination-only checks of the clusters (`checkK8s`, `checkK8sSources`, the groups) also cover the groups of the classes. A class has no device profile; the compiler gives its instances `mg:service` and an empty outbound list. |
| DR-5 (medium): the option `identity` is not a control against the application | §6 and A12 say what the application learns without the option. The privacy page and the docs for "programs for other people" say it. |
| DR-6 (medium): the identity from the certificate alone | §6: the caller table of the bundle (only with the option), as plan 64; the close after a change uses `Recheck` of `internal/overlayproxy`. Without the option: only the check of Nebula after a change of the rules; a change of the groups of a caller acts at its next certificate. |
| DR-7 (medium): the start without server nodes and with an expired certificate | The key directory also has the last answer (the manifest chain, the certificate, the configuration). With a valid certificate, Nebula starts without a node. With an expired certificate, the library renews with the device key (ADR-0007, the last fallback; step d verifies that `Renew` accepts it for `mg:service`) and never uses the token again. The caller table is not stored: the identity is `unknown` until a node answers. `start` returns at once, `listen` operates before the enrollment, `accept` waits. The class has a certificate lifetime and an outage budget (default: 1 day, as the profile of a cluster). |
| DR-8 (medium): an idle flow stops after the conntrack timeout of TCP (12 minutes) | The library turns TCP keepalive on for each accepted connection (each 5 minutes). The VM test uses a short `firewall.conntrack.tcp_timeout` and an idle connection in which the instance sends first. |
| DR-9 (medium): the ServiceAccount mode extends A11 | A11 in plan 39: the signing keys of a cluster enroll instances of each class that names it. The state machine refuses a class with the namespace of the proxies or the ServiceAccount of the operator, pins the UID of the ServiceAccount, and refuses `RemoveK8sCluster` while a class names the cluster. The instance name is the pod name from the token. |
| DR-10 (medium): the life cycle of a class and its tokens | Remove a class (critical: it revokes all instances and tokens, removes the names and the entitlement), suspend it, change its groups (the instances get them at the renewal, as `syncProxyGroups`), refuse a maximum below the current number, revoke a token; the risk classes and the undo as the cluster object; rate limits as A11 (30 refused calls in a minute for each source, 6 enrollments in an hour for each slot). The label of a class is free only as a cluster label (`k8sLabelFree`); an instance name that exists is refused, except the slot of the token. |
| DR-11 (medium): the shared name without presence | The rotation also in the resolver of the server nodes (`internal/zone`). The shared name has at most 16 addresses of each family (the instances with the newest renewal). The docs say the limits: the sort of glibc (RFC 6724), the caches, the connect timeout for each dead address. With DR-1, dead addresses go away. |
| DR-12 (low): "no listening port" is not exact | §1 changed. |
| DR-13 (low): where the defaults are set | The compiler gives an instance an empty outbound list (the agreement of a second node covers it); the library sets `send_recv_error: never` and refuses a configuration with outbound rules. |
| DR-14 (low): ADR-0098 says one cgo library | ADR-0102 changes the sentence of ADR-0098 decision 1 (a note in ADR-0098); the line Implementation of AGENTS.md and the check `cgo-only-in-the-library` list both libraries. One process must not load both libraries (two Go runtimes): the docs say it. |
| DR-15 (low): missing parts | Step c: the backup and restore, the audit events, webhooks, the review texts, the topology and the connected view, the metrics and alerts (a class is full, a token is used up), the network document. Step e: the SBOM and the notices of the library, `govulncheck` and the lint with cgo, glibc only (no musl in the first step). Step g: the privacy page, a runbook, `CHANGELOG`, the README status, the presentation. The C API: a token file (the kubelet renews it), the instance name, the mode `memory`, the wrapping key, `stop`, a free function, a limit of open connections (default 1024), the note on `SIGPIPE`. The key directory: a lock (`flock`) against a second process; the mode has no bits for others, and group bits only for a group of the process (`fsGroup`). Step f: an instance behind a NAT through a relay, a start without server nodes, the maximum, a used token, a class token at the device enrollment (refused). |


## 12. The design of step c (technical defaults of the agent, 2026-12-29)

- **The owner of an instance: a profile of the class.** The schema permits only a user or a profile as the owner of a
  device. Thus a class has a profile, as a cluster (DR-4 changed: "no device profile" now means "no profile that also
  has other devices"). An admin makes the profile; the class names it, and it does not change. The rules of the profile
  of a cluster apply (`checkK8s`): strict outbound, no lighthouse, relay or gateway, no token of the table `tokens`,
  and no device that is not an instance of the class. The profile gives the groups, the certificate lifetime and the
  outage budget (DR-7). Its groups are destination-only, as the groups of a cluster.
- **The operations** (each one is its own gate, `op/<n>`):

| Number | Operation | Risk |
|--------|-----------|------|
| 119 | `PutWorkloadClass`: make or change a class (the name and the profile do not change; `keep` as S-345) | critical: a new principal that makes devices without a person |
| 120 | `RemoveWorkloadClass`: revoke all instances, remove the tokens and the names (the profile and the groups stay) | critical (DR-10) |
| 121 | `CreateWorkloadToken`: a token of a class | medium with one use, high with more uses |
| 122 | `RevokeWorkloadToken` | low |
| 123 | `SetWorkloadClassState`: `active` or `suspended` | low to suspend, high to resume |

- **The class** (`workload_classes`): `id` (`wlc_<ULID>`), `name` (a DNS label, a reserved label of the zone as a
  cluster label: not a login, a device, a node, a peer, a record, a cluster or a service name), `profile_id`
  (unique), `max_instances` (1 to 1000), `token_lifetime` (the longest lifetime of a token of the class; default 24
  hours, at most 30 days), `identity`, `state`, and the optional binding to a Kubernetes ServiceAccount
  (`k8s_cluster_id`, `k8s_namespace`, `k8s_service_account`, `k8s_service_account_uid`; all or none; DR-9: not the
  namespace of the proxies, not the ServiceAccount of the operator; `RemoveK8sCluster` refuses a cluster that a class
  names).
- **The tokens** (`workload_tokens`, a separate table, DR-4): `id` (`wlt_<ULID>`), `class_id`, the SHA-256 `hash`
  (unique, and never the hash of a token of the table `tokens`), the `proof_pubkey` (necessary, DR-2), the optional
  fixed `instance` name (a slot, DR-1), `max_uses` (1 to 1000; default 1), `uses`, `expires_ms` (at most the
  `token_lifetime` of the class), `created_by`, `created_ms`, `revoked_ms`. The value has the form of a join token,
  with its own prefix. The device enrollment never reads this table.
- The instances, the enrollment and the entitlements of the instances are step d.
- The network document: the classes in `workloadClasses` (the profile and the cluster by name), behind the feature
  `config/document-workload`. The tokens are not in the document (as the join tokens). The state of a class (`active` or
  `suspended`) is not in the document either: `SetWorkloadClassState` is not an operation of the type, so a managed
  scope `workloadClasses` does not block a suspension in an incident. Done: the export, the plan (after the clusters;
  the removal before the removal of a cluster), the gate (release 0.58), the GUI note "managed by a file".
- **The rest of DR-15 for step c.** The backup and the restore: the classes and the tokens are tables of the state, so
  a backup has them; a restore keeps the tokens of the classes, as the join tokens. The audit: each operation of a
  class is in the audit event of its change set; the webhook `change.proposed` covers a class that waits. The parts
  that need the instances move to step d: the alerts and metrics (a class is full, a token is used up), the review
  texts that count the instances (the removal of a class), and the topology and the connected view of an instance.

## 13. The design of step d (technical defaults of the agent, 2026-12-29)

Step d has five parts: d1 the instances in the state, d2 the enrollment with a class token, d3 the ServiceAccount
mode, d4 the core package of the client (from `internal/k8sproxy`), d5 the alerts, the metrics, the rotation of the
shared name and the rate limits.

- **d1, the instances** (`workload_instances`, in migration 93): the device ID, the class, the instance name, the
  protection of the keys (`memory`, `file` or `encrypted`, from the enrollment), the token of the first enrollment,
  and the time of the enrollment. The device name is `<instance>.<class>`, so the certificate name is
  `<instance>.<class>.<zone>` (DR-2). The row goes when the device is revoked (`revokeDeviceRows` and
  `SetDeviceState`): the name and the place in the maximum are free again. The maximum counts the rows; a
  `PutWorkloadClass` with a lower maximum than the rows is refused (DR-10).
- An instance has `mg:service` in place of `mg:member` (`statemodel.Groups`, as the device of a Kubernetes Service),
  and the compiler gives it an empty outbound list (DR-13; a new field `Workload` of the host, with an invariant:
  only with `mg:service`, strict outbound and no unsafe networks). The instance reaches the server nodes through the
  underlay endpoints of its join descriptor, not through the overlay: the API port of the server nodes needs no rule
  for the classes (`Model.Services` stays as it is).
- **The end of an instance** (DR-1, question 631) is a part of `DEVICE_EXPIRY_STEP`: keys only in memory: the outage
  budget of the profile plus one hour after the end of the last operational certificate (the record of a renewal on a
  node without quorum can come late; S-648);
  a key directory: after one more lifetime of the certificate. An instance without a certificate counts from its
  enrollment with one day. The step revokes the device; the blocklist has its certificates.
- **The names**: the shared name `<class>.<zone>` has the addresses of the active instances (as the names of a
  service of plan 61: each viewer gets only the instances that its rules reach). The cap of 16 addresses and the
  rotation are d5 (DR-11). The instances do not count for the capability `dns-wildcard`: they do not resolve names.
- **d2, the enrollment with a class token** (`EnrollService.EnrollWorkload`, the command `ENROLL_WORKLOAD` 69): the
  body `WorkloadEnrollBody` (the network, the token hash, the class, the optional instance name, the keys, the
  protection of the keys, the version and the capabilities of the library) is signed by the key of the instance
  (purpose `workload-enroll`) and by the key from the token value (purpose `workload-token`). The node and the state
  machine check both signatures (a device enrollment checks the key of the device only on the node). The instance
  name is the fixed name of the token, else the name of the body, else a name of the node (`i-` and 8 characters of
  the device ID). A class token enrolls only an instance with a key directory (`file` or `encrypted`, §4). A name
  that exists is refused, except the slot of the token: the device gets new keys and a new key epoch (the old
  certificates are blocked). The node never queues the command (DR-3); without quorum the answer is "unavailable".
  The rate limits: the source and the token as a device enrollment, and 6 enrollments in an hour for each instance
  name of a class (DR-10). The voters sign the entitlement of the device of an instance as for each device (the kind
  is empty; the groups have `mg:service`), so the signer needs no new kind for a class token (DR-2). The renewal of
  an instance of a suspended class is refused.
- **d3, the ServiceAccount mode** (DR-2, DR-9): the request has the token of the ServiceAccount of the class
  (`k8s_token`) in place of the token proof; the body has no token hash, and the keys can be only in memory. The
  instance name is the pod of the token. The node checks the token against the class and its cluster, binds it to
  the Nebula key (the replay kind `workload`, not `proxy`: one token never enrolls a proxy and an instance), and gets
  the statement of its signer (`K8sEnrollment` with the new field `workload_class_id`). The signer checks the token
  only against the entitlement of the class (kind `k8s-workload`, subject `wlc_…`: the cluster and the
  ServiceAccount with its UID), which the voters sign for each active class with a ServiceAccount. That entitlement
  gives no certificate. The command has the statement, not the token (S-331). The state machine checks the statement
  (an active node, the class and its ServiceAccount, the keys, the pod as the instance name) and, for an instance
  that exists, a token that is newer than its last token (the replay rule of the proxies); the same pod enrolls
  again into its device with new keys. After the enrollment, the device of the instance has the normal entitlement
  of a device (as d2): the design review asked for the proxy model, but the first enrollment and each enrollment
  into a slot need the quorum anyway (DR-3), so the voters sign the key of each new enrollment. The signer issues
  the certificate only with the signatures of the voters on the key of the instance.
- **d4, the core of the client** (`internal/embed`; the C library of step e wraps it):
  - The **join text** gives the network fingerprint, the endpoints and the TLS pins. The fingerprint is the trust
    anchor: the core verifies the manifest chain from it, and the signature of the descriptor against the chain. The
    end of the descriptor does not matter after that check (the class token has its own end on the server nodes), so
    one join text serves each start of the application. A class token names its class: the body can leave out the
    class name. The ServiceAccount mode needs the class name from the configuration. The join text of a class with a
    ServiceAccount (a descriptor without a token) is a part of step e (the CLI and the other frontends).
  - **The start** (DR-7): `Start` checks the configuration and the key directory and returns at once; a goroutine
    takes the state or enrolls, and tries again after an error (5 seconds, doubled to at most 5 minutes; the status
    has the last error). `Listen` operates before that (the listener opens with Nebula), `Accept` waits, and `Wait`
    waits until Nebula runs.
  - The **key directory**: `flock` against a second process; the owner is the user of the process; no bits for
    others, and bits for the group only for a group of the process; one state file (`instance`, mode 0600, JSON: the
    keys, the certificate, the manifests and the configuration without the caller table); with a wrapping key
    encrypted with `internal/keystore` (ADR-0062). A start with a valid certificate needs no server node; an expired
    certificate is renewed with the key of the instance first.
  - The **renewal**: `Renew` with the device features of this build (an instance has no user: the features of a
    user do not apply), after a quarter of the lifetime. In the ServiceAccount mode, an instance without a valid
    certificate enrolls again when no node renews (the same pod gets its device again); a class token is used only
    once, so in that mode the instance only reports the error.
  - The **configuration**: the long poll with the agreement of a second node and never an older version (as the
    proxy of plan 56); the manifests each 10 minutes; the status report (the version, the capabilities, the
    protection of the keys). A configuration that the core refuses (an outbound rule) is not applied: the instance
    keeps the last good one and reports the error.
  - **Nebula**: the configuration of the device with `listen.port: 0` and `listen.send_recv_error: never`; the
    listeners come from the application (`Listen`), without a forwarder. The connections of all listeners have a limit
    (default 1024).
  - **The caller identity** (§6): the server sends the caller table (`ConfigBundle.workload_identity`, the format of
    the table of a Kubernetes proxy, `service` = the class) only to an instance of a class with the option
    `identity`, and none over the limit of the tables. After each new configuration the core closes each open
    connection whose identity changed.
  - **DR-8, the keepalive**: the user-space stack of upstream Nebula turns TCP keepalive on with the default of gVisor
    (the first probe after 2 hours). The Nebula patch 0003 sets 5 minutes and an interval of 75 seconds for each
    accepted connection: also for the proxies of plans 56 and 61. The check `nebula-patches-needed` now runs the tests
    of a patch in their packages.
  - Tests: `internal/embed` (the configuration, the key directory, the defaults of Nebula, the caller identity and
    the close) and `TestEmbedInstance` in `internal/server` (the enrollment, the start from the state without a
    node, a used token, the renewal of an expired certificate, `Leave`). A connection through the overlay is a part
    of the VM test of step f.
- **d5, the operation of the classes**:
  - **The rate limits** (DR-10) are already in d2 and d3: the limit of the source and the backoff after failures (as
    a device enrollment), the limit of each token, 6 enrollments in an hour for each instance name of a class, and
    the limit of the source for refused ServiceAccount tokens (`k8sSourceLimit`).
  - **The shared name** (DR-11): at most 16 addresses for each name (`maxSharedAddrs`); the instances with the newest
    operational certificate first (the enrollment time without a certificate). The resolver of the server nodes
    turns the address records of each answer by one place (round robin), after the CNAME records.
  - **The metrics**: for each class `magrathea_workload_instances`, `_instances_max`, `_token_uses_left` (the open
    tokens) and `_tokens_used_up` (the valid tokens with more than one use that are used up). The alerts
    `MagratheaWorkloadClassFull` (15 minutes at the maximum) and `MagratheaWorkloadTokenUsedUp` (a used-up token and
    no uses left in the class, 5 minutes). A used token with one use is the usual token of one instance: no alert.
  - **The review** of `RemoveWorkloadClass` has a warning with the number of the instances that it revokes and their
    names (at most 20).
  - **The frontends**: `Device.workload_class` and `workload_keys` in the device lists (the CLI, the web GUI, the
    TUI, MCP); the state filter `service` also selects the instances; the topology (`Map.Workloads`) lists the
    instances of each class. The view of the connected devices and the live paths need nothing new: an instance is a
    device with an address.

## 14. The design of step e (technical defaults of the agent, 2026-12-29)

- **The library** `libmagrathea-embed.so.0` (`cmd/libmagrathea-embed`) wraps `internal/embed`; the C part checks the
  fork and the pointers before it enters Go, as `libmagrathea-serviceid`. The objects are handles of Go
  (`runtime/cgo`). The build is the build of the other library (`nix/serviceid-lib.nix` with `library = "embed"`):
  the soname, the version script (`magrathea_embed_*`, `magrathea_listener_*`), no RUNPATH, no build ID, glibc
  2.34, amd64 and arm64, reproducible.
- **The API** (DR-15): the configuration with a set function for each value (the join text, a class token, the token
  file of a ServiceAccount and the class, the instance name, the key directory, the wrapping key as bytes or as a
  file, the limit of the connections, a log callback); `start` with the text of a refused configuration; `wait`;
  `status` as JSON; `listen`; `accept` with a time limit; `leave`; `stop`; one free function for the texts. The
  codes are small negative numbers; `strerror` gives a text.
- **A connection** is one end of a socket pair (`SOCK_CLOEXEC`). Two goroutines copy the data. An end of the data
  closes only the write side of the other end (`CloseWrite`; `internal/embed` got it for its connections); an error
  closes both, so that the application also sees the close after a change of the identity.
- **The accept** runs in one goroutine for each listener; `accept` takes its connections with a time limit.
- **The log**: one line for each record from the level info ("message key=value …"); one call of the callback at a
  time.
- **The release**: the tarballs for amd64 and arm64 (the library, the header, the pkg-config file, the page
  `doc/admin/workload-library.md`, the licenses and the notices) and an SBOM with Nebula and the C toolchain. No deb
  or rpm package in the first step: the application ships the library in its image or package.
- **The checks**: `embed-lib` (the ELF file of both architectures, two builds give the same bytes), `embed-lib-abi`
  (the C test with AddressSanitizer and UBSan, the Python test, the fork case, the examples of the page compile; no
  network: the full path is in the VM test of step f), the Go tests, vet, the lint and `govulncheck` with cgo, and
  `cgo-only-in-the-library` (each library only in its own files).
- **The join text of a class with a ServiceAccount** (§3, d4): `MakeJoinDescriptor` with `workload_class` gives a
  descriptor without a token that names the class (`Descriptor.workload_class`); only for an admin and only for a
  class with a cluster; the validity as the descriptor of an IdP (default 365 days, at most 3 years); an audit event.
  The library takes the class from it when the configuration has no class. The agent of a device refuses such a text
  and a text with a class token (`mgw_`). The frontends: `magrathea admin workload class join`, "Download the join
  text" on the page Workloads, the MCP read tool `get_workload_class_join_text`.

## 15. The VM test of step f (2026-12-29)

- **The test `embed`**: n1 with the relay on; the client of the owner and the host of the instances each behind a
  NAT router that passes UDP only to n1, so the connections go through the relay. The host of the instances has no
  agent and no TUN device; the instances run as the user `app` (transient units of systemd).
- **The cases**: the C example of `doc/admin/workload-library.md` as it is in the page (the class token, the key
  directory with the mode 0700, the identity JSON of the caller); a used token (refused, "no uses left"); the maximum
  of the class (the third instance is refused); an idle connection of 60 seconds; a start from the key directory
  while the server process is stopped (the same device); the removal of the rule; leave (the device and the key
  directory go); the removal of the class (the instances are revoked, the C example is not reachable).
- **The removal of the rule**: the firewall of Nebula drops the packets of the open connection; the caller and the
  application see no more data (a timeout), not the end of the connection. The library page says it. A close of
  such connections is not necessary for the security: no data passes.
- **Not in the VM test**: a class token at the enrollment of a device (the FSM test `TestWorkloadTokenNotForDevices`
  and the agent test `TestJoinRefusesWorkloadText`); the ServiceAccount mode (the server test `TestEnrollWorkloadK8s`
  runs the library core with the join text of the class and a token file; a VM with k3s for it costs much and adds
  only the kubelet, which the Kubernetes tests already cover).
- **The keepalive of patch 0003** is not in the VM test: no setting gives a short `firewall.conntrack.tcp_timeout`
  to an instance, so the test needs an idle time of more than 12 minutes, and then data from the instance first (an
  incoming packet of the caller makes a new conntrack entry). That adds 13 minutes to each `check`. The test
  `TestAcceptedKeepalive` of the patch shows the option on the accepted endpoint; the probes are the code of gVisor.
- **Two defects that the test found**: the end of a class token on the client clock against the token lifetime
  without the clock skew (fixed in the FSM), and the error text `%!w(<nil>)` without an endpoint (fixed in
  `internal/embed`; found by the server test).
