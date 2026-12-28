# 73. Dark services: Nebula and an agent core in the process of an application (a C library)

Status: draft (2026-12-28); questions 625 to 630 are decided (the owner, 2026-12-28). Step a (the spike) is done
(`plans/spikes/dark-service.md`). Release: 0.58, all steps (question 630, changed after the spike). Step b: ADR-0102
(Proposed) and A12 in plan 39 are written; the design review is next.
No implementation before the ADR and the design review.
Related: IDEA-0057 (variant E, the embedded SDK; this plan promotes its part for a listener), ADR-0085 (a Kubernetes
Service as a device: the model of this plan), ADR-0093 (services of a device), ADR-0095 and ADR-0097 (the identity of
the caller), ADR-0098 (cgo only for a C ABI library), ADR-0040 (the patches of Nebula), ADR-0007 (the lifetimes),
ADR-0014, ADR-0052 (the signer and the entitlements), plan 56 (Kubernetes Services), plan 64 and plan 66 (the identity
of the caller), plan 39 (the threat model), question 537 (H and E), question 538 (the identity for applications).

## 1. The goal

An application contains Nebula in user space and a small agent core, through a C library. The application is its own
host in the overlay:

- **Dark:** it has no listening port on any network of the host, also not on the loopback address or on a unix socket.
  Only callers that the policy admits reach it, through Nebula.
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
  - The TTL of the shared name is the TTL of the zone. An instance that stops for a long time (a scale-down) is removed
    by the idle limit of devices (plan 35) or by the application (`magrathea_embed_leave`).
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

- For each accepted connection, the library reads the certificate of the peer (`Control.GetCertByVpnIp` with the
  remote overlay address) and gives the identity in the format of `pkg/serviceid` (`"v":1`, the kind, the device or the
  node, the login, the groups of the audience of the class), as JSON.
- Only with the option `identity` of the class (§2). Without it, the kind is `unknown`.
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

- A new attacker **A12, a compromised application with the library**: it can receive the permitted traffic of its
  instance and get its keys. It can not be a source (destination-only groups, `mg:service`), and the signer issues only
  for its class.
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
| e | The C library, its derivation and checks (as `libmagrathea-serviceid`), the example, the release files. |
| f | The VM test: a C program without root as an instance; a device of a user connects; the identity; the removal of the rule closes the connection; the removal of the class; a restart with the key directory. |
| g | The docs: a new page for the authors of an application, the admin guide (the classes and tokens), the limits. |

## 10. Later

- A Go package (the same core, a second Go module, ADR-0075): with upstream Nebula and without outbound rules it needs
  no patch (§5); it needs a public API.
- `Dial` (the library as a client): it needs outbound rules, and then patch 0001 matters again.
- The cloud OIDC tokens and SPIFFE (§3 item 3).
- A filter of the shared name by the presence, or health checks.
