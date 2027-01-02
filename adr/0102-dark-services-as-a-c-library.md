# ADR-0102: Dark services: Nebula and an agent core in an application, as a C library

- Status: Accepted (2026-12-28, the owner, after the design review of plan 73 §11)
- Date: 2026-12-28

## Context

A service of a device (ADR-0093) or a Kubernetes Service (ADR-0085) has a backend that listens on a network of its
host: a unix socket, a loopback port or a port in the pod network. Each process or pod that can open it can send to
the backend, and the identity of the caller must go across that hop (ADR-0095, ADR-0097, ADR-0101; the limit S-621).
Each of these needs an agent with root or a proxy pod.

The owner wants a "dark" service (2026-12-28, plan 73): the application contains Nebula and a small agent core. It
has no TCP listener and no unix socket on the host (only the UDP socket of Nebula, which answers only a valid
certificate of the CA), it runs without root and without an agent, and it gets the identity
of the caller from the Nebula handshake in its own process. Question 537 selected variant H (the identity at the
host) and kept variant E (an SDK in the application) in IDEA-0057. The owner now promotes the part of variant E for a
listener, as a C library first (questions 625 to 630).

The spike `plans/spikes/dark-service.md` shows: the user-space stack of upstream Nebula operates in a C program
without capabilities; with `listen.send_recv_error: never`, an instance answers no packet without a valid certificate
of its CA; without outbound rules, upstream Nebula stops a flow after the removal of its inbound rule; the library is
19 MiB (stripped); a socket pair to the application adds no measurable cost.

## Decision

1. **A workload class** is a new principal (question 625). An `owner` or `admin` makes it (critical): its groups, the
   maximum number of instances, the ways of the enrollment, the lifetime of its tokens, and the option `identity`. The
   voters sign it. The signer issues for an instance only with an entitlement that binds its key (ADR-0052): with a
   class token, an entitlement of the voters for each instance (its key, name and groups); with a ServiceAccount
   token, the entitlement of the class (the cluster, the namespace, the ServiceAccount and its UID) and the token that
   the signer checks itself, as for a Kubernetes proxy (plan 73 §11 DR-2).
   *Note (question 637, the owner, 2026-12-29):* the implementation of plan 73 step d3 uses the device model for both
   credentials. With a ServiceAccount token, the signer checks the token against the entitlement of the class only at
   the enrollment; the certificate of the instance then needs an entitlement of the voters on its key, as with a class
   token. The entitlement of the class is only for the check of the token. Reason: the proxy model only gives a
   restart without quorum, and DR-3 refuses that for instances.
2. **Each instance is a device of its class**, with its own address, keys and certificate. The groups of a class are
   destination-only, and the certificate of an instance has `mg:service`, not `mg:member` (the invariants of ADR-0085
   decision 1).
3. **Names** (question 628): `<class>.<zone>` gives the addresses of all active instances; `<instance>.<class>.<zone>`
   gives one instance. The policy filters them as the names of devices. No filter by presence. The stub resolvers of
   the agent and of the Android app rotate the order of the addresses of a name with more than one address.
4. **The enrollment without root** (question 626): a join descriptor and a credential. The credential is a token of
   the class (the way outside Kubernetes; the state keeps only its hash; a number of uses, default one; an end) or a
   ServiceAccount token of a cluster that the network pins (ADR-0085 decision 3). After the first enrollment, the
   instance renews with its own key. Class tokens are in their own table; the enrollment of a device refuses them.
   The first enrollment of an instance needs the quorum (question 632; ADR-0002: a new instance can not start without
   quorum, a renewal and a start with a key directory can).
5. **The end of an instance** (question 631): the state machine removes an instance whose certificate ended without
   a renewal (keys only in memory: at the end of the certificate; a key directory: after two lifetimes). A token with
   a fixed instance name, or a slot of the ServiceAccount mode, enrolls again into the same device (new keys, the same
   name and address, the old certificate on the blocklist, at most 6 enrollments in an hour).
6. **The keys** (question 627) are in a key directory of the application (0700; files 0600), encrypted when the
   application gives a wrapping key (the format of ADR-0062), or only in memory with a ServiceAccount token. The status
   of the instance reports the protection of its keys.
7. **Only a listener** (the owner): the library accepts TCP connections. It opens no connection into the overlay.
   The Nebula configuration of an instance has no outbound rules, `listen.port: 0` and
   `listen.send_recv_error: never`, and TCP keepalive on each accepted connection (the conntrack timeout of Nebula).
   After each new configuration, the library closes the connections of callers whose access or identity changed.
8. **The C API** (question 629): a new library `libmagrathea-embed` (soname `.so.0`, Linux first). An accepted
   connection is one end of an unnamed `socketpair`, and the identity of the caller (the format of `pkg/serviceid`, from
   the caller table that the server sends only with the option `identity`) comes with it as JSON. The rules of
   ADR-0098 apply. This changes the sentence of ADR-0098 decision 1 that `libmagrathea-serviceid` is the only artifact
   of the release with cgo: `libmagrathea-embed` is the second one. One process must not load both libraries.
9. The core of the library is the core of the Kubernetes proxy (`internal/k8sproxy`) without the forward: one shared
   package for both.

## Consequences

- Advantages: a service with no port on its host; no root, no agent, no sidecar; the identity of the caller without a
  header and without a hop (no limit S-621); the same policy, names, presence and audit as each device.
- Disadvantages: a new principal, a new library to build, sign and maintain (19 MiB, the Go runtime in the process of
  the application); the throughput of a user-space stack (approximately 45 MiB/s for one connection in the spike);
  a long-lived class token with more than one use is a secret on the host of the application.
- The key of an instance is in the memory of the application. An instance has the limits of a Kubernetes proxy, not
  the rights of a device of a user.
- Security (plan 39): a new attacker A12, a compromised application with the library. It can receive the permitted
  traffic of its instances, get their keys, learn the certificates and underlay addresses of its callers (also without
  the option `identity`), and enroll instances up to the maximum number of its class with a token that it holds. It
  can not be a source (decision 2), and the signer issues only for its class (decision 1). A6 (one compromised server
  node) can take the device of an instance that enrolls with a ServiceAccount token at its node at that time, as for a
  Kubernetes proxy; with a class token it has only the hash and no proof. A11 (a compromised cluster) can also enroll
  instances of each class that names the cluster.
- The shared name has no presence filter. The rotation of the addresses helps only partly (the sort of glibc, the
  caches); the expiry of decision 5 removes dead instances.
- Old library versions: the status report has the version and the capabilities, and the feature gate uses them.
- The design review is in plan 73 §11.
- Follow-up: plan 73 steps c to g, in release 0.58 (question 630).

## Related ideas

- IDEA-0057 (the identity for applications, variant E): this ADR takes its part for a listener. The client part
  (`Dial`), the Go package and the cloud OIDC tokens stay in the idea and in plan 73 §10.
- IDEA-0070 (the signed header bound to a TLS session): not necessary for a dark service, because there is no hop. It
  stays for the backends of the other ways.
- IDEA-0083 (a Go package for an instance): this ADR makes it easier; the core and the listener exist.
