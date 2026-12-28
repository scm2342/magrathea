# IDEA-0057: An SDK for applications (Go, then a C ABI)

- Status: Variant H promoted to plan 64 / ADR-0095 (release 0.52); a narrow C ABI (the reader and verifier of the
  identity) in plan 66 / ADR-0098 (release 0.54); variant E (the embedded SDK): its listener part as a C library in
  plan 73 (draft, 2026-12-28); `Dial`, the Go SDK and the other parts stay here
- Date: 2026-12-22
- Related ADRs: ADR-0095 (variant H; makes variant E easier: the same identity format),
  ADR-0004 (makes the C ABI more difficult: it needs cgo; the Go SDK is not affected),
  ADR-0040 (makes the Go SDK more difficult: Go ignores `replace` in a dependency, so a program that imports the SDK
  gets Nebula without the patch), ADR-0075 (makes it easier: a second Go module is a known pattern; the ADR is
  Proposed),
  ADR-0085 (makes it easier: the enrollment of a workload with a token of the cluster is the model),
  ADR-0093 (makes the bind side easier: an identity for each service, offers; makes part 3, way B, more difficult: a
  derived identity is never a source), ADR-0052 (no change: the signer issues for an SDK identity only with an
  entitlement of the voters), ADR-0007 (makes short-lived workloads more difficult: the lifetimes come from the
  outage budget), ADR-0026 (no change: part 3, way C, uses the existing login flows), ADR-0014 (no change: the peer
  enforces the policy, not the SDK)

## Idea

An application embeds Magrathea and Nebula as a library. The application reaches the overlay without a TUN device,
without root and without a listening TCP port on the underlay.

1. **A Go SDK.** A library with `Dial(name)` (a `net.Conn`) and `Listen(service)` (a `net.Listener`). It contains
   Nebula in user space (the package `service` of Nebula, as `internal/overlayproxy`) and a small agent core: the
   enrollment, the renewal, the check of the config hash against a second server node, the blocklist and the
   last-known-good state. The SDK resolves the names of the zone from the zone view of its configuration, as the stub
   resolver of the agent does.
2. **The identity of the caller.** `PeerIdentity(conn)` gives the device, the login (the group `u:<login>`) and the
   groups from the certificate of the peer. The SDK reads the remote overlay address of the connection and calls
   `Control.GetCertByVpnIp`. The Nebula handshake proves the certificate, and Nebula drops a packet whose source
   address is not in it. The profile is not in the certificate (`statemodel.baseGroups` puts the groups of the
   profile, the device and the owner into one list): the SDK looks it up in the state, or a new system group
   `p:<profile>` carries it.
3. **The identity of the client application.** Three ways:
   - A: the application uses the Nebula of the device (TUN). It is the device and the user. No SDK identity.
   - B: a child identity that the device key signs (the pattern of ADR-0093), with the groups of the user and the
     consent of the user (polkit or a pre-approval).
   - C: the SDK logs in (the OIDC device grant or a local login) and becomes its own device with the groups of the
     user.
4. **A C ABI.** The same core as a shared library (`-buildmode=c-shared`), with bindings for other languages.
5. **The enrollment of an SDK workload.** A workload class, as the cluster object of ADR-0085: a profile, groups, a
   quota, and a workload token (a ServiceAccount token, SPIFFE, an OIDC token of a cloud) that the server nodes check
   against pinned keys.

## Reason

- The proxies of ADR-0085 and ADR-0093 send each connection to a loopback backend. The backend sees only
  `127.0.0.1` (or the overlay address in the PROXY protocol header). An SDK gives the backend the verified identity of
  the caller in the same process, without a header that another sender can write (IDEA-0053, part 2).
- An application with the SDK needs no listening port on the host and no agent installation.
- The path stays direct (peer to peer). The SDK of OpenZiti sends each connection through its routers.

## Notes

### No Nebula upstream patch is necessary for the core

Nebula 1.12.0 has the necessary public API (checked in `third_party/nebula`): `service.New`,
`Service.DialContext` (TCP and UDP), `Service.Listen` (only TCP: `tcp`, `tcp4`, `tcp6`, a wildcard address and a
fixed port), `Control.GetCertByVpnIp`, `Control.GetHostInfoByVpnAddr`. A connection of `Service.Listen` is a
`gonet.TCPConn` without the certificate of the peer: the SDK gets it from `Control` by the remote address. A UDP
service (bind) needs a change of Nebula or own code. The services of Magrathea are TCP only now.

### The local Nebula patch and Go `replace` (to decide first)

`go.mod` replaces Nebula with `./third_party/nebula` (ADR-0040). Go ignores `replace` in a dependency: a Go SDK does
not get the patch `0001-conntrack-denied` (a firewall reload stops the running flows of a removed rule). Possible ways:

- Accept the gap for the Go SDK and document it. A removed rule then stops the flows of the SDK only at the end of
  the conntrack timeout.
- Wait for the upstream fix (the check `nebula-patches-needed` shows it).
- Publish the patched Nebula under an own module path. This is close to a fork. Plan 01 has the non-goal "It does
  not make a fork of Nebula".

The C ABI does not have this problem, because the repository builds it.

### A public API (to decide first)

The packages of Magrathea are in `internal/`: another module can not import them. A Go SDK needs a public package
(for example `sdk/`) and thus a promise about its API. Magrathea gives no promise before 1.0. The same is true for
each language binding of the C ABI.

### The non-goal "not an identity provider" (to decide first)

`PeerIdentity` tells an application who the user is. This is the same question as part 3 of IDEA-0055. The owner
must agree to a change of the sentence in plan 01 ("Magrathea is not an identity provider"), for example: "Magrathea
gives the identity of its users and devices to the applications in its overlay. It is not an identity provider for
other services."

### Limits of the identity of the caller

- The groups are those of the issue time. A revocation is fast (Nebula enforces the blocklist in the process). A
  group removal is slow, unless the SDK also checks the live state.
- A connection from a subnet behind a gateway, or from a peer of a WireGuard bridge, has the identity of the gateway
  or of the bridge. A connection from a routed address has no certificate. The SDK reports these connections as "not
  attributable".
- Between `Accept` and the lookup, the peer can renew its certificate. The identity stays the same. The groups can
  change.

### Open points

- Many Nebula instances in one process (one for each identity): not verified. Shared global state (for example
  metrics) is possible. Plan 61 runs one process for each service.
- Short-lived workloads: each instance is a Nebula host with an address and a certificate. Examine the load on the
  signer and Raft, and a lifetime for workloads that does not come from the outage budget (ADR-0007).
- The key is in the memory of the application: no signer process, no systemd credential, no polkit. An SDK identity
  must have the limits of a Kubernetes proxy (destination-only groups, a strict scope), not those of a device.
- MCP: no change (ADR-0020). MCP does not make SDK identities.
- Related ideas: IDEA-0031 (the same Nebula in user space, for a program instead of the agent), IDEA-0053 (the
  identity of the client without a header), IDEA-0055 (the identity without X.509 for applications that embed the
  SDK).


### Two variants (the owner, 2026-12-22, question 537)

- **E, embedded:** the application contains Nebula in user space and an agent core (parts 1 to 5 above). The
  application is its own host, with its own key, address and certificate; the host needs no agent. Useful where no
  agent can be installed (a container without a sidecar, a PaaS, an application for other people). Costs: the key in
  the memory of the application, a host for each instance, the feature gate for old SDK versions, the patch of
  Nebula (the SDK must close the flows of a removed rule itself after each new configuration), a public API.
- **H, the host is connected:** the agent and the proxy of plan 61 run on the host; a small library reads the
  identity that the proxy gives. Promoted to plan 64 and ADR-0095 (release 0.52). ADR-0095 makes E easier: an
  embedded SDK can give the same `Identity` of `pkg/serviceid`.
- E stays here until a use case needs an application without an agent. It needs its own design and security review.

