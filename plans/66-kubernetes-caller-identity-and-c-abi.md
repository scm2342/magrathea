# 66 – The identity of the caller in Kubernetes, and a C ABI library

Status: draft (2026-12-25), for release 0.54 (the owner, 2026-12-25). Questions 569 to 572 decided; questions 573
to 575 open. ADR-0097 (Proposed) and ADR-0098 (Accepted). The first step is the security review of the design (§12).
This plan adds to plan 64 (ADR-0095) and plan 59 §5; it does not change a decision of ADR-0095.
Related: IDEA-0053 (part 2: the identity of the client for the backend in Kubernetes; this plan promotes it),
IDEA-0057 (part 4: a C ABI; this plan builds a narrow part of it; the embedded SDK, variant E, stays in the idea),
IDEA-0055 (part 2: a client certificate for a proxy; not selected, §4).

## 1. Goal and scope

Plan 64 gives the verified identity of the caller (the device, the login and the groups) to the backend of a
service of a device. This plan gives the same identity to the backend of a Kubernetes Service that Magrathea
publishes (plan 56), and gives a library with a C ABI, so that a backend in another language can read and verify
the identity.

| In this plan | Not in this plan |
|--------------|------------------|
| the identity of the caller for the backend of a published Kubernetes Service (§3 to §6) | the identity on a loopback TCP backend of a device (plan 64 §4 stays) |
| a signed identity in a second TLV of the PROXY protocol version 2 (§4) | HTTP headers that the proxy writes (the proxy does not read HTTP; TLS can end at the gateway) |
| a sidecar that verifies the signed identity and gives the format of plan 64 on a unix socket (§5) | a second proxy device in each backend pod |
| the option `identity` of a publication in the state, a feature gate, a proxy capability (§3) | the option as an annotation only |
| a spike for Envoy Gateway: the TLV into a request header, and a recipe when it works (§7) | other gateways and service meshes (a recipe each, later) |
| a C ABI library for Linux: read, check and verify (§8; ADR-0098) | the embedded SDK with Nebula (IDEA-0057 variant E); `.dylib` and `.dll` |
| examples in C and Python in `doc/` (§8) | published language packages (PyPI, crates.io) |

## 2. Facts of the current code

- The Kubernetes proxy sends the header of the PROXY protocol version 2 with only the addresses
  (`internal/k8sproxy/config.go`, `proxy_protocol: v2`; plan 59 §5). It makes a `Forwarder` without `Caller` and
  without `Recheck` (`internal/k8sproxy/proxy.go`). Plan 59 §5 says: the address is for logs, it is not a control.
  Each pod of the cluster, and each person on a node of the cluster, can connect to the backend and write a header.
- The forwarder of `internal/overlayproxy` has the hooks `Caller` and `Recheck` (plan 64 §6) and gets the certificate
  of a peer through `Control.GetCertByVpnIp`. The table and its confirmation by the certificate are in
  `internal/devservice/identity.go` (`IdentityTable.Lookup`). The rows come from the compiler
  (`internal/server/services.go`, `serviceCallers`) in `ServiceConfig.callers` (`proto/magrathea/api/v1/enroll.proto`).
  Only the configuration of a device service has them.
- The Kubernetes proxy has the config agreement with a second server node (plan 56 §5.4). Thus the rule of plan 64
  §6 also holds here: the table only removes rights.
- Each proxy has a Nebula key (X25519) and a device signing key (Ed25519, plan 56 §9.3). The Nebula certificate has
  only the Nebula key. The signing key is in the state, not in a certificate: a backend can not connect it to the
  proxy without a statement that it trusts (question 573).
- The reader of `pkg/serviceid` refuses an unknown field in the JSON of the TLV `0xE0` and skips the TLVs of other
  types. `serviceid.Listen` is only for a unix socket and only on Linux.
- All builds set `CGO_ENABLED=0` (ADR-0005, plan 09). The Android core with gomobile is the only build with cgo.
- The VM test `k8s-https` has Envoy Gateway (plan 59 §2).

## 3. The option, the gate and the rows (question 571)

- A publication (plan 56 §6) gets the option `identity` (off by default). An admin sets it in the state, as the option
  of a service of plan 64 §7. An annotation does not turn it on: the identity tells the cluster the logins and the
  devices of the callers, and a compromised cluster (A11) must not get them by itself.
- The review of the change set says: "the cluster learns the logins and devices of the members of these groups".
- The gate `k8s/identity`: the compiler writes the rows only when all server nodes know the option and the proxy
  reports the capability `k8s/service-identity`. An older proxy gets no rows and sends no identity.
- The rows are the rows of plan 64 §6 (the overlay addresses, the kind, the device name, the login, the groups of the
  audience, the Nebula public key), in the configuration of the proxy. The confirmation by the certificate, the
  `unknown` kind and the close after a change are the same code as plan 64 §6 (`internal/devservice/identity.go` moves
  to a package that both proxies import).
- The field `service` of the TLV is the name of the publication in the zone (plan 56 §7), with the character set of
  plan 15.

## 4. The signed identity (questions 569, 573, 574)

- **The problem.** A Kubernetes backend is a TCP endpoint. A TLV `0xE0` alone proves nothing: each pod can write it.
  Plan 64 rejected a signature (R-09) because root of the host can forge it. In a cluster, the attacker is another
  pod or a node, and the proxy is a separate pod: a signature that only the proxy can make is a control.
- **The format.** The proxy writes the TLV `0xE0` of plan 64 §5 without a change (a reader of version 0 stays
  correct), and a second TLV `0xE1`, the signature:

  ```json
  {"v":1,"alg":"ed25519","time":1798200000,"src":"10.42.0.17:41234","dst":"10.43.0.5:8080",
   "nonce":"<16 bytes, base64>","endorsement":"<question 573>","sig":"<base64>"}
  ```

- **The signed data.** The domain string `magrathea-serviceid-signature-v1`, the bytes of the value of `0xE0`, and the
  fields `time`, `src`, `dst` and `nonce`. `src` is the local address of the TCP connection of the proxy to the
  backend; `dst` is the address that the proxy dialed.
- **The checks of the reader** (fail closed): the endorsement is valid at `time` (question 573); the signature is
  correct; `time` is not older than 30 seconds and not more than 5 seconds in the future; `src` is the remote address
  of the TCP connection, as the backend sees it (question 574); `network` of `0xE0` is the pinned network; `service`
  of `0xE0` is the pinned publication. The reader does not use the value of `0xE0` before all checks pass.
- **Replay.** Another pod can not use a header that it saw: the source address and port are those of the proxy, and
  the time is short. A node of the cluster (root) can send packets with the address of the proxy pod: it is in A11
  (plan 56 §11), as for the traffic of the pod.
- **Not selected:** mTLS from the proxy to the backend (the backend must end TLS, which conflicts with TLS
  passthrough to a gateway; IDEA-0055 part 2); a NetworkPolicy as the only control (plan 59 §5: the traffic of the
  nodes and the node ports pass it).

### Question 573: the anchor of the signature key (open)

The backend must know that the signature key belongs to the proxy of the publication. Options:

- **A. A statement of the signer** (recommendation): at the enrollment of a proxy of a publication with `identity`, the
  signer issues a short statement: the device signing key of the proxy, the fingerprint of its Nebula certificate,
  the publication, the cluster and the lifetime of the certificate. The CA key of the network signs it, with its own
  domain string (no confusion with a Nebula certificate). The backend pins only the CA fingerprint (it does not
  change at a key rotation of the proxy). The C ABI verifies the statement with the code of Magrathea (ADR-0004: no
  second implementation of a format). A revoked proxy stays valid for the backend until the statement ends: the
  lifetime is the lifetime of the certificate of the proxy (1 day by default, plan 56 §9.3).
- **B. The operator publishes the key.** The operator writes the current public key of each proxy into a ConfigMap
  in the namespace of the backend, and the backend (or the sidecar) reads it. This is simple, and the CA key does not
  sign a new format. But each person who can write ConfigMaps in that namespace can put in a false key, and a
  backend must read the API of Kubernetes.
- **C. A pinned key for each publication.** The admin makes an Ed25519 key, puts it into a Secret of the proxy, and
  configures the public key in the backend. A rotation is a manual step in two places.

### Question 574: an address translation between the proxy and the backend (open)

- When a NAT (for example a service mesh, or a `Service` with a source NAT) changes the source address between the
  proxy and the backend, the check of `src` fails.
- Recommendation: the check of `src` is the default. A backend can turn it off only with a NetworkPolicy that permits
  only the proxy (the documentation names the risk: without the check, a pod that saw a header can use it again for
  30 seconds). The sidecar of §5 has no NAT problem: it is in the pod of the backend.

## 5. The verifying sidecar (question 569)

- A container `magrathea-serviceid` (the image of the proxy, another command) in the pod of the backend. It listens on
  the TCP port that the Service sends to, verifies `0xE0` and `0xE1` (§4), and connects to the backend on a unix
  socket in a shared `emptyDir`.
- It gives the backend the format of plan 64 §5: the header with `0xE0` only, and the backend checks the peer
  credentials (the uid of the sidecar) as on a device. Thus a backend without the library (nginx, a Python server)
  uses the second control of plan 64 §4, or `pkg/serviceid.Listen`.
- The sidecar has no Nebula key, is not a device, and has no access to the API of Kubernetes (option A of question
  573). The model of one device for each Service (plan 56 §3) stays.
- The sidecar refuses each connection that fails a check, and logs the reason without the value of `0xE0`.
- The operator does not inject the sidecar. The documentation gives the container and the volume for the pod
  template (technical default, decided by the agent; an injection is a later step when someone needs it).

## 6. Compatibility and the close after a change

- A reader of version 0 (0.52, 0.53) skips `0xE1` and reads `0xE0`: on a TCP backend it gets the identity without a
  proof. The documentation says: a Kubernetes backend must verify `0xE1`, or must use the sidecar.
- The proxy computes the identity of each open connection again after a new configuration, and closes a connection
  whose identity changed (plan 64 §6, question 540). The sidecar closes its connection to the backend when the proxy
  closes the connection to the sidecar.
- Without the option `identity`, the proxy sends the header of plan 59 §5 without TLVs, as now.

## 7. Envoy Gateway (question 572)

- Step (f) is a spike: can the pinned Envoy Gateway of the VM test `k8s-https` read the TLVs `0xE0` and `0xE1` of
  a listener with the PROXY protocol, verify the signature (for example with an external authorization service that
  uses the library of §8), and give the identity to an HTTP backend in a request header?
- When the spike works: a recipe in `doc/admin/kubernetes.md` and an assertion in a VM test. When it does not work:
  the documentation names the limit (the identity ends at the gateway), and the result goes into IDEA-0053.
- Envoy must remove each request header of the same name that the client sent. The recipe and the test check it.

## 8. The C ABI library (questions 570, 575; ADR-0098)

- `libmagrathea-serviceid.so.0`, from the Go code of `pkg/serviceid` and of the statement of question 573, built with
  `-buildmode=c-shared`. Only this library uses cgo (ADR-0098). `magrathea`, `magrathea-agent` and the other builds
  stay without cgo.
- The API (version 0, no promise before 1.0; `magrathea_serviceid_abi_version()` returns it):
  - `magrathea_serviceid_read(const uint8_t *buf, size_t len, const magrathea_serviceid_policy *policy,
    magrathea_serviceid_identity **out)`: reads a header from a buffer, checks `0xE0`, and for a TCP policy also
    `0xE1` (§4). It returns the number of header bytes, or an error code.
  - `magrathea_serviceid_check_peer(int fd, uid_t uid)`: the peer credential check of plan 64 §4 for a unix socket.
  - `magrathea_serviceid_identity_free(magrathea_serviceid_identity *)`; accessors for the fields; an error text for
    each code.
  - The policy has the pinned network, the pinned publication or service, the mode (`unix` or `tcp`), and the
    address of the remote end (for the check of `src`).
- The library does not read from a socket, does not start threads and keeps no state between calls. The caller owns
  the buffer; the library owns `*out` until `free`.
- The names have the prefix `magrathea_serviceid_`. The embedded SDK (IDEA-0057 variant E) can later use the prefix
  `magrathea_` with other names.
- **The Go runtime in the process.** A `c-shared` library starts the Go runtime in the process of the backend: its
  threads and signal handlers. It is not safe to use it in a child after `fork()` without `exec` (a prefork server).
  `dlclose` does not unload it. The documentation says it, and gives the rule: load the library in each worker after
  the fork, or use the sidecar (§5).
- The header `magrathea-serviceid.h` and a pkg-config file. The packages deb, rpm and apk get a library package
  `libmagrathea-serviceid0` and a package with the header (question 575).
- Examples in `doc/`: a backend in C and one in Python (`ctypes`). The tests run both.

### Question 575: the platforms of the library (open)

- Recommendation: Linux amd64 and arm64 (glibc and musl) in 0.54. Services exist only on Linux (plan 61), and a
  Kubernetes backend is a Linux container. A `.dylib` needs the signature of Apple (IDEA-0048); a `.dll` needs a C
  toolchain for Windows in the build.

## 9. The build and the release (ADR-0098)

- A separate derivation `libmagrathea-serviceid` with a pinned C toolchain of nixpkgs (gcc for glibc, the musl
  toolchain for musl), `-trimpath`, and the flags of a reproducible build. A check builds it two times and compares the
  results.
- The release has the libraries and the header in `dist/<tag>/`, in `SHA256SUMS` with the minisign signature, and in
  the package repositories. The SBOM and the license notices include the C runtime of the toolchain.
- The check `release-tool-rules` includes the new files. A check `cgo-only-in-the-library` fails when another output
  of the flake links with libc (it reads the ELF header: no `PT_INTERP`, no `DT_NEEDED`).

## 10. Limits

- The identity is as strong as the proxy and the cluster: a person who can make a pod with the ServiceAccount of the
  proxy enrolls as the proxy (plan 56 §9.3) and can sign each identity to the backends of its publication.
- A revoked proxy stays valid for a backend until its statement ends (question 573).
- The backend learns the device names and logins of its callers.
- A reader of version 0 on a TCP backend gets the identity without a proof (§6).
- The library puts the Go runtime into the process of the backend (§8).

## 11. Security (plan 39)

| Attacker | Result |
|----------|--------|
| A3 (a user with a device) | as plan 64 §10: the certificate of the tunnel confirms the entry |
| A6 (one false server node) | as plan 64 §10: the table only removes rights |
| A11 (a compromised cluster) | a pod without the ServiceAccount of the proxy can not sign; a pod that saw a header can not use it again (§4); a node can send with the address of the proxy pod, within 30 seconds of a header that it saw; a person who can make a pod of the proxy can sign each identity for its publication; the cluster can not turn the option on (§3) |
| a pod next to the backend | can not write a valid identity: no signature key; it can not connect to the unix socket of the sidecar without the shared volume |

The rows go into plan 39 with step (g).

## 12. Steps (release 0.54)

- [ ] (a) The security review of the design (a Fable agent, as plan 64 §11); the decisions of questions 573 to 575;
  ADR-0097 Accepted.
- [ ] (b) The state and the compiler: the option `identity` of a publication, the gate `k8s/identity`, the rows in
  the configuration of the proxy; the frontends of the option (CLI, web GUI, TUI; MCP reads it).
- [ ] (c) The proxy: the shared package of the table, `Caller` and `Recheck` in the Kubernetes proxy, the TLVs
  `0xE0` and `0xE1`, the statement of question 573 (the signer and the enrollment).
- [ ] (d) `pkg/serviceid`: the reader of `0xE1` with the policy for TCP; the fuzz target covers `0xE1`; the format page.
- [ ] (e) The sidecar `magrathea-serviceid` (§5).
- [ ] (f) The spike for Envoy Gateway (§7), then the recipe or the limit.
- [ ] (g) The C ABI library (§8), the build and the release (§9), the examples, a fuzz target and a C test with
  AddressSanitizer across the boundary.
- [ ] (h) The VM test: the test `k8s-services` (or a new test) gets a backend that verifies the signed identity with
  the library, a backend behind the sidecar, a pod that writes a false header and is refused, a header that is used
  again and is refused, a group change that closes the connection; the documentation (`doc/admin/kubernetes.md`,
  `doc/admin/service-identity.md`, the statements of plan 59 §5 and of plan 56 §9 that change); plan 39.
- [ ] (i) A security round before the tag, then the full check and the status.
