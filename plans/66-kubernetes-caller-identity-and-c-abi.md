# 66 – The identity of the caller in Kubernetes, and a C ABI library

Status: in implementation (2026-12-25), for release 0.54 (the owner). Questions 569 to 576 decided (571 changed by
question 576). The design review of five Fable agents (§13: D-T, D-I, D-A, U and C findings) is in the text.
ADR-0097 and ADR-0098 (Accepted). The implementation started on 2026-12-25 (§14).
This plan adds to plan 64 (ADR-0095) and plan 59 §5. Decision 2 of ADR-0095 ("only a backend on a unix socket") stays
for the services of a device; ADR-0097 adds the signed proof for the TCP backend of a Kubernetes publication.
Related: IDEA-0053 (part 2: this plan promotes it), IDEA-0057 (part 4: a narrow part of it; the embedded SDK, variant
E, stays in the idea), IDEA-0055 (part 2: not selected, §4), IDEA-0062 (one model for both kinds of services, later).

## 1. Goal and scope

Plan 64 gives the verified identity of the caller (the device, the login and the groups) to the backend of a service
of a device. This plan gives the same identity to the backend of a Kubernetes Service that Magrathea publishes (plan
56), and a library with a C ABI, so that a backend in another language can read and verify it.

The rule of the owner for this plan: the services of a device and the publications of Kubernetes use the same
concepts, with the same names, the same code and one documentation page, when the concept fits both (§2).

| In this plan | Not in this plan |
|--------------|------------------|
| the identity of the caller for the backend of a published Kubernetes Service (§3 to §6) | the identity on a TCP backend of a device (decision 2 of ADR-0095 stays; IDEA-0062) |
| a signed proof in a second TLV of the PROXY protocol version 2 (§5) | HTTP headers that the proxy writes |
| the verifying sidecar: the supervisor of plan 64 in the pod of the backend (§6) | a second proxy device in each backend pod; an injection of the sidecar |
| the permission in the namespace entry of the cluster object, the request by annotation (§4) | the option on one publication; the option by annotation only |
| a spike for Envoy Gateway, and a recipe only with the conditions of §8 | other gateways and service meshes |
| a C ABI library for Linux with glibc on amd64 and arm64; musl after a spike (§9) | the embedded SDK; `.dylib` and `.dll`; published language packages |
| a test command `magrathea-serviceid probe`, examples in C and Python (§7, §9) | one object model and one command tree for both kinds (IDEA-0062) |

## 2. The concepts of both kinds (the consistency review)

| Concept | Service of a device (61, 64) | Kubernetes publication (56, 59, 66) |
|---------|------------------------------|-------------------------------------|
| The scope of the publisher, set by an admin | the offer | the namespace entry of the cluster object (the same concept, ADR-0085) |
| The permission of the identity | `identity` of the offer, or of an admin service | `identity` of the namespace entry (§4; the same field name) |
| The request of the publisher | a `unix:` backend, set on the host | the annotation `magrathea.io/proxy-protocol: v2` (§4) |
| The callers and the audience | the sources that the compiled inbound rules of the publishing identity admit; the groups of those rules (plan 64 §5) | the same definition, also rules to `any` (a proxy is reachable by `any`, ADR-0085) |
| The table of the callers | `ServiceCaller` rows, `serviceCallers` | the same message and the same function (§4) |
| The confirmation by the certificate, `unknown`, the close after a change | plan 64 §6 | the same code, in `internal/overlayproxy` (§4) |
| The proof for the backend | the peer credentials of the supervisor | the signature `0xE1` (§5), or the sidecar, which is the supervisor in the pod (§6) |
| The gate; the capability | `services/identity`; `device/service-identity` | `k8s/identity`; `device/service-identity-signed` (§4) |
| The review text | one constant for both, with "the host" or "the cluster" (§4) | |
| The documentation | `doc/admin/service-identity.md` has the concept, the format and the limits once; `doc/admin/services.md` and `doc/admin/kubernetes.md` have the commands and the differences (§12) | |

Really different, and it stays: the identity of the publisher (a service identity without a signing key, ADR-0093; a
proxy device with a signing key, ADR-0085), the meaning of `any`, and the backend (local; a TCP endpoint in the
cluster). One object model for both is IDEA-0062: it needs a decision of the owner on ADR-0085 and ADR-0093.

## 3. Facts of the current code

- The Kubernetes proxy sends the header of the PROXY protocol version 2 with only the addresses
  (`internal/k8sproxy/config.go:38-40`). It makes a `Forwarder` without `Caller` and without `Recheck`
  (`internal/k8sproxy/proxy.go:108`). The forwarder gives the identity and `Recheck` only to a `unix:` backend
  (`internal/overlayproxy/overlayproxy.go:299-350`). Plan 59 §5: the address is for logs, it is not a control.
- The table and its confirmation (`IdentityTable`, `Lookup`, `SameIdentity`) are in `internal/devservice/identity.go`.
  They import only `apiv1`, `ids` and `pkg/serviceid`: no seccomp, no supervisor, no unix socket.
- A publication is the request of the operator: each field of `PublishService` comes from the operator, the stored
  `request` is compared with the next request, and the approval is the same request (`internal/fsm/k8spub.go`). An
  admin field in a publication has no place (D-I01).
- The namespace entry `K8sNamespace` (`proto/magrathea/raft/v1/raft.proto:1114`) has the groups, the short names, the
  zone names and the wildcards; `PutK8sCluster` is critical, is in all frontends and in the network document.
- The proxy does not send a status report of a device: only the agent calls `ReportStatus` (D-I03). With
  `proxy_keys: secret` an updated proxy starts from `state.pb` without an enrollment (`proxy.go:344-361`), and
  `persist` writes the whole answer of the enrollment with the configuration (`proxy.go:321-339`).
- The proxy renews its certificate after 25 % of the lifetime through `AgentService.Renew`, not through an enrollment
  (`proxy.go:248-275`).
- Each server node has its own Nebula CA (ADR-0006), and each CA rotates. There is no single CA of the network.
- The signer signs the statement `K8sEnrollment` (the publication, the Nebula key and the signing key of the proxy)
  with the node key under the purpose `k8s-enrollment` (`internal/sign/sign.go:66`, `proto/magrathea/sign/v1`). The
  CA keys sign only Nebula certificates, after the guard of ADR-0052.
- The reader of `pkg/serviceid` refuses an unknown field and an unknown `v` in `0xE0`, skips other TLVs, and refuses a
  header over `maxHeader` (1024 bytes after the first 16). It uses only the standard library.
- All builds set `CGO_ENABLED=0`; only `gomobile bind` uses cgo. The OpenBSD binary has `PT_INTERP` and `DT_NEEDED`
  without cgo (Go uses libc on OpenBSD). The devshell sets `CGO_ENABLED=0`.
- The release tool signs only `*.tar.gz *.zip *.cdx.json *.deb *.rpm *.apk` and counts the packages exactly
  (`nix/release-tool.sh:217-222`).

## 4. The permission, the request, the gate and the rows (questions 571, 576)

- **The permission (question 576).** The namespace entry of the cluster object gets the field `identity`: a list of
  Service names or patterns (as `short_names`). An admin sets it with `PutK8sCluster`. The cluster can not set it.
  An annotation alone does not turn it on.
- **The request.** The Service has the annotation `magrathea.io/proxy-protocol: v2`. The identity needs both: the
  permission in the state and the request in the cluster (the "two keys" of plan 64: the state permits, the side of
  the publisher selects a backend that can prove the sender). With the permission and without the annotation, the
  proxy sends no header, and the operator sets the condition `IdentityWaitsForProxyProtocol` on the Service.
- **The order.** On: the annotation, then the backend or the sidecar that requires `0xE1`, then the permission. Off:
  the opposite order. The documentation gives both (as plan 59 §5).
- **The review text.** One constant for both kinds (`internal/fsm/services.go`, S-471), with "the cluster <name>": "the
  cluster learns the logins and devices of each source that the policy admits to the groups of these Services, also
  after a later change of the policy; the namespace can select these groups: <the groups of the entry>". The review
  shows the count of the devices now.
- **The callers.** The definition of plan 64 §5 for both kinds: the sources that the compiled inbound rules of the
  proxy device admit, also rules to `any`; `groups` are the source groups of those rules. A CIDR source, a service
  identity and another proxy are `unknown`.
- **A change of the groups.** With `identity` on, the namespace can select only groups of its entry, and the review
  named all of them: no new review for a change of the annotation `magrathea.io/groups` (D-I02).
- **The gate and the capability.** The gate `k8s/identity`: all server nodes know the field. The capability
  `device/service-identity-signed` (in `devfeature.IsHostCapability`): the proxy sends a status report of a device
  (a new call of the proxy, also after a start from `state.pb`); it gives the `key_protection` of plan 56 §9.3 too.
  The option does not go into the ConfigMap of the proxy: `ParseConfig` refuses an unknown key, and an old image
  would stop.
- **The rows.** The compiler uses `serviceCallers` and the message `ServiceCaller` for the proxy, in an own field of
  the bundle of the proxy (the config agreement covers it). The proxy does not persist the rows in `state.pb`: after a
  start, each connection is `unknown` until the first agreed configuration. This is a conflict of security and
  resilience (ADR-0002): the default is the secure option, and it is written here. A limit of 2000 rows for each
  publication; the review refuses more (no cut).
- **The shared code.** `IdentityTable`, `Lookup`, `SameIdentity` and the glue `caller()` move to
  `internal/overlayproxy`. The forwarder gets a third mode: TCP with the signed identity (§5). `Recheck` also runs
  after a failed reload.
- **The field `service`** is the device name of the proxy, `<service>.<namespace>.<cluster>` (plan 56 §7): one stable
  value, checked with the character set of plan 15.
- **The network document.** The field `identity` of the namespace entry is in the document (the gate, `keep`, S-345).
  MCP reads it and can propose a change (question 515; plan 55).
- **The effective state.** `admin k8s service show` and the web GUI, the TUI and MCP show `identity: on (active)`, `on
  (waits: the gate | the proxy version without the capability | no annotation)` or `off`. The operator writes the
  condition `Identity` with the same reasons.

**The technical decisions of step (b)** (2026-12-25):

- The field `identity` is field 7 of `K8sNamespace`, the column `identity` of `k8s_namespaces` (migration 89). Only an
  entry of the kind `services` can have it. The entry of the namespace of the Service decides (its own entry, else
  `*`); a Service of a controller namespace gets no identity (its backend is the gateway, §8).
- The review text is one format `identityReview` in `internal/fsm/services.go`; the text of a device stays the same.
  The count is the devices in the tables of the publications of the entry with an enrolled proxy, in the state after
  the change.
- The limit: the review refuses a change when a publication has more than 2000 callers after it and more than before
  it. When the callers increase without a change set (an enrollment), the bundle has no table and the state is `waits:
  limit` (no cut). This reason is a fourth reason of the effective state.
- `serviceCallers` moved to `statemodel.ServiceCallers`; the FSM (the count, the limit) and the compiler use it. A
  host with `mg:service` (a proxy) is never a caller, also for a service of a device (fewer rights; `from any` already
  did not select a proxy).
- The bundle field is `ConfigBundle.k8s_identity` (`K8sIdentityConfig`: `service` and `callers`), only with the gate,
  the capability `device/service-identity-signed` in the posture features of the proxy, and at most 2000 rows. The
  snapshot of the configuration keeps the effective state of each publication; `K8sPublication.identity` and
  `identity_waits`, `Device.k8s_identity` and `k8s_identity_waits` carry it (the reasons `gate`, `capability`,
  `limit`; `annotation` comes with the status report of step (c1)).
- The audit event `k8s.identity` (the cluster, the namespace, the list before and after) comes from the server node
  that applied the change set (submit, approve, a document); it compares the fields before and after.
- MCP: `list_k8s_clusters` has the field of each entry and the state of each Service; `Device.k8s_identity` is a parity
  exception (the list of the clusters has it). The TUI shows the state in the device tab (it has no Kubernetes view).
- **The decisions of step (c1)** (technical defaults, decided by the agent):
  - `Caller`, `IdentityTable`, `Lookup`, `SameIdentity` and `TableOf` are in `internal/callertable` (without Nebula:
    the Android core reads the file of the tables, and the full check showed that `internal/overlayproxy` gave it
    gvisor; 5039987f); `CallerOf` is in `internal/overlayproxy`; the runner of a service of a device keeps only the
    file of the tables (`internal/devservice`). The forwarder has a
    third mode, `Port.Signed` (TCP with the signed header), with a function `Writer` (nil: the header has only the
    addresses, and the verifier refuses it with `bad-header`). The proxy never writes `"v":1` on TCP.
  - The proxy does not keep the rows of the table in its Secret (`state.pb` keeps only the field `service`). After a
    start from it, it asks for the configuration with an empty hash, and each caller is `unknown` until the first
    agreed configuration. A conflict of security and resilience (ADR-0002): a restart without a server node gives no
    identity. The default is the secure option.
  - `Recheck` runs after each agreed configuration, also when the reload of Nebula fails (the table only removes
    rights).
  - The status report of the proxy: at each start (until it succeeds, each minute) and after each renewal. The
    annotation goes in the new field `Posture.k8s_proxy_protocol` (`v2` or empty); without it, the state is `waits:
    annotation`. A server node records the posture of a proxy only with the gate `k8s/identity`; after the gate, a
    proxy is not an active device of the device features and does not lack a device feature (an FSM change under
    the same gate: an older node counts each posture).
  - The operator condition `Identity`: `True`/`Active`, `False` with `WaitsForGate`, `WaitsForCapability`,
    `WaitsForLimit` or `WaitsForProxyProtocol`, and `False`/`Off` only when the condition was there before. The
    warning `IdentityWaitsForProxyProtocol` when the namespace entry permits the identity and the Service has not the
    annotation.

## 5. The signed proof (questions 569, 573, 574)

- **The problem.** A Kubernetes backend is a TCP endpoint. A TLV `0xE0` alone proves nothing. In a cluster, the
  attacker is another pod or a node, and the proxy is a separate pod: a signature that only the proxy can make is a
  control (the reason of plan 64 R-09 against a signature does not hold here).
- **The format.** The proxy writes the TLV `0xE0` of plan 64 §5 with `"v":2`, and a second TLV `0xE1`. A reader of
  version 0 refuses `v` 2: an old backend fails closed and does not take an identity without a proof (D-T08). The
  sidecar writes `"v":1` on its unix socket. `0xE1`:

  ```json
  {"v":1,"signed":"<base64 of the signed bytes>","sig":"<base64>","statement":"<base64>"}
  ```

- **The signed bytes** are one JSON object that goes on the wire as it is: `time` (Unix seconds), `src` and `dst`
  (the addresses of the TCP connection from the proxy to the backend), the SHA-256 of the value of `0xE0`, the SHA-256
  of the address block of the PROXY header (the overlay addresses of the caller), and the SHA-256 of the statement.
  The signature is Ed25519 over `sign.Message("serviceid", signed)` (`internal/sign`): a new purpose, no other domain
  style. Only Ed25519: no `alg` field. The reader compares addresses as parsed values (an IPv4-mapped address as
  IPv4), never as strings. Two `0xE1` TLVs are refused. `0xE1` has at most 2048 bytes; the reader of version 1 has a
  larger limit for it.
- **The statement (question 573).** With each certificate of a proxy (the enrollment and each renewal), the signer
  issues a statement under a new purpose `serviceid-key` of the node key (not the CA key: a CA key keeps one use). It
  binds the signing key and the Nebula key of the proxy, the field `service` of §4, and the `not_after` of that
  certificate. The signer issues it only with the guard of the certificate: the entitlement of the kind `k8s-proxy`
  that the voters signed, with the Nebula key and the signing key of that entitlement (ADR-0052; step (c2) adds the
  signing key to the entitlement when it does not have it). The issue log has a line for it.
- **The anchor.** The backend pins only the network fingerprint (the field `network` of `0xE0`). It verifies the
  statement through the manifest chain from the pin (the code of `internal/manifest`). The operator gives the chain
  as a ConfigMap next to the Service: only a transport, because the pin verifies it. A person who writes the
  ConfigMap can only cause a refusal, or give an older chain.
- **The checks of the reader** (fail closed; no use of `0xE0` before all pass): the chain from the pin; the statement
  (a node key of the chain, valid at `time`, the `service` of the policy); the signature with the key of the
  statement; the three hashes; `time` within 30 seconds in both directions; `src` (below). Each failure has a reason
  code (§7).
- **The source (question 574).** By default, `src` (the address and the port) must be the remote address of the TCP
  connection, as the backend sees it. Behind a NAT, the policy has a list of permitted source prefixes: the port is
  then not checked, and the reader keeps the hashes of the signed bytes of the last 60 seconds and refuses a repeat.
  There is no switch that turns the check off. The sidecar in the pod has no NAT problem. `dst` is signed and not
  checked (the backend sees its pod address, not the ClusterIP).
- **What the signature proves.** It proves the header, not the stream: a pod on the path between the proxy and the
  backend (ARP spoofing with `NET_RAW` on a bridge CNI, a node) can change the bytes after the header. The identity is
  as strong as the pod network. The documentation requires a CNI with a source address check, `NET_RAW` dropped in
  the namespace, and a NetworkPolicy as a second control (`doc/admin/kubernetes.md`, "The pod network", since S-524 of
  SR-2026-12-25; the VM test applies the NetworkPolicy of the page).
- **Revocation.** No online revocation (resilience). After an unpublish, a key rotation or `identity` off, a statement
  stays valid until the end of its certificate (1 day by default, plan 56 §9.3). Plan 56 §11.2 and plan 39 say it.
- **Not selected:** a CA statement (no single CA; one use of a CA key); a key in a ConfigMap of the operator (new
  rights in each namespace; an outage after each restart with `memory`); a key that the admin pins; a second Nebula
  certificate; an X.509 leaf of plan 60; mTLS to the backend; a NetworkPolicy as the only control.
- **The decisions of step (d)** (technical defaults, decided by the agent; the format is in
  `doc/admin/service-identity.md`):
  - "The reader of version 0" and "the reader of version 1" are the readers of the value `v` 1 and of the signed
    header. `serviceid.ReadHeader` stays the reader of `v` 1 (the unix socket, the sidecar) and refuses `v` 2. The
    package `pkg/serviceid` gets the parts for the signed header: `ReadRaw`, `ParseValue`, `HeaderLength` (the length
    from the first 16 bytes, for `NEED_MORE` of §9), `HeaderSigned` and `MaxHeader`. The limit after the first 16
    bytes grows by 3 + 2048 bytes for all readers (11486 bytes). `ReadRaw` refuses two `0xE1` and a `0xE1` over 2048
    bytes also for `ReadHeader`. `0xE0` with `v` 1 and a `0xE1` is `bad-header`.
  - The verifier and the writer of the proxy are the package `pkg/serviceid/signed`; the test anchor and the headers
    of each reason code are in `pkg/serviceid/signed/signedtest` (for step (e), the C tests and the examples). The
    package imports `internal/sign` and `internal/manifest`: Go permits it in the same module, and an outside module
    can import `pkg/serviceid/signed`. Its dependencies are the standard library, protobuf, `gen/magrathea/sign/v1`
    and these two packages (no Nebula, no server code). The chain check is not copied.
  - The statement is the message `ServiceIdKey` of `proto/magrathea/sign/v1` (the network ID, the node ID, `service`,
    the signing key, the Nebula key, `not_before_ms` and `not_after_ms` of the certificate, the publication ID, the
    time of the signer). The `0xE1` has it as a serialized `Signed`. The purposes are `serviceid-key` (the statement)
    and `serviceid` (the signed bytes). `serviceid-key` is not in `signer.NodePurposes`: as `k8s-enrollment`, only the
    guarded path of step (c2) signs it.
  - The chain file is base64 of the message `ManifestChain` (the signed manifests from version 1); blanks and line
    ends are permitted; at most 1 MiB.
  - The signed bytes have the fields `time`, `src`, `dst`, `value`, `addresses` and `statement`. All binary values
    are base64 (standard, with padding). `src` and `dst` are the text of the address and port, IPv4-mapped written as
    IPv4.
  - A node key is valid when it is the node key of a node of the newest manifest of the chain, and the statement
    names that node. A conflict of security and resilience (ADR-0002): after the rotation of a node key or the removal
    of a node, the statements of the old key fail when the backend gets the new chain, until the proxy gets a new
    statement. The default is the secure option: step (c2) gives the proxy a new statement after a change of the node
    keys.
  - "Valid at `time`": `not_before_ms` <= `time` <= `not_after_ms`, else `statement-expired`.
  - The order of the checks: the format, `no-signature`, the statement (`bad-chain`, `wrong-network`), the signature
    and the hashes (`bad-signature`), `statement-expired`, `wrong-service`, `clock`, `src-mismatch`, the value of
    `0xE0` (`old-reader`, `bad-header`, `wrong-network`, `wrong-service`), then `replay`. The replay cache gets an entry
    only when all other checks passed.
  - `time` has whole seconds; the reader compares it with its clock cut to whole seconds.
  - The replay cache: only for a remote address that is not the signed source and is in a permitted prefix (the exact
    address and port of a TCP connection need no cache). The key is the SHA-256 of the signed bytes. An entry stays
    until `time` + 31 seconds (then `clock` refuses the header). At most 262144 entries; a full cache gives `replay`
    (fail closed).
  - A remote address that is not valid is `src-mismatch`. The prefixes compare unmapped addresses.
  - The test anchor: the keys come from the SHA-256 of fixed labels; the pin is `signed.TestNetwork`. A policy accepts
    this pin only with `TestAnchor`, and `TestAnchor` only with this pin.
  - An error has the reason code, the addresses and the skew, never a field of `0xE0`. It wraps
    `serviceid.ErrHeader`.
- **The decisions of step (c2)** (technical defaults, decided by the agent):
  - The signer makes the statement in the same `Issue` call as the certificate (`IssueRequest.serviceid`: the signing
    key, the field `service`, the publication). A statement that the guard refuses does not refuse the certificate
    (resilience): `IssueResponse.serviceid_refused` has the reason for the log of the server node. Only Ed25519 keys
    (32 bytes). `NodeId` is this node in the newest manifest; the times are the ones of the certificate.
  - The guard of the kind `k8s-proxy` (the enrollment): the entitlement of the publication has no keys (a restart
    with new keys needs no new signature, plan 56). So the ServiceAccount token is bound to the Nebula key and the
    signing key: the statement of the enrollment (`AttestK8s`) and the certificate use the same binding, and the
    entitlement of the publication must have the same field `service`. The server node always sends the signing key
    for a certificate of the kind `k8s-proxy` (also before the gate). The signer and the server node of one node have
    the same release.
  - The guard of the kind `operational` (each `AgentService.Renew` of the device of the proxy): the entitlement of the
    device has the Nebula key, the signing key, the field `service` and the publication.
  - The new fields of the entitlement (`signing_pubkey`, `k8s_service`, `k8s_publication_id`) come only after the gate
    `k8s/identity`: the content of an entitlement is part of the FSM (the comparison of the signatures). After the
    gate, the voters sign the entitlements again; until then, a renewal gets the certificate without a statement.
  - Without a fingerprint requirement of the entitlements (a network before ADR-0052), the guard does not check, as
    for the certificate. A server node without a signer process (a lab, the tests) signs the statement itself.
  - The issue log has a JSON line `serviceid-key` after the line of the certificate (the fingerprint, the number of
    the line of the certificate, the field `service`, the publication, the signing key, the end). It has no own
    number: the replicated issue log of S-01a has only certificates.
  - The proxy keeps the statement with the enrollment in `state.pb`, and checks it against its chain: a node of the
    newest manifest signed it, for its own Nebula key and signing key, before its end. Without such a statement, the
    proxy writes the header with only the addresses, and renews early, at most each 10 minutes (also after a new
    manifest changed the node keys).
  - The operator writes the ConfigMap `magrathea-identity` in each namespace with a Service whose identity is `on`
    (`active` or `waits`): the key `chain` (the chain of `GetCluster`; the keys `network` and `service.<Service name>`
    went with S-520). Each such Service is an owner. It writes it only after a change (a hash, cleared at the resync),
    and removes it when no Service of the namespace has the identity. The Helm chart permits `get`, `patch`, `update`
    and `delete` (S-523) on this name and `create` on ConfigMaps (Kubernetes can not limit `create` to a name). An
    answer of `GetCluster` without a chain (an older node) does not change the ConfigMap.
  - Not covered: the replicas of a publication after replica 0 (plan 56 has one proxy for each publication now).

## 6. The verifying sidecar (question 569)

- The sidecar is the supervisor of plan 64 §4 in the pod of the backend: it is the sender whose uid the backend
  checks (`proxyUID`), and it gives `0xE0` with `"v":1` on a unix socket. The command `magrathea-serviceid sidecar`
  in the proxy image (one signed digest; a smaller image is a later step).
- It listens on the TCP port that the Service sends to, verifies `0xE0` and `0xE1` (§5), and connects to the backend
  on a unix socket. It checks the peer credentials of the listener against the configured uid of the backend. It
  refuses to start when its own uid is the uid of the backend.
- The pod: a fixed uid for the sidecar that is not 65532 (the uid of distroless backends), `fsGroup`, an `emptyDir` in
  memory that only the two containers mount, the socket in a subdirectory with mode 0750 that only the backend can
  write, no capabilities, a read-only root, no ServiceAccount token, resource limits, a native sidecar
  (`initContainers` with `restartPolicy: Always`) for the start order, a health port for the probes of the kubelet, a
  header timeout of 10 seconds and a limit of pending connections. The backend listens on no TCP port.
- The flags: `-listen`, `-backend unix:<path>`, `-backend-uid`, `-network`, `-service`, `-chain <file>`, `-health`.
  `admin k8s service show` prints the block of the container with the values filled in; the operator writes the chain
  into the ConfigMap `magrathea-identity` next to the Service. The pin and the field `service` are literal in the pod
  template (S-520 of SR-2026-12-25: the pin must not come from the object that it verifies).
- The owner check of question 543 is not necessary in the pod: only the two containers mount the volume.
- A backend without a reader of the TLV (for example nginx) gets nothing useful. The documentation says it.
- The operator does not inject the sidecar. The documentation has a complete Deployment, and the VM test applies it
  as it is.
- **The decisions of step (e)** (technical defaults, decided by the agent):
  - The command is a second binary `cmd/magrathea-serviceid`, not a command of `magrathea`: the pod of a backend gets
    only the standard library, protobuf and the packages of the signed header (the test `TestDeps` checks `go list
    -deps`, the rule of §9), and the binary is not a frontend (no parity of plan 55). The image `magrathea-k8s` has
    both binaries (`/bin/magrathea-serviceid`; one signed digest); the Nix package is `magrathea-serviceid`. No
    tarball and no Linux package of its own in 0.54. The image has no SBOM; the modules of the binary are a part of
    the modules of `magrathea`, which the SBOM and the notices cover.
  - The ConfigMap `magrathea-identity` in the namespace of the Service has only the key `chain` (the chain file). The
    pod mounts it as a volume (the kubelet changes the file; an environment variable needs a restart). Changed by
    S-520 of SR-2026-12-25: the keys `network` and `service.<name>` and the `configMapKeyRef` of the pod template are
    gone. A person who can write the ConfigMap could set the pin and an own chain; now `admin k8s service show`
    prints `-network=<fingerprint>` (from the agent of the device, which checked the chain) and `-service=<field>`
    literally.
  - The values of the pod example and of the block of `admin k8s service show` (printed for the state `active` and
    `waits`; the test `TestK8sSidecarBlock` compares it with the documentation): the sidecar with the uid and gid
    10001 (also the `fsGroup`), the backend with 10002, `-listen=:8443`, `-health=:8444`, the socket
    `/run/magrathea/app/magrathea.sock`; the backend makes the folder with the group 10001 and the mode 0750. One
    sidecar for each backend socket; the `targetPort` of the Service is 8443.
  - A new flag `-max-pending` (default 256): a connection over the limit is closed at once. One source address gets at
    most a quarter of the places (S-534 of SR-2026-12-25). No flag for permitted source prefixes: the sidecar in the pod
    has no NAT (§5). The connect to the backend has a time limit of 10 seconds. A header that does not come within 10
    seconds is `bad-header`. The sidecar runs only on Linux.
  - The chain file: a read each 10 seconds and a compare of the content (no inotify: a ConfigMap volume changes a
    symbolic link; no new dependency).
  - The log: at most 5 lines of one reason in a minute; the next line has `not_logged`. The counters are on
    `/metrics` of the health port: `magrathea_serviceid_connections_total{result}` with `accepted`, each reason code,
    `limit`, `backend-unavailable`, `backend-uid` and `chain-refused`.
  - `pkg/serviceid.PeerUID` is the check of the peer credentials for a sender (the sidecar, and `check_peer` of §9).
  - The probe sends four headers: the three of §7 and a statement that no server node signed (a check of the chain).
    It uses the public test keys of `signedtest` (no secret); the signed source and destination are the addresses of
    its connection, so that each header has only the named fault. A backend that closes the connection within
    `-wait` (default 3 seconds; also after an answer) refused the header; the exit code is 1 when a header was
    accepted.
  - `testheader -out <folder>` writes `chain`, one file `NN-<name>` for each case of `signedtest.Cases` and
    `cases.json` (the reason and the remote address of each case), for the tests of step (g).

## 7. Diagnosis and tests for the operator of a backend

- **Reason codes**, the same in the library, the sidecar log and its counters: `bad-header` (the header is not in
  the format; added in step (d)), `no-signature`, `bad-signature`,
  `bad-chain`, `statement-expired`, `wrong-network`, `wrong-service`, `clock` (with the skew: "check the NTP of the
  node"), `src-mismatch` (with both addresses: "a NAT; use the sidecar or a prefix list"), `replay`, `old-reader`. The
  log has the addresses and the skew, never the value of `0xE0`, with a rate limit.
- **The probe.** `magrathea-serviceid probe <host:port> -network <fp> -service <name>` sends a header without `0xE1`,
  a bad signature and an old `time`. It reports "refused (correct)" or "ACCEPTED: the backend does not verify".
  Magrathea can not see this from outside; the documentation says it.
- **A local test.** `magrathea-serviceid testheader` writes a valid header and each kind of invalid header with a
  test key. The library accepts the test anchor only with an explicit test setting of the policy. The examples in C
  and Python use it.

## 8. Envoy Gateway (question 572)

- Step (f) is a spike against the pinned Envoy Gateway of the VM test `k8s-https`. A recipe ships only when all these
  conditions hold:
  - the HTTP backend authenticates the gateway (mTLS, or the sidecar after the gateway); a NetworkPolicy alone is not
    sufficient (plan 59 §5);
  - one verification for each connection, bound to it, not a check of `time` for each request (a keep-alive
    connection is longer than 30 seconds);
  - the verifier gets the direct remote address, not the address of the PROXY header;
  - fail closed: no optional PROXY protocol, no `failure_mode_allow`, no header without verified metadata;
  - Envoy removes each request header of the same name that the client sent.
- When the spike does not meet them: the documentation names the limit (the identity ends at the gateway), and the
  result goes into IDEA-0053. The decision table of the documentation says it too.
- **The result of step (f)** (2026-12-25, `plans/spikes/envoy-gateway-identity.md`; an analysis of the pinned
  `install.yaml` and of the Envoy binary, no VM test): no recipe; the identity ends at the gateway.
  - The API of Envoy Gateway 1.10.1 meets the conditions 1 (`BackendTLSPolicy` with the client certificate of
    `EnvoyProxy`) and 5 (`earlyRequestHeaders.remove`), but not 2, 3 and 4: `ClientTrafficPolicy.proxyProtocol` has
    no option for the TLVs (Envoy drops `0xE0` and `0xE1`), and each extension point (`ext_authz`, `ext_proc`, Lua,
    Wasm, dynamic modules) is an HTTP filter that runs for each request and gets the address of the PROXY header.
  - Envoy 1.40.2 itself has the parts (the TLV rules of the listener filter, network filters as dynamic modules with
    the direct remote address), but only `EnvoyPatchPolicy` reaches them: raw patches of the generated xDS by name,
    off by default, without compatibility between releases, and a new right over the whole Envoy for each writer of
    the policy. Also, the routes of other namespaces attach to a Gateway: the permission of a namespace entry (§4)
    would not limit the backends that get the identity. A VM test can not change these points; thus none ran.
  - `doc/admin/kubernetes.md` says the limit (the table "How a backend gets the identity", the limits): an HTTP
    backend that needs the identity gets its own Service with the sidecar. IDEA-0053 has the conditions of a later
    recipe.

## 9. The C ABI library (questions 570, 575; ADR-0098)

- `libmagrathea-serviceid.so.0`, `-buildmode=c-shared`, from a thin `package main` that imports only the standard
  library, `pkg/serviceid` and the verifier of §5 (a check of `go list -deps`: no Nebula and no server code in a
  backend). The verifier needs protobuf: it is a new package, not `pkg/serviceid` (which keeps only the standard
  library).
- **The API** (version 0; `magrathea_serviceid_abi_version()`):
  - `int magrathea_serviceid_read(const uint8_t *buf, size_t len, const magrathea_serviceid_policy *p, size_t
    *consumed, size_t *need, magrathea_serviceid_identity **out)`: the result is a status code. `*out` is NULL before
    each check. `MAGRATHEA_SERVICEID_NEED_MORE` with `*need` (known after 16 bytes); a constant for the maximum
    header; `len` over the maximum is refused before Go makes a slice.
  - `magrathea_serviceid_accept(int fd, const magrathea_serviceid_policy *p, magrathea_serviceid_identity **out)`: reads
    exactly the header from a blocking descriptor with a time limit (10 seconds), and gets the peer address itself.
  - `magrathea_serviceid_check_peer(int fd, uid_t uid)`: the peer credential check of plan 64 §4.
  - The policy is an opaque object with setters: the pinned network, the field `service`, the chain, the mode (`unix`
    or `tcp`), the permitted prefixes, the peer descriptor (`_policy_set_peer_fd`: the library calls `getpeername`
    and unmaps an IPv4-mapped address). No struct layout in the ABI.
  - The identity is C memory (not a `cgo.Handle`), read-only, with accessors; strings end with NUL and live until
    `magrathea_serviceid_identity_free`; the groups by count and index. Error texts are static.
  - Each export has `recover`: a panic gives `MAGRATHEA_SERVICEID_ERR_INTERNAL`, not the end of the backend.
  - Thread-safe. The replay cache of §5 is the only state, inside the policy object.
- **The Go runtime in the process** (measured by the review): the load starts about 6 threads and installs handlers
  for SIGSEGV, SIGBUS, SIGFPE, SIGPIPE and SIGURG. A child after `fork()` without `exec` hangs. `dlclose` does not
  unload. A fatal error of Go ends the process. The rule: never load the library in a process that later forks
  workers (gunicorn `--preload`, uwsgi, PHP-FPM); use the sidecar there. A small C part with `pthread_atfork` returns
  `MAGRATHEA_SERVICEID_ERR_FORKED` before a call enters Go in a forked child (not a parser; ADR-0098 item 4 holds). A
  later signal handler of the host needs `SA_ONSTACK` and must chain. The runtime reads `GODEBUG`, `GOGC` and
  `GOMAXPROCS`.
- **The ELF file:** `-Wl,-soname,libmagrathea-serviceid.so.0`, a version script (only `magrathea_serviceid_*`), no
  RUNPATH, `-trimpath`, `-buildid=`, `--build-id=none`. Checks: no RUNPATH, no `/nix/store` string, the exports equal
  the header, the highest `GLIBC_` version equals the stated baseline.
- **The ABI rule:** an incompatible change changes the soname, also before 1.0. The policy object makes "add only"
  cheap.
- **Platforms (question 575):** Linux amd64 and arm64 with glibc in 0.54 (cross builds with `pkgsCross`). musl only
  when a spike (`dlopen` from C and from Python in the VM test `pkg-alpine`) passes; else not in 0.54, and the sidecar
  covers Alpine. armv7 and riscv64 have no library.
  **The result of the spike (2026-12-25): no musl in 0.54.** The spike `legacyPackages.spikes.spike-musl` (the setup
  of `pkg-alpine`, Alpine 3.23, Go 1.27) builds the library with the musl of nixpkgs (`pkgsCross.musl64`; patchelf
  changes the name of the libc to `libc.musl-x86_64.so.1`, as nixpkgs names it `libc.so`). The C test that links the
  library stops with SIGSEGV when the library loads (probably the start of the Go runtime: musl gives no `argc` and
  `argv` to the init functions of a library). Python `ctypes.CDLL` (`dlopen`) refuses it: "initial-exec TLS resolves
  to dynamic definition" (the library has `STATIC_TLS`). The sidecar covers Alpine; the documentation says so. The
  spike expects this result: when a later Go or musl changes it, the spike fails, and this item gets a new decision.
- Examples in `doc/`: C and Python (`ctypes`; gunicorn with the sidecar, not `--preload`). The tests run both.

## 10. The build and the release (ADR-0098)

- A separate derivation with a pinned C toolchain of nixpkgs. A check builds it two times in two build directories
  and compares the results.
- The release: one tarball for each target, `libmagrathea-serviceid-<version>-linux-<arch>-gnu.tar.gz` (the library,
  the header, the pkg-config file, the licenses), and its SBOM (the toolchain as a tool; crt and libgcc in the
  notices). `dist_rule` requires them; `release-tool-rules` gets the new counts and a negative case.
- The packages: Debian `libmagrathea-serviceid0` and `libmagrathea-serviceid-dev` (`/usr/lib/<triplet>`, `Multi-Arch:
  same`, `shlibs`, the `ldconfig` trigger); rpm `libmagrathea-serviceid` and `-devel` (`/usr/lib64`, an explicit
  `Provides: libmagrathea-serviceid.so.0()(64bit)`); Alpine only with musl. An own file of the package definitions.
- The check `cgo-only-in-the-library` runs on the release build: it unpacks each archive, package and image; each Go
  binary has `CGO_ENABLED=0` in `go version -m` (each OS); a Linux binary also has no `PT_INTERP` and no `DT_NEEDED`;
  an allow list has the library and the Android AAR; a list of the expected files.
- The cgo package has its own lint and test run (the devshell sets `CGO_ENABLED=0`).
- **The decisions of step (g)** (technical defaults, decided by the agent; the user documentation is
  `doc/admin/service-identity-library.md`):
  - The package is `cmd/libmagrathea-serviceid` (`package main`, the build tags `cgo` and `linux`: the builds and the
    checks with `CGO_ENABLED=0` leave it out). `serviceid.c` has the exported functions: each checks the fork, then
    calls a Go function `magrathea_go_*` (not exported: the version script exports only `magrathea_serviceid_*`, in
    the version node `MAGRATHEA_SERVICEID_0`). The accessors and the free of an identity, the texts and the read loop
    of `accept` are C; they enter no Go. Go checks each byte of a header with `pkg/serviceid` and
    `pkg/serviceid/signed` (ADR-0098 item 4).
  - Functions in addition to §9: `policy_dup` (a copy with its own peer and the same configuration and replay cache:
    one for each connection, so that `read` with `policy_set_peer_fd` is thread-safe), `policy_set_peer_address` (an
    event loop that knows the address; the tests), `policy_check` (an error of the configuration before the first
    connection), `reason` and `strerror`, `identity_version`, `identity_attributable`, `identity_source` and
    `identity_destination`. The status codes: `OK` 0, `NEED_MORE` 1, -1 to -7 (`INVALID_ARGUMENT`, `INTERNAL`,
    `FORKED`, `IO`, `TIMEOUT`, `PEER`, `POLICY`), -20 to -30 the reason codes of §7.
  - The policy is fixed at its first use (`read`, `accept`, `policy_check`): after it, a setter returns `ERR_POLICY`,
    except the chain (only a valid chain replaces the old one) and the peer. The mode TCP is the default. The network
    and the service are necessary in both modes. The mode UNIX reads `"v":1` with `serviceid.ReadHeader` and compares
    the network and the service (`wrong-network`, `wrong-service`); `"v":2` there is `bad-header`.
  - `read`: a `len` over `MAGRATHEA_SERVICEID_MAX_HEADER` (11502) is `ERR_INVALID_ARGUMENT` in C, before Go. `*need`
    is the length that the buffer must have (16, then the length of the header). Fewer than 16 bytes that are not the
    start of the signature are `bad-header` at once. Go copies the buffer: it keeps no pointer of the caller. A
    compile-time check: the constant of the header is `serviceid.MaxHeader`.
  - `accept` reads 16 bytes, then exactly the length that Go gives, with `poll` and a deadline of 10 seconds (also on
    a non-blocking descriptor): `ERR_IO`, `ERR_TIMEOUT`. Go gets the remote address with `getpeername` and unmaps it.
  - `check_peer` accepts only an `AF_UNIX` socket (else `ERR_INVALID_ARGUMENT`; `SO_PEERCRED` of a TCP socket gives a
    uid too). It reads `SO_PEERCRED` itself: `serviceid.PeerUID` needs a `net.UnixConn`, and `net.FileConn` sets
    `O_NONBLOCK` on the file description that the caller shares.
  - The fork: a handler of `pthread_atfork` for the child and the pid at the load (also a `clone` without the
    handlers). In a child, `policy_free` does nothing (the memory stays).
  - The build: the tags `netgo` and `osusergo` (no `libresolv`); `DT_NEEDED` only `libc.so.6` (and `libpthread.so.0`
    on amd64); the baseline `GLIBC_2.34` (the pthread functions in libc), in the passthru of the derivation, the
    check, the packages and the documentation. No RUNPATH: `NIX_DONT_SET_RPATH_<suffix>` of the cc wrapper and
    `NIX_NO_SELF_RPATH` of stdenv. The Go of the library has no patches `iana-etc`, `mailcap` and `tzdata` of
    nixpkgs: they put paths of `/nix/store` into the standard library. No fixup of Nix (patchelf, strip). `-z
    relro,now`. The arm64 build: the cross compiler of `pkgsCross` (the setup hooks set `CC` to the native compiler:
    the build sets it again). Two builds in two build directories give the same bytes (amd64 and arm64). No test
    loads the arm64 library (the checks run on x86_64); `doc/` says "built, but not tested" (S-544 of
    SR-2026-12-25). A test under `qemu-aarch64` or on an aarch64 builder is in the backlog.
  - The packages: deb with `dpkg-deb` (nfpm has no file `shlibs`): `Multi-Arch: same`, `shlibs`, the trigger
    `activate-noawait ldconfig`, `Depends: libc6 (>= 2.34)`. rpm with nfpm: `Provides` of the soname and of its
    version node, `Requires: libc.so.6(GLIBC_2.34)(64bit)`, `ldconfig` after the installation and the removal. The
    file `nix/serviceid-pkg.nix`. The apt and dnf repositories have them (`nix/repo.nix` takes each package; not
    tested).
  - The tarball: `lib/` (the library and the link `.so`), `include/`, `lib/pkgconfig/` for the prefix `/usr/local`,
    `README.md` (the documentation page), the licenses, `THIRD_PARTY_NOTICES` (`internal/notices/notices.txt` and
    `cmd/libmagrathea-serviceid/c-runtime-notices.txt`: crtbeginS.o, crtendS.o and libgcc of GCC; crti.o, crtn.o
    and libc_nonshared.a of glibc). One SBOM for both targets: the Go modules (protobuf) and `gcc` as a tool.
  - `cgo-only-in-the-library` runs on `packages.release` and the images `edge-image` and `k8s-image`. The allow list:
    `libmagrathea-serviceid.so.0` (cgo, c-shared) only in the artifacts of the library, `libgojni.so` (the Android
    core; the app is not in the release build). The expected files: each artifact with a binary has at least one Go
    binary; the development packages of the library and the packages of the roles have none; the library is in 6
    files.
  - The tests: Go (the cases, each cut, the replay cache, the policy, the mode UNIX, `go list -deps`); the C test with
    AddressSanitizer, UBSan and LeakSanitizer; the Python test with `ctypes`; the C and the Python examples of the
    documentation page as they are (the check `serviceid-lib-abi` cuts them out of the page).
  - gunicorn (a change of §9): gunicorn reads the connection itself and gives no TLV to a WSGI application. Thus the
    documentation gives the rule (no `--preload`, a worker can load the library after the fork) and says that a WSGI
    application can not read the identity; the Python example is a server that reads the header first (in the mode
    UNIX behind the sidecar, or in the mode TCP).
  - Signals: in Python, `signal.signal` before `ctypes.CDLL` (the handlers of CPython have no `SA_ONSTACK`).

## 11. Limits

- The identity is as strong as the proxy, the cluster and the pod network (§5): a person who can make a pod with the
  ServiceAccount of the proxy enrolls as the proxy (plan 56 §9.3) and signs each identity for its publication; a pod
  on the path can change the stream after the header.
- A revoked proxy stays valid for a backend until its certificate ends (§5).
- The cluster learns the audience (the logins and devices of the callers that the rules admit), not only the callers.
- The signed header proves to a third party that a login used a Service at a time.
- The library puts the Go runtime into the process of the backend (§9).
- After a restart of the proxy, the identity is `unknown` until the first agreed configuration (§4).

## 12. Documentation and security (plan 39)

- `doc/admin/service-identity.md` has the concept, the format (`0xE0` with `v` 1 and 2, `0xE1`), the callers, the
  confirmation, the close and the limits once. `doc/admin/kubernetes.md` has a decision table (the sidecar is the
  default; `pkg/serviceid` for Go; the library for one process in C, Python or Rust; HTTP behind Envoy Gateway: the
  recipe or the limit), the commands, the order and the pod example. `doc/admin/services.md` keeps the commands of a
  device.
- Statements that become wrong with step (c): `doc/admin/service-identity.md` ("the header has no signature"),
  `doc/admin/kubernetes.md` (the address is not a control; the backend does not see the device or the user), plan 59
  §5, plan 56 §11.2, the item of `doc/admin/services.md` "a backend on a TCP port gets no identity" (true for a
  device only: say it).
- The end user: `doc/privacy.md` and `doc/user/` get one sentence: a service can get the login and the device name;
  the generated consent documents (`doc/admin/consent.md`) name the Kubernetes publications too.

| Attacker | Result |
|----------|--------|
| A3 (a user with a device) | as plan 64 §10: the certificate of the tunnel confirms the entry |
| A6 (one false server node) | as plan 64 §10: the table only removes rights; at a renewal it can issue a statement only with the voter-signed entitlement of the proxy (§5). At an enrollment at this node, it can take the token of the proxy and get the certificate and the statement for its own keys (the accepted limit of plan 56 §5.5; S-522 of SR-2026-12-25) |
| A11 (a compromised cluster) | can not turn the identity on (§4); a pod without the key of the proxy can not sign; a pod that is not on the path can not use a header again (`src`, the time); a node or a pod on the path can change the stream after the header; a person who can make a pod of the proxy signs each identity for its publication |
| a compromised container in the backend pod | can take the connections of the sidecar when it mounts the volume; the pod example has only two mounts |
| a compromised backend replica | gets headers and can not use them at another backend (`src`). With a permitted source prefix (the library or `pkg/serviceid/signed` behind a NAT), it can use a fresh header once at each other replica for 30 seconds: the replay cache is in one verifier, and `dst` is the address of the Service for each replica (S-533 of SR-2026-12-25; the documentation names it; the sidecar has no prefix) |
| a person who writes the configuration of the verifier | can change the pin: the configuration of the backend is part of the backend |

The rows go into plan 39 with step (h).

## 13. The design review (2026-12-25)

Five Fable agents reviewed commit e390935e: trust (D-T01 to D-T09), integration (D-I01 to D-I08), the C ABI and the
build (D-A01 to D-A09), usability (U-01 to U-15) and consistency (C-01 to C-12). The agent checked the claims of
D-T02, D-T03, D-I01, D-A04 and C-01 in the code; they hold. The reports are in `.cache/design-review-66/` (not in git).

| Findings | Correction |
|----------|------------|
| D-I01, C-01, U-01 (high): the option had no home; a publication is the request of the operator | the permission in the namespace entry, the request by annotation (§4; question 576) |
| D-I02, C-02, U-12 (high): the cluster widens the audience; the old review text | one definition of the callers, one review text with the groups of the entry (§4) |
| D-T02, D-T03, D-I06, C-05 (medium): no single CA; the statement ends at the first renewal; the CA key in a second format | a statement of the node key with each certificate, under the guard; the network pin and the manifest chain (§5; question 573) |
| D-T01 (medium): ambiguous signed bytes; the addresses of the caller not signed | signed JSON bytes on the wire with hashes; `sign.Message`; parsed addresses (§5) |
| D-T08, U-04 (medium, low): a reader of version 0 takes `0xE0` without a proof | `v` 2 from the proxy; the probe (§5, §7) |
| D-T04 (medium): the signature proves the header, not the stream | the limit and the requirements of the pod network (§5, §11) |
| D-T05, D-T06 (medium, low): NAT; a nonce without a cache; the time window | a prefix list with a replay cache, no off switch; no nonce; 30 seconds both ways (§5; question 574) |
| D-T07, D-A08, U-07, C-07 (medium): the sidecar uid and socket; under-specified | the supervisor of plan 64 in the pod; a fixed uid, the listener check, the pod rules (§6) |
| D-I03, C-04 (low, medium): no capability report; the capability name | a status report of the proxy; `device/service-identity-signed` (§4) |
| D-I04, U-02, C-06 (medium, high): the states without rows; the annotation | the two keys; `unknown` until the first configuration; a third mode of the forwarder (§4) |
| D-I05 (medium): the rows in the Secret; large audiences | no persistence of the rows; a limit of 2000 (§4) |
| D-I07, C-03 (low, medium): the field `service`; the shared code | the device name of the proxy; `internal/overlayproxy` (§4) |
| D-A01 (medium): the Envoy recipe moves the identity one hop | the conditions of a recipe (§8) |
| D-A02, U-08 (medium): wrong statements about the Go runtime; fork | the measured facts, the rule, `ERR_FORKED` (§9) |
| D-A03, U-10 (medium): the API does not fail closed | status codes, `NEED_MORE`, an opaque policy, `accept`, `recover` (§9) |
| D-A04 to D-A07 (medium, low): the release tool, the cgo check, the ELF file, the ABI rule | §9, §10 |
| U-03, U-05, U-09, U-11 (high, medium): no effective state; no source of the pins; no reason codes; no local test | §4, §6, §7 |
| C-08 (medium): one topic, one page | §12 |
| C-09, C-10, C-11 (medium, low): the relation to ADR-0095, ADR-0004, ADR-0005; the idea flags | the status line; `adr/README.md`; IDEA-0048, IDEA-0055 |
| D-I08, C-12, U-13 to U-15, D-A09 (info, low): the steps, the names, the tests | §14 |

## 14. Steps (release 0.54)

- [x] (a) The design review (§13); questions 573 to 576 decided; ADR-0097 Accepted (2026-12-25).
- [x] (b) The state and the compiler: the field `identity` of the namespace entry (a migration, the frozen schema), the
  gate `k8s/identity`, the review text, the rows in the bundle of the proxy, the limit; the frontends (CLI, web GUI,
  TUI; MCP reads and proposes), the network document, the audit event. Done: a8d5a582, 27e49a16, 04ac765a, 8715cb5a,
  1e28e87b (the decisions in §4). Open for (c1): the proxy reports `device/service-identity-signed` (then the bundle
  has the table) and the annotation (the reason `annotation` of `internal/server/k8sidentity.go`); the proxy reads
  `ConfigBundle.k8s_identity`; `doc/admin/kubernetes.md` then drops the item "the proxy of this release does not
  report the capability".
- [x] (c1) The table in `internal/overlayproxy`, the third mode of the forwarder, the status report and the capability
  of the proxy, the operator conditions. Done: 081f31a8, 04150c79, 1d664aff (the decisions in §4).
- [x] (c2) The statement `serviceid-key` (the signer, the guard, the issue log, the enrollment and the renewal), the
  chain in the ConfigMap. Done: 37d7dcaf (the decisions in §5). Open for (h): the VM test with the guarded signer
  (the enrollment and a renewal give a statement that the sidecar accepts; a rotation of a node key, then the early
  renewal), the upgrade test (a proxy before the gate: the certificate without a statement), the rows of plan 39 (the
  binding of the token to the signing key, the `create` right on ConfigMaps).
- [x] (d) The format and the reader first: `0xE0` with `v` 2, `0xE1`, the verifier package; the fuzz target covers
  `0xE1`; the format page. (The order: (d) before the writer of (c1).) Done: c9e2b3ee, 405cbc3f (the decisions in
  §5). Open for (c1): the proxy uses `signed.Writer`. For (c2): the signer issues `ServiceIdKey`, a new statement
  after a change of the node keys, and the chain file. For (e) and (g): `signedtest.Cases`, `serviceid.HeaderLength`.
- [x] (e) The sidecar, the probe and the test header (§6, §7). Done: f438ccf9 (the decisions in §6). Open for (c2):
  the operator writes the ConfigMap `magrathea-identity` with the keys of §6, and `doc/admin/kubernetes.md` drops the
  item "the operator of this release does not write the ConfigMap". For (g): `serviceid.PeerUID`, the files of
  `testheader`. For (h): the VM test applies the Deployment of `doc/admin/kubernetes.md` as it is (then the text
  "not tested in a cluster" goes), the probe against both backends.
- [x] (f) The spike for Envoy Gateway (§8), then the recipe or the limit. Done: 3142e0b1 (no recipe, the limit; the
  result in §8). For (h): no Envoy part in the VM test; the item of the limits of `doc/admin/kubernetes.md` (§12) is
  correct.
- [x] (g) The C ABI library (§9), the build and the release (§10), the examples; the musl spike; a C test with
  AddressSanitizer (a header cut at each length, NULL, `len` 0, 16 threads, the fork case, Python `ctypes`). Done:
  03267309, 3cb60f0e, c27e1ad6, 7445b791, 65fe5074 (the decisions in §10; the musl result in §9: no musl in 0.54). For
  (h): the VM test with a backend that uses the library (the C or the Python example of the page); the packages of
  the library in the VM tests of the distributions (`pkg-*`) and in the repositories (not tested); the installation
  from the tarball (not tested); `AGENTS.md` (Implementation) still says "no cgo": the owner changes it (the library
  and the Android core are the exceptions, ADR-0098).
- [x] (h) The VM test: a backend with the library, a backend behind the sidecar, a pod that writes a false header, a
  header used again, a group change that closes the connection, the address that the backend sees, the probe; the
  upgrade test with a mixed version; the documentation of §12; plan 39; the follow-ups of plans 15, 23, 43 and 55.
  Done: a45bc774, 7cb80afd, 1e57b273, 8eda15bc and the commit of the plans (the decisions below). Open for (i): the
  generated privacy notice (plan 47 §5.2) does not name the identity of the caller: a new text is a new generator
  version behind its own feature of the gate, so it waits for a decision; the security round.
- [x] (i) A security round before the tag, then the full check and the status. Done: SR-2026-12-25 (plan 30, S-520
  to S-544, all fixed in 0.54, question 589; the open points of (h) are S-525 and S-521), the full check on a remote
  store, the status (README, AGENTS.md, plan 05, the slides).

The decisions of step (h):

- **One cluster.** The VM test `k8s-services` gets the identity parts (no new VM test): the namespace `tools` with
  the Deployment of `doc/admin/kubernetes.md` (the yaml block of the page; the test replaces only the two image
  names), the Python example of `doc/admin/service-identity-library.md` (the library, the mode TCP) and a pod
  `attacker`. The backend behind the sidecar is a small Python server (`nix/tests/k8s-identity-backend.py`) that
  checks the uid of the sidecar and logs the identity and the source.
- **The guard with one voter.** The network of the VM test has one voter: the guard runs (the statements need the
  entitlements), but it gives no protection against the node. The Go tests of the signer cover the guard with more
  voters.
- **A header used again.** The test captures a header with tcpdump and sends it again from the node and from the pod
  `attacker`: the sidecar refuses it with `src-mismatch` (the pod network has no NAT before the sidecar). The prefix
  list and the replay cache stay in the unit tests.
- **The probe** from a pod against both backends: each case refused. The probe has no key of the network, so the
  sidecar counts three cases as `bad-chain` (the chain is checked first); the page says it.
- **The order of the page was wrong**: the pods with the sidecar need the ConfigMap, which the operator writes only
  after `identity=`. The page says it, and that the operator sees a change of the namespace entry at its next full
  comparison (each 5 minutes; the VM test waits up to 10 minutes).
- **The ServiceLB of k3s** writes the status of a Service of the class `magrathea.io/lb` when its pods change, and
  the address goes from the status for about one second. The operator writes it again; the page has the item, and
  the VM test waits for the address. No change of the operator.
- **A bug of the entitlements** (since release 0.18): after a rotation of the node keys, the voter did not sign the
  entitlements again with its new vote key, and the signer refused each certificate and session for up to a quarter
  of the outage budget. Fixed in a45bc774 (a failing test first).
- **After a rotation of the node keys** the VM test takes about 6 minutes: the operator writes the new chain at its
  next comparison, and the proxy first logs "the statement of the signing key is not … of a node of the newest
  manifest" and gets a valid statement after it follows the new manifest; then the backend gets the identity
  again. The order (the statement before the manifest) costs some minutes; the security round (i) can look at it.
  S-521 of SR-2026-12-25 made the three parts fast (a window of zero needs a decision of the owner: backlog): the
  proxy follows the manifest at once when `latest_manifest_version` of a long-poll answer is newer (at most each 10
  s), and renews at once after a new manifest or when the identity turns on (not after `statementRetry`); a
  statement of an unknown node key makes it ask for the manifests; the operator asks GetCluster each 2 minutes while
  a ConfigMap `magrathea-identity` exists (30 calls in an hour, in the limit of plan 56 §5.2); the sidecar reads the
  chain file again after `bad-chain` (at most once in 2 s). The rest is the kubelet (the ConfigMap volume): at most
  about 4 minutes; `doc/` names it.
- **The upgrade test** from v0.53.1 gets a k3s node: the chart and the image of v0.53.1 publish two Services (the
  header without `0xE1`); after the switch of the server node, the identity waits for the capability and the old
  proxies renew; after `helm upgrade` with the new chart and image, the header has `"v":2` and `0xE1`. The page has
  the section "Update the operator".
- **The packages of the library** in the VM tests `pkg-debian`, `pkg-ubuntu`, `pkg-fedora` (the install, `ldconfig`,
  the `.pc` file, `ctypes`, the ABI test with the headers of `testheader`, the removal) and the tarball (`/usr/local`;
  on Fedora `/usr/local/lib` is not in the path of the dynamic linker: the page has the line). The repository tests
  install `libmagrathea-serviceid-dev` and `-devel`. `nix/release.nix` builds the tarball of the library as its own
  derivation (`release.serviceidTarballs`, the same bytes) for the VM tests.
- **No Envoy part** (step f). The documentation of §12: `doc/privacy.md` and `doc/user/security.md` name the identity
  of the caller; the other items of §12 were done in the steps (c) to (g).
