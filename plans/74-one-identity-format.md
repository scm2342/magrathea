# 74. One format of the identity of the caller for all transports

Status: implemented (2026-12-29), in release 0.58; the two removals (the reader refuses `"v":2`, the agent reads only
`identity_name`) in release 0.59; questions 633 to 636 are decided (the owner, 2026-12-28: each recommendation).
Release: 0.58, before plan 73 step c.
Related: ADR-0093 (services of a device), ADR-0095 (the identity on a unix socket), ADR-0097 (the signed header in
Kubernetes), ADR-0098 (the C library), ADR-0101 (the signed header on a TCP port of a device service), ADR-0102 and
plan 73 (dark services), plan 64, plan 66, plan 71.

## 1. The reason

A review (Fable, 2026-12-28, on the request of the owner) compared all functions that give a backend the identity of
the caller, in the code and in `doc/`. The result: one core (one caller table, one rule for the confirmation with the
certificate, one verifier, one close after a change), but the same field has different meanings on the different
transports, and plan 73 would add one more variant. The network has few users now, so breaking changes are
possible (the owner, 2026-12-28).

The review found no hole that an attacker can use. The risk: the author of a backend expects the rules of one
transport and uses another.

## 2. The findings

| ID | Finding | Place |
|----|---------|-------|
| ID-1 | The field `service` has four meanings: the label (`gitlab`) on a unix socket, `<svc>.<device>` on a signed TCP port, `<svc>.<ns>.<cluster>` in Kubernetes (also after the sidecar), the class name in plan 73. | `internal/devservice/identity.go:29`, `internal/overlayproxy/overlayproxy.go:437` (`SignedService`), `internal/server/k8sidentity.go:89`, `cmd/magrathea-serviceid/sidecar.go:296` |
| ID-2 | `"v"` marks the transport, not the schema: v1 and v2 have the same fields; the value changes three times on the path. The docs say "`v` 1: check the uid of the sender"; plan 73 gives `"v":1` without a sender. | `pkg/serviceid/serviceid.go:50`, `internal/callertable/callertable.go:71`, `pkg/serviceid/signed/signed.go:605`, `sidecar.go:296` |
| ID-3 | The reader of a unix socket: Go checks the uid of the peer in `Accept`, but not `network` and `service`; C (mode UNIX) checks `network` and `service`, but the check of the peer is a separate call that a backend can forget. | `pkg/serviceid/conn.go:141,167`, `cmd/libmagrathea-serviceid/lib.go:212`, `magrathea_serviceid.h:134` |
| ID-4 | Without the identity, a unix backend gets the kind `unknown`; a signed backend gets a header without the value, and the verifier closes the connection. `unknown` has many causes that a backend can not separate. | `internal/overlayproxy/overlayproxy.go:343`, `doc/admin/service-identity.md:99` |
| ID-5 | Texts that are wrong after plan 71: the help of `-identity` ("only a backend on a unix socket"), the schema of the network document, the help of `-service` of the sidecar, comments. | `cmd/magrathea/services_admin.go:62,95`, `internal/netdoc/schema.go:355`, `cmd/magrathea-serviceid/sidecar.go:516` |
| ID-6 | Three vocabularies of the state of the identity (`signed_state`, the local API, the Kubernetes publication); the admin API of a device service has no effective state. | `internal/server/services.go:359`, `internal/devservice/signed.go:58`, `proto/magrathea/api/v1/k8s.proto:75` |
| ID-7 | The names of capabilities and gates cross over ("signed" is Kubernetes in one list and a device TCP port in the other). | `internal/devfeature/devfeature.go:54`, `internal/fsm/services.go:47` |
| ID-8 | Only Kubernetes has a limit of the caller table (2000). | `internal/fsm/k8sidentity.go:27`, `internal/server/services.go:343` |
| ID-9 | After a restart without server nodes, a device service uses the stored table and a Kubernetes proxy does not. Both are safe; the rule is not written. | `internal/runner/supervise_linux.go:225`, `internal/k8sproxy/identity.go:119` |
| ID-10 | Plan 73 gives the identity as a JSON string; `libmagrathea-serviceid` gives an object with access functions and no JSON. | `plans/73-dark-services.md` §7, `cmd/libmagrathea-serviceid` |
| ID-11 | The sidecar sets the destinations and the start itself; the Go package and the C library need them by hand; Go has no listener for the signed header. | `sidecar.go:99`, `doc/admin/service-identity.md:459` |
| ID-12 | Duplicate code: the address block, `plain`, two wrappers of `callertable.Lookup` with different results without a table. | `overlayproxy.go:466,518`, `lib.go:165`, `k8sproxy/identity.go:74` |

## 3. The changes

| Step | Change | Breaking | Question |
|------|--------|----------|----------|
| a | ID-5: correct the texts. **Done** (2026-12-28). | no | none |
| b | ID-1: `service` is the name of the service in the overlay without the zone, on each transport: `gitlab.web1`, `web.shop.prod`, the class name of plan 73. **Done** (2026-12-28): the new bundle field `identity_name` (the agent uses it, then `signed_service`, then the label, for older server nodes); `Forwarder.SignedService` is removed. `signed_service` stays in the bundle in 0.58 (the agents of 0.57 need it for the signed path). Release 0.59: the agent reads only `identity_name` (`devservice.SignedName`); the server nodes still write `signed_service`, because the agents of 0.58 need it (the devices update after the server nodes; correction of the agent, 2026-12-29: "it goes in 0.59" was wrong for the server side); the field goes when the oldest supported agent is 0.59 (IDEA-0072 item 2). `RunFile.SignedService` stays as the internal mark of a signed identity. The values of a unix port in `magrathea services identity`: step d. | the value on a unix socket and the policy of the C mode UNIX | 633 |
| c | ID-2: one `v` for all transports (the schema). The proof of a signed header is the TLV 0xE1: the reader of a unix socket refuses a header with 0xE1, the signed reader requires it. The sidecar removes 0xE1 and keeps `v`. **Done** (2026-12-28): `v` is 1 on each transport; the writers write 1; the signed readers also accepted 2 (a proxy of 0.57) in 0.58; release 0.59 refuses 2 as `bad-header` with the hint to update the proxy; the next version of the schema is 3. | the wire format | 634 |
| d | ID-3: the readers fail closed in both languages. C: the uid of the peer is part of the policy (`magrathea_serviceid_policy_set_peer_uid`), and `accept` and `read` of the mode UNIX refuse without it; `check_peer` stays for event loops. Go: `Listen` and `FileListener` take the network and the service; a new listener for the signed header sets the start and the destinations as the sidecar. **Done** (2026-12-29): `serviceid.Policy`; `magrathea_serviceid_policy_set_sender_uid` (also `read` checks the uid that `policy_set_peer_fd` got; the soname stays: no function changed its signature); `signed.Listen` with `serviceid.WrapConn`; `magrathea services identity` shows the unix ports. | the Go API, the behavior of the C mode UNIX | 635 |
| e | ID-10: the JSON of the value of 0xE0 is the form for the exchange: `libmagrathea-embed` gives it, `libmagrathea-serviceid` gets `magrathea_serviceid_identity_json`. **Done** (2026-12-29) for `libmagrathea-serviceid`; `libmagrathea-embed`: plan 73 step e. | no (an addition) | 636 |
| f | ID-6, ID-8, ID-9 in plan 73 step c: the state of the identity is `off`, `active` or `waits` with a reason for each kind (also device services, in the admin API and all frontends); a limit of the caller table for each kind (2000); the rule "a stored table: only on a host with the keys of an agent" in the plans and the docs. **Done** (2026-12-29, in plan 73 step d): `ServiceIdentityInfo` and `WorkloadClassInfo` have `identity_state` and `identity_waits` (the words and the reasons of `K8sPublication`: gate, capability, limit, annotation only for Kubernetes); `admin.IdentityText` for the CLI, the web GUI and MCP (the TUI has no view of services and classes); `fsm.MaxIdentityCallers` (2000) for each kind: over it, no table and `waits limit` (the review refuses only for Kubernetes, as before; a refusal for the other kinds would be a change of the state machine without a gain: the server nodes give no table anyway). The rule of a stored table is in `doc/admin/service-identity.md`. Not changed (agent decision): the port states of the local API (`waits: gate`, `waits: identity off`, `waits: statement`) describe a signed port, not the identity, and `signed_state` stays for the agents of 0.57. | no | none (technical defaults) |
| g | ID-12 in plan 73 step d (the shared core): one `CallerOf`, one address block. **Done** (2026-12-29): `overlayproxy.CallerOf` with the certificate of the tunnel (`Nebula.Peer`) and the network and the service for the kind unknown (a device service: none, as before; a Kubernetes proxy: the network; an instance: the network and the class), used by the device services, the Kubernetes proxy and `internal/embed`; `serviceid.AddressBlock` for the PROXY header of `overlayproxy` and the writer of `pkg/serviceid`. `plain` of the C library stays: it checks the values of the C policy. | no | none |
| h | ID-4 and ID-7: only the docs (the `unknown` bullet says the difference; a table of the names of the gates and capabilities). **Done** (2026-12-29). | no | none |

**The migration** (steps b to d): `CHANGELOG.md` gets a section "Breaking changes" with the steps for the authors of
backends. For one release, the readers accept the old values (`v` 1 and 2; the old form of `service` only when the
policy of the backend names it). The writers (the agent, the proxy) change in 0.58; an old agent writes the old
values, and the new readers accept them for that release.

Not in the scope (the review, agreed by the agent): no removal of the unix socket (it is the stronger transport), no
signature on a unix socket, no merge of the sidecar, the library and the Go package (different process models), no
merge of `libmagrathea-embed` into `libmagrathea-serviceid` (ADR-0102), no new names of gates and capabilities (they
are in the state), no statement of a node without the identity (S-529; ID-4 stays a documented difference).

## 4. The steps and the tests

Each step: a test that fails first (the reader of each language, the writer, the sidecar), the docs of the same commit
(`doc/admin/service-identity.md`, `doc/admin/service-identity-library.md`, `doc/admin/kubernetes.md`), the examples
in C, Python and Go, and the VM tests of the identity (`device-services`, `signed-identity`, `k8s-services`).
