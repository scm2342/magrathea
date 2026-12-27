# 71. The signed identity of the caller for a TCP backend of a device service

Status: draft (2026-12-27), for release 0.57 (the owner; plan 70, part S). Questions 619 and 620 are open. Do not
start the implementation before their decision and the design review (§9, step a).
This plan is part 2 of IDEA-0062. It adds to plan 61 (ADR-0093), plan 64 (ADR-0095) and plan 66 (ADR-0097).
Related: ADR-0101 (Proposed), ADR-0052 (the entitlements), plan 23 (the feature gate), plan 39 (the threat model).

## 1. Goal and scope

A backend of a device service gets the identity of the caller only on a unix socket (ADR-0095, decision 2). A backend
on a TCP port of the loopback address gets none, because each local process can write a false header. Kubernetes has
the signed header `0xE1` for this problem (plan 66 §5). This plan gives the same signed header to a TCP backend of a
device service, as an option. **The unix socket stays the default and the recommendation** (the owner, 2026-12-27).

The backends that need it:

- A container that gets its connections through a published port, or that runs in a user namespace: there, the uid
  of the peer credentials is not the uid of `magrathea-services`.
- A program that runs in Kubernetes and on a server: one verifier for both.

A program that can not verify a signature gets nothing from this plan: a header that it does not check proves
nothing. Such a program needs a unix socket, or code with `pkg/serviceid/signed` or the C ABI library.

| In this plan | Not in this plan |
|--------------|------------------|
| the signed header to a backend on the loopback address (§3 to §5) | a backend on another host or on the address of a container (plan 61: the backend is only local) |
| a signing key for each service identity, only for this purpose (§3) | a signing key with a right in the state machine |
| the manifest chain as a file on the host (§6) | the sidecar on a device (it gives a unix socket: the supervisor does that already) |
| Linux, as the services of plan 61 | HTTP headers; a token (JWT); one object model (IDEA-0062 part 3) |

## 2. What is there and what is missing

There (checked in the code on 2026-12-27):

- The forwarder has the mode `Port.Signed` with `Writer` (`internal/overlayproxy/overlayproxy.go`).
- The verifier and the writer (`pkg/serviceid/signed`), the C ABI library with its TCP mode, the statement
  `ServiceIdKey`, its purpose `serviceid-key` and its line in the issue log.
- The callers, the table, the confirmation by the certificate and `Recheck` are the same for both kinds.

Missing:

- A service identity has no signing key (ADR-0093), and `ServiceKeys` has only the Nebula key.
- The guard of the signer refuses the statement for the kind `device-service` (`internal/signer/serviceid.go`), and
  `RenewServiceResponse` has no statement.
- **The field `service` of a device is only the label** (`gitlab`), and it is not unique: two hosts can have a service
  `gitlab`. For a unix socket this is sufficient. For a signature it is not: host B could sign for the backend of
  host A. The signed header thus needs the device name (§4).

## 3. The key (question 619)

- The agent makes an Ed25519 key for a service identity when a port of the service has a signed backend (§5). The key
  is in the folder of the service keys, encrypted with the same wrapping key (ADR-0062). It has the same life as the
  Nebula key: a new Nebula key gives a new signing key, and `Prune` deletes both.
- **The key signs only the purpose `serviceid`.** It is not in the table of devices, and the state machine accepts no
  signature of it. Thus the rule of ADR-0093 ("no key of a service can sign for a user") stays true.
- The host records it with the statement `ServiceKeys` version 2 (the new field `signing_pubkey`), signed with its
  device key. One server node alone can not set the key (A6). The state machine refuses a key that a device, a node
  or another identity has. An empty field removes the key.
- The voters sign the entitlement of the identity with the signing key and the field service. The signer issues the
  statement with each certificate, under the guard of that certificate: the kind `device-service`, the Nebula key, the
  signing key and the field service must agree. `publication_id` of the statement has the identity ID (`dsi_…`).
- A refused statement does not refuse the certificate (resilience, as plan 66).
- The supervisor gives the key and the statement to the proxy of this service only. A new statement is a reload, not
  a restart.
- Not selected: the device key of the host (a proxy would hold a key that speaks for the user); one key for all
  services of a host (a compromised proxy would sign for the others); a shared secret between the proxy and the
  backend (a new secret to distribute and to rotate, and a second format).

## 4. The header

- The format of plan 66 §5 without a change: `0xE0` with `"v":2`, and `0xE1`. The existing verifiers can read it.
- The field `service` in `0xE0` and in the statement is the device name of the identity without the zone:
  `gitlab.web1`, or `preview.laptop.alice` for a device of a user. The header on a unix socket (`"v":1`) keeps the
  label: a change would break the backends that compare it. The page says the difference.
- Without a valid statement, the header has only the addresses, and the verifier refuses it (fail closed). The agent
  then renews early, at most each 10 minutes, as the Kubernetes proxy.

## 5. The backend and the permission (question 620)

- The new form of a local backend: `signed:127.0.0.1:8080` (`magrathea services backend gitlab
  443=signed:127.0.0.1:8080`). Only the frontends of the host set it. It needs the polkit action `service`, and a
  pre-approval is not sufficient: the same rules as for `unix:`. The address must be a loopback address, as now.
- Both are necessary: this form on the host, and the option `identity` of the service or the offer. With the option
  off, the header has only the addresses.
- An older agent ignores the form and does not open the port (fail closed).
- The gate `services/identity-signed` (server nodes); the capability of the host `device/service-identity-tcp`. Before
  the gate, the agent does not make the key, and the frontend of the host says why the port waits.
- The states of a signed port for the frontends of the host: `ready`, `waits: gate`, `waits: identity off`, `waits:
  statement`.

## 6. The anchor of the backend

- The backend pins the network fingerprint and the field `service`. `magrathea services identity <svc>` prints both
  and the path of the chain (as text and JSON), ready for the policy of the verifier.
- The agent writes the manifest chain that it verified to its own folder below `/run`, readable for all users. It has
  no secrets, and the pin verifies it. A container mounts the folder, not the file: a mount of a file does not follow
  an atomic replacement.
- **The source address.** On the loopback address, the verifier compares the exact address and port. Behind a published
  port, the backend sees the address of the container bridge: the policy needs that one address as a permitted
  prefix (`/32`), and the replay cache is then on. The documentation has an example for Podman and Docker.

## 7. Limits and threats

- **No check of the owner of a TCP port.** When the backend does not run, another local process can take its port. It
  then gets the connections and the identities of the callers. This is a real disadvantage against the unix socket,
  where the supervisor checks the owner (plan 64 §4, R-05). It can not sign, and thus not speak as a caller to a
  backend. The frontends and the page say it at the selection of the form.
- Root of the host can sign each identity for the services of this host, as it can write each header now.
- The signature proves the header, not the stream (plan 66 §5). On the loopback address, only root is on the path.
- No online revocation: a statement is valid until the end of its certificate, which has the operational lifetime of
  the host. This can be longer than the 1 day of a Kubernetes proxy. The backend is on the same host, and a person who
  has the key of a proxy of this host is root there or has compromised that proxy.
- A header proves to a third party that a login used a service at a time (as plan 66 §11).

| Attacker (plan 39) | Result |
|--------------------|--------|
| a local process without root (new row) | can not write a valid header; can take the port of a backend that does not run |
| A3 (a user with a device; root on the host) | signs only for the services of the own host: the field `service` has the host |
| A5 (one admin) | can not select a backend or its form |
| A6 (one false server node) | can not record a signing key, and gets no statement without the voter-signed entitlement |
| a compromised proxy of a service | signs each identity for its own service, and for no other one |

## 8. Compatibility

- The state: a new column of `service_identities`; the command `RecordServiceKeys` accepts version 2 only after the
  gate. The new content of the entitlement comes only after the gate and only for an identity with a signing key: no
  other entitlement needs a new signature.
- The frozen schema gets the migration; the upgrade test from v0.56.0 has a service with a `unix:` and a plain TCP
  backend that continue without a change.
- The parity (plan 55): the admin frontends and MCP show for each host of a service whether the identity has a signing
  key. The local form is only in the frontends of the host (CLI, web GUI, tray).

## 9. The steps

| Step | Content |
|------|---------|
| a | The decision of questions 619 and 620; the design review (trust, integration); ADR-0101 Accepted. |
| b | The state: `ServiceKeys` version 2, the migration, the entitlement, the gate. Tests first: a signature of a server node or of another host is refused; before the gate, version 2 is refused; the key has no right in the state machine. |
| c | The signer and `RenewService`: the guard of the kind `device-service`, the statement. Tests: each field that does not agree gives no statement, but the certificate. |
| d | The host: the key, the statement in the generation, the supervisor, the form `signed:`, the states, the chain file, `services identity`. Tests: a header of host B with the label of host A gives `wrong-service`; a new statement is no restart; no statement gives no identity. |
| e | The frontends and the parity; `doc/admin/services.md`, `doc/admin/service-identity.md` and the diagrams; the rows of plan 39. |
| f | The VM test of the services: a verified identity on a loopback port; a local process with its own header is refused; a container with a published port and a permitted prefix; the group change closes the connection. |

Sentences in `doc/` that step e changes: "Only a backend on a unix socket gets the identity"
(`doc/admin/service-identity.md`) and "A backend on a TCP port gets no identity" (`doc/admin/services.md`).
