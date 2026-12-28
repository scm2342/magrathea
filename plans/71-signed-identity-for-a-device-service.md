# 71. The signed identity of the caller for a TCP backend of a device service

Status: the design is complete (2026-12-28), for release 0.57 (the owner; plan 70, part S). Questions 619 and 620 are
decided (the recommendations, 2026-12-27). The design review (trust, integration) is done; §10 has its findings.
This plan is part 2 of IDEA-0062. It adds to plan 61 (ADR-0093), plan 64 (ADR-0095) and plan 66 (ADR-0097).
Related: ADR-0101, ADR-0052 (the entitlements), plan 23 (the feature gate), plan 39 (the threat model).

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

- The agent makes an Ed25519 key for a service identity when a port of the service has a signed backend (§5). The key is
  in the folder of the service keys, with the same protection as the Nebula key (encrypted when the device keys are
  encrypted, ADR-0062). It has the same life as the Nebula key: a new Nebula key gives a new signing key, and `Prune`
  deletes both.
- **The key signs only the purpose `serviceid`.** It is not in the table of devices, and the state machine accepts no
  signature of it. Thus the rule of ADR-0093 ("no key of a service can sign for a user") stays true.
- A new key is only for this purpose: exactly 32 bytes (Ed25519; no P-256). The purpose is the control. The state
  machine also refuses a signing key that is there already, as hygiene.
- **The end of the key.** `RotateDeviceKeys` of the host sets both keys of its identities to NULL. A statement version 1
  always removes the signing key, and a new Nebula key with the old signing key is refused. Else a stolen signing key
  gets a new statement after the rotation, for example from an older agent.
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

- The format of plan 66 §5 without a change: `0xE0` with `"v":2`, and `0xE1`. The existing verifiers can read it, but
  only the verifier of release 0.57 has the checks of §6a, which a loopback address needs.
- The field `service` in `0xE0` and in the statement is the device name of the identity without the zone:
  `gitlab.web1`, or `preview.laptop.alice` for a device of a user. The header on a unix socket (`"v":1`) keeps the
  label: a change would break the backends that compare it. The page says the difference.
- The signed writer has this name of its own and writes it into `0xE0` (also for the kind `unknown`). The table of the
  callers keeps the label, so that a service can have a `unix:` port and a `signed:` port.
- The name has the host in it: a service on `web1` and `web2` needs one policy for each host.
- **A valid statement**: a node of the newest manifest signed it, for the own network, identity ID, Nebula key, signing
  key and field service, and it did not end. The agent checks it when it comes, at the start and after each new
  manifest (the check of the Kubernetes proxy goes into a shared package and also compares the service).
- Without a valid statement, or with the identity off, there is no writer: the header has only the addresses, and the
  verifier refuses it (fail closed).
- **The early renewal.** Only when the server node says that a statement is possible (§5). One timer for the **host**,
  not for each service: at once when the state changes to possible or after a new manifest, then after 10 minutes, and
  then with a double delay up to 2 hours; the next node each time; never when the own renewal of the host is due. The
  host and its services share one budget (10 calls, one more each 6 minutes): two services with an own timer would use
  the budget that the host needs for its own certificate.
  When no server node can serve the call (the code `unavailable`), the next one comes after 15 seconds, with a double
  delay up to 10 minutes: after a rotation of the node keys, the first call comes while the server node starts again (a
  finding of the VM test of step f; without this, the backends refused all callers for 10 minutes).

## 5. The backend and the permission (question 620)

- The new form of a local backend: `signed:127.0.0.1:8080` (`magrathea services backend gitlab
  443=signed:127.0.0.1:8080`). Only the frontends of the host set it. It needs the polkit action `service`, and a
  pre-approval is not sufficient: the same rules as for `unix:`. The address must be a loopback address, as now.
- Both are necessary: this form on the host, and the permission for the identity, the same as for a unix socket: the
  option `identity` of the service or the offer, or the audience `own` (only the devices of the same user). One
  condition on the server node decides the table, the statement and the state. Without the permission, the server node
  requests no statement.
- An older agent ignores the form and does not open the port (fail closed). It also removes the entry at the next
  change of a backend, and an older supervisor refuses the whole run file of the service, also its `unix:` ports. The
  page says: set the port to another backend before a downgrade.
- The gate `services/identity-signed` (server nodes). The capability of the host `device/service-identity-tcp` is
  sufficient for the table of a signed port: the filter of the capability `device/service-identity` is only for the
  unix sockets. It is a capability of a host, not a step of the ratchet (`IsHostCapability`).
- **The configuration says what is possible.** `ServiceConfig` gets three fields, only after the gate (before it, the
  old and the new nodes must give the same configuration): `signing_pubkey` (the recorded key), `signed_service` (the
  name of §4) and `signed_state` (`possible` or `identity-off`). An empty state is "no gate". Without them, an agent
  can not know after a restart if its key is recorded.
- The states of a signed port for the frontends of the host: `ready`, `waits: gate`, `waits: identity off`, `waits:
  statement`.

## 6. The anchor of the backend

- The backend pins the network fingerprint and the field `service`. `magrathea services identity <svc>` prints both
  and the path of the chain (as text and JSON), ready for the policy of the verifier.
- The agent writes the manifest chain that it verified to `/var/lib/magrathea-identity/chain`, after each new manifest
  and at its start before the proxies. The folder is a second `StateDirectory` (the agent sets the mode 0755, the file
  has 0644). It has no secrets, and the pin verifies it. Not below `/run`: systemd deletes that folder at each stop of
  the agent, and a container would keep a mount of the deleted folder.
- A container mounts the folder, not the file: a mount of a file does not follow an atomic replacement. The backend must
  load the file again (`SetChain`): a verifier with the old chain still accepts a removed node.
- **The source address.** On the loopback address, the verifier compares the exact address and port. Behind a published
  port, the backend sees another address: with Docker and Podman as root, the gateway of the container network; with
  Podman without root, it depends on the network mode and its version. The page has a procedure, not one address:
  connect once, read the remote address in the error `src-mismatch`, and permit that `/32`. Publish only on
  `127.0.0.1`, and give the container network a fixed subnet. With the network of the host, no prefix is necessary.

## 6a. The replay on one host

In Kubernetes, the source address separates the callers. On the loopback address, all processes of the host have the
same address, and thus the verifier of plan 66 is not sufficient. Two attacks are possible with it:

1. The backend stops. A local process takes its port, gets a valid header of an admin, and frees the port. The backend
   starts, and the process sends the same header from the same source port in the 30 seconds of the clock window.
2. A service has two signed ports. The backend of one port sends a header that it got to the other port.

The verifier (the Go package, the C library, the sidecar where it applies) gets three checks:

- **The destination** (`Destinations` of the policy): the signed destination must be one of these addresses. It is the
  address that the proxy connects to, so it is also correct behind a published port. The reason `wrong-destination`.
- **The start** (`Start` of the policy): the time of the header must be after this second. The backend sets it to the
  time after it opened its port. The reason `before-start`. A connection in the same second is refused; the proxy does
  not try it again, the client does.
- **The replay cache is always on** for a loopback source, not only for a prefix. A backend with more than one process
  has one cache for each process: only one process may verify, or attack 2 is possible between them.

The first two are optional fields, so that the present users in Kubernetes have no change. For a source on a loopback
address, the verifier refuses a header when one of them is not set (S-615). `magrathea services identity` prints a
policy that has the destination, and the page says that both are necessary on a host. The sidecar sets both itself
when it listens on a loopback address (S-613).

## 7. Limits and threats

- **No check of the owner of a TCP port.** When the backend does not run, another local process can take its port. It
  then gets the connections and the identities of the callers. This is a real disadvantage against the unix socket,
  where the supervisor checks the owner (plan 64 §4, R-05). It can not sign, and the checks of §6a refuse a header that
  it got before. The frontends and the page say it at the selection of the form.
- Root of the host can sign each identity for the services of this host, as it can write each header now.
- The signature proves the header, not the stream (plan 66 §5). On the loopback address, only root is on the path.
- **Behind a published port, more is on the path.** The permitted prefix admits each process of the host: the source
  check does not separate them. A process that holds the host port while the container runs can send a live header to
  the container and then its own bytes. The checks of §6a do not stop this. The page says it, and recommends a mounted
  unix socket when the user IDs of the container permit it. The user of a port forwarder is on the path too.
- No online revocation: a statement is valid until the end of its certificate, which has the operational lifetime of
  the host (approximately 32 hours with the default outage budget, longer with a larger one). A person who **was** root
  and copied the key can sign for a local backend until then.
- One false server node (A6) can keep the old signatures of the voters on an entitlement (at most 1.5 times the
  staleness limit, at most 30 days). With the holder of an old signing key, it gets new statements for that key in this
  time, plus one certificate lifetime. This is the same bound as for a certificate (ADR-0052), but the blocklist does
  not stop a statement.
- A header proves to a third party that a login used a service at a time (as plan 66 §11).

| Attacker (plan 39) | Result |
|--------------------|--------|
| A7a (a local user without root) | can not write a valid header or replay one (§6a); can take the port of a backend that does not run; behind a published port, can relay a live header (§7) |
| A3, A7b (a user with a device; root on the host) | signs only for the services of the own host: the field `service` has the host |
| A5 (one admin) | can not select a backend or its form |
| A6 (one false server node) | can not record a signing key, and gets no statement without the voter-signed entitlement; with the holder of an old key: the bound above |
| a compromised proxy of a service | signs each identity for its own service, and for no other one |

## 8. Compatibility

- The state: a new column of `service_identities`; the command `RecordServiceKeys` accepts version 2 only after the
  gate. The new content of the entitlement comes only after the gate and only for an identity with a signing key: no
  other entitlement needs a new signature.
- The frozen schema gets the migration; the upgrade test from v0.56.0 has a service with a `unix:` and a plain TCP
  backend that continue without a change (new: the test has no device service now).
- The parity (plan 55): the admin frontends and MCP show for each host of a service whether the identity has a signing
  key. The local form is only in the frontends of the host (CLI, web GUI, tray).

## 9. The steps

| Step | Content |
|------|---------|
| a | The design review (trust, integration); ADR-0101 Accepted. Done (2026-12-28), §10. |
| b | Done (2026-12-28). The state: `ServiceKeys` version 2, the migration, the entitlement, the gate. Tests first: a signature of a server node or of another host is refused; before the gate, version 2 is refused; the key has no right in the state machine; a rotation, a version 1 and a new Nebula key remove the signing key. |
| b2 | Done (2026-12-28). The verifier (§6a): the destination, the start, the cache for a loopback source, in the Go package and the C library. Tests first: both attacks of §6a. |
| c | Done (2026-12-28). The signer and `RenewService`: the guard of the kind `device-service`, the statement. Tests: each field that does not agree gives no statement, but the certificate. |
| d | Done (2026-12-28). The host: the key, the statement in the generation, the supervisor, the form `signed:`, the states, the chain file, `services identity`. Tests: a header of host B with the label of host A gives `wrong-service`; a new statement is no restart; no statement gives no identity; two services without a statement do not use the budget of the host; a new manifest without the signer gives an early renewal; a pre-approval does not cover `signed:`; Landlock permits the port; `Prune` removes the key. |
| e | Done (2026-12-28). The frontends and the parity; `doc/admin/services.md`, `doc/admin/service-identity.md` and the diagrams; the rows of plan 39. |
| f | Done (2026-12-28), the VM test `signed-identity` and the test `upgrade-v0.56.0`. The VM test of the services: a verified identity on a loopback port; a local process with its own header and with a copied header is refused; a container with a published port (Podman as root and without root) and a restart of the agent while it runs; a rotation of the node keys; the group change closes the connection. |

Sentences in `doc/` that step e changes: "Only a backend on a unix socket gets the identity"
(`doc/admin/service-identity.md`) and "A backend on a TCP port gets no identity" (`doc/admin/services.md`).

## 10. The design review (2026-12-28)

Two reviewers, one for the trust and one for the integration, compared the design with the code. The key hierarchy and
questions 619 and 620 hold. The findings and their place in the plan:

| Finding | Result |
|---------|--------|
| A copied header is accepted on the loopback address (high) | §6a |
| The configuration does not say what is possible; the agent forgets it at a restart (high) | §5, `signed_state` |
| The folder below `/run` breaks the mount of a container (high) | §6, a persistent folder |
| The early renewal uses the budget of the host (high; both reviewers) | §4, one timer for the host |
| "A valid statement" had no definition; a change of the node keys (high; both) | §4 |
| The address behind a published port is not always the bridge; the prefix admits each local process | §6, §7 |
| A rotation, and an older agent, keep an old signing key (both) | §3 |
| The bound of a revocation was too short | §7 |
| The audience `own`; the identity off; one table for all ports (both) | §4, §5 |
| The capability on a host without the filter; a downgrade; the names of the attackers | §5, §7 |

Not selected: a shorter lifetime for a statement than for its certificate. It needs a renewal of the statement alone,
and thus more calls from the same budget; the bound of §7 is the bound of the certificates.
