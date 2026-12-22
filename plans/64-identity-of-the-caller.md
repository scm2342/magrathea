# 64 – The identity of the caller for the backend of a service

Status: draft (2026-12-22), for release 0.52 (question 536). Questions 537 to 541 decided. ADR-0095 (Proposed until
the security review of the design, §11).
This plan adds to plan 61; it does not change a decision of ADR-0093.
Related: IDEA-0057 (this plan is the promotion of its variant H; the embedded SDK, variant E, stays in the idea),
IDEA-0053 (part 2: the identity of the client for the backend), IDEA-0055, IDEA-0031.

## 1. Goal and scope

The proxy of a service (plan 61) sends each connection to a local backend. The backend sees only the loopback
address, or the overlay address in the PROXY protocol header. This plan gives the backend the **verified identity of
the caller**: the device, the login, the profile and the groups. A backend can then make a decision by user or by
group, and write the user into its log, without a login of its own.

The host is connected to the network (variant H of IDEA-0057, question 537): the agent and the unit
`magrathea-services` of plan 61 run on the host. The application does not embed Nebula and has no key.

| In this plan | Not in this plan |
|--------------|------------------|
| the services of plan 61 on Linux | the proxy of Kubernetes (plans 56, 59; IDEA-0053 part 2 stays) |
| a backend on a unix socket (§4) | the identity on a loopback TCP backend |
| the identity in TLVs of the PROXY protocol version 2 (§5) | HTTP headers; a token (JWT, OIDC) for the backend |
| the live identity from the generation, and the close of a connection after a change (§6) | the identity of the client application (IDEA-0057 part 3) |
| a Go package that reads and checks the identity (§7), and a format page for other languages | an embedded SDK with Nebula (IDEA-0057 variant E), a C ABI |

## 2. The non-goal of plan 01 (question 538)

Plan 01 had: "Magrathea is not an identity provider." The new text: "Magrathea gives the identity of its users and
devices to the applications in its overlay. It is not an identity provider for other services: it does not issue
tokens, and it is not an OIDC provider." The backend gets the identity only through the proxy of its own host.

## 3. Facts of the current code

- The forwarder of `internal/overlayproxy` gets a `net.Conn` of `service.Listen` of Nebula. The connection does not
  have the certificate of the peer. The remote address of the connection is the overlay address of the peer, and
  Nebula drops a packet whose source is not in the certificate of the tunnel (or in an unsafe network of it).
- The forwarder writes the PROXY protocol header version 2 when the port has `ProxyProtocol` (plan 59 §5).
- The backend of a service is in the local configuration of the host, not in the state (plan 61 §8). It is
  `127.0.0.0/8` or `::1` with a port.
- The unit `magrathea-services` has its own user, and Landlock limits its file access and its TCP connections
  (plan 61 §14 step b).

## 4. The backend on a unix socket (question 539)

- A backend can be `unix:<path>` (an absolute path). `magrathea services backend <svc> <port>=unix:<path>` and the
  same forms in the web GUI, the TUI and the network document set it. MCP only reads it (plan 61 §10).
- **The identity goes only to a unix socket backend.** A loopback TCP backend gets the PROXY header without the
  identity TLVs, as now: each local process can connect to a loopback port and write a false header.
- The proxy connects to the socket as the user of `magrathea-services`. The backend checks the peer credentials of
  each connection (`SO_PEERCRED` on Linux): only that user can send an identity. The Go package of §7 does this
  check; the format page tells other languages to do it.
- Landlock: `magrathea-services` gets the right to connect to the sockets of its backends (the paths of the
  configuration). A path that changes needs a restart of the unit (Landlock rules do not change in a running
  process).
- The agent refuses a path below a directory that the user of `magrathea-services` can write (another user could put
  its own socket there) and a relative path.

## 5. The format: TLVs of the PROXY protocol version 2

- The proxy writes the header version 2 with the addresses (as now) and one TLV of the type `0xE0` (the range
  `0xE0` to `0xEF` is for applications). Its value is JSON (UTF-8, at most 8 KiB):

  ```json
  {"v":1,"network":"<fingerprint>","service":"<name>","kind":"device",
   "device":"laptop","login":"anna","profile":"staff","groups":["dev","ops"],
   "generation":1234,"cert":"<fingerprint of the certificate>"}
  ```

- `kind` is `device`, `node`, `service` (a service identity or a Kubernetes proxy), `peer` (a WireGuard peer, plan
  58) or `routed`. `routed` is a source in an unsafe network of a subnet gateway: the value has `via` (the device of
  the gateway) and no login and no groups. A backend must treat `routed` as "not attributable".
- `groups` has only the groups that a rule of this service names (the audience of the service, plan 61 §7), not all
  groups of the caller. Technical default, decided by the agent: the backend learns no group that it can not use,
  and the table of §6 stays small. Thus a backend can decide only by the groups of its audience; a wider list needs a
  change of the audience.
- JSON and not protobuf: the Go package of §7 and other languages need only their standard library.

## 6. The source and the live check (questions 540 and 541)

- **A table in the generation (question 541).** The compiler writes `identities.json` into the generation of each
  host with a service: for each source that a rule of a service of the host admits, the overlay address, the kind,
  the device, the login, the profile, the groups of §5 and the fingerprint of the certificate. The generation is
  signed and checked against a second server node (as each file of the generation). No change of the certificates.
- The proxy looks up the remote address in the table at `Accept`. It checks that the certificate of the tunnel
  (`Control.GetCertByVpnIp`) has the fingerprint of the table entry. A mismatch (the peer renewed after the
  generation) takes the entry of the next generation; until then the proxy writes the TLV with `kind` and the
  certificate data and `"stale":true`, and the groups of the certificate that the audience names.
- **The close after a change (question 540).** After each new generation, the proxy compares the entry of each open
  connection with the new table. When the entry changed (a group, the login, the profile, a revoked or removed
  device) or is gone, the proxy closes the connection. The client connects again and the backend gets the new
  identity. The firewall of the generation still decides which connection Nebula admits (the patch
  `0001-conntrack-denied` is in the binary, ADR-0040).
- Without a server node, the host keeps its last generation (last-known-good): the identities stay those of that
  generation, as the firewall.

## 7. The Go package

- `github.com/scm2342/magrathea/pkg/serviceid` in the main module. Technical default, decided by the agent: no import
  of other packages of Magrathea and of Nebula, only the standard library; thus a program that imports it does not
  get the dependencies of Magrathea into its build. The `replace` of Nebula (ADR-0040) does not matter.
- `serviceid.Listen(path string) (net.Listener, error)`: a listener on the socket that admits only the user of
  `magrathea-services` (the peer credentials), reads the header and the TLV, and gives connections with
  `serviceid.From(conn) (*Identity, error)`.
- `Identity` has the fields of §5 and `Attributable() bool` (false for `routed` and for `stale`).
- The API has version 0: no promise before 1.0 (the package documentation and the format page say it).
- The format page in `doc/` describes the TLV, the peer credential check and the limits (§9), for other languages.

## 8. Compatibility and the gates

- The gate `services/identity`: the compiler writes `identities.json` only when all server nodes and the host know
  it. An older agent ignores the file; its proxy writes the header without the TLV.
- The unix socket backend is local configuration; an older agent refuses the form `unix:` with an error.
- The proxy of Kubernetes (plans 56, 59) does not change.

## 9. Limits

- A source behind a subnet gateway, behind a WireGuard bridge or on a routed address is not attributable to a user.
- Between a change in the state and the close of §6, the time of the generation to the host passes (seconds when a
  server node is reachable; without one, the last-known-good stays).
- The identity is as strong as the host: root on the host can write a false identity to the backend. The backend
  trusts its own host.
- The backend learns the device names and logins of its callers. The documentation of the services says it.

## 10. Security (plan 39)

- A5 (a local user on the host of the service) can not write a false identity: the identity goes only to a unix
  socket, and the backend checks the peer credentials. On a loopback TCP backend, the identity is not sent.
- A3 (a user with a device) can not take another identity: the source address is in the certificate of the tunnel,
  and the proxy checks the fingerprint against the table.
- A disclosure: the table of a host has the identities of the callers of its services, only with the groups of the
  audience. A host without a service gets no table.

## 11. The security review of the design

Before the code: a review of this design (as plan 61 §15), then ADR-0095 Accepted and the corrections in this plan.

## 12. Tests and documentation

- Unit tests: the TLV format (golden), the peer credential check, the lookup and the `stale` case, the close after a
  change, the path checks of §4; a fuzz target for the reader of `pkg/serviceid`.
- The VM test `device-services` gets a backend on a unix socket that writes the identity into its log: two users,
  a group change (the connection closes, the new one has the new groups), a loopback TCP backend without the TLV, a
  local process that connects to the socket and is refused.
- The documentation: `doc/admin/services.md` (the backend `unix:`, the identity, the limits), the format page, the
  documentation of `pkg/serviceid`.

## 13. Steps (release 0.52)

- [ ] (a) The security review of the design; ADR-0095 Accepted.
- [ ] (b) The compiler: `identities.json`, the gate `services/identity`.
- [ ] (c) The backend `unix:` in the agent, the frontends and the network document; the path checks; Landlock.
- [ ] (d) The TLV in the forwarder, the lookup, the close after a change.
- [ ] (e) `pkg/serviceid` and the format page.
- [ ] (f) The VM test, the documentation, plan 39.

## 14. Decisions

Questions 537 (variant H), 538 (the non-goal of plan 01), 539 (the identity only to a unix socket backend), 540 (the
live check and the close), 541 (a table in the generation).
