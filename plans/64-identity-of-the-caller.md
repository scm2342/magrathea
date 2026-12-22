# 64 – The identity of the caller for the backend of a service

Status: draft (2026-12-22), for release 0.52 (question 536). Questions 537 to 544 decided. The security review of the
design (§11, R-01 to R-11) is in the text. ADR-0095 (Accepted).
This plan adds to plan 61; it does not change a decision of ADR-0093.
Related: IDEA-0057 (this plan is the promotion of its variant H; the embedded SDK, variant E, stays in the idea),
IDEA-0053 (part 2: the identity of the client for the backend), IDEA-0055, IDEA-0031.

## 1. Goal and scope

The proxy of a service (plan 61) sends each connection to a local backend. The backend sees only the loopback
address, or the overlay address in the PROXY protocol header. This plan gives the backend the **verified identity of
the caller**: the device, the login and the groups. A backend can then make a decision by user or by group, and write
the user into its log, without a login of its own.

The host is connected to the network (variant H of IDEA-0057, question 537): the agent and the unit
`magrathea-services` of plan 61 run on the host. The application does not embed Nebula and has no key.

| In this plan | Not in this plan |
|--------------|------------------|
| the services of plan 61 on Linux | the proxy of Kubernetes (plans 56, 59; IDEA-0053 part 2 stays) |
| a backend on a unix socket (§4) | the identity on a loopback TCP backend |
| the identity in a TLV of the PROXY protocol version 2 (§5) | HTTP headers; a token (JWT, OIDC) for the backend |
| the identity of the table, limited by the certificate of the tunnel; the close after a change (§6) | the identity of the client application (IDEA-0057 part 3) |
| the identity as an option of a service or of an offer (§7) | the profile of the caller (§5) |
| a Go package that reads and checks the identity (§8), and a format page for other languages | an embedded SDK with Nebula (IDEA-0057 variant E), a C ABI |
| the kinds `device`, `node` and `unknown` | a WireGuard peer or a routed source as a caller (R-08) |

## 2. The non-goal of plan 01 (question 538)

Plan 01 had: "Magrathea is not an identity provider." The new text: "Magrathea is not an identity provider for other
services: it does not issue tokens, and it is not an OIDC provider. It gives the identity of its users and devices
to the applications in its overlay." The backend gets the identity only through the proxy of its own host.

## 3. Facts of the current code

- The forwarder of `internal/overlayproxy` gets a `net.Conn` of `service.Listen` of Nebula. The connection does not
  have the certificate of the peer. The remote address of the connection is the overlay address of the peer. Nebula
  drops a packet whose source is not in the certificate of its tunnel, before the rules (`firewall.go`), and refuses
  an unsafe network of a peer that overlaps the networks of the receiver (`hostmap.go`, `ErrUnsafeVPNOverlap`).
- Nebula keeps up to 5 tunnels for one address. `Control.GetCertByVpnIp` gives only the certificate of the primary
  tunnel. A device can have an old and a new certificate that are both valid: a group change does not block the old
  certificate (the blocklist has the revoked, suspended, lapsed and consent-restricted devices and the old key
  epochs).
- **A generation is not signed.** The agent applies a new configuration when a second node gives the same agreement
  hash (ADR-0043, `internal/agent/agree.go`). With one node, or with `config_agreement_off`, there is no second check;
  the first configuration at a join comes from one node (plan 39, A6). The groups of a certificate need entitlements
  that the voters signed (ADR-0052): they are stronger than the configuration.
- The forwarder dials only `tcp`. The proxy of a device service never sets `ProxyProtocol`
  (`internal/devservice/runner/run_linux.go`); only the proxy of Kubernetes uses it (plan 59 §5).
- The backend of a service is in the local configuration of the host, not in the state and not in the network
  document (plan 61 §3, §8, §10; ADR-0093, S-432).
- All proxies run as the user `magrathea-services`. Landlock limits file rights and TCP ports, and from ABI 6 the
  abstract unix sockets. It does not limit a connect to a unix socket with a path (S-437).
- The unit has `ProtectHome=yes` and `PrivateTmp=yes`: a socket in `/home`, `/run/user` or `/tmp` does not exist for
  the proxies.

## 4. The backend on a unix socket (questions 539, 542, 543)

- A backend can be `unix:<path>` (an absolute path). Only the frontends of the host set it (`magrathea services
  backend <svc> <port>=unix:<path>`, the local web GUI, the tray), as each backend (R-07). The network document and
  the admin frontends do not have it. A `unix:` backend always needs the polkit action `service`: a pre-approval of
  plan 61 §8 is not sufficient (R-07).
- **The identity goes only to a unix socket backend.** A loopback TCP backend gets no identity TLV: each local process
  can connect to a loopback port and write a false header.
- **The owner of the socket (question 543, R-05).** The configuration records the uid of the owner of the socket: by
  default the owner when root or the user sets the backend; on a device of a user, the user who joined. At each
  connect, the supervisor reads the credentials of the listener (`SO_PEERCRED` of the connected socket) and compares
  the uid with the recorded uid. A difference closes the connection and logs it.
- **The path check (R-05).** As S-245: each directory of the path is owned by root or by the owner, and no group or
  other user can write it; no symlink in the path. The agent refuses a path that the unit can not see (`/home`,
  `/run/user`, `/tmp`). Technical default, decided by the agent: the documentation recommends
  `/run/<application>/magrathea.sock`.
- **The supervisor connects, not the proxy (question 542, R-04).** The proxy asks its supervisor through the inherited
  socket pair for a connection to the backend of a port of its own service. The supervisor connects, checks the
  owner, and passes the descriptor (`SCM_RIGHTS`). A seccomp filter refuses `socket(AF_UNIX, …)` in the proxy. Thus a
  compromised proxy of service B can not connect to the backend of service A. This works on each kernel; Landlock is
  not necessary for it. S-466 (SR-2026-12-22): `IORING_OP_SOCKET` makes a socket inside `io_uring_enter`, past the
  check of `socket`. The filter also refuses `io_uring_setup`, `io_uring_enter`, `io_uring_register`, `ptrace`,
  `pidfd_getfd` and `process_vm_readv/writev` (EPERM), and the unit refuses the io_uring calls by name (systemd has
  no group for io_uring alone).
- **The backend checks the sender.** The backend admits only connections whose peer credentials have the uid of
  `magrathea-services` (a number, not a name: in a container, a name can have another uid). The Go package of §8 does
  this check. A backend without code (nginx, a Python server) can use a second control: a socket in a directory with
  a mode and group that only the supervisor can use; the documentation has a systemd socket unit as the example.

## 5. The format: a TLV of the PROXY protocol version 2

- The proxy writes the header version 2 with the addresses and one TLV of the type `0xE0` (the range `0xE0` to
  `0xEF` is for applications). Its value is JSON (UTF-8, at most 8 KiB):

  ```json
  {"v":1,"network":"<fingerprint>","service":"<name>","kind":"device",
   "device":"laptop","login":"anna","groups":["dev","ops"]}
  ```

- `kind` is `device`, `node` or `unknown` (R-08). `unknown`: no certificate from `GetCertByVpnIp`, no entry in the
  table, or an entry that the certificate does not confirm (§6). An `unknown` value has only `kind`, `network` and
  `service`. The kinds of a WireGuard peer and of a routed source wait for a design that gives the proxy routes: today
  such a source can not finish a TCP handshake with the proxy (it has no `tun` routes).
- A unix socket backend always gets the TLV, also `unknown`: "no TLV" never means "anonymous" (R-09).
- `groups` has only the groups that a rule of this service names (the audience, plan 61 §7), and only those that the
  certificate of the tunnel also has (§6). Technical default, decided by the agent.
- **No profile** (R-02). The certificate does not prove the profile; the groups of the profile are in `groups` when the
  audience names them.
- The proxy refuses a value over the limit (the connection gets `unknown`); it never cuts the list of groups. Each
  string of the state has a fixed character set (the names of plan 15) before it goes out (R-09).
- JSON and not protobuf: the Go package of §8 and other languages need only their standard library. No signature of
  the TLV: root of the host can forge each value, and the backend would need a key (R-09).

## 6. The source, the check and the close (questions 540, 541)

- **The table (question 541).** The compiler writes `identities.json` into the generation of each host with a service
  that has the identity (§7): for each service, for each source that a rule of the service admits, the overlay
  addresses (IPv4 and IPv6), the kind, the device name, the login, the groups of §5 and the Nebula public key. No
  fingerprint of a certificate (R-03): a renewal does not change the table. The supervisor gives each proxy only the
  rows of its own service (R-06). The file has the mode of the generation (0640, group `magrathea`); the debug mode
  does not include it.
- **The certificate limits the table (R-01, R-02).** At `Accept`, the proxy looks up the remote address in the table
  and gets the certificate of the tunnel (`GetCertByVpnIp`). The identity is the entry only when the certificate
  confirms it: the name of the certificate is the device name of the entry, the public key is the key of the entry,
  and the certificate has `u:<login>` for a device of a user. `groups` = the groups of the entry ∩ the groups of the
  certificate. Else the identity is `unknown`. Thus the table can only remove rights: one server node alone (A6) can
  not make a caller another user or add a group. The groups of the certificate alone never go out. S-468
  (SR-2026-12-22): `Lookup` compared only the certificate name with the entry and gave the device name of the entry.
  Now the certificate decides the kind, the device name and the login: a device entry needs the certificate name
  `<device>.<login>.<zone>` with exactly one `u:<login>`, or `<device>.<zone>` without `u:`; a node entry needs a node
  ID as the certificate name and no `u:`. The name of a server node is not in its certificate (the certificate has the
  node ID): one server node can give another node name to the certificate of a node.
- An old certificate with a removed group gives that group only when the table still has it: after the next
  generation, the intersection removes it.
- **The close after a change (question 540, R-10).** After each new generation, the proxy computes the identity of
  each open connection again (the same rule) and compares it with the identity that the backend got. When it changed
  (a group, the login, the device, `unknown`), the proxy closes the connection. A change of a field that the backend
  did not get closes nothing. The table and the firewall come to the proxy in one input of the supervisor; a new table
  does not end the process.
- Without a server node, the host keeps its last generation (last-known-good), and the proxy works at most until its
  own certificate ends. One server node can delay a generation (plan 39, A6): the close is then late, as the change of
  the firewall.

## 7. The identity is an option (question 544, R-06)

- A service of an admin (plan 61 §4.1) has the option `identity` (off by default). An offer (plan 61 §4.2) has the
  field `identity` (off by default); the review of the offer and of its approval says "the host learns the logins and
  devices of the members of these groups".
- On a device of a user, a service of the audience `own` has the identity by default (the table has only the devices
  of the same user: no new disclosure). For a group audience, the offer must have `identity`.
- A host gets rows only for its services with the identity.
- The frontends and the network document show the option. MCP reads it and does not set it (question 515).

## 8. The Go package

- `github.com/scm2342/magrathea/pkg/serviceid` in the main module. Technical default, decided by the agent: only the
  standard library, no import of other packages of Magrathea or of Nebula. A program that imports it does not get the
  dependencies of Magrathea into its build, and the `replace` of Nebula (ADR-0040) does not matter.
- `serviceid.Listen(path string, proxyUID int) (net.Listener, error)`: a listener on the socket. For each connection
  it checks the peer credentials before the first read, reads the header with a deadline, and refuses (fail closed):
  no TLV, the command LOCAL, two `0xE0` TLVs, a length outside the header, an unknown `v`, a value over the limit.
  `serviceid.From(conn) (*Identity, error)` gives the identity.
- `Identity` has the fields of §5 and `Attributable() bool` (false for `unknown`).
- The API has version 0: no promise before 1.0 (the package documentation and the format page say it).
- The format page in `doc/` describes the TLV, the peer credential check, the second control of §4 and the limits
  (§9), for other languages.

## 9. Compatibility, the gates and the limits

- The gate `services/identity`: the compiler writes `identities.json` and the options of §7 only when all server nodes
  and the host know them. An older agent refuses the form `unix:` with an error.
- The proxy of Kubernetes (plans 56, 59) does not change.
- Limits:
  - A source behind a subnet gateway, behind a WireGuard bridge or on a routed address is not a caller in this plan.
  - The identity is as strong as the host: root on the host can write a false identity to its own backend. On a
    device of a user, the user (root) can forge identities only to the own backend.
  - The backend learns the device names and logins of its callers.
  - A change of a group that many callers have closes all their connections at once.
  - The close is as late as the generation (§6).

## 10. Security (plan 39)

| Attacker | Result |
|----------|--------|
| A3 (a user with a device) | can not take another identity: the source address is in the certificate of the tunnel, and the certificate confirms the entry; an old certificate does not give back a removed group (§6) |
| A5 (a user with a role) | can not set a `unix:` backend from an admin frontend or the network document (§4); an offer with `identity` needs its approval (§7) |
| A6 (one false server node) | can not add a group or change the login or the device of a caller: the table only removes rights; it can delay a close, as a firewall change |
| A7a (a local user on the host) | can not write a false identity (only a unix socket; the backend checks the uid) and can not put a false backend (the owner uid, the path check, §4) |
| A7b (root on the host) | can forge each identity to the backends of the host: the backend trusts its host |
| a compromised proxy | can not reach the backend of another service: the supervisor connects, seccomp refuses `AF_UNIX` (§4) |

The rows go into plan 39 with step (f).

## 11. The security review of the design (2026-12-22) and the questions

A Fable agent reviewed the design of commit 0d561bfe against the code (R-01 to R-11). The agent checked the claims of
R-01, R-02, R-04 and R-11 in the code; all findings hold. The corrections are in the text above.

| Finding | Correction |
|---------|------------|
| R-01 (high): the `stale` path gave the groups of an old certificate back; a caller can select it | no identity from the certificate alone; the identity is the entry, limited by the certificate (§6) |
| R-02 (high): a generation is not signed; one server node could make a caller another user | the certificate confirms the device, the key and the login; groups = table ∩ certificate; no profile (§5, §6) |
| R-03 (medium): a fingerprint for each source changes the bundle at each renewal and breaks the agreement | the name and the public key, no fingerprint (§6) |
| R-04 (medium): one uid for all proxies; Landlock does not limit a connect to a socket with a path | the supervisor connects and passes the descriptor; seccomp refuses `AF_UNIX` in the proxy (§4; question 542) |
| R-05 (medium): the path check had the wrong subject; a false backend | the owner uid, checked at each connect; the path check as S-245; no path that the unit can not see (§4; question 543) |
| R-06 (medium): a host learns the members of its audience groups | the identity is an option of a service or an offer, `own` by default on a device of a user; rows only for the own service (§7; question 544) |
| R-07 (medium): the network document and a pre-approval could set a `unix:` backend | only the frontends of the host; always the action `service` (§4) |
| R-08 (low): the kinds `peer` and `routed` have no certificate | the kinds `device`, `node`, `unknown` (§5) |
| R-09 (low): the reader must fail closed; a backend without the uid check | the rules of §8; the TLV always; the second control (§4, §5, §8) |
| R-10 (low): the close compared the raw entry; the table and the firewall in one step; the bound of last-known-good | §6, §9 |
| R-11 (info): wrong facts (A5 for a local user; `ProxyProtocol` of a device service; `generation` in the TLV) | §3, §5, §10 |

Decided (the owner, 2026-12-22): 537 (variant H), 538 (the non-goal), 539 (only a unix socket), 540 (the close), 541
(the table), 542 (the supervisor connects), 543 (the owner uid and the path check), 544 (the identity as an option).

## 12. Tests and documentation

- Unit tests: the TLV format (golden), the reader of `pkg/serviceid` with each refusal of §8 (and a fuzz target), the
  peer credential checks of both sides, the confirmation by the certificate (a wrong name, a wrong key, no `u:<login>`,
  an old certificate with a removed group, a table that adds a group), the close after a change and no close after a
  renewal, the path checks of §4, the seccomp filter of the proxy (a `socket(AF_UNIX)` fails).
- The VM test `device-services` gets a backend on a unix socket that writes the identity into its log: two users, a
  group change (the connection closes, the new one has the new groups), a loopback TCP backend without the TLV, a
  local process that connects to the socket and is refused, a socket of another owner (the supervisor refuses), a
  service without the option (the TLV `unknown`, no rows in the table).
- The documentation: `doc/admin/services.md` (the backend `unix:`, the option, the limits), the format page, the
  documentation of `pkg/serviceid`, the example of a systemd socket unit.

## 13. Steps (release 0.52)

- [x] (a) The security review of the design (§11); ADR-0095 Accepted.
- [x] (b) The state and the compiler: the option `identity` of a service and of an offer, `identities.json`, the gate
  `services/identity`; the frontends of the option. Done: migration 84 (the columns `identity` of `services` and
  `service_offers`), the gate in `otherFeatures`, the host capability `device/service-identity`, the rows in
  `ServiceConfig.callers`, the flag `-identity` (CLI, and the TUI through its palette), the web GUI, MCP reads it, the
  network document.
- [x] (c) The backend `unix:` in the agent and the frontends of the host; the owner uid; the path checks. Done:
  `internal/devservice/unix.go`, `unixdirs_unix.go`; the agent (`hostBackend`), `services backend`, `services list`
  and the local web GUI.
- [x] (d) The supervisor connects and passes the descriptor; seccomp in the proxy; the TLV in the forwarder; the
  confirmation by the certificate; the close after a change. Done: `runner/backend_linux.go`,
  `runner/seccomp_linux.go`, `devservice/identity.go`, the forwarder of `internal/overlayproxy`.
- [x] (e) `pkg/serviceid` and the format page. Done: `pkg/serviceid` with the fuzz target `FuzzReadHeader`;
  `doc/admin/service-identity.md`.
- [x] (f) The VM test, the documentation, plan 39. Done: `doc/admin/services.md`, the rows of §10 in plan 39; the
  extension of the VM test `device-services` (the device `bobpc` of bob, the backend `nix/tests/identity-backend.py`
  on the host `other`: the kind `unknown` without the option, a loopback TCP backend without the TLV, a refused local
  process and a refused path, the logins and groups of two users, the close after a group change). It found S-463 (a
  new certificate of a service in the blocklist; the signer issues with its own clock) and S-465 (the requests of a
  host used the budget of its renewals); both are fixed (plan 30).

## 14. Technical defaults of the implementation

Technical defaults, decided by the agent (steps b to f):

- **The option of a service of a device** comes from its offer: the offer of the profile, or for a device of a user
  the offers of its groups: the service has the option only when each of its groups comes from an offer with
  `identity` (S-470, SR-2026-12-22; before: the union, one offer with `identity` was sufficient). A service of a
  device of a user without the option gets rows only for the devices of the same user (the audience `own`, §7).
- **The rows** go into the bundle only when the gate `services/identity` is recorded and the host reports the
  capability `device/service-identity`. The audience groups are the groups of the rules of the service without a
  CIDR, without `u:` and `mg:` groups. A source without a recorded Nebula public key gets no row. The rows are sorted
  by the IPv4 address. A server node as a source has the kind `node` and the field `node`.
- **`identities.json`** has a table for each running service (also without the option: the kind `unknown` needs the
  network and the name). Without a table, the proxy ends the connection to a unix socket backend.
- **`ServiceSpec.Identity`** is a pointer in `internal/admin`: a `put` without the flag keeps the value (MCP and the
  older frontends do not reset it).
- **The stored form** of a unix socket backend is `unix:<uid>:<path>` (the recorded owner); the frontends of the host
  show `unix:<path>` and the owner. The owner is the user who joined the device when that uid is not 0, else the
  caller of the agent.
- **The path check** also refuses `/root` and `/var/tmp`. The agent accepts a socket that it can not see (a directory
  that only the application and the supervisor open); the supervisor checks the path and the owner again at each
  connect.
- **The socket pair** between the supervisor and a proxy is `SOCK_SEQPACKET` on the descriptor 3; one request at a
  time, a connect timeout of 5 seconds.
- **seccomp** is only on amd64, arm64 and riscv64 (on 386, `socket` is a call of `socketcall`). On another
  architecture the agent does not report the capability, refuses `unix:`, and the proxy runs without the filter. The
  proxy refuses to start when the filter fails on these architectures. The filter returns `EACCES` for
  `socket(AF_UNIX)` and `socketpair(AF_UNIX)`, also for the x32 calls.
- **`pkg/serviceid`**: a server node has the field `node`; the writer uses `TCP4` or `TCP6` (an IPv4-mapped address
  as IPv4), `0x00` when the addresses are not valid or of two families, and never `LOCAL`; the reader refuses an
  IPv4-mapped address in `0x21`, a length after the first 16 bytes over 9435 bytes, an unknown field, data after
  the JSON, a control character, a value that is not UTF-8, an empty or a double group. `Listen` reads the header at
  the first `Read`, `RemoteAddr` or `From` (10 seconds), closes a connection of another uid in `Accept` without an
  error, and is only on Linux.
- **The VM test** uses a backend in Python (the format page for another language) on the host `other` (the rate
  limit of the key and certificate requests of a host, 10 and one more each 6 minutes, delays a fourth service on
  `web`); `pkg/serviceid` has its unit tests and the fuzz target.
