# 61 – Services of a device: a publication without Kubernetes

Status: draft (2026-12-19), for release 0.51 with plans 59 and 60 (question 514). Questions 514 to 520 decided (519 and
520 after the security review of the design, §15). ADR-0093 (Accepted).
This plan adds to plans 56 and 59; it does not change a decision of ADR-0085, ADR-0090 or ADR-0091.
Related: IDEA-0054 (this plan is its promotion), IDEA-0053, IDEA-0055, IDEA-0031.

## 1. Goal and scope

A device offers a **service** to the overlay. A service has its own Nebula identity, overlay address, name, ports
and groups, as a Service of a Kubernetes cluster (plan 56). The agent of the host runs a proxy without privileges.
The proxy sends each port to a backend on the loopback address of the host.

Three uses, one mechanism:

1. An admin defines a service on one or more servers (devices of a profile).
2. A server publishes a service itself, inside the scope of an **offer** to its profile.
3. A device of a user publishes a service, inside the scope of an offer to a group of the user, with the consent of
   the user on the device.

| In this plan | Not in this plan |
|--------------|------------------|
| services on Linux devices of a profile and of a user | macOS, the BSDs (later, the same design); Windows and Android |
| TCP ports to a backend on the loopback address | UDP (as plan 56 §9.2); a backend on another host (a route of plan 24) |
| offers with a scope, a quota, a lifetime and an approval mode | a user who gives a service to a named other user (§7.3) |
| names below the device; for servers also names in the zone | a short name, a zone name or a wildcard for a user device |
| the PROXY protocol to the backend, for logs (plan 59 §5) | the identity of the client as a control (IDEA-0053, IDEA-0055) |
| the consent of the user, and a pre-approval for the CLI | a tool of MCP that publishes a service (§10) |
| | a service on a server node (later, behind the gate of ADR-0038) |

## 2. Facts of the current code

- The proxy of plan 56 (`internal/k8sproxy`) has generic parts: Nebula in user space (`service.New`, `Listen`), the
  forwarder, the renewal with the device key (`AgentService.Renew`), `WatchConfig` and the agreement of two nodes.
  The parts of Kubernetes are the token, the enrollment (`EnrollProxy`) and the Secret store.
- The forwarder gets only a `net.Conn`. It does not read the certificate of the peer.
- A proxy is a row of the table `devices` with the profile of its cluster as the owner. It is of the kind `service`
  because a row of `k8s_proxies` names it. `pki.ServiceGroups` gives it `mg:service` in place of `mg:member`.
- `checkK8s` and `checkK8sSources` (`internal/fsm/k8s.go`) enforce the destination-only groups, by the profile of
  the cluster. `matchesAny` (`internal/policy/compile.go`) admits only `mg:member` for `any` as a source.
  `matchesDestination` admits `mg:service` for `any` as a destination: `allow from group:ops to any` reaches each
  proxy (plan 56 §11.1). `mg:service` also reaches the API port of the server nodes.
- Each active row of `devices` of a user has a signing key that the state machine accepts as the key of that user
  (`verifyUserSignature`). A row of `devices` also gets the document gate, the grants and the idle limit.
- The bridge identity of plan 58 is not a row of `devices` and has no signing key. An address of a bridge identity
  is held until the end of its last certificate.
- `deviceNameFree` does not check the logins, and a new login is not checked against the device names. Today the
  two kinds of names can be equal.
- The WireGuard bridge (plan 58 §9) gives a host a second identity without a token: the agent makes the keys and
  signs a statement with its device signing key (`RecordWireGuardBridgeKeys`); the state machine checks the
  signature against the key of the host in the state; the agent then gets the certificate with
  `RenewWireGuardBridge`, authenticated as the host device; the signer issues with the entitlement of the voters.
- The offers of plan 58 give a group or a profile a right, with a quota and an approval mode (`wireGuardOfferFor`).
- The zone view of a host has the names of the hosts whose firewall admits it (`zoneNames.view`). The TTL of an
  automatic name is 60 s.
- The agent socket knows the caller (`SO_PEERCRED`) and asks polkit for a caller that is not root
  (`internal/agent/authz.go`). The agent keeps a signed grant and enforces it locally (plan 47 §6).
- The MCP of a device only reads the local functions (plan 11). MCP proposes changes; a person approves (ADR-0020).
- A device of a user has the groups of the user, `u:<login>` and `mg:member` (plan 17).

## 3. The model

```
 alice-laptop (a device)                     web1 (a device of the profile "web")
 ┌──────────────┐   Nebula   ┌─────────────────────────────────────────────────────┐
 │ group:dev    │───────────▶│ service proxy (no privileges, Nebula in user space)  │
 └──────────────┘            │  identity gitlab.web1, 10.87.4.20, group web-svc    │──▶ 127.0.0.1:8443
                             ├─────────────────────────────────────────────────────┤
                             │ agent + Nebula of web1 (its own identity, no change) │
                             └─────────────────────────────────────────────────────┘
```

- **A service** is a publication: an object of the state with its owner device (the host), its name, its ports, its
  groups, its state and its end. The new tables are separate from the tables of plan 56 (technical default, decided
  by the agent): a cluster and a device are different publishers, and ADR-0085 stays as it is. The code of the
  checks (names, destination-only groups) is shared.
- **One identity for each service and host** (technical default, decided by the agent). It is a row of a new table
  of service identities, as the bridge identity of plan 58, and **not a row of `devices`** (the review, R-02). It
  has a Nebula key and no signing key: no key of a service can sign for a user. The state model adds it as a host
  of the compiler. Its certificate has only the groups of the service and the new system group
  `mg:device-service`; nothing of its host: not the groups of the user or of the profile, not `u:<login>`, not
  `mg:member`.
- **`mg:device-service` is not in `any`**, as a source and as a destination (the review, R-01; as a peer of plan
  58). A rule reaches a service only when it names a group of the service or its device name. The group has no
  rule of the invariants: the host makes the renewals, so a service identity reaches no server node.
- **The service follows its host**, by one derived rule of the state model (R-07): a service operates only while
  its host is in the model, operational and not restricted (revoked, stopped, suspended, lapsed, auto-restricted,
  restricted by a document, idle, removed; the owner removed or disabled). A new key of the host (`RotateDeviceKeys`)
  ends the keys of its services: the agent makes new keys and new statements.
- **The backend is local.** The state has the ports of the service. The address of the backend is only in the local
  configuration of the host (§8). No admin and no server node can make a host send a local port to the overlay.
- **A service only answers.** The controls of plan 56 §11.1 apply: destination-only groups, no `mg:member`, the
  device name never as a source.

## 4. Who makes a service

### 4.1 An admin defines it

- `PutService` (risk class high; with a name directly in the zone, as `PutDNSRecord`): the name, the hosts, the
  ports, the groups, the names. Only devices of a profile can be hosts. `RemoveService`: the class of a device
  revocation.
- More hosts give one identity for each host. The service name has the addresses of all of them (plan 56 §9.4).
- The service does not operate until root on the host sets the backend (§8). The frontends show "no backend".

### 4.2 An offer

An offer gives the devices of a profile, or the devices of the users of a group, the right to publish services.

| Field | Content | Default for a profile | Default for a group of users |
|-------|---------|-----------------------|------------------------------|
| `groups` | the destination-only groups that a service can have | none | none |
| `own` | the audience "the other devices of the same user" (§7.2) | not possible | yes |
| `max` | the maximum number of services of one device | 5 | 3 |
| `lifetime` | the longest time until the end of a service | none | 8 hours (at most 30 days) |
| `approval` | `admin`: a new service waits for an approver; `none` | `admin` | `admin` |
| `zone_names` | names and patterns directly in the zone (plan 59 §3.6) | none | not possible |

- `PutServiceOffer` is critical (a new right to make hosts without a person); with `approval: none` the review
  warns. The review shows the policy rules that admit clients to the groups of the offer.
- A service whose only audience is `own` never waits for an approval (technical default, decided by the agent).
- When no offer covers a service any more, the compiler stops it (as a peer of plan 58 §6).
- The network setting `device_services` is the gate: `off` (the default), `profiles`, `all`. To turn it on is
  critical.

### 4.3 The request of a device

- The agent signs a `ServiceRequest` with the device signing key (the new purpose `service-request`): publish, change
  or remove a service of this device. The agent signs this purpose only for its own code; a local program can not get
  such a signature from the socket. A server node submits the request. The state machine checks the signature
  against the key of the host in the state, the offer of the owner (the profile of the device, or the groups of its
  user), the quota, the names and the groups.
- The freshness (R-08): the time of a request must be later than the last request of the device and inside the
  clock window of a key statement (`maxClockSkewMs`). Thus a server node can not keep a request and submit it later.
- No session of the user is necessary (question 518): the principal is the device. This is different from a new
  peer of plan 58, which needs a session with a step-up. The reason is §12: a person with root on the device has
  the device key, and the server nodes enforce the offer. The audit event has the device and its owner.
- The rate is in the state (R-04; technical default): at most 10 applied requests of a device in one hour.
- A new service needs the quorum. Without quorum the agent tries again; the services that run continue.

## 5. The identity of a service

- The keys, as the bridge identity of plan 58 §9: the agent makes the Nebula key of the service and signs a
  statement with the device signing key of the host (the purpose `service-keys`: the service, the host, the public
  key, the time). The state machine checks it against the signing key of the host, with the clock window. Thus one
  compromised server process can not set a key (A6).
- The voters sign the entitlement of the identity (the new kind `device-service`: the name, the address, the groups,
  the Nebula key). The signer issues only with it (ADR-0052). The agent of the host gets the certificate with its own
  authentication (`RenewService`, with the checks of `Renew`). The issue log of the host records it with the service
  as its subject: the local revocation, the key epoch and the states of the host cover it.
- The agent gets the configuration of each identity in the bundle of the host and writes the files of the service
  (as `wgb_*.pb`). The proxy process makes no call to a server node.
- **The keys on the host** (R-06): the unit of the services has its own user and its own wrapping key
  (ADR-0062), not the key of the Nebula of the host. The supervisor opens the keys and gives each process only the
  key of its service. A restart of a proxy needs no server node.
- The lifetime of the certificate is the lifetime of the certificates of the host, and never after the end of the
  service.
- **The address** (R-04): `PublishService` reserves the name and the lowest free address (plan 56 §6). A service
  keeps its address while its object exists. After the removal, the address is held until the end of the last
  certificate of the identity, as the address of a bridge identity. The quota of §4.2 counts the services and the
  addresses of removed services that wait (at most two times `max`, as S-342 of plan 56).

## 6. Names

| The host | The device name of the identity | More names |
|----------|---------------------------------|------------|
| a device of a profile | `<svc>.<device>` (`gitlab.web1.acme.internal`) | names directly in the zone: `zone_names` of the offer, an approval, or the admin (§4.1) |
| a device of a user | `<svc>.<device>.<login>` (`preview.laptop.alice.acme.internal`) | none |

- The subtree below a device name belongs to that device (plan 59 §3.6 refuses the names of a cluster there).
  Plan 15 gets the rule: a service identity has one more label than its host.
- **A login and a device name must not be equal** (R-03; question 520). Today they can be: then
  `<svc>.<device>.<zone>` of a server `alice` is in the subtree of the user `alice`, and two equal certificate names
  stop the compile of the network. The new rule, behind a gate: the state machine refuses a new name of a device, a
  node or a peer that is a login (also a removed one), and a new login (also the automatic login of an OIDC user)
  that is such a name. A host with an old collision can not have a service. The function "is this name free" of
  plan 59 §4 gets the service names, the device names of the identities, and `<device>.<login>` of devices and peers.
- **A device of a user never gets another name** (question 516): no short name, no name directly in the zone, no
  wildcard, also not with an approval. Reasons: a user with the name `wiki` can collect the passwords of the
  colleagues; a name that goes from one owner to another sends the stored cookies and credentials of the clients to
  the new owner.
- A host gets the name only when it can reach the service (plan 56 §7.4). The TTL is 60 s.
- **An old answer of a cache.** An address is not used again while a certificate with it is valid (plan 15), and
  Nebula admits a peer only with a certificate for the address. A stopped service keeps its object and its address
  for 30 days (§9), so the same name gets the same address again. An old answer thus gives the same service or no
  connection, never another device.
- The state machine refuses a new name of a device (`RenameDevice`) and a new login of a user while the device or
  the user has services (technical default, decided by the agent): the owner removes the services first.
- All web sites of the zone are one site for cookies (plan 59 §6.3). The documentation of the offers says that a
  user with a service can set a cookie for the other web sites of the zone.

## 7. Who reaches a service

### 7.1 Groups

- The groups of a service are destination-only (plan 56 §4): `PutService`, `PutServiceOffer` and each policy change
  enforce it. The checks of plan 56 get a second key: the groups of the offers and of the services, not only the
  profile of a cluster. The admin writes the rule: `allow from group:dev to group:share-dev`.
- A rule with `to any` does not reach a service (§3). Thus the audience of a service is only its groups, its device
  name in a rule, and `own`.
- The proxy listens only on the ports of the service. The Nebula firewall of the identity enforces the inbound rules.

### 7.2 The audience `own`

- For a service of a user device with the audience `own`, the compiler adds one inbound rule to the identity: from
  `u:<login>` of the owner, on the ports of the service. No policy line is necessary.
- The user selects the audience of each service: `own`, or groups of the offer, or both. The default is `own`.

### 7.3 Not in this plan: a named user

"Give this service to bob" is a policy rule that a user writes. This is a new concept (today only approvers change
the policy). It is the audience with the least access, so it can be a later step with its own design.

## 8. The host

- The commands on the host (the agent socket):

  ```sh
  magrathea services publish -name preview -port 3000 [-backend 127.0.0.1:3000] [-to own,share-dev] [-for 8h]
  magrathea services backend gitlab 443=127.0.0.1:8443        # a service that an admin defined
  magrathea services list | stop <name> | start <name> | remove <name>
  magrathea services allow -ports 3000-3999 -to own -until 2027-01-31 | allow -clear
  ```

- **The backend** is `127.0.0.0/8` or `::1` with a port (technical default, decided by the agent). The agent refuses
  each other address. An option of the service sends the PROXY protocol header version 2 (plan 59 §5).
- **The process:** the unit `magrathea-services` (`magrathea services supervise`, started by a path unit, as the
  bridge) starts one process for each service, with the generic parts of `internal/k8sproxy` (Nebula in user space
  and the forwarder). The unit has its own user, no capability, no device and no network namespace. Each process
  gets only the key of its service (§5).
- **The consent on a device of a user** (question 517): `publish`, `backend`, `start`, `remove` and `allow` need the
  new polkit action `org.magrathea.agent.service` with the own password, only for the user who joined the device
  (`joinedBy`); another user of the computer needs `service-other` (an admin of the computer), as the grants of plan
  47 §6 (R-05). `stop` needs only `use` (the safe direction). Root, the agent user and the members of the socket
  group get each action without a question, as today; on a host without polkit only they can use the commands. The
  documentation says that the consent protects against the programs of the user, not against root. On a device of a
  profile, the commands are for root.
- **The pre-approval** (`service allow`): a list of local ports or ranges (never all ports), the audience and an end
  (at most 30 days). The agent keeps it in its data directory. Inside it, `publish` needs only the action `use`. The
  pre-approval is local: it is a protection of the user against the programs of the device, not a control of the
  network.
- `magrathea status`, the tray and the local web GUI show "this device offers N services" while a service runs. The
  tray has the action "Stop all services".

## 9. The life of a service of a user device

- A service has an end: at most `lifetime` of the offer after its start. `service start` sets a new end (with the
  consent). At the end the proxy stops itself, also without a server node; the state machine sets the state to
  stopped with the next change.
- A stopped service keeps its object, its name and its address for 30 days; then the state machine removes it. A
  stopped service counts in the quota. The address becomes free by the rule of plan 15.
- The service stops when the user logs out of the device (the user switch of plan 41), at "Forget network", and
  when the agent stops.
- The presence (plan 33) shows a service as connected or not. A laptop sleeps: the documentation says that such a
  service is not for a use that other persons depend on.

## 10. The frontends and MCP

- The admin functions (plan 55, parity in the CLI, the web GUI, the TUI and MCP as proposals):
  `magrathea admin service put|list|show|remove|approve`, `admin service offer`, `admin service gate`. The device
  lists and the topology show an identity with the kind `service` and its host.
- A user sees the own services in each frontend (read). The functions of §8 are local functions of the device: the
  CLI, the tray (stop) and the local web GUI.
- **MCP does not change** (question 515; the owner, 2026-12-19): MCP proposes the admin operations, as each other
  change, and a
  person approves. The MCP of a device only reads: it has no tool for `publish`, `backend`, `start` or `allow`, also
  not inside a pre-approval.
- The network document (plan 43): the type `services` has the gate, the offers and the services of §4.1; not the
  services that devices publish.

## 11. Compatibility and the gates

- Feature gates (plan 23) for the new operations and commands. The host capability `device/service-proxy`: the state
  machine refuses a service on a host whose agent does not report it.
- An older agent ignores the new part of its configuration bundle.

## 12. Security

| Attacker (plan 39) | Can | Can not |
|--------------------|-----|---------|
| root on the host, or a person with the device key (A3) | answer for the services of the host; publish services inside the offer, up to the quota; open each local port of the host | get a name outside the subtree of the device (a profile: outside `zone_names`); get a group outside the offer; reach a host or a server node with a service identity; sign for the user with a key of a service |
| a user with an offer | run a web site in the zone below the own name; set a cookie for the zone (§6) | reach clients that the offer does not name: `to any` does not select a service |
| a compromised proxy process | read the traffic of its service; open connections to the loopback address of the host | read the key of the host or of another service |
| a program of the user without root | read the list of the services; with a pre-approval, publish a listed port to the listed audience | publish another port or to another audience without the password |
| one compromised server process (A6) | refuse or delay requests | set the key of a service; make a request of a device; make a host send a local port |
| one admin (A5) | define a service and an offer (with the approvals of their class) | make a host send a local port: the backend is local |
| a client that the policy admits | reach the published ports | reach another port of the host or the host itself through the service |

- **The backend sees the loopback address as the source.** A program that trusts local connections (a database
  with `trust` for `127.0.0.1`, an admin page for the local host) then trusts each client that the policy admits.
  This is the main risk of the feature. `publish` and `backend` print the warning; the documentation has examples;
  the PROXY header helps only a backend that reads it.
- The right to publish is a right in Magrathea, as the right to make a Service (plan 56 §11.2): it puts a host into
  the groups of the offer. The default of each offer is no group and `approval: admin`.
- The security does not depend on the consent of the user (ADR-0014): the server nodes enforce the offer. The
  consent and the pre-approval limit what a program of the device can do without the user.
- The churn of addresses: the quota counts the stopped services and the addresses that wait, and the rate limit of
  §4.3 is in the state.
- Plan 39 gets the lines of this table for A3, A5 and A6.

## 13. Tests and documentation

- Unit tests: the offers (the scope, the quota, the lifetime, the approval, `own`); the request (the signature, a
  replay, the rate); the key statement; the names (the subtree of a device, no other name for a user device, "is
  this name free"); the destination-only groups; the compiler (`own`, the identity without the groups of its host);
  the follow rules of §3; the backend check; the pre-approval; the end without a server node.
- The VM test `device-services`: an admin-defined service on a server with two clients (one with a rule, one
  without: no name, no connection); an offer to a profile and a request of the server; an offer to a group and a
  service of a user device with `own` and with a group; the approval; the end of the lifetime; a process with the
  keys of a service can not connect to a device; a request with a port outside the pre-approval is refused without
  the password.
- Documentation: `doc/admin/services.md` (the gate, the offers, the policy, the names, the risks) and
  `doc/user/services.md` (publish, the consent, the warning about local trust); `doc/concepts.md` gets a section.

## 14. Steps

- (a) The state: the services, the offers, the gate, the identities with their follow rules, the names, the
  operations of §4.1; the compiler; the feature gates.
  Part 1 (done 2026-12-19): the tables (migration 79), the operations 112 to 115 (`SetDeviceServices`,
  `PutServiceOffer`, `PutService`, `RemoveService`), the names, the destination-only groups. Technical defaults,
  decided by the agent: a service has at most 16 ports, 16 hosts and 16 names directly in the zone; an offer has at
  most 16 patterns of zone names and a lifetime of 5 minutes or more; the name of a service of an admin is unique
  among the services of the admins, and it does not change (remove the service and add a new one); the ID of an
  identity comes from the service, the host and the time of the entry; `RemoveService` has no undo (the identities
  ended). An identity owns the names below it; a name of one label directly in the zone too. MCP can propose the four
  operations (§10). Part 2 (done 2026-12-19): the state model, the compiler and the zone. An identity is a host of
  the compiler while the gate is on, its service is active, and its host is an operational host of the model without
  a restriction (the follow rule of §3; the idle limit and a new key of the host are checks of `RenewService`, step
  b). Until step c the model has only the services of the admins. The selector `device:<svc>.<device>` is only a
  destination; it needs no new gate of the policy language: a name of an identity exists only after operation 114.
  A host gets the device name and the names in the zone of a service when the identity admits it.
- (b) The key statement, the entitlement and `RenewService`; the generic proxy from `internal/k8sproxy`; the unit;
  the local backend; `service backend`. After this step, use 1 operates.
  Part 1 (done 2026-12-19): the server side. The agent signs the key of an identity with the device key of its host
  (purpose `service-keys`, the command `RECORD_SERVICE_KEYS`); the state machine checks the host, the signature, the
  time and that no device, node, bridge or other identity has the key. The entitlement kind `device-service` has the
  full name, the groups of the service and `mg:device-service`, and the lifetime of the profile of the host.
  `RenewService` has the checks of `Renew` and gives a certificate that ends not after the end of the service. The
  issue log of the host has the identity as the subject of the certificate (`issued_certs.subject_id`), so that the
  blocklist has the certificates of an identity from before its current key, and all certificates of a removed
  identity. A new device key of the host ends the keys of its identities. The bundle of the host has its identities
  (`ConfigBundle.services`): the ports, the recorded key, the Nebula configuration and the addresses. Technical
  default, decided by the agent: the bundle has the identities also when the agent does not report the capability (an
  old agent ignores the field).
  Part 2 (done 2026-12-19): the agent. The package `devservice` keeps the key of each identity (encrypted with the new
  credential `services-key`), records it, gets the certificate and writes the run file of each service (the ports
  with the local backends) and its certificate into the generation; never the key. When the state has no key and
  this run of the agent did not record the key of the host, the agent makes a new key (R-07: the state ends the keys
  after a new device key of the host). A Linux agent reports `device/service-proxy` when the unit
  `magrathea-services` is installed. Technical default, decided by the agent: a port without a local backend goes to
  the same port on `127.0.0.1`. Changed by S-432 (SR-2026-12-19): a port without a local backend is closed; a publish
  of the host writes the same port on `127.0.0.1` for a port without a given backend.
  Part 3 (done 2026-12-19): `magrathea services supervise` and `services run`, the units `magrathea-services`
  (`.service`, `.path`; the user `magrathea-services`, no capability, no device, the network of the host) in contrib
  and in the NixOS module. The supervisor opens the keys and gives each process its configuration with only its own
  key on the standard input; a new certificate is a reload, other ports a restart. Each process closes its file
  access with Landlock before Nebula starts (reads only in `/etc`, `/run/systemd/resolve`, `/usr/share/zoneinfo` and
  `/nix/store`; with Landlock ABI 4, TCP connections only to the ports of its backends and to port 53; with ABI 6, no
  signals out of its domain). This is the answer to the row "a compromised proxy process can not read the key of the
  host or of another service" of §12, with one user for the unit. `magrathea-agent-key` makes each missing
  credential (an OR condition), and the update (the packages, `magrathea install`) runs it before the agent starts
  again. Technical defaults, decided by the agent: the commands of §8 are `magrathea services …`, not `magrathea
  service …`, because `magrathea service` is the supervisor of a device without systemd, and an older binary would
  start that supervisor for `magrathea service list`; without Landlock the proxies do not start (ADR-0002: the secure
  default), and the host admin can select `-without-landlock`.
  Part 4 (done 2026-12-19): `services list` and `services backend` through the agent socket (the new polkit actions
  `service` and `service-other`, as `grant` and `grant-other`), the page `doc/admin/services.md`. Step b is complete;
  the commands `publish`, `stop`, `start`, `remove` and `allow` of §8 are in step e.
- (c) The request of a device and the offers to a profile. Use 2.
  Done (2026-12-19). The command `SERVICE_REQUEST` (66) with a `DeviceServiceRequest` that the device key signs
  (purpose `service-request`); the agent call `RequestService` (the rate limit of `Renew` for each device); the table
  `service_requests` (migration 80) with the time of the last request and the counter of the window; the operation
  `ApproveService` (116, high) with the content that the approver saw (the ports, the groups, the names). The local
  calls `PublishService` and `RemoveService` and the commands `magrathea services publish` and `services remove`; the
  agent signs the purpose only in this code. Technical defaults, decided by the agent: only a device of a profile can
  publish in this step (the devices of users in step e); the request names the groups by name, and the state machine
  takes their IDs; each group must be in the offer, and a service of a profile needs at least one group; the rate is a
  fixed window of one hour from the first request; a new service with a name directly in the zone outside the patterns
  of the offer waits for an approver (also with `approval: none`), a change of an active service can not add such a
  name (remove it and publish it again); the end of a service is the lifetime of the offer from its activation; a
  service of a device counts only while the offer of its host exists, and only with the groups that the offer still
  has; the undo of `ApproveService` is `RemoveService`; MCP can propose `ApproveService`; the agent gives each request
  a time later than its last request; `publish` keeps the backends of the ports that stay; `-port` is a list with
  `<port>=<backend>`; `publish` and `remove` need the same polkit actions as `backend`. The admin commands (the offers,
  the approval) are in step d.
- (d) The frontends of the admin functions, the network document, the VM test, the documentation of the servers.
  Done (2026-12-19). The admin call `ListDeviceServices` (a read role); `magrathea admin service
  list|show|gate|put|remove|offer|approve`, the page Services of the web GUI, the TUI through the command palette,
  and the MCP tools `list_services` and `propose_service_gate|put|remove|offer|approve` (no tool publishes a service
  on a device, question 515); the functions of `internal/admin` make the operations for all frontends. The type
  `services` of the network document (the gate `config/document-services`). The VM test `device-services` (use 1
  and use 2). Technical defaults, decided by the agent: a service is named by its name, by `<service>.<host>` or by
  its ID; the approval takes the content of the list that the approver saw; the default `max` of an offer in the CLI,
  the web GUI and MCP is 3, the document has no default for it; in the document, `own` is false and `approval` is
  `admin` when they are left out, and the export has only the hosts with an active identity; the deletion of a group
  removes it from the services and the offers, and removes the offer of the group. The device lists and the topology
  with the identities of the services (§10) move to step e. The checks "a process with the keys of a service can not
  connect to a device" and the parts of the users stay with the unit tests and step e.
- (e) Use 3: the offers to groups, `own`, the lifetime, the consent, the pre-approval, the tray and the local web
  GUI; the device lists and the topology with the identities of the services (§10, from step d); its tests and its
  documentation.
  Done (2026-12-19). The state: a group offer for users (the union of the offers of the groups of a user, as the
  WireGuard offers), `own` (an inbound rule from the group `u:<login>` on the identity), the lifetime of each service
  (migration 82), stop and start in the signed request, the expiry step. The agent: `StopService`, `StartService`,
  `StopAllServices`, `SetServiceAllow`; the CLI `services stop|start|allow`, `publish -to own -for`; the status line
  "this device offers N services" in the CLI, the web GUI, the TUI, MCP (read) and the tray, with "Stop all
  services"; the page "This device", "Services" of the local web GUI; the identities in the device lists and in the
  topology of all frontends. The VM test `device-services` has use 3; `doc/user/services.md`. Technical defaults,
  decided by the agent:
  - The union of the group offers: each group and `own`, the largest `max`, the longest `lifetime`, and no approval
    when one offer has `approval: none` (as the WireGuard offers). A group offer needs a lifetime and has no zone
    names.
  - A stopped service has `end_ms` = the time of the stop; the expiry step stops an active service at its end and
    removes a service that is stopped for 30 days.
  - A start of an active service with a new group, and a start with a group or a name outside the offer, wait for an
    approver; the agent keeps the last request of each service (`services-published.json`), and a start sends it
    again (with a new lifetime when given).
  - §9 says that the services stop when the agent stops. The agent stops them at a disconnect (the switch of plan 41)
    and before "Forget network", not at a restart or a crash of the agent: an update of the package restarts the
    agent, and the end of the service and its certificate limit it. The supervisor of the services stops all
    proxies while the device is disconnected (fail closed).
  - The pre-approval: 1 to 16 port ranges that never cover all ports, `own` or groups, an end in the next 30 days
    and at least 5 minutes from now. Inside it, publish and start need only the action `use`; without `-for`, the
    lifetime is the rest of the pre-approval. `remove` and `backend` always need the action `service`.
  - `StopAllServices` and a disconnect send no stop for a service at its end (its proxy stopped itself).
  - The identities in the device lists: after the devices, with the state of the service and the host in the column
    of the owner; no actions of a device; the filters `current`, `all` and `service` show them, `waiting` and
    `pending` the waiting ones, `active` the ones in the overlay. An older node or a role without the right gives
    none, without an error.
  The VM test has the polkit consent only through root (the sandbox of the VM has no polkit agent): the unit tests
  of the agent have the consent, a port outside the pre-approval without the password, and the stop at a
  disconnect; the unit tests of the state machine have the end of the lifetime and the removal after 30 days.

## 15. The security review of 2026-12-19 and the questions

A Fable agent reviewed the design of commit 2ef49141 against the code and the base plans (R-01 to R-08). All
findings hold; the corrections are in the text above.

| Finding | Correction |
|---------|------------|
| R-01 (high): `to any` reaches each `mg:service` host, so `own` and the groups were not the only audience; `mg:service` reaches the API port of the server nodes | the own group `mg:device-service`, not in `any`, no invariant (§3, §7.1) |
| R-02 (high): a row of `devices` of a user has a signing key with the authority of the user, the groups of the profile, the document gate and the idle limit | an own table as the bridge identity, no signing key (§3, §5) |
| R-03: a login and a device name can be equal, so the subtree of a device is not exclusive | the two kinds of names exclude each other, behind a gate; question 520 (§6) |
| R-04: publish and remove use up the addresses; the rate was for each node; the held address | the quota counts the waiting addresses; the rate in the state; the address as a bridge address (§4.3, §5) |
| R-05: "the own password" does not hold for root, the socket group, another user of the session | `joinedBy`, `service-other`, the honest limit; `remove` needs the consent (§8) |
| R-06: a proxy with the wrapping key of the host can open all keys | an own user and wrapping key; one key for each process (§5, §8) |
| R-07: gaps of "follows its host" (a key rotation, lapsed, suspended, auto-restricted) | one derived rule; new service keys after a rotation (§3) |
| R-08: a request without a clock window; the difference from a peer of plan 58 | the window; the difference is written down (§4.3) |
| wrong facts: "a device quota of a user"; "the signing key of the service, as the bridge" | removed (§3, §5) |

Decided (the owner, 2026-12-19): 514 (all of this plan in release 0.51, with plans 59 and 60), 515 (no change of
MCP: no tool that publishes a service on a device), 516 (a service of a user device has only the name below the
device, §6), 517 (the own password, and a pre-approval, §8), 518 (the device key is the principal; the secure
defaults of an offer, §4.2 and §4.3).

After the review (the owner, 2026-12-19): 519 (ADR-0093 Accepted), 520 (a login and a device name must not be
equal, §6). No open question.

Decided by the agent (technical defaults): one identity for each service and host, in an own table; the group
`mg:device-service` outside `any`; the backend only on the loopback address; TCP only; Linux first; the 30 days of a
stopped service; the rate limit; no approval for a service with only the audience `own`; no rename of a device or a
login with services.

## 16. Related

- ADR-0093 (this design), ADR-0085, ADR-0090 (the pattern of the second identity and of the offers),
  ADR-0091, ADR-0014, ADR-0020, ADR-0052, ADR-0077.
- IDEA-0054 (promoted to this plan), IDEA-0053 and IDEA-0055 (the identity of the client), IDEA-0031.
