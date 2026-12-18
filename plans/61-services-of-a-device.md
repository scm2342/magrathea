# 61 – Services of a device: a publication without Kubernetes

Status: draft (2026-12-19), for release 0.51 with plans 59 and 60 (question 514). Questions 514 to 518 decided;
question 519 open (§15: after the security review of the design). ADR-0093 (Proposed).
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
- `checkK8s` and `checkK8sSources` (`internal/fsm/k8s.go`) enforce the destination-only groups. `matchesAny`
  (`internal/policy/compile.go`) admits only `mg:member` for `any` as a source.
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
- **One identity for each service and host** (technical default, decided by the agent): a row of `devices` of the kind
  `service`, with a link to its host. Its certificate has `mg:service` and the groups of the service, and nothing of
  its host: not the groups of the user, not `u:<login>`, not `mg:member`. Thus a rule that admits the host does not
  admit the service identity, and the opposite. A service identity does not count in the device quota of a user.
- **The service follows its host.** When the host is revoked, stopped, restricted (plan 47), idle (ADR-0059) or
  removed, the service is the same, in the same change. When the owner of the host is removed or disabled, also.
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
  or remove a service of this device. A server node submits it. The state machine checks the signature against the
  key of the host in the state, the offer of the owner (the profile of the device, or the groups of its user), the
  quota, the names and the groups. The time of a request must be later than the last request of the device.
- No session of the user is necessary (question 518): the principal is the device. The reason is §12: a person with
  root on the
  device has the device key. The audit event has the device and its owner.
- The rate (technical default): 10 requests of a device in one hour on each node.
- A new service needs the quorum. Without quorum the agent tries again; the services that run continue.

## 5. The identity of a service

- As the bridge identity of plan 58 §9: the agent makes the Nebula key and the signing key of the service and signs
  a statement (the purpose `service-keys`: the service, the host, the public keys, the time). The state machine
  checks it against the signing key of the host. Thus one compromised server process can not set a key (A6).
- The voters sign the entitlement of the identity (the new kind `device-service`: the name, the address, the groups,
  the Nebula key). The signer issues only with it (ADR-0052). The host device gets the certificate with its own
  authentication (`RenewService`); the issue log of the host records it.
- The keys are on the host as the device keys (ADR-0062), so a restart of the proxy needs no server node.
- The lifetime of the certificate is the lifetime of the certificates of the host, and never after the end of the
  service.
- `PublishService` reserves the name and the lowest free address (plan 56 §6). A service keeps its address while its
  object exists.

## 6. Names

| The host | The device name of the identity | More names |
|----------|---------------------------------|------------|
| a device of a profile | `<svc>.<device>` (`gitlab.web1.acme.internal`) | names directly in the zone: `zone_names` of the offer, an approval, or the admin (§4.1) |
| a device of a user | `<svc>.<device>.<login>` (`preview.laptop.alice.acme.internal`) | none |

- The subtree below a device name belongs to that device (plan 59 §3.6 already refuses each other owner there).
  Plan 15 gets the rule: a service identity has one more label than its host.
- **A device of a user never gets another name** (question 516): no short name, no name directly in the zone, no
  wildcard, also not with an approval. Reasons: a user with the name `wiki` can collect the passwords of the
  colleagues; a name that goes from one owner to another sends the stored cookies and credentials of the clients to
  the new owner.
- A host gets the name only when it can reach the service (plan 56 §7.4). The TTL is 60 s.
- **An old answer of a cache.** An address is not used again while a certificate with it is valid (plan 15), and
  Nebula admits a peer only with a certificate for the address. A stopped service keeps its object and its address
  for 30 days (§9), so the same name gets the same address again. An old answer thus gives the same service or no
  connection, never another device.
- The function "is this name free" of plan 59 §4 gets the service names and the device names of the identities.
- All web sites of the zone are one site for cookies (plan 59 §6.3). The documentation of the offers says that a
  user with a service can set a cookie for the other web sites of the zone.

## 7. Who reaches a service

### 7.1 Groups

- The groups of a service are destination-only (plan 56 §4): `PutService`, `PutServiceOffer` and each policy change
  enforce it with the checks of plan 56. The admin writes the rule: `allow from group:dev to group:share-dev`.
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
  magrathea service publish -name preview -port 3000 [-backend 127.0.0.1:3000] [-to own,share-dev] [-for 8h]
  magrathea service backend gitlab 443=127.0.0.1:8443        # a service that an admin defined
  magrathea service list | stop <name> | start <name> | remove <name>
  magrathea service allow -ports 3000-3999 -to own -until 2027-01-31 | allow -clear
  ```

- **The backend** is `127.0.0.0/8` or `::1` with a port (technical default, decided by the agent). The agent refuses
  each other address. An option of the service sends the PROXY protocol header version 2 (plan 59 §5).
- **The process:** the unit `magrathea-services` (`magrathea service supervise`, started by a path unit, as the
  bridge) starts one process for each service, with the generic parts of `internal/k8sproxy`. The user has no
  capability, no device and no network namespace. The process reads the keys of its service only.
- **The consent on a device of a user** (question 517): `publish`, `backend`, `start` and `allow` need the new
  polkit action `org.magrathea.agent.service` with the own password of the user (as a grant, plan 47 §6). `stop` and
  `remove` need only `use` (the safe direction). On a device of a profile, the commands are for root.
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
| root on the host, or a person with the device key | answer for the services of the host; publish services inside the offer, up to the quota; with a pre-approval or the password of the user, open the listed local ports | get a name outside the subtree of the device (a profile: outside `zone_names`); get a group outside the offer; reach another host with a service identity |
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
- The churn of addresses: the quota counts the stopped services, and the rate limit of §4.3 applies.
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
- (b) The key statement, the entitlement and `RenewService`; the generic proxy from `internal/k8sproxy`; the unit;
  the local backend; `service backend`. After this step, use 1 operates.
- (c) The request of a device and the offers to a profile. Use 2.
- (d) The frontends of the admin functions, the network document, the VM test, the documentation of the servers.
- (e) Use 3: the offers to groups, `own`, the lifetime, the consent, the pre-approval, the tray and the local web
  GUI; its tests and its documentation.

## 15. Questions

Decided (the owner, 2026-12-19): 514 (all of this plan in release 0.51, with plans 59 and 60), 515 (no change of
MCP: no tool that publishes a service on a device), 516 (a service of a user device has only the name below the
device, §6), 517 (the own password, and a pre-approval, §8), 518 (the device key is the principal; the secure
defaults of an offer, §4.2 and §4.3).

Open: 519 (ADR-0093 Accepted), after the security review of the design.

Decided by the agent (technical defaults): one identity for each service and host, separate tables, the backend only
on the loopback address, TCP only, Linux first, the 30 days of a stopped service, the rate limit, no approval for a
service with only the audience `own`.

## 16. Related

- ADR-0093 (this design, Proposed), ADR-0085, ADR-0090 (the pattern of the second identity and of the offers),
  ADR-0091, ADR-0014, ADR-0020, ADR-0052, ADR-0077.
- IDEA-0054 (promoted to this plan), IDEA-0053 and IDEA-0055 (the identity of the client), IDEA-0031.
