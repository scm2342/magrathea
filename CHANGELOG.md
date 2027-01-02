# Changelog

The changes of each release, the newest first. The short status is in the [README](README.md#status); the findings
of the security reviews and their fixes are in [plan 30](plans/30-security-fixes.md), the roadmap in
[plan 05](plans/05-roadmap.md). There is no promise of compatibility before release 1.0. Each release migrates the
state of the server nodes automatically; an older binary refuses a newer state.

## 0.60.0

Plan 77 (ADR-0104): the identity of the caller from the certificate, without the limit of 2000 callers in the normal
case. Plan 78 (ADR-0106): `magrathea workload run`. Plan 79 (ADR-0105): an external gatekeeper restricts a device. The
security round SR-2027-01-02 found 3 high, 13 medium and 14 low points (S-665 to S-694); all are fixed. Most of them
are in the new functions. In the releases before 0.60 are: the open connections of a device that loses a group (S-694,
S-672, refer to **Security** below), and the time of a signature that had no upper bound (a part of S-691).

**Upgrade:** update all server nodes, one after the other, then the devices, the Kubernetes proxies and the workloads.
The release migrates the state of the server nodes. The gates `services/identity-cert`, `gatekeeper/verdicts` and
`check/fixes-0.60` open when all server nodes have this release. The identity of the caller without the limit starts
approximately 31 days later (the warm-up); until then, each service works as before. Update each host that other hosts
connect to: a host with an older release does not stop the open connections of a device that lost a group.

- **Security (S-691, SR-2027-01-02):** a server node refuses the signature of a voter on an entitlement whose time is
  more than 10 minutes after the entry, after the gate `check/fixes-0.60`; the gate deletes the stored signatures of
  this type. Before, one signature with a time far ahead blocked the later signatures of this voter for the device.
- **Security (S-681):** the tables and the errors of the CLI remove the control characters from the texts of a server
  node.
- `magrathea admin proposer create -out` writes the token before it submits the change: a path that can not be written
  changes nothing (S-678; also the new commands of the gatekeepers).
- The state of the gatekeepers (plan 79, ADR-0105): the operations `CreateGatekeeper`, `SetGatekeeper`,
  `RotateGatekeeperKey`, `PauseGatekeeper`, `ResumeGatekeeper` and `RevokeGatekeeper` after the gate
  `gatekeeper/verdicts`. The creation, the key rotation and each larger power are critical and need an owner as the
  author or an approver, also with one owner. A device has a list of causes of `mg:restricted`: the consent gate and
  each gatekeeper of its scope. A cause comes before the auto-restriction (`mg:new-device`). With a gatekeeper, the
  server nodes accept `mg:restricted` at the API port also without a document. A device in the scope of a gatekeeper can
  not become a gateway, an exit node or the host of a WireGuard bridge. The revocation of a gatekeeper ends its causes
  with the webhook event `alert.gatekeeper_ended`. The proposer and the gatekeeper share one base of machine identities
  (the token `MGP1:` or `MGK1:`; a key is never the key of a device or of another machine identity).
- The verdicts of a gatekeeper (plan 79 step c, ADR-0105): the Connect service `GatekeeperService` (`SetVerdicts`,
  `ListVerdicts`, `ListScope`, `GetGatekeeper`, `GetChain`) for a signed request of a gatekeeper key only, after the
  gate `gatekeeper/verdicts`, with a limit of the calls on each node (120 at once, then one each 30 seconds; of these
  60 `SetVerdicts` at once, then one each minute). A batch of at most 1000 verdicts
  (`restrict` or `ok`, a reason code, a text for the user, an optional end) is signed by the gatekeeper
  (purpose `gatekeeper-verdict`); the state machine of each node checks the key, the network and the time (later than
  the last batch, within 10 minutes of the time of the state) in the new node command `GATEKEEPER_VERDICTS`. `restrict`
  adds the cause of the gatekeeper to a device of its scope; `ok` ends only this cause; a device of the last active
  owner gets no cause (the hourly step tries again); the end of a verdict ends the cause in the step. The state machine
  writes the audit lines (the actor is the gatekeeper, with the kind) and the webhook events `gatekeeper.restricted`
  and `gatekeeper.released`; the audit lines of a proposer have the kind too. `magrathea gatekeeper verdict|sync|
  verdicts|scope|show|chain` is the client with the token (`-token-file`, `MAGRATHEA_GATEKEEPER_TOKEN_FILE` or
  `MAGRATHEA_GATEKEEPER_TOKEN`); it checks each batch on another server node of the token. The page
  `doc/admin/gatekeepers.md`.
- The brake, the mode required and the exemption of a gatekeeper (plan 79 step d, ADR-0105): the new restrictions of
  a gatekeeper have a limit of one hour, a limit of 72 hours (at most half of the scope and 500) and a limit of 1,000
  for all gatekeepers of the network; over a limit they are held (the result `held`, the webhook event
  `alert.gatekeeper_brake`) until the operation `DecideGatekeeperHold` applies (high; over the limit of 72 hours with
  an owner) or drops (low) them. In the mode `required`, a device without a fresh `ok` gets the cause `missing` after
  the grace period; a new device is restricted until its first `ok` (not counted by the brake), with an optional
  grace period after the join; the devices that SCIM or an identity rule adds to the scope count in the brake. A brake
  by a missing verdict stops the mode until `ResumeGatekeeper`. The resume applies the recorded `restrict` entries of
  a pause and starts the deadline of each device again. The hourly step ends an expired gatekeeper as a revoked one,
  gives the alerts `alert.gatekeeper_expiring` (30 and 7 days before) and `alert.gatekeeper_paused` (each day), and
  deletes the causes of devices that left the scope. The operation `ExemptDevice` (medium; its end low) holds all
  gatekeeper causes of a device for at most 7 days; the own device needs a second person; a second exemption in 30
  days gives `alert.gatekeeper_exemption_repeated`. `SetVerdicts` gives the result `superseded` when a later batch
  replaced the entry before the answer (before: `unknown-device`).
- The display of the restrictions (plan 79 step e, ADR-0105): after the gate `gatekeeper/verdicts`, the configuration
  of a device has its causes of a restriction (the documents, a verdict, a missing verdict of the mode required) and the
  notices of the mode required with the deadline (`ConfigBundle.restrictions`; before the gate the configuration does
  not change). `magrathea status` (the lines `Restricted:`), the TUI, the page **This device** of the web GUI and the
  Android app show "restricted by <gatekeeper> since <time>", "Message of <gatekeeper>, not verified: <text>" and
  "Help: <help>"; the tray has the notification `restricted` with only the names of the gatekeepers. The agent reports
  the capability `device/restriction-causes`. The device list of the admins (CLI, web GUI, TUI, MCP; the API field
  `Device.restrictions`) shows the causes, and "the agent can not show the reason to its user" for an older agent. The
  metric `magrathea_consent_restricted_devices` has the label `cause` (`consent`, `gatekeeper`); new metrics
  `magrathea_gatekeeper_braked{gatekeeper}` and `magrathea_gatekeeper_verdicts_total{gatekeeper, result}`, and the
  alert `MagratheaGatekeeperBraked`. Also the metrics `magrathea_gatekeeper_batches_refused_total{gatekeeper, reason}`
  (with a log line for each refused batch), `magrathea_gatekeeper_expires_timestamp_seconds`,
  `magrathea_gatekeeper_paused` and `magrathea_gatekeeper_required_stopped`, and the alerts
  `MagratheaGatekeeperExpiresSoon`, `MagratheaGatekeeperPaused` and `MagratheaGatekeeperRequiredStopped`.
- The admin commands of the gatekeepers (plan 79 step f1, ADR-0105): `magrathea admin gatekeeper create|list|show|set|
  rotate|pause|resume|revoke|held|decide` and `magrathea admin device exempt|unexempt`. `create` and `rotate` make the
  key on the machine of the admin and print the token `MGK1:…` one time (or write it with `-out` into a file of mode
  0600). The defaults of `create`: the mode `verdict`, the brake of one hour 10 or 2 percent of the scope, the brake of
  72 hours 30 or 5 percent, an ok is current for 24 hours with a grace period of 7 days, the expiry after 90 days.
  `set` changes only the given flags. The new admin API `ListGatekeepers` (a read role) gives the settings, the state
  (active, paused, braked, required stopped, revoked, expired), the counts of the brake with their limits, the held
  causes and the exemptions. The runbooks name the commands.
- The gatekeepers in the other admin frontends (plan 79 step f2): the web GUI has the page Gatekeepers (group
  Security) with the gatekeepers, the held causes and the exemptions, the forms "Add a gatekeeper" and "Exempt a
  device", and the actions of each row; the token of "Add a gatekeeper" and "New key" is a download of the result.
  The TUI has the commands in its palette. MCP has `list_gatekeepers` and proposes `set`, `pause`, `resume`,
  `revoke`, `decide`, `exempt` and `unexempt` (not `create` and `rotate`: the token is a secret).
- The destinations for the repair of a gatekeeper (plan 79 step g, ADR-0105 item 9): the settings of a gatekeeper
  have at most 8 destinations (a device or a Kubernetes Service, `tcp` or `udp`, 1 to 8 ports). A device whose causes
  are only causes of gatekeepers reaches the destinations of its gatekeepers (the union) at their ports: the
  destination accepts its certificate name, and the compiler makes no other rule for it. A device with the cause of
  the documents reaches no destination. A destination is never in a scope: a change set that puts a destination into
  a scope is refused (`carries-traffic`). A new destination, port or protocol is critical with an owner.
- The presence for a gatekeeper (plan 79 step g, ADR-0105 item 10): `ListPresence` of `GatekeeperService` and
  `magrathea gatekeeper presence` give, for each device of the scope, the newest time when a server node saw it,
  rounded down to 5 minutes; only with the right `presence` of the gatekeeper and the view of the connected devices on
  (else `PermissionDenied`). `magrathea gatekeeper show` shows the right. The generated privacy notice names the
  gatekeepers (their verdicts and the data of their scope) and the ones that read the presence; the privacy page too.
- The presence and the destinations in the admin frontends (plan 79 step g): `-presence` and `-destination
  <device>:<tcp|udp>/<ports>` (or `<cluster>/<namespace>/<service>:...`; repeated; `none` removes all) of `magrathea
  admin gatekeeper create|set`, the check box and the field in the web GUI, the inputs `presence` and `destinations` of
  the MCP tool `propose_gatekeeper_set`. `ListGatekeepers` gives the destinations with their names
  (`destination_names`); `show`, the web GUI and `list_gatekeepers` show them. A change of the settings removes the
  destinations whose device is revoked or whose Service is removed.
- The proof of the device ID (plan 79 step h, ADR-0105 item 11): after the gate `gatekeeper/verdicts`, each voter
  signs the key of each active device in the scope of an active gatekeeper (the purpose `device-key`, in the field
  `device_keys` of `SignEntitlements`; migration 98, the table `device_key_signatures`). `magrathea device prove`
  (Linux, macOS, Windows, OpenBSD and FreeBSD; not Android) signs a proof `MGD1:…` for another system (the audience)
  with its data and nonce; the first proof for an audience needs the consent of the user (the polkit actions
  `org.magrathea.agent.prove` and `prove-other`), `-forget` withdraws it. `magrathea gatekeeper verify-proof` and the
  new Go package `pkg/deviceproof` verify a proof offline: the chain to the pin (the longest chain), the statements of
  a majority of the voters, the device signature, the network, the audience, the data, the time and the nonce. The
  device API has `GetOwnKeyStatements`; the local API has `ProveDevice` and `ForgetProofAudience`.
- `magrathea workload run` (Linux; in `magrathea` and in the minimal build `magrathea-agent`) runs an instance of a
  workload class for each executable, also a shell script: one process (the handler) for each connection of one port,
  as inetd does, with the identity of the caller in `MAGRATHEA_IDENTITY`, `MAGRATHEA_KIND`, `MAGRATHEA_LOGIN` and
  `MAGRATHEA_DEVICE`. The handler gets no secret (environment, arguments, descriptors), no capabilities and
  `no_new_privs`; the limits `-max-handlers` (32), `-max-handlers-per-caller` (8) and `-timeout` (30 s); a handler stops
  when the identity of its caller changes; `-handler-user` gives the handlers a separate user (without it, a warning:
  the handlers can read the key directory). `magrathea workload leave` removes the device of an instance and its
  keys. No change of the server nodes: for them, the command is an instance of the library with the version of
  `magrathea` (plan 78, ADR-0106).
- The identity of the caller that waits for the limit (more than 2000 callers: the host gets no table, each caller is
  `unknown`) has signals: the metrics `magrathea_identity_callers`, `magrathea_identity_callers_max` and
  `magrathea_identity_waiting`, the alerts `MagratheaIdentityCallerLimit` and `MagratheaIdentityCallersNearLimit` with
  a runbook, the webhook event `alert.identity_limit` (after the gate `check/fixes-0.60`: all server nodes with this
  release), and a warning in the review of a change set that gives a service identity, a Kubernetes Service or a
  workload class 80 % of the limit or more. Before, only the admin lists showed it, and new devices alone could remove
  the identity for all callers without a signal.
- The identity of the caller for the services of devices has the mode `certificate` (plan 77, ADR-0104): the proxy
  takes the identity of a caller without a row from the certificate of the tunnel, and the host gets rows only for
  the callers whose rights became smaller (until their old certificates end), the server nodes, the unmanaged devices
  and the gateways. Thus the limit of 2000 rows does not stop the identity in a large network. A host gets the mode
  only with the feature of the gate `services/identity-cert` (all server nodes with this release), the capability
  `device/service-identity-cert` of its agent (this release) and after a warm-up: approximately 31 days plus the
  longest lifetime of a certificate of a device with an agent, after the gate (a restore starts a new warm-up). Until
  then the hosts keep the table, and a service over the limit stays `unknown`. A network with only unmanaged devices
  gets no gain. The option `identity: strict` of a service and of an offer keeps the table (with the key of each
  caller); the review refuses a change that gives a strict service more callers than the limit. MCP shows the mode,
  its reason and the end of the warm-up.
- The Kubernetes proxy and the workload library have the mode `certificate` too (plan 77 step d): both report the
  capability `device/service-identity-cert`, and the server nodes give them the mode under the same conditions. The
  proxy stores its configuration always in the mode `table` without rows, so a restart without a server node gives
  `unknown` for each caller. `identity: strict` of a workload class (`identity_strict` of `PutWorkloadClass`) and of a
  namespace entry (`identity-strict=<service>,…`; an entry without the option keeps its value) keep the table. In the
  mode `certificate` the review of a Kubernetes Service counts the rows and only warns; it refuses a strict Service
  over the limit. MCP `list_k8s_clusters` and `list_workload_classes` show the mode and the option.
- The identity epoch (plan 77 step e, ADR-0104 item 5): when the rows of a service in the mode `certificate` are more
  than the limit after a removal of a group from many devices, the leader starts an epoch of the group (the new raft
  command `START_IDENTITY_EPOCH`; the state machine accepts it only with 500 reductions of the group after its last
  epoch, or with the most reductions when more than 1,000 subjects have one, and at most once an hour for each
  group). Each device with an agent that keeps the group gets the system group `mg:epoch-<n>` and renews within 10
  minutes; one entry of the configuration replaces the rows of the group. A reduction of many whole devices gets no
  epoch: the identity waits until the rows end. The issue log accepts a missing or lower epoch, and records a higher
  one as an anomaly. Fix: on the path of the certificate, the rule of the group of an epoch entry admitted a
  certificate without the epoch (the caller got its device and login).
- The option `identity: strict` in the network document (plan 77 step f): the key `identityStrict` of a service, an
  offer, a workload class and a namespace entry of a cluster, in the export, the plan and the proposal. A document
  with the key needs the gate `services/identity-cert`. Fix: the plan of a document that changed a strict object
  wrote it without the option, and thus turned `identity: strict` off.
- The mode of the identity of the caller and `identity: strict` in the frontends (plan 77 step f): the flag
  `-identity-strict` of `magrathea admin service put` and `offer` (a change without it keeps the value) and
  `-identity-strict on|off` of `magrathea admin workload class put`; the TUI has them in its palette; the web GUI has
  the option in the forms of a service, an offer and a workload class. The lists of the CLI, the web GUI and the TUI
  show the option and the mode after the state of the identity, for example `on (active; mode certificate)` or
  `on (active; mode table: waits for the warm-up until <time>)`. `identity: strict` without the option `identity`
  is now an error of the frontend, not of the review. Fix: in the web GUI, the state of a service identity or a
  Kubernetes Service with notes was one long badge that the table cut; now the badge has only the state, and a
  service identity has its notes in the column of the details.
- **Security:** a device that loses a group also loses its open connections (Nebula patches 0004 and 0005). Before, a
  peer refused new connections after the certificate of the device changed, but an open connection continued until it
  ended. This applied to each loss of a group: a restriction or a removal from a group. Each device and server node
  needs the new release for its own inbound connections. A limit stays: a connection without a packet for 12 minutes
  after the change can start again when the host of the service sends first; strict outbound prevents it. The VM test
  `gatekeeper` found it; it tests the nine acceptance criteria of the gatekeeper.
- The review names a user as the policy does: `user:alice gets tcp/22 on 3 hosts` (it showed the group of the
  certificate, `group:u:alice`). The effects hash does not change.
- **Fixed (`magrathea up`):** after a time off that was longer than the lifetime of the certificate (approximately one
  day with the defaults), `magrathea up` ended with "nebula certificate for this host is expired", and the device could
  not come back. Now the agent starts without Nebula and takes the bootstrap certificate; then Nebula starts.
- **Fixed:** a data directory with `#`, `?` or `%` in its path: SQLite ended the name at this character, so the
  databases of a node had the same file or did not open. The default directories are not affected.

## 0.59.0

Plan 75 (ADR-0103): the local diagnostic capture. Plan 74: the readers of the signed identity refuse the old format.
The fixes of the security round SR-2026-12-29b (S-652 to S-664: 4 medium, 9 low) are in the new functions, except
S-654.

**Upgrade:** update all server nodes, one after the other, then the devices. The state has no migration in this
release. The gate `check/fixes-0.59` opens when all server nodes have this release. Before the backends of a signed
identity get the library or the sidecar of 0.59, all proxies (the server nodes, the Kubernetes proxies and the devices
with signed backends) must have 0.58 or later (refer to the break below).

- Security (S-654, SR-2026-12-29b): the revocation of an instance of a workload class also revokes the class token
  that enrolled it (after the gate `check/fixes-0.59`). Before, a token with uses left and without a fixed name could
  enroll the same instance again. The revocation names the other instances of that token in a warning.
- Two logins of the owner on a device in the same millisecond both confirm it (the second one was "refused" before).

- The user of a device can record much data of the device into one file on the device for up to 24 hours: the log of
  the agent and of Nebula at the level debug, the events of the network, the DNS queries with their names, the new
  tunnels, snapshots and the metrics (`magrathea debug capture`; the web GUI of the device; the Android app, with
  logcat at the level debug during the capture). The file never goes to the server nodes; at most 64 MiB. The client
  setting `debug.capture` (`allow` or `deny`, an admin can lock it; the gate: all server nodes with 0.59) refuses a
  capture. `magrathea status`, the tray, the TUI and the app show a running capture.
- A break (plan 74): a reader of the signed identity header (the Go package, the sidecar, the C library) refuses the
  value with `"v":2` of a proxy of release 0.57 or older (`bad-header`; the Go package and the sidecar give the hint
  to update the proxy, the C library only the code `MAGRATHEA_SERVICEID_ERR_BAD_HEADER`). Update the server nodes, the
  Kubernetes proxies and the devices with signed backends to 0.58 or later before the backends.
- The agent takes the name of the signed identity only from the bundle field `identity_name`. The server nodes write
  it only when the gate `check/fixes-0.58` is open (all server nodes with 0.58 or later): before that, the services
  of an agent of 0.59 have no signed identity. The server nodes still write the old field `signed_service` for the
  agents of 0.58.

## 0.58.0

Plan 73 (ADR-0102): dark services, the workload classes and the C library `libmagrathea-embed`. Plan 74: one format
of the identity of the caller on all transports (breaking changes for the backends: the order of the update is in the
lines below). The fixes of the security round SR-2026-12-29 (S-622 to S-651: 1 high, 12 medium, 17 low) are in the new
functions, except S-622.

**Upgrade:** update all server nodes, one after the other, and the backends that read the identity of the caller in
the same maintenance window (a mix of the versions is not supported; refer to the order below), then the devices.
The migration of the state has no way back: a binary of 0.57 refuses the new state. Make a backup first. The gate
`check/fixes-0.58` opens when all server nodes have this release; then the bundles get the new fields.

- Security (S-622, SR-2026-12-29): the agent, the Kubernetes proxy and the library check each renewed certificate (it
  parses, it has the key of the device and a CA of the network, and it is valid now). A false answer of one server node
  goes to the next node, and does not replace the valid certificate.
- The value of a join token or of a token of a workload class that a frontend made on this device is removed when the
  server refuses the operation (not when the result is not known).

- Android: when the exit node is not reachable for 30 seconds and there is no kill switch, the traffic and the names go
  directly, as on Linux. They go through the exit node again when it is reachable. The tab "Home" says it.
- The status of all frontends says when the traffic goes directly because the exit node is not reachable (Linux and
  Android).
- Diagnosis reports: a device gets only the hosts that the policy gives to it (after the update of all server nodes); a
  server node drops a peer that the policy does not give; a removed server node deletes its identified values; only the
  users of a device under the reporting grant see who can read the values; a grant that became narrower does not stop the
  reports.
- A server node that does not answer delays the statements of the debug sessions of an admin less.
- **Changed (the identity of the caller on a unix socket):** the field `service` is `<service>.<device>`
  (`gitlab.web1`), as in the signed header, not only `<service>`. A backend that compares the field (the C library in
  the mode UNIX, `policy_set_service`, or an own reader) must change its value. The value comes from a server node of
  this release: with an older server node, a unix socket still gets `<service>`.
- **Changed (the signed header; a break):** the value of the TLV `0xE0` has `"v":1` on each transport, also in the
  signed header; the TLV `0xE1` marks a signed header. A reader of a unix socket refuses a header with `0xE1`. The
  signed header is not compatible with release 0.57 or older: a reader of release 0.57 refuses it, and a mix of the
  versions is not supported.
- **Changed (the readers of a unix socket fail closed):** the Go functions `serviceid.Listen` and
  `serviceid.FileListener` take a `serviceid.Policy` (the uid of the sender, the network and the service) and close a
  connection with a header for another network or service. The C library in the mode UNIX needs
  `magrathea_serviceid_policy_set_sender_uid`: without it the policy is not complete; `accept` and `read` check the
  sender. `magrathea services identity` shows the values also for a port with a unix socket.
- **The order of the update for the three changes above:** the server nodes, the proxies of the Kubernetes Services
  and the backends (the Go package, the sidecar, the C library) together, in one maintenance window: until all of them
  have this release, a signed identity can be refused. Then the agents of the hosts of the services. A backend that
  compares the field `service` of a unix socket accepts both values during the update (`<service>` and
  `<service>.<device>`), or changes its value together with the agent of its host.
- New: workload classes for applications with Nebula inside (the library
  `libmagrathea-embed`): `magrathea admin workload class` and `magrathea admin workload token`, the page Workloads of
  the web GUI, the MCP tools `list_workload_classes` and `propose_workload_*`, and the type `workloadClasses` of the
  network document. The metrics `magrathea_workload_*` and the alerts `MagratheaWorkloadClassFull` and
  `MagratheaWorkloadTokenUsedUp`.
- New: the C library `libmagrathea-embed` (the tarballs for amd64 and arm64 and an SBOM): Nebula and the client of
  a workload class in the process of an application, with the connections as socket pairs and the identity of the
  caller as JSON (`doc/admin/workload-library.md`).
- New: the join text of a workload class with a Kubernetes ServiceAccount (`magrathea admin workload class join`,
  "Download the join text" in the web GUI, the MCP tool `get_workload_class_join_text`): it has no token, and the
  instances enroll with their ServiceAccount token. The agent of a device refuses the join text of a class.
- New: `magrathea_serviceid_identity_json` of the C library gives the identity as the JSON of the TLV `0xE0`.
- New: the lists of the admins show the effective identity of the caller of each service identity and each workload
  class with the words of the Kubernetes Services: `off`, `on (active)` or `on (waits: <reason>)` (the CLI, the web
  GUI, MCP `identity_state`). A table of the callers has at most 2000 rows for each kind: with more callers, a service
  of a device gets no table, and its state shows `waits`.
- The proxies of the services of devices and of Kubernetes Services send a TCP keepalive after 5 minutes of silence
  on each connection (Nebula patch 0003): an idle connection does not stop at the end of the conntrack entry
  (12 minutes).
- New: `signed.Listen` gives a TCP listener the verification of the signed header, and `serviceid.From` gives the
  identity on both transports.
- The help of `-identity` and the schema of the network document said that only a backend on a unix socket gets the
  identity; a backend `signed:<address>` gets it too.
- Docs (S-621): TLS with only a server certificate does not protect the identity of the caller on the path between the
  proxy and the backend; a client authentication does.

## 0.57.0

Plan 70: the fixes of the external assessment of 2026-12-27 (S-589 to S-607), with new limits of the API and a limit of
the devices of a user. Plan 71 (ADR-0101): the signed identity of the caller for a TCP backend of a service of a
device. The fixes of the security round SR-2026-12-28 (S-608 to S-619: 2 high, 4 medium, 6 low) are in the lines below,
also S-620.

**Upgrade:** update all server nodes first, one after the other, then the devices. The migration of the state has no way
back: a binary of 0.56 refuses the new state. Make a backup first. Look for users with 20 or more devices before the
update (`magrathea admin device list`): they get no new device until you change their limit.

- Security (S-589, high): a client without credentials could hold many slow requests on the API port, until the memory
  or the file descriptors of a server node were used. Now the body of a request has a deadline, the requests before the
  authentication have a memory limit (also for each source), and the connections have a limit for all sources that
  does not stop the other server nodes and the devices in the overlay (S-608). An IPv6 /64 network is one source.
- Security (S-590): the log lines of refused requests are short and at most one each 10 seconds for one source; the new
  counter `magrathea_api_refused_total` counts them, with the alert `MagratheaApiOverload`.
- Security (S-591): a server node whose clock went back does not renew certificates from an old state.
- Security (S-592): the state keeps a certificate in the issue log for only 7 days after its end (the newest of each
  device and node stays), when all server nodes have this release. New metrics show the size of the data directory and
  the free space (`magrathea_state_bytes`, `magrathea_state_free_bytes`, `magrathea_state_disk_bytes`), with the alert
  `MagratheaStateDiskLow`.
- Security (S-606): a user can have at most 20 devices (`devices.max_per_user`). **This applies also to a network that
  is there now**, when all server nodes have this release: the devices that are there stay, and a new device of a user
  with 20 or more devices is refused. `magrathea admin device limit <number>|off` changes the default, and `magrathea
  admin user device-limit <login> <number>|off|inherit` sets the value of one user (also in the web GUI, the TUI and
  MCP; the default is in the network document, `maxDevicesPerUser`). A user with 40 revoked devices (or two times the
  limit) whose certificates did not end gets no new device until then (S-609): their addresses are not free yet.
- The identity of the caller for a backend on a TCP port of a service of a device: `magrathea services backend
  <service> <port>=signed:127.0.0.1:<port>` gives the backend the signed header that Kubernetes Services have. It is
  for a backend that can not use a unix socket, for example in a container; the backend must verify the signature.
  `magrathea services identity <service>` prints the values for the verifier, and the agent writes the manifest chain
  to `/var/lib/magrathea-identity`. It needs all server nodes with this release. Before a downgrade of a host, set
  such a port to another backend.
- The verifier of the signed identity (`pkg/serviceid/signed`, the C library) has two new checks, for a backend on the
  host of the proxy: the destinations of the header and the start of the backend. For a source on a loopback address,
  both are necessary: the verifier refuses a header without them (S-615), and a header is valid only once. A policy for
  Kubernetes does not change. The sidecar `magrathea-serviceid` sets both itself when it listens on a loopback address
  (S-613).
- S-593: a server node applies changes during the calculation of the state hash of a checkpoint; only the copy of the
  state stops them. The new metric `magrathea_raft_checkpoint_seconds{part}` shows both times.
- Security (S-595): the signer keeps the full manifest chain (`manifest-chain.pb`) and verifies it from the network
  fingerprint at each use. It removes the file `manifest.pb` of an older release after the first verified chain.
- S-596, S-601, S-602: metrics and alerts for the certificate of a server node (`magrathea_node_cert_expiry_seconds`),
  the newest and the failed checkpoints, and the refused snapshots; an old node that refuses the snapshot of a newer
  release says "upgrade this node". A runbook for a signer that does not run, with the time until the certificates end.
- Security hardening: `/readyz` on the API port gives no reason (S-597); MCP cleans the names of users and the
  descriptions of groups (S-598); only the user of the server process can read the databases of a server node (S-599);
  the agent logs a refused call on its socket (S-600, S-614); the devshell replaces an old copy of Nebula (S-604).
- S-607: after a rotation of the keys of a server node, a Kubernetes proxy that got no answer tries again after 1
  minute, not after 10 minutes, for the new statement of its signing key; until then, the backends with the identity of
  the caller refuse the connections.
- Security (S-611): after a new device key of a host, the agent makes new keys for the services of the host also when it
  did not start again since the last record. Before, it could record the old Nebula key again. After the
  update, the next key rotation of the host gives new keys to its services.
- S-594: `magrathea server recover -from-backup` warns that the revocations after the time of the backup are not in the
  restored state; a runbook has the steps after a restore. S-603: the docs say how to close the peer port of the edge.
- S-620 (Android): when Nebula does not start after a change of the VPN configuration, the app stops the VPN and shows
  the error. Before, it showed "connected", and no name resolved.
- The release tool: `release publish` makes the GitHub release again when only a draft of it exists.

## 0.56.0

Plan 69 (ADR-0100): the server process encrypts its key files (the credential key, the share key, the Nebula key of
the node and the keys of its bridges) with wrapping keys in systemd credentials. Also: the size limit of the Nebula log
of `magrathea up`, a fix of the long-poll of the agent, `serviceid.FileListener`, diagrams in the documentation, and
two options of the release tool. The fixes of the security round SR-2026-12-26b are at the end.

**Upgrade:** update the server nodes one after the other, then the devices. The first start of 0.56 encrypts the key
files of a server node: there is **no downgrade** (a binary of 0.55 or older can not read them). Make a backup first.
No change of the state and no feature gate. A node that you installed by hand needs `sudo magrathea install -server`
again (the new unit `magrathea-server-key`).

- `pkg/serviceid`: `FileListener` gives the check of `Listen` to a unix socket listener of the caller, for example a
  socket of a systemd socket unit. Thus a Go backend that does not run as root can check the identity on a host that
  root joined. A compatible addition to the API version 0.
- **Changed files (server nodes; ADR-0100, S-571):** the server process encrypts its key files with two wrapping keys
  in systemd credentials: `credential.key`, `credential-share.key`, `nebula.key` and the keys of the WireGuard
  bridges of the node are now `keys/<name>.enc` in `/var/lib/magrathea-server`. The new unit `magrathea-server-key`
  (`magrathea server -make-wrapping-keys`, root, once) makes `server-key.cred` and `server-nebula-key.cred` (sealed
  with the TPM when the host has one); the units `magrathea-server`, `magrathea-server-nebula` and
  `magrathea-server-wgbridge` load them. The first start encrypts the plain files of an older node and of `server
  init`, `server join` and `server recover -from-backup`. On OpenBSD and FreeBSD the wrapping keys are files in
  `/var/db/magrathea-server-keys/`. The node reports the weaker protection of the signer and of the server process,
  and the warnings of `admin node list` name the keys of the node. **No downgrade:** a binary of 0.55 or older can not
  read the encrypted files and stops. A server node does not start without its wrapping keys; `magrathea server run
  -allow-plain-keys` starts with plain files (a lab, an emergency). A node that you installed by hand: run `sudo
  magrathea install -server` again after the update. When the disks or the backups of your server nodes were not
  encrypted, replace each credential node after the update: a new credential key alone does not protect against an old
  copy, because the share key of the node stays the same
  ([Server nodes](doc/admin/server-nodes.md#the-upgrade-of-a-node-from-055-or-older-the-encrypted-key-files)).
- `magrathea up` limits `nebula.log` to 5 MB and keeps one old file `nebula.log.1.gz`; after a failed start of
  Nebula, it shows the new lines of the log (S-573).
- The agent: the normal end of a long-poll does not try the next address of the server nodes, and the log of an error
  names the error of each address.
- The release tool: `release all -ask-passwords` asks for the passwords of the three release keys at the start and
  checks each one; `release all -yes` answers yes to each question of the tool.
- The documentation has diagrams (Mermaid) where two or more parts work together: the services of a device, the
  identity of the caller, Kubernetes Services, the trust and the control of the network, and other flows and paths.
  GitHub and Forgejo draw them; `magrathea docs` and MCP show their source text. The check `doc-diagrams` renders each
  one, and a Go test checks their format.

The security round SR-2026-12-26b (plan 30; no critical, 1 high, 5 medium, 9 low; all fixed in 0.56):

- Docs (S-574, high): the upgrade notes said that a new credential key makes an old plain copy of a node useless. It
  does not: the new key is sealed to the share keys of the credential nodes, which stay the same. The notes now say to
  replace each credential node, and that the secrets of an old copy of the state stay readable.
- Security (S-575; OpenBSD and FreeBSD, releases 0.48 to 0.55 for the signer): the root supervisor changed the owner of
  a new wrapping key by its name, in a folder of the service user. It now sets the owner on the descriptor before the
  rename, and reads `nebula-key` without a link and without a block.
- Fix (S-576): `magrathea server -dir <dir> <command>` ignored `-dir` and used the default data directory; it is now a
  usage error (`-dir` goes after the command).
- Fix (S-579): the unit `magrathea-signer-key` has the sandbox of the other key units.
- Fix (S-580): each credential sealed with the TPM binds to no PCR (`--tpm2-pcrs=`); an older systemd bound it to the
  Secure Boot state by default.
- Fix (S-581): a node reports the key protection `none` while plain key files wait for its Nebula.
- Fix (S-582, S-583): a local timeout is not the end of the long-poll of the node; the frontends show the error of the
  last address, not the list.
- Fix (S-584): `release all -ask-passwords` gives the keystore password to `keytool` on a pipe, and stops the
  gpg-agent of the release key at the end.
- Docs (S-577, S-578, S-585, S-586, S-587): the order of two diagrams, the runbook of the lost wrapping keys (the
  sign of systemd, the quorum, the only credential node), the log names of `up`, the relay check of the agent, five
  diagram labels.
- Fix (S-588, a find of the fuzz check): the reader of CA certificates refuses a DNS name constraint that
  `crypto/x509` refuses (a control character, an empty label).

## 0.55.0

Plan 68 (ADR-0099): the network access limit. An admin can make the users log in again after some hours: the
confirmation limit of a user device can be as short as 1 hour, also on a group. The server nodes give no certificate
of a device after the due time of its confirmation, so a lost device that nobody revoked loses its network access at
the end of the limit. The users see the end of their network access in each frontend. Also a fix of the live paths
(old relays). The fixes of the security round SR-2026-12-26 are at the end.

**Upgrade:** update all server nodes first, then the devices. The new state needs release 0.55 on all server nodes
(**changed state:** migration 90; an older binary refuses the new state). The new rules of the limits start with the
feature gate `check/session-limit`, when all server nodes have release 0.55 (`magrathea admin feature list`, the web
GUI, the TUI, MCP). Before the gate, the limits keep the rules of 0.54. An older agent works with a short limit (the
end is in the certificate), but it shows only the old texts and ignores `connection.end_session`. The defaults do not
change (user devices: idle 30 days, confirmation 180 days).

- **Changed (all confirmation limits):** after the gate, no certificate of a device is valid after the due time of
  its confirmation: the operational certificate, and the certificates of the bridges and services of the device and
  of a Kubernetes proxy with a limit of its profile. The tunnels end at the due time, not up to one operational
  lifetime later. The server nodes refuse a new operational certificate in the last 10 minutes before the due time.
  The bootstrap certificate stays: the device reaches the server nodes and the login.
- **Changed (the minimum):** the confirmation limit of a user device (on the network, a group, a user or a device) is
  at least 1 hour (was 7 days and two operational lifetimes), and it can be shorter than the idle limit; then the idle
  limit has no effect. Service devices keep the old minimum and rules. The values accept hours (`-confirm 8h`).
- The group layer for user devices: `magrathea admin group idle <group> [-idle <d>] [-confirm <d>]`, the form "Set
  the limits" on the group page of the web GUI, the key `c` on a group in the TUI, the MCP tool `propose_group_idle`,
  the keys `idle` and `confirm` of a group in the network document. The layers of a user device: the device, the user,
  the groups of the owner, the network. Only the active memberships count; of more groups, the shortest duration
  applies. `admin group list`, `admin user idle`, the user list of the web GUI, the TUI and MCP show the effective
  limits and their layer.
- The review of a change of a limit: a change that makes the effective limit of a user device longer is high on each
  layer (also through the groups); the review names the effect after one operational lifetime, the dependency on the
  quorum, the user devices without a login on the device, the unmanaged devices of the users, the IdPs without
  `auth_time`, the devices of IdP users with the kill switch, and the WireGuard bridges, exit nodes and gateways on the
  user devices. A change that makes a due time earlier gives each device at least the warning time (1/4 of the limit,
  at most 14 days). A short limit (24 hours or shorter) for a user without a password, a passkey or an IdP account is
  refused, unless the user or the device has an own value.
- The texts for users say "network access" for a limit of 24 hours or shorter: "Network access until 17:30. Log in
  to continue." and "Network access ended. Log in to connect again." `magrathea status`, the TUI, the web GUI (Account,
  "This device", the device page), the tray, NetworkManager and the Android app (the Home card, the notifications,
  the login on Account) show the state and "Log in", also while the login session is valid. The device warns in the
  last quarter of the limit, at most 14 days before the due time. **Changed output:** the line of `magrathea status`
  is "Access:" (was "Confirm:").
- A login on the device gives the result of the confirmation (`confirmed`, `not-necessary` or `failed` with the
  reason, for example "no quorum") and renews at once (the local call `RenewNow`). A confirmation needs the Raft
  quorum. After a refusal, the agent asks again at most each 10 minutes, and at once after a login.
- **Changed (IdP logins):** with a short limit, a login through an IdP asks the IdP for a fresh authentication
  (`max_age`; the flows `web` and `device` also `prompt=login`), and the node checks `auth_time`. The network access
  starts at `auth_time`. An IdP that does not give a fresh `auth_time` can not confirm; `magrathea login -idp` asks
  once again with `prompt=login`. A join through an IdP with a short limit needs a fresh `auth_time` too, else the
  server nodes refuse it. `admin idp list` names the users whose IdP sent no `auth_time`. A join token for a user
  with a short limit needs a step-up.
- The client setting `connection.end_session` (default `off`, the admin can lock it): with a short limit, an explicit
  disconnect ends the network access, and the next connect needs a login. It is not a control: a modified client
  keeps its certificate until the due time.
- **Changed (WireGuard peers):** after the gate, an active peer of a user ends with the network access of its owner
  (its last creation, approval or renewal plus the effective confirmation limit). A renewal starts it again: "Renew
  all my peers" (`magrathea wireguard renew -all`, the web GUI, the TUI, MCP `propose_wireguard_peer` with
  `renew_all`) with one step-up. A peer of a profile has no network access limit.
- **Changed (the tray):** the event `network-access` replaces `confirm`; a saved switch of `confirm` applies to
  `network-access`. The first line of the menu shows the network access; "Renew all my WireGuard peers…" opens the
  page WireGuard.
- Monitoring: `magrathea_device_idle{kind="access-ended"}`, `magrathea_device_confirmations_total{result, reason}`,
  `magrathea_device_limit_longer_total{by}`, the result `limit` of `magrathea_renewals_total`; the audit events
  `device.limit_longer` and `idp.auth_time`, and `device.idle` once for each network access of a short limit; the
  alert rules `MagratheaLimitLonger` and `MagratheaIdpAuthTime`; the webhook events `alert.limit_longer` and
  `alert.idp_auth_time`. `admin device list -state short-limit` lists the devices with a short limit;
  `-state waiting` does not count an ended network access.
- **Changed API:** `RenewResponse` (`confirm_limit_ms`, `confirm_layer`, `owner_login`), the local
  `GetStatusResponse` (the limit, its layer, the reason and time of a refusal, the mark of `connection.end_session`),
  the local call `RenewNow`, `apiv1.Group` (`idle_ms`, `confirm_ms`), `apiv1.User` (the effective limits),
  `apiv1.Idp` (the users without `auth_time`), the result of the confirmation in `LoginResponse` and
  `CompleteOidcLoginResponse`, `BeginOidcLoginRequest.prompt_login`, `BeginOidcEnrollRequest.prompt_login`;
  **changed Raft commands:** `SetIdleLimit` with a group subject (after the gate), `ConfirmDeviceLogin.auth_ms`,
  `EnrollOidcDevice` with `oidc_begun_ms` and `prompt_login`.
- The documentation: "A short limit: a login each work day" in `doc/admin/devices.md`, "Your network access" in
  `doc/user/daily-use.md`, the runbooks for the loss of the quorum and an IdP that does not answer. The network
  access in the Android app, the TUI, the web GUI, the tray, and on macOS, Windows, OpenBSD and FreeBSD is not tested
  with a real end (the docs mark these parts).
- Fix: the web GUI (Advanced, and "Set the limits" of a device, a user or a profile) refused its own values of the
  idle and confirmation limits ("30 days"); a change of one limit failed. The limits now also accept "30 days" and
  "2 days 3 h" in the CLI and MCP.
- Fix: the live paths showed a pair as "via <server node> (should be direct)" after the pair made a direct tunnel
  (Nebula keeps the relay entry). When a device of the pair reports a direct tunnel, the list and the graph do not
  show the old relay. A device does not show "relay for 1 peers" in `status -peers` any more.
- Fix (release 0.54): the completion of the CLI on Windows gave values of flags that the command does not have there;
  a test of the labels failed in a source tree without `mobile/`. The Windows test found both.
- The web GUI review of the new screens: a failed confirmation after a login is a warning; the network access of this
  device in the style of its state; the effective limits in Users; the times of a review in the local time (the CLI
  and MCP keep UTC); a short form of the limits in the user list.

The security round SR-2026-12-26 (plan 30; no critical, 1 high, 7 medium, 18 low; all fixed in 0.55):

- Security (S-545, high; releases 0.21 to 0.54): a new login through an IdP gave a step-up of 10 minutes without a
  check of `auth_time`. A person at an unlocked device with a live IdP session got a step-up without credentials (for
  example a join token for an own device). **Changed:** a new IdP login gives the step-up only with a fresh
  `auth_time` (at or after the begin of the login), as the explicit step-up; an IdP without `auth_time` gives no
  step-up.
- Fix (S-546): with a limit of more than 24 hours, an IdP login confirms at the time of the login, as before.
- Fix (S-547): `inherit` on a user or a device under a longer layer is high when the effective limit gets longer.
- Fix (S-548, S-549, S-550, S-555, S-557): the agent takes at most one `RenewNow` of the socket in 30 seconds and does
  not stop the check of a new configuration for it; a login without a confirmation result clears the mark of
  `connection.end_session`, and the mark applies only with the setting and a short limit; a key rotation obeys the
  mark; a refusal time in the future counts as now.
- Fix (S-551, S-560): the review of a short limit names the devices of IdP users with the kill switch (the browser can
  not reach the IdP after the end) and the bridges, exit nodes and gateways on user devices.
- Fix (S-552, S-567): `MagratheaFleetValidityLow` and `MagratheaRenewalFailures` do not fire for a refusal by the
  limits or a capped certificate; the new alert rules and webhook events above.
- Fix (S-553, S-554, S-556, S-559, S-565, S-568): the rejection texts before the gate are the texts of 0.54; a
  refusal by the limits has its own rate limit for each device; "no server node answers" only after failed tries
  after the end; SCIM and the IdP refresh compute the limits only of the affected users; `device.idle` once for each
  network access; `ParseDuration` refuses a value above the maximum.
- Security (S-558): the Android app opens only the screen Account from another app.
- Docs (S-561 to S-564, S-566, S-569, S-570): the warning time, the refused IdP join, the count of `admin idp list`,
  the keys `idle` and `confirm` in the network document, the parts that are not tested, the runbooks for "all users
  lose their access" (keep a path outside the overlay; the way back after the outage).

## 0.54.0

Plan 66 (ADR-0097, ADR-0098): the identity of the caller for the backend of a Kubernetes Service (a signed header of
the proxy, the verifying sidecar `magrathea-serviceid`) and the C library `libmagrathea-serviceid`. Plan 67, the
second usability round: the same terms and errors in each frontend, and the frontends work when no server node
answers. The fixes of the security round SR-2026-12-25 are at the end.

- **Changed MCP lists:** `list_devices` gives the devices in the state `current` by default, at most 200 (`limit`,
  up to 2000), with `total` and `truncated`, and the filters `state`, `owner`, `group` and `name`; `list_users` and
  `list_groups` have `name` and `limit`; `audit` has `limit` (default 100), `action`, `actor`, `target` and `chain`;
  `list_proposals` has a `state` filter. `device_status` gives the notice of the state, the verification code and the
  network fingerprint.
- Web GUI: a list page has at most 100 rows with links to the next page; a long list gives the actions of a row on
  request; an update that has no change does not change the page; an idle page asks the server nodes at most 2 times
  in a minute, a hidden page not at all. A critical change without a second approver needs its name typed.
- Web GUI, the review page: the button names the action ("Cancel", "Revoke", "Propose" when a second approver must
  approve), it is red for each change of risk high or critical, and "Back" closes the review. The reviews of groups,
  users and IdP values show the old and the new values; an offline-root command has all fields of the form. Durations
  have one form ("2 days 3 h"), and each duration field accepts days ("30d"). The tables keep the actions column in
  view at 1024 px and show cards on a phone; the lines of the topology drawing do not cross the group boxes.
- TUI: the step-up for each change (the change set is signed first, nothing is sent before the step-up); a long
  action shows its progress and blocks the keys; `e` gives a list of the exit nodes, `C` asks before a disconnect;
  a mode for a small terminal and an ASCII mode (`MAGRATHEA_TUI_ASCII=1`, on for `TERM=linux`); an idle TUI asks the
  server nodes at most 2 times in a minute; `u` resets a setting, `o` opens the logs, `q` goes back.
- The tray: the state "no agent", a mark for the lines that need attention, the reason of a failed connect, the GUI
  of the device after a join, "Add a device…" opens its section; the NetworkManager sync without a poll of all
  profiles; an idle tray asks the server nodes at most 2 times in a minute.
- The badge of the waiting work comes from one small call of the server nodes (`CountWaiting`, the feature
  `api/count-waiting`; older server nodes: the lists); the tray asks at once after a login in its window. The
  Android Admin tab gets only the devices that wait.
- Android: the polls follow the lifecycle of the app, Connect shows that it is busy, a file field of the web GUI in
  the app opens the file picker.
- The status of a device that waits names the next step (a notice in `magrathea status`, the web GUI, the TUI and
  the app) and the verification code; the invitations show the network fingerprint.

- The frontends without a server node: the web GUI and the TUI show the local state of the device and the age of the
  last good data; the TUI refreshes with a deadline and a backoff. The deadline of a CLI command does not count the
  time of a question.
- One error text in each frontend: the cause and the next step for the frontend (for example "No server node
  answered …", a step-up, a missing role), without the API code. The new page `doc/user/problems.md`.
- One label table for the device states, the roles and the actions. The devices that wait for an approval (pending
  or quarantined) are "waiting devices" in each frontend. The Android app shows labels in place of internal values.
- `magrathea admin device reject` rejects a waiting device (revoke: an approved device; deny: an access request).
- The texts for users say "your admin" and "join". **Changed output:** the agent prints "Joined as …", and `magrathea
  status` says "not joined", "expired" for an expired certificate, and `Directory:` for the state directory.
- The join confirmation shows the network fingerprint in groups of 4.
- **Changed MCP inputs:** `change_set` is `change_set_id`; `propose_user_create` and `propose_idp_membership` take
  `user` in place of `login`. The proposals and `get_change_set` also give the login of the author (`author`).
- Web GUI: each review button names its action; the dashboard and the attachments show the local time; "Roll back …"
  works for each revision of the page; the header links to the missing credentials.
- The tray says "Disconnected (by <user>)" when another user disconnected the device; Windows shows each
  notification. The TUI tab Features shows the approval requirements.
- **Changed exit codes (scripts):** one table for all commands (`doc/frontends.md`): 0 done, 1 an error, 2 a wrong
  use, 3 a proposal that waits, 4 refused (a missing right, no login or step-up, a guard), 5 no server node
  reachable. `config propose` without `-wait` ends with 3 when the proposal waits. `config propose -wait`: 3 the time
  ended (was 5), 4 rejected, 1 expired or in conflict (were 3 and 4). A change set that only break-glass applies (a
  guard) ends with 4 (was 3), also `change approve` of such a change set (was 0).
- **Renamed commands (scripts):** one verb for each meaning and singular nouns. `admin approvals` is `admin
  approval`, `admin features` is `admin feature` (`features settings` is `feature setting`), `admin reports` is
  `admin report`, `admin device settings` is `admin device setting`, `admin node settings` is `admin node setting`,
  `admin webhook set` is `admin webhook put`, `admin backup target set` is `admin backup target put`, `admin
  unmanaged add` is `admin unmanaged create`, `wireguard add` is `wireguard create`. An old name gives an error with
  the new name in this release. `user create`, `group create` and `dns record add` keep their names (plan 67 §6).
  `-yes` can also follow the subcommand (`magrathea admin user remove -yes alice`).
- **Changed MCP inputs:** the input schemas have enums for the closed sets of values; the server refuses another
  value (a DNS record type is `A`, `AAAA` or `CNAME`, no longer in lower case). `propose_device_idle`,
  `propose_user_idle` and `propose_profile_idle` each have only their subject (required); `get_metrics`, `tail_logs`
  and `get_traces` have only their own fields. The new idea IDEA-0063: subsets of the MCP tools.
- The CLI asks by risk: a critical change without a second approver and without a step-up question at this change
  needs the name of its object typed after `y` (`-yes` still applies without a question).
- `magrathea connect` prints "Connected" only when Nebula runs (it waits up to 30 s; else it names `magrathea
  status`); `magrathea disconnect` tells first that the agent sends its last report (up to 10 s). The CLI and the
  tray poll an agent older than 0.29 (the tray got an error in place of the poll).
- MCP: each tool call ends after 30 s with an error that names the cause (a debug query after 55 s); a debug query
  waits up to 45 s for the device (was 60 s, the common timeout of a client), and its description tells it.
- **Renamed flags (scripts):** `consent save -n` is `-attachment`, and `-o` is `-out` as in the other commands. An
  old name gives an error with the new name in this release.
- `-json` for each command of the CLI but the daemons, the interactive programs and the streams: one JSON object
  (version 1) with the command, the exit code, the data (for example the devices, the users, the result of a change
  set, the status of the device) and the text lines (also on stderr). `doc/frontends.md` describes it.
- **Changed output (scripts):** the tables of the CLI have a header line and columns that align to the longest value
  (`admin device list`, `user list`, `group list`, `setting list`, `dns record list`, `proposer list`, `debug list`,
  `idp memberships`, `change list`, `consent list`, `wireguard list`, `docs`, the tunnels of `status -peers`); an
  empty value is `-`. `wireguard list` has the columns peer, bridge, address, owner, state (the word "bridge" is gone);
  `debug list` has the columns device, until, scopes, MCP. `admin device list` has the filters `-owner`, `-group` and
  `-name`, as MCP `list_devices`.
- `magrathea admin profile list` shows the profiles: the mode, the groups, the lifetimes, the limits and the number of
  devices (the web GUI, the TUI and MCP had the list).
- The shell completion gives the fixed values of more flags (for example the states of `admin device list -state`,
  the roles, the step-ups of `admin approval set`, the firewall modes), the words of `consent`, and the keys of
  `settings set` and `admin setting set`.
- Each duration flag of the CLI accepts days (`30d`), and the help prints each default in one form (`12h`, not
  `12h0m0s`).

Plan 66 (ADR-0097): the identity of the caller for the backend of a published Kubernetes Service.

- The format of the signed header: the value of the TLV `0xE0` with `"v":2` and the TLV `0xE1` with the signature of
  the proxy and the statement of a server node (`doc/admin/service-identity.md`). The Go package
  `pkg/serviceid/signed` verifies it from the network fingerprint and the manifest chain, and gives a reason code for
  each refusal; its package `signedtest` writes a valid header and a header for each reason code with a test key.
  `pkg/serviceid` has the parts for it (`ReadRaw`, `ParseValue`, `HeaderLength`, `HeaderSigned`); a header can have
  11502 bytes, and two TLVs `0xE1` are refused.
- The permission: the option `identity=<service>,…` of a namespace entry of a cluster (`admin k8s cluster put
  -namespace`, the web GUI, MCP, the network document; the feature gate `k8s/identity`). Only an admin sets it; the
  review says what the cluster learns, names the groups of the entry and counts the devices. The bundle of the proxy
  gets the table of the callers (the same rows as a service of a device), at most 2000 rows. `admin k8s service
  show`, the web GUI, the TUI and MCP show the state: `on (active)`, `on (waits: <reason>)` or `off`. A change of the
  field writes the audit event `k8s.identity`. **Changed state:** migration 89.
- The proxy writes the signed header for its TCP backend when the Service has the annotation
  `magrathea.io/proxy-protocol: v2` and its bundle has the table; the same table and confirmation code as a service
  of a device (now in `internal/overlayproxy`). A changed identity closes the open connections of the caller, also
  after a failed reload. The proxy does not keep the table in its Secret: after a restart, each caller is `unknown`
  until the first agreed configuration. The proxy sends a status report (the capability
  `device/service-identity-signed`, `key_protection`, the annotation); the state `waits` has the reason
  `annotation`. The operator sets the conditions `Identity` and `IdentityWaitsForProxyProtocol` on the Service.
  **Changed API:** `Posture.k8s_proxy_protocol`.
- The statement `serviceid-key` of the signing key of a proxy, with each certificate of the proxy (the enrollment and
  each renewal): the signer signs it with the node key only when the entitlement of the voters has the signing key
  and the field `service` (after the feature gate `k8s/identity`); the token of a proxy is bound to its Nebula key
  and its signing key; a line `serviceid-key` in the issue log. Without a statement, the certificate comes without
  it. The proxy renews early when a node key changed. The operator writes the ConfigMap `magrathea-identity` (keys
  `network`, `chain`, `service.<Service name>`); the Helm chart permits it. **Changed API:**
  `K8sServiceEnrollProxyResponse.serviceid_key`, `RenewResponse.serviceid_key`; **changed state:** the entitlement
  fields `signing_pubkey`, `k8s_service`, `k8s_publication_id` (only after the gate); the signer API
  `IssueRequest.serviceid`.
- The verifying sidecar `magrathea-serviceid sidecar` in the image `magrathea-k8s` (a second binary,
  `/bin/magrathea-serviceid`): it verifies the signed header in the pod of the backend and gives the identity to the
  backend on a unix socket (`"v":1`), after a check of the uid of its listener. A header timeout of 10 seconds, a
  limit of the connections that wait for their header, a log with the reason code and a rate limit, counters on
  `/metrics`, a new chain file without a restart. `admin k8s service show` prints the block of the sidecar for the
  pod template; `doc/admin/kubernetes.md` has a Deployment (tested on k3s). `magrathea-serviceid probe`
  shows whether a backend refuses false headers; `magrathea-serviceid testheader` writes the headers of the test
  network into files. `pkg/serviceid.PeerUID` gives the uid of the listener of a unix socket.
- The identity ends at a gateway: no recipe for Envoy Gateway (its API has no option for the TLVs of the PROXY
  protocol, and checks only each request). An HTTP backend that needs the identity gets its own published Service with
  the sidecar (`doc/admin/kubernetes.md`).
- The C library `libmagrathea-serviceid.so.0` (ABI version 0) for backends in C, Python or another language with a
  C interface on Linux amd64 and arm64 with glibc 2.34 or later: it reads and verifies the signed header on a TCP
  port (`magrathea_serviceid_read`, `_accept`) and the header of the sidecar on a unix socket (`_check_peer`), with
  an opaque policy and the identity in C memory. A call in a child after `fork()` returns
  `MAGRATHEA_SERVICEID_ERR_FORKED`. The release has the tarballs `libmagrathea-serviceid-<VERSION>-linux-<arch>-gnu`,
  their SBOM, and the packages `libmagrathea-serviceid0` and `libmagrathea-serviceid-dev` (deb),
  `libmagrathea-serviceid` and `libmagrathea-serviceid-devel` (rpm). No library for musl (Alpine): musl does not load
  a shared library of Go; use the sidecar. The library is the only binary with cgo; the check
  `cgo-only-in-the-library` checks each file of the release. The page `doc/admin/service-identity-library.md` has
  the rules of the process (no fork after the load, signals), the API, and a C and a Python example that the
  tests run.
- Fix (S-527, medium; releases 0.18 to 0.53.1): after a rotation of the node keys (`admin node rotate-keys`), a voter
  did not sign the entitlements again with its new vote key. For up to a quarter of the outage budget (6 hours with
  the default of 24 hours), the signer refused the certificates of devices and proxies and the sessions of Kubernetes
  operators when the rotated voters were needed for a majority (always with one voter). It ended by itself; no action
  is necessary after the upgrade. A voter now signs again at once.
- The tests of the identity on k3s (the VM test `k8s-services`): the Deployment of the page with the sidecar, the
  Python example with the library, a header used again, the probe, a group change, a new node key. The upgrade test
  from v0.53.1 has a cluster with the chart and the image of v0.53.1. The VM tests of Debian, Ubuntu and Fedora
  install the packages and the tarball of the library, and the apt and dnf repositories have its packages.
- `doc/admin/kubernetes.md`: the update of the operator (`helm upgrade`, after the server nodes); the pods with the
  sidecar start only after the field `identity=` (the ConfigMap); the operator sees a change of the namespace entry
  at its next full comparison (each 5 minutes); the ServiceLB of k3s empties the address in the status for about
  one second; the probe counts three of its headers as `bad-chain`. `doc/admin/service-identity-library.md`: the
  tarball on Fedora needs `/usr/local/lib` in the path of the dynamic linker. `doc/privacy.md` and
  `doc/user/security.md` say that a service with the identity of the caller gets the login, the device name and the
  groups of each caller.

The security round SR-2026-12-25 (plan 30):

- Security (S-520, high; only the development of this release): the sidecar pin (`-network`, `-service`) is literal
  in the pod template; the ConfigMap `magrathea-identity` has only the chain. A person who can write the ConfigMap
  can no longer change the pin. **Changed (pod templates):** the keys `network` and `service.*` of the ConfigMap are
  gone; `magrathea admin k8s service show` prints the new block.
- Fix (S-521): after `rotate-keys`, the identity of the caller has an outage of at most about 4 minutes: the operator,
  the sidecar and the proxy follow a new manifest early.
- Fix (S-523): the Helm chart gives the operator `delete` on the ConfigMap `magrathea-identity`.
- Fix (S-525): the privacy notice names the identity of the caller (the services and offers with the option
  `identity`, the namespace entries with `identity=`); a change that turns it on makes a new version that the users
  accept again. It needs the feature `consent/privacy-2` on all server nodes; then the notice gets the new text at
  once.
- Fix (S-528): after a rotation of a vote key, a certificate request waits for the signatures of the new key ("try
  again") instead of a refusal, and a voter does not submit signatures of its old vote key.
- Fix (S-529): a Kubernetes proxy gets the statement of its signing key only when a namespace entry permits the
  identity for its Service; after the permission, at its next renewal.
- Fix (S-530): the review of a change set and the configuration build read the keys of the callers of all identity
  tables with one query.
- Fix (S-531, S-532): no false warning "no statement" when the identity is off (the warning has a rate limit); a
  renewal without a statement keeps the old valid statement.
- Fix (S-534): the sidecar limits the waiting connections for each source address.
- Security (S-535): with `-json`, a secret of a command (a join text, a token, a WireGuard peer file, the TOTP secret,
  the recovery codes) is only in the JSON object on stdout, not also on stderr.
- Security (S-536): "Log out" in the web GUI, and a login of another user, delete the reviews and results of the
  session: a join text, a token or a key on a result page is no longer available after the logout.
- Fix (S-537): the exit code 4 is for a guard, the approvers, no login or a missing right; a change set that the
  server nodes refuse gives 1 with the reason. The documentation said 4.
- Fix (S-538): `magrathea change rollback` asks for the revision number of a critical change, as the documentation
  said.
- Fix (S-539): the Python example of the library in the mode UNIX works behind the sidecar (the sender UID is
  necessary, the permissions of the socket).
- Release (S-540, S-542, S-543): the check `cgo-only-in-the-library` reads each executable file and has negative
  cases; the SBOM of `libmagrathea-serviceid` names glibc, libgcc and binutils; `govulncheck` also examines the cgo
  package of the C library.
- Docs (S-522, S-524, S-526, S-533, S-541, S-544): the limit of the statement at an enrollment; the requirements of
  the pod network with a NetworkPolicy example for the sidecar; the host of a service with the identity (or its
  cluster) keeps the table of all admitted users, also before a connection; with a source prefix, a header is valid
  once at each other replica; `magrathea-serviceid` is only in the image for amd64; the arm64 library is built, but
  not tested.

## 0.53.1

- The measurement of the first connect had no tries: each new tunnel showed 0 tries. The binaries of 0.53.0 had the
  vendor directory of the Go modules without the Nebula patch that writes the tries into the log of a handshake. The
  new check `vendor-nebula-patched` compares the vendored Nebula with the patched source.

## 0.53.0

Plan 65 (ADR-0096): the measurement of the first connect of each new tunnel, the reporting grant (the data that the
devices send, the readers with a read ticket and an audit event, the transparency for the users) and the required
debug grant. The new state needs release 0.53 on all server nodes; each part has its gate.

- The new tunnels of each device (plan 65 step a): `magrathea status -peers`, the web GUI and the tray ("This
  device"), the TUI, MCP (`device_status`) and the tab Network of the Android app show the newest tunnels that the
  device started: the time until each tunnel carried traffic, the path (direct, through a relay, no answer), the
  handshake tries, an old address of the peer and the cause. The values stay on the device (in memory and in the
  file `connects.json` of the runtime folder of Nebula); a clean stop of Nebula deletes them. A Nebula patch adds the
  tries to the handshake lines.
- The debug mode (plan 65 step b): the scope `network` has the new tunnels (`connects`), the scope `metrics` the
  histogram `magrathea_connect_seconds`; the agent of the Android app now answers the scope `metrics` too. The text of
  the debug grant has the generator version 3 (it names them; with the gate `check/admin-session`, release 0.53 on
  all server nodes). Under a grant with an older text the agent leaves them out.
- The debug grant (plan 65 §5): the new limits `-no-session-end` (a session of an admin until the end of the grant;
  not the scope `logs`), `-no-user-end` (only the withdrawal ends a session of an admin) and `-end` (the end of the
  grant as a date). They are in the hashed limits and in the text; a grant with one of the first two is critical. The
  agent takes the end of the grant only from the hashed limits; `-valid` is now the time from the publication to the
  end. They need release 0.53 on all server nodes.
- The session of an admin under the debug grant (plan 65 §5, question 561): with the current text of the grant, the
  voters sign each session (a statement of more than half of the voters, renewed each hour). The agent answers only
  with a statement of at most 3 hours: one server node can not open a session, and a session stops about 3 hours
  after its end in the state (at most 3 hours and 10 minutes). Without a quorum, no session of an admin starts.
- A required debug grant (plan 65 §6, question 548): an owner can require the debug grant (critical) with the
  current text and the device feature `device/debug-grant`. The gate is for each device. A grant without the end of
  a session or without the end by the user shows in the documents of each device at once. The server nodes also
  take the end of the grant from the hashed limits. `magrathea consent accept <debug grant>` accepts it for the
  device.
- The indicator of a session of an admin (plan 65 §5, question 562): `magrathea status`, the tray, the web GUI, the
  TUI, MCP and the Android app show a session without an end as "without an end" (not as a time), and under a grant
  without the end by the user they name the withdrawal instead of "End now"; `magrathea debug off` then refuses with
  this text. A session longer than one day gives a new notification each day (the tray, the Android app). 14 days
  before the end of the debug grant, the device shows the end. The web GUI and MCP have the new limits of the debug
  grant (the next version of the web GUI no longer loses them); a waiting debug grant in the documents of the user
  leads to the grants of the device.
- The withdrawal of a required document restricts the device at once, not at the next step (question 564). Both need
  release 0.53 on all server nodes (the gate `check/grant-required`).
- `release all` checks the section `## <version>` of `CHANGELOG.md` before the tag. `release publish` takes the notes
  from the file of the variable `RELEASE_NOTES` when it is set (the tag v0.52.0 has the heading
  "Unreleased (0.52.0)"). The notes of a large `CHANGELOG.md` no longer stop `release publish` with exit 141.
- The reporting grant (plan 65 step c): `magrathea admin document put -type reporting -class …` publishes the
  document that names the data that the devices send (the classes `health`, `services`, `peer-kinds`, `peers`, each
  `identified` or `anonymous`, with the retention, the interval, the size, the minimum group size, the readers, MCP and
  the end in the hash of the version). Only owners; one in a network; it can be required (the device feature
  `device/reporting`). `magrathea reports grant show|accept|withdraw`, the page "Grants of this device" of the web GUI
  and the TUI accept it for the device; the agent accepts a narrower version itself. Needs release 0.53 on all server
  nodes (the gate `check/reporting`).
- The reports (plan 65 step d): the agent sends the classes of its accepted version with its long-poll; the server
  node checks the version, the classes, the size, the sequence number and the rate, keeps the identified values in its
  `local.db` (not in the state or the backups), and sends the anonymous ones to the leader, which publishes each day
  only the cells with the minimum group size of users (the node command `REPORT_WINDOW`, the gate `cmd/67/1`). The
  server nodes delete the values after the retention, at a withdrawal, the removal of the device or its user, and the
  end or the retirement of the grant. The metric `magrathea_device_reports_total`.
- The readers of the reports (plan 65 step e): `magrathea admin reports show` (the statistics) and `magrathea admin
  reports device` (the identified values, a read ticket in the state with an audit event: the node command
  `REPORT_READ`, the gate `cmd/68/1`), the web GUI page "Reports", the command palette of the TUI, and the MCP tools
  `reports_aggregates`, `reports_device` and `list_own_report_reads`. Each user sees the reads of the own devices
  (`magrathea reports reads`), the reports that the device sent (`magrathea reports sent`) and exports the own data
  (`magrathea reports export`). The device lists show the last report of each device; the leader writes the devices
  without reports of each day into the audit log and the webhook event `alert.reports_missing`.
- The reports of a service device (plan 65 §3.5, question 566): an owner requests them (`magrathea admin reports
  service <device> on`, high; the operation `SetServiceReporting`), and the device sends them after the local consent
  of root on the host (`sudo magrathea reports service on [-class …]`).
- Android: no report of the reporting grant while the battery saver of the phone is on (plan 65 §3.4).
- The transparency of the reads (plan 65 §7): `magrathea reports reads`, the page "Reports" and the MCP tool
  `list_own_report_reads` name the persons who can read identified values now. A device tells its user about the reads
  of its identified values in the last 24 hours, without the names of the readers: `magrathea status`, the web GUI, the
  TUI, a notification of the tray (the event `reports`) and of the Android app (one for each reader).
- Android: the texts of the Go core (for example the end of a debug session, the deadline of a document) show the
  local time of the phone, not UTC.
- The security round SR-2026-12-23 (S-486 to S-512): see plan 30. Changes that an admin sees:
  - The leader keeps one window of the statistics for each version of the reporting grant (S-486): two versions in
    use on one day no longer lose the statistics of the day. A shown cell has the histogram only in the class of the
    version, not again by the platform (S-488).
  - The text of the reporting grant and of the debug grant (version 3) says that the MCP server of Magrathea gives the
    data to no AI tool, and that a reader can still copy the data into other programs (S-487). A read through MCP is
    refused when no version of the grant permits MCP (S-501).
  - Only owners can make the debug grant or the reporting grant required or "enforce now" (S-489).
  - A grant is accepted by the device, not on the user path (S-495): the web GUI and the Android app send the user to
    the grants of the device.
  - Under a debug grant without the end by the user, `magrathea debug on` is refused while a session of an admin is
    open (S-491).
  - The windows of the statistics go after their retention also without a new window (S-496); a read skips values
    after their retention (S-503); a read of more than 5000 values of a node says "incomplete" (S-512).
  - `magrathea reports sent` only for root, the user of the agent and the user who joined (S-493); `magrathea reports
    service off` refuses on a device of a user (S-508).

## 0.52.1

- Android: the app took its own VPN as the underlay network (S-485). The tab Home showed false overlap warnings (the
  overlay networks against themselves and against the local networks of the exit node), also in the device lists of
  the admins. The names outside the zone went to the DNS servers of the VPN, not to those of the Wi-Fi. Without an
  exit node, an unsafe route inside another unsafe route left the tunnel. The app now takes the best network that is
  not a VPN, and the core ignores the networks and the DNS servers of its own VPN.

## 0.52.0

The field finding of 2026-12-21 (no DNS on Android without the exit node), more diagnosis data for the debug mode,
the identity of the caller for the backend of a service (plan 64, ADR-0095), three items of the security backlog and
a narrower source for the VM tests. The new state needs release 0.52 on all server nodes; each part has its gate.

- Android (question 534): without an exit node, a local network that is more specific than a route of a subnet
  gateway stays on the local network, as on Linux. Thus the DNS server and the hosts of a Wi-Fi in such a route stay
  reachable. The overlay networks and a full tunnel do not change.
- The debug mode (question 535): the resolver of the Android core logs each failed forward (the path, the server, the
  error; never the name) and counts each path. The scope `network` has the routes, the excluded routes and the DNS of
  Magrathea, the DNS servers and the local networks of the underlay, on all platforms. A route that overlaps a local
  network is a warning in the device lists and the status of each frontend. The scope `logs` has the log lines of
  Nebula on all platforms. The Android app can share its logs after a confirmation.
- The identity of the caller (plan 64, ADR-0095): a service of an admin or an offer can have the option `identity`.
  The proxy then gives the backend on a unix socket (`unix:<path>`, set only on the host) the kind, the device, the
  login and the groups of the audience of each caller, in a TLV of the PROXY protocol version 2. The certificate of
  the tunnel limits the table of the server nodes. The supervisor connects to the socket and checks its owner; a proxy
  can not open a unix socket. After a change, the proxy closes the connection. The Go package `pkg/serviceid` reads
  and checks the identity (API version 0). The non-goal "not an identity provider" of plan 01 now reads "not an
  identity provider for other services". The gate `services/identity`.
- S-430: the hosts report the state of each WireGuard bridge and each service proxy; the lists, the metrics, two new
  alerts and the runbooks show it.
- S-442: the names of a waiting service stay in the request until the approval. S-443: a revocation ends the services
  of the host. The gate `check/fixes-0.52`.
- S-463: a new certificate of a service identity or of a WireGuard bridge identity was blocked when the agent asked
  for it in the same second as the record of its key (the signer issues with its own clock); the server node now
  waits until its clock is at the record. S-465: the service requests of a host have their own rate limit, so that
  the automatic renewals do not block `magrathea services start`.
- The security round SR-2026-12-22 (S-466 to S-483): see plan 30. Changes that an admin sees:
  - The text of a debug grant has the version 2 (S-467): it names the local networks, the DNS servers of the
    underlay and the log lines of Nebula. Under a grant of the version 1, a session of an admin does not get these
    data. An agent of 0.51 refuses the list of grants when it has a debug grant of the version 2 (also its carrier
    and locked grants): update the agents before a new debug grant.
  - The service proxies refuse a unix socket and `io_uring` (S-466). The unit `magrathea-services` has the
    supplementary group `magrathea-services`, so that the recipe of a socket of systemd works (S-474).
  - Android: a local network inside a route of `routes.forced` stays in the tunnel (S-473).
- `release all` (`nix develop -c release all [tag]`): all steps of a release in one command, with the paths and
  names from the git-ignored file `.env` (`release/env.example`).
- The VM tests use a binary without the documentation and a source without `mobile/`: a change of the documentation
  or of the Android core builds only the VM tests `mcp` and `android-emulator` again.

## 0.51.0

More names for a Kubernetes Service and HTTPS for the web sites of the overlay (plan 59, ADR-0091), attachments of
documents (plan 60, ADR-0092), and the services of a device (plan 61, ADR-0093; questions 499 to 520). All of it
needs release 0.51 on all server nodes; each part has its gate.

- HTTPS for the web sites of the overlay (plan 59 step e): the new page `doc/admin/https.md` with the recipe of a
  private CA (the offline root of the announcement, an intermediate with the limits of each cluster, cert-manager with
  a namespaced `Issuer`, a Gateway with a wildcard listener) and its limits. The VM test `k8s-https` runs the recipe
  with cert-manager and Envoy Gateway; it is not in `check` (`vm-test k8s-https`).
- Attachments of documents (plan 60, ADR-0092): an announcement that is not required can carry the CA certificate of
  the web sites of the network (`magrathea admin document put -attach ca-certificate=<file.pem>`). The server nodes
  read it with an own strict reader and accept only a CA with the extended key usage `serverAuth` and critical name
  constraints in the zone and the overlay of the network. The risk class is high; only owners approve. Each hour the
  voters sign the set of the versions with attachments; the agent gives an attachment to a frontend only with this
  statement and after its own check. `magrathea consent show` shows the checked certificate with a fixed text,
  `consent save` writes the file (only on Linux, Windows and macOS: the trust stores there enforce the limits). The
  web GUI, the TUI, the Android app (without save) and MCP (read, and the proposal). The gate
  `consent/attachments-1`; an agent of this release reports `device/consent-attachments`.
- Kubernetes: the annotation `magrathea.io/proxy-protocol: v2` (plan 59 step d). The proxy sends a header of the
  PROXY protocol version 2 to the backend, with the overlay address of the client. The address is for logs, not a
  control; the new condition `ProxyProtocolNodePorts` warns about node ports.
- Kubernetes: the names of the routes of the Gateway API (plan 59 step c). With `-gateway-api on` in the cluster
  object and `gatewayAPI.enabled` in the chart, the operator reads the HTTPRoutes, GRPCRoutes and TLSRoutes that the
  controller of the Gateway accepted, and sends their host names as extra names of the Service of the Gateway. The
  namespace of a route decides the scope of its names. A namespace entry of the kind `controller` holds the Services
  of a gateway controller: such a Service has the scope of the namespace of its Gateway (the labels of Envoy Gateway,
  or `magrathea.io/gateway`), and without the labels it is not published (`GatewayRequired`). The operator writes
  Events to a route whose names are not applied. The approval of waiting names selects the request of a source
  namespace by its hash.
- Services of a device (plan 61, ADR-0093): the state of the services, the offers and the gate
  `device_services`; one identity for each service and host, with its own name, address and groups (`mg:device-service`;
  `any` does not select it). The host records the key of each identity with a statement of its device key and gets its
  certificate (`RenewService`); the issue log names the identity. The unit `magrathea-services` runs a proxy in user
  space for each service, as the user `magrathea-services`, with a new credential `services-key`; each proxy process
  closes its file access with Landlock. `magrathea services list` and `services backend` (a local backend on
  `127.0.0.0/8` or `::1`). A device of a profile publishes, changes and removes its own services inside the offer of its
  profile (`magrathea services publish` and `services remove`): the agent signs each request with the device key; the
  state checks the time, the rate (10 applied requests in one hour), the groups, the names in the zone and the quota; a
  name outside the offer waits for an approver (the new operation `ApproveService`). The admin functions:
  `magrathea admin service list|show|gate|put|remove|offer|approve`, the page Services of the web GUI, the TUI, and
  the MCP tools `list_services` and `propose_service_*`; the type `services` of the network document (the gate
  `config/document-services`). The deletion of a group removes it from the services and the offers.
- Services of the devices of users (plan 61 step e): a group offer for users (the gate `all`), the audience `own`
  (the other devices of the same user), the name `<service>.<device>.<login>`, a lifetime for each service, stop and
  start (`magrathea services stop|start`, `-for` of `services publish`). The server nodes stop a service at its end
  and remove a service that is stopped for 30 days. The pre-approval `magrathea services allow`: inside it, publish
  and start need no password. The agent stops the services of the device at a disconnect and before "Forget network".
  `magrathea status`, the web GUI, the TUI and the tray show "this device offers N services"; the tray has "Stop all
  services"; the local web GUI has the page "This device", "Services". The device lists and the topology of all
  frontends show the identities of the services with their hosts. The new page `doc/user/services.md`.
- Wildcard names (plan 59 step b): an admin record `*.<parent>` and a wildcard name of a Kubernetes Service (the
  option `wildcards=` of a namespace). A wildcard owns its subtree. The stub resolver answers by RFC 4592; a name with
  only names below it now gets NODATA. Only an agent of this release gets a wildcard; the frontends show the devices
  with an older agent. The gate `dns/wildcard`.
- Names (question 520): a login and the name of a device, a server node or a WireGuard peer exclude each other, also
  a removed login (the gate `check/login-names`). One function in the state machine checks these names.
- Kubernetes: more names for a Service (plan 59 step a). The annotation `magrathea.io/hostnames` has full names in
  the zone; each one is an extra name with its source and a result (applied, waiting or refused). The scope below the
  cluster label: the label of a namespace belongs to that namespace; free labels (`-free-label`) are shared; patterns
  of short names can have more labels (`*.apps`). The entry of a namespace gets `kind=` and `zone-names=`; the
  cluster gets `-gateway-api` and `-max-names` (default 500). New conditions `NameOutsideZone` and `LimitReached`;
  a second rate limit for the changes of names. All of it needs release 0.51 on all server nodes (the gate
  `k8s/names`).

Security (the round SR-2026-12-19, findings S-431 to S-461 of plan 30; all fixed in this release except S-442 and
S-443, which are in the backlog). All findings are in code that no earlier release has:

- A host whose name is a login of an old collision gets no service, and a request that makes the state invalid is
  rejected (S-431). Stop and remove are never refused by the rate limit (S-434). The gate `profiles` stops the
  services of the devices of users, not only new requests (S-435). The address of an ended service identity is held
  until its last certificate expires (S-436); its certificates follow a revocation of the host (S-441).
- No default backend: a port of a service without a local backend is closed, not sent to the same port on
  `127.0.0.1` (S-432). Inside a pre-approval, `services publish` can not change a backend or set one outside the
  ports of the service (S-433). The proxies do not see the sockets of Magrathea (S-437); a proxy stops at the end of
  its service (S-444); a publish writes a new generation (S-445); the capability `device/service-proxy` needs
  Landlock (S-451).
- Kubernetes names: an unpublish withdraws the approvals of the names (S-455); no name at or below a WireGuard peer
  (S-456) or below a one-label name of another owner (S-461); no full name over 253 characters, and the agent and the
  server node leave out a record that the zone refuses (S-457); the audit event `k8s.published` keeps the Service
  (S-458); an extra name that is a name of the same Service is no error (S-459); a name elsewhere in the zone waits
  for an approval before the checks of the owners, so that the result tells nothing about the logins and devices
  (S-460). The operator forgets old Event keys (S-446).
- Frontends: MCP shows an attachment only after the check of the agent (S-438); `list_k8s_clusters` gives each field
  of a namespace entry (S-439); the review names the services (S-447); `consent save` writes no empty file (S-448);
  a change of a service offer keeps the fields that are not given (S-454).
- The documentation: the HTTPS recipe excludes the IP addresses for the intermediate (S-440), the parts that are not
  tested are marked (S-452), the limits of the proxies (S-450), the consent (S-449), the security page for users
  (S-453).
- After the round, the full check found S-462: the certificate of a service or a bridge identity could have the time of
  another key record when the key changed during the issue. The certificate of a new key was then blocked (the
  service was not reachable until its renewal), or a certificate of the old key was not blocked.

## 0.50.0

The WireGuard bridge (plan 58, ADR-0089, ADR-0090, questions 493 to 498): a phone or a computer with a standard
WireGuard app reaches the network through a bridge, as a *peer*, without an agent.

- The admin sets the WireGuard ranges and the gate (`admin wireguard range`, `admin wireguard gate <days>d`: the
  maximum lifetime of a peer after its last renewal, and the quota of a user). A bridge (`admin wireguard bridge
  put`) runs on a Linux device with the agent (a service device, or a device of an owner or admin) or on a server
  node with the node routing on. Each bridge has its own Nebula identity, its own network namespace and its own pool
  of addresses; the units `magrathea-wgbridge` and `magrathea-server-wgbridge` run them, only in the firewall mode
  `managed`.
- An offer (`admin wireguard offer`) gives the users of a group the right to add own peers on a bridge, with or
  without an approval; `-groups inherit` gives the peers the groups of their owner. The policy names the peers of a
  bridge with `wireguard:<bridge>`; `any` never selects a peer. A peer reaches only the overlay and the DNS of its
  bridge, never another peer, and no exit node.
- `magrathea wireguard add|config|renew|rekey|revoke` and the page WireGuard of the web GUI, the TUI and MCP: the
  configuration file `wg-quick` with a QR code. The private key stays on the client with `-public-key`.
- A peer ends at its end; an idle peer stops (the bridge reports the handshakes). The devices that a peer reaches
  need this release (the device feature `firewall-cidr`).
- The DNS stub of the agent on Linux takes UDP queries only from the Nebula interface and loopback (S-291).
- Windows: a second agent pipe only for SYSTEM and the administrators (S-399).
- `internal/store`: tests that the migrations of the last release do not change, and an upgrade from its schema.

Security (the round SR-2026-12-18, findings S-403 to S-430 of plan 30; all fixed in this release except S-430, the
report of a bridge that does not run, which is in the backlog). All findings are in the code of the bridge, which no
earlier release has:

- The new table of the peers is in a new migration, not in a released one (S-403).
- The endpoint of a bridge has no IPv6 zone, the configuration file no control character (S-404); the frontends refuse
  a full tunnel and a DNS server outside the tunnel in the configuration of a peer from one node, and show the key of
  each bridge for a comparison (S-410).
- The certificate of a bridge identity only for an active host that is not idle or stale (S-405); a bridge stops when
  its host no longer satisfies the rule for a bridge host (S-413); a rekey blocks the old certificates of the identity
  (S-415).
- A peer ends at its end (S-406); a user can not fill the pool of a bridge with add and revoke (S-407); a required
  document past its deadline stops the peers of the user (S-411); the groups of a peer follow the present offers
  (S-417).
- A host keeps the keys of a bridge for 30 days after the bridge left its configuration (S-408); the blocklist of a
  bridge identity is outside the agreement of two nodes and merged (S-409); an admin can revoke a peer on one node
  without quorum (`wireguard revoke -local`, S-412); the undo of a removed bridge only while its pool is held (S-414);
  a new firewall, DNS view or certificate does not restart the bridge (S-416).
- The gate keeps the current quota without `-peers-per-user` (S-423); the capability `wireguard-bridge` only with `nft`
  and the unit of the bridges (S-425); a rule with peers on both sides applies to its other sources (S-428); the DNS of
  a bridge has at most 8 TCP connections for each source (S-429).
- The documentation of the bridge: the offers, the units, the update, the security page and the texts of the
  commands (S-418 to S-422, S-424, S-426, S-427).

## 0.49.0

Windows as a device (plan 52, ADR-0082, ADR-0083, ADR-0088, questions 412 to 420 and 485): Windows 10 and 11 on amd64
and arm64 (arm64 and Windows 10 not tested), not a server node, a subnet gateway or an exit node.

- The release has the zips `magrathea-<version>-windows-<arch>.zip` (`magrathea.exe`, `wintun.dll`, the documentation)
  and their SBOM; the Scoop bucket `scm2342/scoop-magrathea` has a manifest of each release.
- `magrathea install` (as administrator) copies the files to `%ProgramFiles%\Magrathea` and registers two services:
  `MagratheaAgent` (the agent as the virtual account `NT SERVICE\MagratheaAgent`) and `Magrathea` (Nebula as
  LocalSystem). `magrathea uninstall [-purge]` removes them.
- The agent socket is the named pipe `\\.\pipe\magrathea-agent`: before the join only an elevated administrator can
  use it, after the join also the Windows user who joined. The agent checks the SID of each client.
- The device keys are encrypted with DPAPI of the computer (the key protection `dpapi`).
- The overlay DNS through an NRPT rule for the zone; the DNS mode `full` covers only the zone.
- No exit node and no kill switch on Windows; the device says it, and the review warns.
- The tray in the notification area, with the notifications and the autostart of the user.
- The texts of the frontends say "Run as administrator" on Windows instead of `sudo`.
- `magrathea status` before the join asks the agent and says "not joined yet" (also on Linux).
- `magrathea nebula` reads the runtime folder list with the separator of the system (`;` on Windows).
- Tests: level A (the Go tests in a Windows 11 VM, `check-windows`), the run `services`, and level B (a NixOS test with
  a server node, a Linux device and the Windows VM, `windows-level-b`), not in `check`; level C (the desktop, a
  person) with `windows-level-c`.

Security (the round SR-2026-12-17, findings S-382 to S-402 of plan 30; all fixed in this release except S-399):

- The user who joined has only the rights of a client on the agent pipe: no false instance of the pipe (S-382).
- The agent stops when another program holds the name of its pipe, and the service manager starts it again (S-384).
- The server shows only valid agent versions and known key protections of a device (S-383).
- On Windows the files with secrets of the frontends get a protected DACL (S-386); `server` and `signer` stop (S-391);
  an elevated frontend opens no browser (S-401).
- The update through Scoop names the binary of Scoop (S-385); a failed update starts the services again (S-392);
  `uninstall` renames the running binary before its removal at the next start (S-400).
- The service removes an old NRPT rule at its start (S-393), and stops Nebula for a missing configuration only after
  5 s (S-394).
- The review warns about an exit mode through groups and profiles, and about a Mac or Windows as an exit node or a
  subnet gateway (S-390).
- `wintun.dll` is in the SBOM and its license in the notices (S-395, S-396); the documentation of the Windows Firewall,
  of the check of the Scoop manifest and of the user guide (S-388, S-389, S-397); the release procedure asks for the
  Windows tests (S-398); level C limits sshd and forgets the network after a failure (S-387).
- The messages of the agent socket and the hints of macOS, OpenBSD and FreeBSD name the groups and the services of
  the platform, not the ones of Linux (S-397).

Build:

- The update of nixpkgs: Gradle 9.9.4 (the Android dependency lock), protoc-gen-go 1.36.12 (`gen/`), and the test
  scripts for the new type check and iproute2.

## 0.48.0

OpenBSD and FreeBSD (plan 57, ADR-0086, ADR-0087, questions 479 to 483): a device, a subnet gateway or an exit node,
and a server node, on amd64 (arm64 not tested). Update all server nodes: the gate `check/key-protection` (the key
protection of each node in the node list) acts when all of them have 0.48.

- The release has the tarballs `magrathea-<version>-openbsd-<arch>.tar.gz` and `-freebsd-` (amd64 and arm64, both
  builds) and their SBOMs. There is no package (`pkg`, ports).
- `magrathea install` writes an rc.d service (`magrathea service`: the agent as `_magrathea`, Nebula as root, the log
  `/var/log/magrathea.log`); `install -hooks` turns on the local hooks; `install -server` makes a server node
  (`magrathea service -server`: the signer as `_magrathea_signer`, the server as `_magrathea_server`, Nebula as root)
  with the scripts `magrathea-server-init` and `magrathea-server-join`.
- The agent socket uses the peer credentials of the systems (root and the group `wheel`). On OpenBSD the agent runs
  with `pledge` and `unveil` (no `exec`).
- The overlay DNS: `magrathea nebula` gives the zone to the running unbound (`unbound-control forward_add`) while the
  agent holds the stub port (port 15353); it changes no file. No DNS mode `full`.
- The firewall: Magrathea does not change pf (the mode `off`). `magrathea gateway rules -format pf` writes the rules for
  an anchor; the documentation has base rules that fail closed and a hook that loads the rules.
- No exit node in use and no kill switch on these systems (as on macOS); the review warns. The device keys and the
  wrapping key of the signer are files (the key protection `none` and `file`; the node list warns).
- The node list shows the key protection of each node (`credential`, `host`, `file`, `none`) with a warning for
  `host`, `file` and `none`, also in the web GUI and MCP (`key_protection`).
- Tests: level A (the Go tests in an OpenBSD 8.0 and a FreeBSD 15.2 VM) and level B (a device as a gateway, and a
  server node in a cluster) with `check-bsd`, not in `check`.
- The documentation was written again in ASD-STE100 (the README, `doc/`).

Security (the round SR-2026-12-15b, findings S-361 to S-381 of plan 30, all fixed in this release):

- The pf rules of an exit node block the networks of all interfaces of the host (`<magrathea_local>`); on FreeBSD
  without a default route, `gateway rules` asks for `-nat-interface`.
- The documented pf hook loads the rules only after a success; base rules before the anchor fail closed;
  `magrathea nebula` stops when its device is not in the interface group `magrathea`.
- `gateway rules` finds the routing file of a server node; the documentation of a BSD node as a gateway (not tested).
- No backup of the folder of the signer; the procedures of a BSD server node; `signer -dir` and `-socket` have the
  paths of each system.
- A Linux node without a TPM reports the key protection `host` (the unit `magrathea-signer-key` writes the seal into
  `key-protection`), with a warning.
- The owner change of the signer folder skips hard links; the import of the keys reads only regular files and has a
  time limit; the server scripts of FreeBSD drop the groups of root; `magrathea-server-init` stops on an empty
  `-root-key` (also on Linux).
- The agent of the BSDs shows the DNS status of `magrathea nebula` (a status file); the unbound keeper also removes a
  stale forward zone; on OpenBSD the children of the service end with it.
- `uninstall -server -purge` of the BSDs asks for the name of the network (`-yes`), and `uninstall` refuses the role
  that the host does not have.
- The documentation: the agent socket of the BSDs, the hooks, `resolvd` of OpenBSD.

## 0.47.0

Kubernetes Services in the overlay (plan 56, ADR-0085, questions 460 to 476). A Service with `type: LoadBalancer` and
`loadBalancerClass: magrathea.io/lb` gets a device of its cluster: an overlay address, a name in the zone and groups.
Update all server nodes: the new operations (97 to 100) and the gates `policy/k8s-device` and `config/document-k8s`
act when all of them have 0.47.

- The cluster object (`magrathea admin k8s cluster put|list|show|remove`): the issuer and the pinned public keys of the
  cluster, a profile for its devices, the scope of namespaces with their groups and short names, the publish mode
  (`auto` or `approval`), the keys of the proxies (`memory` or `secret`) and a maximum number of Services. The change
  set is critical. The cluster label is reserved; the groups of a cluster are destination-only.
- The operator (`magrathea k8s operator`) watches the Services of the cluster and publishes them with the
  ServiceAccount token of the cluster; the server nodes check the token with the pinned keys. One proxy pod for each
  Service (`magrathea k8s proxy`): the user-space data path of Nebula, TCP only. The signer checks the token of a
  proxy too, also without quorum.
- The Helm chart `contrib/helm/magrathea-k8s` with the NetworkPolicies, and the image
  `ghcr.io/scm2342/magrathea-k8s` (the release signs its digest, as the image of the edge). Tested with k3s only; a
  cluster with a symmetric NAT needs a relay (`magrathea admin node relay <node> on`).
- `magrathea admin k8s service list|show|approve|remove`: the published Services, the requests that wait for an
  approval (`show` prints a waiting request with its hash; `approve -request <hash>` approves only that request), a
  stale Service, the unpublish. The policy names the device of a Service as a destination
  (`device:<service>.<namespace>.<cluster>`); the review shows who reaches a new Service.
- The web GUI (the page Kubernetes in the group Network), the TUI (the command palette) and MCP (`list_k8s_clusters`,
  `propose_k8s_cluster_put`, `propose_k8s_cluster_remove`, `propose_k8s_service_remove`; no tool for the approval) have
  the same functions. The device lists have the filter `service` and show the Service of a proxy; the topology view
  lists the Services.
- The network document has the object type `k8sClusters`.
- The VM test `k8s-services`: a k3s cluster with the operator and a proxy, a client that reaches the Service through
  the overlay.
- `release sign` takes the GPG home directory as its third argument (`release sign <minisign key> <APK keystore> <GPG
  home> [tag]`); gpg asks for the password in the terminal.

Security (the round SR-2026-12-15, findings S-331 to S-360 of plan 30, all fixed in this release):

- The signer checks the ServiceAccount tokens: it signs the session of an operator and the statement of an enrollment
  only with a valid token of the entitlement that the voters signed (the purpose is not a purpose of the node key).
  The state machine takes an enrollment only with that statement; a token gives one key. **Incompatible** with the
  earlier builds of 0.47 on `main`: `EnrollK8sProxy` has the statement, not the token.
- The ServiceAccount of a proxy must be `mg-<publication>`. The proxy applies a new configuration only with the
  agreement of a second node and never an older version; it follows the manifest chain and its TLS pins. The forwarder
  of a proxy has at most 1024 connections and closes a connection after 30 idle minutes.
- The device of a proxy keeps the name and the groups of its publication (no rename, no change of groups). The
  matcher of the name patterns is linear.
- The rate limit of a source counts only the refused calls; each refused token increases
  `magrathea_k8s_tokens_refused_total` and writes the audit event `k8s.token_refused` (an unknown key: the alert
  `alert.k8s_unknown_key`), at most 10 of each kind in an hour for each cluster.
- The addresses of removed proxies count against two times `max_services`; at most `max_services` waiting requests;
  the key report has at most 16 key IDs without control characters.
- The review of an approval shows what it publishes. A change of a cluster (`cluster put`) sends only the given fields
  (the new field `keep`). The values of the chart come from the agent of the device, not from the answering node.
- The operator publishes only a Service with a selector (`SelectorRequired`). A refused name does not tell what has
  it. An enrollment through an IdP can not take the profile of a cluster. The proxy and the operator take only
  `https://` endpoints. The chart has no Role of the Services in `default`. The CLI and MCP clean the key IDs.

## 0.46.0

A security release: the fixes of the security round SR-2026-12-14 (one high, S-316). Update all server nodes: the gate
`check/fixes-0.46` (S-316) acts when all of them have 0.46. The Helm chart of the edge now needs `image.digest` (or
`image.unpinned: true`).

- S-316 (high): a member who proposed a change and withdrew it in a loop grew the state of all server nodes without
  a bound. A new proposal now keeps only the 10 newest proposals that the user withdrew, and the server nodes limit
  the change sets and approvals of each user (120 at once, then one each second; the limit `change`).
- S-317 (medium): `magrathea join <domain>` printed the texts of the discovery document raw: the host of the document
  could write lines that look like the fingerprint. The texts are cleaned now.
- S-318 (medium): `magrathea admin debug` wrote the data of the device raw to the terminal, and the CLI and the TUI
  showed the refusal of the device raw. On a terminal each line is cleaned now; a file or a pipe gets the data
  unchanged.
- S-319 (medium): the Helm chart pulled the image of the edge by its tag when `image.digest` was empty. The chart now
  refuses to install without `image.digest`; `image.unpinned: true` accepts the tag.
- S-320 (low): before all server nodes have the gate `check/pq-backup`, the network accepts only X25519 recipients;
  `admin backup show` warned about them anyway. The warning comes only with the gate, and the refusal names it.
- S-322 (low): the agent socket counts a range of `/etc/subuid` whose user is not in `/etc/passwd` (sssd, LDAP) as
  one user.
- S-323 (low): the DNS forwarder of the agent sends at most 256 queries at the same time (SERVFAIL over it); the
  Android app limits its NAT entries and answers.
- S-324 (low): `login -idp` and `join -idp` print the texts of the IdP cleaned, and open only an https link in the
  browser.
- S-325, S-326, S-330 (low): the TUI shows text of many lines as lines, writes a join file only as a new file (not
  through a link), and pages down with the space key again.
- S-327, S-328 (low): `release publish` checks the image and logs in to ghcr.io before the GitHub release, and pushes
  the image only when the registry says that the tag does not exist.
- S-329 (low): the text of a backup recipient that is not valid is cut by characters and cleaned in a refusal.
- Post-quantum backup keys: the backup recipients are post-quantum age keys (`age1pq1…`, `age-keygen -pq` of age 1.3
  or later). When all server nodes have the gate `check/pq-backup`, the network refuses X25519 recipients (`age1…`)
  for a new setting: a quantum computer could later decrypt a backup to such a key. X25519 recipients from before
  still work; `admin backup show` (and the web GUI, the TUI and MCP) warns until they are replaced.
- The dependencies: all Go modules with a newer version (among them age 1.4.0, go-oidc 3.22.0, go-jose 4.1.9,
  grpc 1.85.0); `go.etcd.io/etcd/client/pkg/v3` 3.6.14 (GO-2026-6107) and `github.com/klauspost/compress` 1.20.5
  (GO-2026-6865), both without a call from Magrathea; flake-parts; Android: androidx.browser 1.10.0 and the Kotlin
  Compose plugin 2.5.0.
- The image of the edge is on the GitHub Container Registry: `ghcr.io/scm2342/magrathea-edge:<version>` (only version
  tags), the default of the Helm chart. The release has its digest, signed with the release key
  (`magrathea-edge-image-<version>.digest`); the new chart value `image.digest` pins the image to it.
- S-164 (low): the agent socket counts a subordinate UID of `/etc/subuid` (a user namespace) as its user. Before, 16
  subordinate UIDs of one user could fill the total limit of the socket, and the other users could not connect.
- The TUI uses Bubble Tea, Bubbles and Lip Gloss v2 (`charm.land/…`; v1 has no more updates). The TUI asks the
  terminal for its background color at the start and selects the colors for a light or a dark background.

## 0.45.0

The soft release (plan 48): the installation from the public channels is tested (the apt and dnf repositories, the
release files, the APK on a phone, the Homebrew tap on a Mac). The findings of the tests on a Mac and on a phone, and
the fixes of the security round SR-2026-12-13c (one high, S-302). Update all server nodes: the gate
`check/fixes-0.45` (S-302, S-303) acts when all of them have 0.45.

- Android: the web GUI in the app went behind the status bar and the camera cutout (the navigation on top of the page
  was out of reach). The page now stays inside the system bars, the cutout and the keyboard.
- S-311 (low): the hint of `magrathea tray -remove-autostart` and the installation page gave only `Hidden=true` for
  the file of a user in `~/.config/autostart`; the file also needs the line `[Desktop Entry]`.
- S-310 (low): the web GUI said "only with <IdP>" also to a user of an IdP without a password when the network
  permits the local credentials, and hid the passkey login. Now the text follows the setting, and the passkey login
  stays.
- S-309 (low): on macOS, `magrathea tray -install-autostart` writes the LaunchAgent `org.magrathea.tray.user`, not
  the label of the tray of all users: `sudo magrathea install` no longer replaces it. It disables the tray of all users
  for the user, and `-remove-autostart` enables it again; an entry of an older release with the old label goes.
- S-308 (low): `sudo magrathea install -bin-dir` on macOS refuses a relative folder, and the plists, the copy and the
  link use the folder without links (the folder that the check of the owners saw).
- S-304 (medium): a member without a reading role could read a change set of a proposer (`GetChangeSet`; the check
  failed open for a change set without a user as its author). Now it is refused.
- S-303 (medium): a change set of a proposer was approved with the step-up of the approvers only, also when the
  approval requirements ask for a passkey of the author. With the gate `check/fixes-0.45`, each approval of such a
  change set needs the stronger step-up of the class.
- S-302 (high, SR-2026-12-13c): the limit of 10 open proposals of a user counted only the current revision; a user
  without a role made a new revision alone and left 10 proposals on each one, for all time. With the gate
  `check/fixes-0.45`, the limit counts all open proposals of the user, also the ones in conflict (rebase or withdraw
  them), and a new proposal deletes the expired ones. `change rebase` withdraws the old proposal first.
- The web GUI: a user of an IdP whose network refuses the password and TOTP of Magrathea (`oidc.local_credentials
  refused`, the default) sees only the login with the IdP of the account, as in the TUI; the password form, the
  passkey login and the link to set up credentials always failed for this user. A link gives the full form for
  another user of the device.
- `magrathea tray -remove-autostart` says how a user stops the tray of all users (the Linux package, `sudo magrathea
  install` on macOS) for the own session: it removes only the entry of the user.
- The tray: after a join, "Log in" and the other items could open the GUI of the time before the join, which has only
  the page "Join a network" ("404 page not found"). Each item of the tray now checks the state of the device and
  starts the right GUI (also after "Forget network").
- The web GUI: the login with an IdP ended with "not authorized" in a real browser (found with Safari; Chromium is
  the same). After the redirect of the IdP, the browser did not send the cookie of the GUI (SameSite=Strict). Now
  the callback goes through a landing page on `localhost` with a single-use ticket (S-307: not the target and the
  text from the URL), and its refresh sends the cookie. The VM test
  `oidc` does this login with Chromium.
- macOS: `sudo magrathea install` writes the LaunchAgent of the tray for all users
  (`/Library/LaunchAgents/org.magrathea.tray.plist`) and starts the tray at once for the user at the screen; before,
  the tray came only with `magrathea tray -install-autostart` and the next login. `sudo magrathea uninstall` stops it
  and removes the file.

## 0.44.0

Two gaps of macOS as a device (the join through an IdP or an access request, the local hooks), the backlog of plan 30
and the fixes of the security round SR-2026-12-13b. Update all server nodes: the gate `check/fixes-0.44` (S-294,
S-299) acts when all of them have 0.44.

- macOS: `magrathea join` with `-idp`, `-device`, `-web` or `-request` goes through the agent, as the join with an
  invitation (the agent makes the keys). The same for each `magrathea-join`. With `-request` through the
  agent, `-accept-documents` shows the text of each required document and accepts it; else the user accepts them
  after the approval.
- The local hooks on macOS and Alpine: `magrathea service -hooks` runs `magrathea hooks` as root. macOS: `sudo
  magrathea install -hooks` (off by default; `-hooks=false` turns them off). Alpine: `MAGRATHEA_SERVICE_ARGS="-hooks"`.
- macOS: `sudo magrathea install` excludes the state folder `/var/db/magrathea` from Time Machine (the device keys are
  plain files there).
- S-273: a confirmation of an access review counts for one period; before, a late confirmation (in the grace period
  of a period without a confirmation) counted also for the next period. The gate `check/fixes-0.44` (all server
  nodes with 0.44).
- S-205: `config propose -replace` writes an audit record (`change_set.rejected`, with `replaced_by`) for each older
  proposal that it withdraws.
- The upgrade test takes the tag of the public repository (`github:`), no SSH key for the lock (S-175). gofmt is a
  check of the linter. Tests: the reads of the role `monitor` (A-04); the places of the table of the frontends exist
  (E-06).
- The security round SR-2026-12-13b (S-294 to S-301; no critical, no high): S-294 corrects S-273 (a confirmation in
  each period keeps the roles); S-295 (`-accept-documents` through the agent shows the texts); S-296 (the input of a
  hook on a Mac has no `interface`); S-297 (the hooks end with the service); S-298 (an empty `-fingerprint` is
  refused); S-299 (the limit of the expiry of a proposal does not overflow; the gate); S-300 (the audit record of a
  replace); S-301 (`-no-browser` through the agent).

## 0.43.0

A security release: update all server nodes (S-280, high). The parity of the frontends (plan 55) and the fixes of the
security round SR-2026-12-13.

- **Each function in each frontend.** The web GUI has all admin and device functions of the CLI (the documents of
  each type, the network configuration as a file with export, plan and propose, the page Monitor with the logs, the
  traces and the live view of `monitor top`, the settings and the debug service of this device, and more). MCP
  proposes each change of the CLI, except its guard rails (the roles, the authentication, the approval requirements,
  the identity rules, the trust of the nodes and the root, the secrets, the debug mode on, the backups);
  `doc/admin/mcp.md` lists them. The TUI has the command palette (the key `:`: each command of the CLI as a form) and
  the views Monitor, Debug, Documents, Configuration and Settings. `doc/frontends.md` lists what stays only in the
  CLI, and a test keeps the table of the frontends complete.
- The TUI asks for the verification code of a required device approval; MCP does not propose such an approval.
- **Security (S-280, high):** a user has at most 10 open proposals on the current revision, and a proposal expires at
  most 30 days after it was made; before, a user without a role could fill the state with proposals and hide the
  real ones in the lists. The enable of a user with a role is high (four-eyes), as the disable (S-282). Both with the
  gate `check/fixes-0.43` (all server nodes with 0.43).
- The kill switch: the documentation says that it lives until the next start of the computer (S-281); "Forget
  network" says when the rules of the host stay because Nebula did not run (S-283); the removal of the NixOS module
  in the documentation releases them first with `magrathea gateway release` (S-284); only the DHCP clients pass it,
  not UDP to the DHCP ports of each destination (S-290).
- MCP: a next version of a debug grant turns the MCP sessions off; a rebase or a rollback does not copy a client
  secret of an IdP; a test classifies each operation type for the guard rails (S-285, S-287).
- The role `monitor` lists the server nodes (only their IDs and names); the frontends read at most 20000 records of
  one node in a read of the logs or traces (S-288).
- A new user without a display name gets the login as the name (before, the network refused it).
- Smaller fixes: `magrathea gateway release` reports an unreadable marker file (S-289); the update of held server
  packages with dnf 5 (S-292); `release publish` stops when it can not read the branch `gh-pages` (S-293); the TUI tab
  bar at 120 columns.

## 0.42.1

A patch release: the fixes of Go and of three Go modules. Update the server nodes and the edge first.

- Go 1.27.5, `golang.org/x/net` 0.64.0, `golang.org/x/crypto` 0.60.0 and `go-jose` 4.1.6: the fixes of
  GO-2026-7037, GO-2026-7038, GO-2026-7039, GO-2026-7049, GO-2026-7051, GO-2026-7052 (CPU and memory use in
  `net/http`, `mime/multipart`, `encoding/json` and HTTP/2, the connection pool of an HTTPS proxy) and GO-2026-6810,
  GO-2026-6812, GO-2026-6813 (`go-jose`: a panic and a denial of service when the server node parses a token or the
  keys of an IdP). The pinned vulnerability database of the check is from 2026-12-11.

## 0.42.0

A security release: update all server nodes (S-261, high). The fixes of the security round SR-2026-12-12 and the
preparation of the public repository.

- **Security (S-261, high):** the risk class of a change of a document also comes from the state before the
  change. Before, a `document put` without `-required` of a required attestation or user document, and the
  retirement of a required user document, were medium (one admin applied them alone), and a weaker attestation was
  high. The gate `check/fixes-0.42` (all server nodes with 0.42).
- The target of an attestation does not change any more (S-262); a new version of a required attestation of a role is
  critical and only for owners (S-263). Both with the gate `check/fixes-0.42`.
- "Forget network", the removal of the packages and `magrathea uninstall` remove the kill switch, the rules of the full
  tunnel and the IP forwarding of Magrathea; before, they stayed until a reboot (S-264). New: `magrathea gateway
  release`. A disconnect keeps the kill switch (fail closed).
- The stub resolver answers only queries from the host and from the overlay networks; before, a host of the local
  network could query it on the overlay address (S-265).
- The TUI says "kill switch not enforced by Magrathea" in the firewall mode `off`, as the CLI and the web GUI (S-266).
- The edge: the path and the query of a relayed request have at most 8 KiB (HTTP 414), `limits.body` at most 1 MiB, and
  one poll answer of a server node at most 1 MiB; before, long queries of a client made the answer larger than a node
  reads, and all relayed requests of the network stopped (S-267). **Incompatible (edge):** an `edge.yaml` with
  `limits.body` above 1 MiB is refused.
- The local web GUI: the OIDC callback without a login that waits, or with a wrong state, shows a short page without
  the secret base path of the GUI (S-268).
- `magrathea gateway check` and `magrathea status` show a status file of the firewall older than 2 minutes as "no
  current status", as the agent; it stays after a stop of `magrathea nebula` (S-274).
- The package repositories: the key is a local file also for dnf (`gpgkey=file://…`; before, the URL of the
  repository, S-269); the page has the fingerprint, compared before the first `apt update`, and `release sign` stops
  without it in `release/README.md` and `doc/installation.md` (S-270); the limits of the freshness (S-271) and the
  update of a server node with the repositories, with held packages (S-272).
- `release publish` can run again after a failed push of `gh-pages` (it does not change the GitHub release), and it
  does not replace the repositories of a newer version without `-force-pages` (S-277); two builds of the repositories
  of a tag are equal (S-278). `release/README.md` and `SECURITY.md` tell what happens when a release key is lost or
  compromised.
- The signatures of the release files have the tag and the git commit of the release in their trusted comment
  (`minisign -Vm` shows it); `release publish` uploads only the signed release of the commit of the tag (S-260).
- A gateway or an exit node keeps the IP versions whose forwarding Magrathea turned on also in
  `/run/magrathea/forwarding-markers`; after a flush of the ruleset while `magrathea nebula` did not run, it sets the
  drop of the other forwarded traffic again and turns the forwarding off when the routes go (S-256). The nebula units
  keep their runtime directory when they stop.
- The Android app: a client setting with a fixed set of values (for example `dns.mode`, `log.level`, `punchy`) has a
  list to choose from, not a text field. The local API of the agent gives the values (`choices`).
- The licenses of the other software in the binaries: `magrathea licenses` (both builds), the file
  `THIRD_PARTY_NOTICES` in the packages and the tarballs, and "Licenses" in the settings of the Android app (also the
  Android libraries). The check `notices-up-to-date` compares the file with the Go modules; `update-vendor-hash` runs
  `update-notices`.
- The page [Privacy](doc/privacy.md): no data goes to the project; the data of a network stays with its server
  nodes and the services that its admins set; the downloads come from GitHub, which sees the address of the host
  (S-276). Contributions need the sign-off of the Developer Certificate of Origin.
- Signed apt and dnf repositories with the packages of the newest release (`https://scm2342.github.io/magrathea/apt`
  and `…/rpm`; [The package repositories](doc/installation.md#the-package-repositories-apt-and-dnf)), and the
  Homebrew tap `scm2342/magrathea`. `release sign` makes the repositories and signs their metadata with the GPG key
  `release/repo-key.asc`; `release publish` puts them on GitHub Pages.

## 0.41.0

- **Incompatible (CLI):** an admin change without a terminal and without `-yes` is refused; before, it applied with a
  note on stderr. Scripts give `magrathea admin -yes …` (also `change -yes approve|rollback …`, `config
  manage|unmanage -yes`, `consent backup-key attest -yes`). A command whose change set becomes a proposal that waits
  for approvals ends with the exit code 3; `change rebase` and `config propose` only propose and end with 0 (question
  431).
- NixOS: after `nixos-rebuild switch`, the services of Magrathea run the new binary (question 436). Before, a path unit
  could start a service again from the old unit during the switch, and the old binary kept running until a restart
  by hand.
- Local hooks (plan 54): `magrathea hooks` (the unit `magrathea-hooks.service`, off by default; NixOS
  `services.magrathea.hooks.enable`) runs the files of root in `/etc/magrathea/hooks.d` at the events of the agent
  (`start`, `connected`, `disconnected`, `addresses-changed`, `routes-changed`, `exit-changed`), with the event in
  `argv[1]` and as JSON on stdin (the interface, the overlay addresses, the exit node, the routes of a gateway). The
  network can not send or start a hook.
- The firewall of a gateway or an exit node (Linux, plan 54): the host admin selects the mode with `magrathea nebula
  -firewall managed|protect|off` (NixOS `services.magrathea.firewall.mode`): `protect` writes only the rules that
  protect (no NAT; the host admin sets the NAT and the forwarding), `off` writes no rules. `magrathea nebula` reads
  the ruleset of the host and warns when another firewall can drop the forwarded traffic; the device reports the
  mode and the warnings (codes only, no names of the host firewall), and the device lists of the CLI, the TUI, the
  web GUI, MCP and the Android app show them.
- `magrathea gateway rules` shows the nftables rules of Magrathea for the routes of the host (for the ruleset of the
  host admin), and `magrathea gateway check` shows the firewall mode, the warnings and the chains of other tables that
  can drop the forwarded traffic (on the host only).
- Security (S-243): when a gateway or an exit node turns on the IP forwarding (it was off), the forwarding is only
  for the traffic of the overlay; before, the host also forwarded between its other interfaces. A host with
  Docker, libvirt or LXD that start later needs `magrathea nebula -forward-other` (NixOS:
  `services.magrathea.firewall.forwardOther`).
- The fixes of the security round SR-2026-12-10 (plan 30, S-244 to S-259): another period or a longer grace period of
  a required access review or attestation is critical and only for owners (the gate `check/fixes-0.41`); the hook
  service checks the real path of a linked hook directory, the values of the agent and the size of `routing.json`,
  and logs a file with another name; `magrathea gateway rules` writes the table `inet magrathea_host` (the mode
  `off` removed the table `inet magrathea` of the host admin); with the mode `off` the device says "kill switch not
  enforced by Magrathea"; `magrathea service -firewall` and `-forward-other`; the packages restart and stop
  `magrathea-hooks`; the DNS forwarder waits for a better answer than SERVFAIL or REFUSED; an old voter does not come
  first after its answer; the exit codes of `admin unmanaged` and of a passkey proposal; `consent backup-key attest`
  shows the review and asks.

## 0.40.1

A usability release: no new state rules and no new wire formats; the same server nodes work with 0.40.0 and 0.40.1.

- The tray: the exit nodes are in the menu also when the agent answered late (for example after a system update);
  the menu has a stable structure in groups (the connection, Magrathea, "Forget network…", "Quit the tray"), and an
  item that is not possible now is disabled with the reason. The title keeps the state of the connection and counts
  the items that need attention. "Notifications…" is now "Desktop settings…". Each notification has its own title,
  replaces the one before it and closes when its condition ends. A window that does not open gives a notification.
  With a required exit node, the menu does not offer "No exit node".
- The TUI: the footer always shows "? help" and "q quit"; the help scrolls and has all keys; "This device" shows the
  connection first; `e` selects the exit node (`x` is "reject" in each view); `D` asks before it turns the debug
  mode on; a view that can not load shows the error; a user of an identity provider logs in with it; the guided join
  shows the real error.
- The web GUI: the page Advanced has a list of its sections and a list of what needs attention, and each section
  collapses; the page updates keep errors, typed values and open panels; on/off controls show their value; the
  errors of the server nodes say the next step; a button that opens a review ends with "…"; "This device" shows the
  connection at the top; the tab "Settings" is now "Client settings".
- The CLI: `-h` of each command shows its usage, also after its words (for example `magrathea exit use -h`);
  `magrathea help <command>` and `magrathea -version`; the overview lists all commands; the flags of an admin command
  can follow its arguments; the duration flags of the admin commands accept days (`30d`); the questions accept `y`
  and `yes` and go to stderr; an admin change without a terminal and without `-yes` says so on stderr; the device
  list keeps the note of a server node; one format for times.
- The Android app: the guided onboarding survives a rotation and the back key; the join result shows one code and
  the right next step; no "Disconnect" when the network keeps the device on; the Admin tab shows the lists that
  wait first; the terms are those of the tray and the web GUI; the withdrawal of a document says its effect first.
- "Reconnect" is the word for the closing of a tunnel in all frontends (the CLI command stays `magrathea tunnel
  close`).
- A disconnected device (or one whose Nebula does not run) no longer waits 5 seconds in each call to the server
  nodes: the calls go to the public address at once, and the address that answered last comes first for a minute.
  Before, the web GUI, the tray, MCP and the CLI were slow when the overlay was down. A withdrawal of a grant that
  waits for a server node also stays after a timeout.
- The DNS mode full on a network with packet loss: a lost query goes again to its server after 0.7 seconds, and a
  server that does not answer no longer delays the next one by 2 seconds. Before, one lost packet cost 2 seconds,
  and two lost packets gave an error.
- The search in the documentation: `magrathea docs search <words>` and the MCP tool `search_documentation`.
- The documentation: `doc/frontends.md` in short sentences with the pages of the web GUI and the tray in their
  order; entry points for a new admin and for an invited user; one term for unmanaged devices.

## 0.40.0

- The reason of a break-glass approval and the code of a device approval (plan 47 step g): with the attestation
  `break-glass`, required, a break-glass approval has the reason of the owner (`magrathea change approve -root-key
  <file> -reason <text>`; in the alert and the audit log). With the attestation `device-approval`, required, the
  approver types the verification code of the device (`magrathea admin device approve -code <code>`, the web GUI). With
  the attestation `backup-key`, required, the holder of each backup recipient proves the key in each period: a node
  encrypts a code to the recipient, and the holder decrypts it with age and enters it (`magrathea consent backup-key`).
- The attestation of a role and the access review (plan 47 step f): a holder attests the duties of a role
  (`-type role -target role:<role>`); when it is required, a new role is pending until the attestation, and a role
  without the attestation of a new version lapses. In the access review (`-type access-review`), an owner confirms
  each user with a role in each period (`magrathea admin review confirm`); the roles of an entry that nobody
  confirmed lapse (not the owners). A pending or lapsed role still counts for four-eyes but can not act. The webhook
  event `role.lapsed`.
- The carrier grant and the locked settings (plan 47 step e): a device of a user carries the traffic of others as a
  gateway or an exit node only after it accepts its carrier grant, and a lock of a setting of such a device applies
  only after it accepts it. Each device gets its own version with its roles or its locks; the agent applies only what
  it accepted. A new network requires the carrier grant; in a network that exists, an admin publishes it (`magrathea
  admin document put -type carrier -required`). The user accepts with `magrathea consent accept carrier`, on the page
  "Grants of this device" of the web GUI, or in the Android app.
- `magrathea config export` (plan 43): the network configuration as one YAML document in a canonical form (the
  policy, groups, memberships, profiles, DNS records, routes, exit nodes, client settings, server nodes, identity
  providers, identity rules and network options), without secrets; the MCP tool `export_config`. `magrathea config
  plan`: what a document changes, with the review (`-detailed-exitcode`); the MCP tool `plan_config`. `magrathea
  config propose` (`-approve`, `-wait`, `-replace`, `-secret`, `-commit`): a document as a change set; the server
  nodes check that the state after the change is the document. A document that deletes is at least medium; five
  deletions, or all objects of a type, make it high. `magrathea config status` and the MCP tool `config_status`: the
  drift since the last document of each type.
- Proposers (plan 43 step e): a service identity for a CI job (`magrathea admin proposer create|list|revoke`; create
  is critical) with a token `MGP1:…`. With `MAGRATHEA_PROPOSER_TOKEN_FILE` or `MAGRATHEA_PROPOSER_TOKEN`, `magrathea
  config` exports, plans, proposes and withdraws (`config withdraw`) documents of the object types of the proposer, and
  nothing else. A change set of a proposer needs the approval of an owner or admin with a step-up for it; four-eyes
  counts humans only.
- Managed scopes (plan 43 step f): `magrathea config manage [-only <proposer,…>] <type,…>` and `config unmanage`
  (critical): a managed object type changes only through a document of the type (with `-only`: of the listed
  proposers); another change set waits and only break-glass applies it. `config status` and the MCP tool
  `config_status` show the managed types.
- The web GUI page "Configuration" (plan 43 step g): the managed scopes, the last network document of each type with
  its drift, and the proposers (create, with the token one time; revoke). The pages of a managed type show "Managed by
  a file". The review in the CLI, the TUI, the web GUI and the Android app shows a proposer as the author, and the
  hash and the object types of a network document.
- The debug grant (plan 47 step d, ADR-0077): an owner publishes the limits of the debug sessions of an admin
  (`magrathea admin document put -type debug-grant`: the longest session, the scopes, MCP, the pause after the end by
  the user, the end of an acceptance; high, only owners). A user accepts it on a device (`magrathea debug grant
  accept`, the web GUI, the Android app; on Linux the polkit action `org.magrathea.agent.grant`); then an owner or
  admin can start a debug session on that device without the user (`magrathea admin debug session`). The agent
  answers only in the limits of its own copy of the grant. The device shows each session (`magrathea status`, the
  tray with "End the debug session now", the web GUI, a card in the Android app); `magrathea debug off` ends it and
  starts the pause. This applies when all server nodes have release 0.40.
- `magrathea admin debug session <device> on|off` parses again; before, it refused the device as an unknown command.
- More documents (plan 47 step c): the privacy notice (`-type privacy`) and the notice before the full tunnel
  (`-type exit-notice`), whose text Magrathea writes from the settings and the exit offers (a change of a setting makes
  a new version); the guest document (`-type guest`: required, with an end; after it the devices are restricted at
  the next hourly step); and an end of display for an announcement (`-display-for`). A required written document
  needs the new device feature `device/consent-generated`. This applies when all server nodes have release 0.40.
- An access request (`magrathea join -request`) shows the required documents of the network, and the requester can
  accept them in the signed request (`-accept-documents`); the approval records them for the new user, and `magrathea
  admin access list` shows them.
- MCP shows the limits of a debug grant, the generated documents, the end of display, the session of an admin, and the
  documents of an access request.
- A fix of the NetworkManager plugin (ADR-0084): a sleep, a lost network device or `nmcli networking off` turned off
  the switch of the user, and the device stayed disconnected after the wake. The plugin now switches the agent only
  for a disconnect by a person, and NetworkManager no longer manages the Nebula interface (before, a sleep removed its
  addresses). On the page Desktop of the tray, "The network menu" selects what a disconnect in the
  menu does: it disconnects the device (the default), or it only stops the entry (`vpn.data disconnect=ignore`).
- The fixes of the security round SR-2026-12-09: one server node can no longer end a staged rollout before its canary
  phase (the time of the state counts; in a quiet cluster the end can come up to 10 minutes later), nor sign another
  network document than the file of the admin, nor keep a debug grant that the user withdrew.
- The fixes of the security round SR-2026-12-09b (all in the new features of this release): the carrier grant binds
  the networks of each route; a pending or lapsed role can not act in the owner rule, the debug query or four-eyes;
  a confirmation of the access review does not replace the attestation of a role; with a required `device-approval`,
  an approved access request makes a pending device; the plan of a proposer has no device names and no logins;
  `config propose -wait` of a proposer reads the state each minute (its own limit); a revoked proposer of `-only` no
  longer locks the managed scopes (`config status` warns); the deletion of a group counts for the managed
  memberships, exits and settings; the withdrawal of a device grant needs no node; the verification code of an
  approval can be typed in lower case and without the dash; the proposer token has the underlay endpoints first.
- An admin can end the debug session of each device (`magrathea admin debug session <device> off`); before, only the
  user ended the session of a device of a user.
- A proposal can be removed: the author can withdraw the own proposal (`magrathea change reject <ID>`), and an owner
  or admin can reject a proposal in conflict. `magrathea change rebase` (and the GUI) withdraws the old proposal.
  Before, a proposal in conflict stayed until it expired. This applies when all server nodes have release 0.40.
- The tray shows the exit nodes in its menu also in a tray host that reads one level of the menu (for example in
  XFCE), and it registers its icon only with its first complete menu; before, the submenu "Exit node" could stay
  empty, for example in the tray of the autostart.

## 0.39.2

A security release (the security round SR-2026-12-08). The checks apply when all server nodes have this release.

- One compromised server node can not stop the changes of the network: the time of the state is the time that more
  than half of the server nodes reached, not the time of one node. Before, one entry with a time far ahead made the
  state refuse all later changes. The leader refuses an entry of a node whose clock is more than 10 minutes ahead.
- Only a credential node records the use of a TOTP code or a recovery code, with bounds. Before, one compromised
  server node could make the TOTP codes and the recovery codes of all local users not valid.
- One server node can no longer pin false posture reports of the devices (the time of a report has an upper bound),
  or end a staged rollout before its canaries are healthy.
- A voter signs the hourly statement of the time at most 10 minutes ahead of its clock (before: 2 hours), so a
  waiting time can not end early.
- macOS: the file `/etc/resolver/<zone>` exists only while the agent holds the port of the stub resolver: another
  user of the Mac can no longer answer the names of the zone. The service writes and rotates its log itself (mode
  0640, the group `admin`); before, the log was lost after the first rotation. `install -bin-dir` checks each folder
  above the binary. `uninstall -purge` also removes the log.
- The release has the SBOMs of the macOS binaries, and `govulncheck` also checks the macOS build.
- The documentation of macOS: a join through an IdP or an access request is not supported on a Mac; the rules of the
  agent socket on a Mac in the pages for users.
- The DNS of an exit node falls back with its routes: without the kill switch, when the exit node is not reachable
  for 30 seconds, the names outside the zone also go to the resolver of the local network (before, they still went
  to `dns.servers`, which a captive portal blocks). `magrathea status` says it.
- A device no longer reports the addresses of container and VM interfaces, link-local addresses and NAT64 addresses
  of private IPv4 addresses to the lighthouses. A failed try to an IPv6 address on a network without IPv6 is logged
  at the level `debug`, not as an error.

## 0.39.1

- The server nodes no longer use the pipeline of the Raft replication. In hashicorp/raft v1.8.0 the leader could
  stop the replication to a follower for all time (the follower then got no new changes), and the stop of that
  leader did not end. Now the leader sends each batch of entries and waits for the answer.
- The table of `sudo magrathea uninstall` on macOS names all the files that it removes.

## 0.39.0

- macOS as a device (plan 51): the binaries for arm64 and amd64 (also the minimal build) in the release, and a
  formula for Homebrew. `sudo magrathea install` starts the launchd daemon `org.magrathea.service`
  (`magrathea service`: the agent as the user `_magrathea`, Nebula as root); `magrathea join` joins through the
  running agent; the overlay DNS through `/etc/resolver`; the agent socket for the administrators of the Mac. The
  tray is an icon in the menu bar (`-install-autostart` writes a LaunchAgent). Tested on one Mac with Apple silicon.
- macOS has no exit node and no kill switch (question 405): the device says it in `magrathea exit` and `status`,
  and the review of a change that gives a Mac an exit mode or the DNS mode full warns.
- The device keys of macOS are plain files (ADR-0081): the system keychain stopped the device at each update,
  because a binary without a signature of Apple changes its identity for macOS. The keychain comes back with a
  signed binary.
- The tray: `magrathea tray -remove-autostart`; the NetworkManager plugin supports private connections
  (NetworkManager 1.58); the user unit of the tray on NixOS finds `xdg-open` and the browser of the user.
- `magrathea status` through the agent socket shows the DNS line as with the files.

## 0.38.0

- The project files for GitHub: the fast checks of each change (the build, the unit tests, the lint, `govulncheck`),
  Renovate for the updates of the dependencies, the OpenSSF Scorecard, `CONTRIBUTING.md` and the templates.
- S-157: the frontends encrypt the secrets (passwords, TOTP seeds, passkeys, the secrets of the IdPs, webhooks and
  backup targets) only to the credential key in a statement of the majority of the voters, which the agent checks
  (ADR-0078). One node that is not a credential node can no longer give its own key. A frontend of 0.38 sets secrets
  only after all server nodes have 0.38.
- The approval requirements of each risk class (plan 50, ADR-0079): the owners make the step-up, the number of
  approvers and their role stronger for each class (`magrathea admin approvals`, the web GUI Advanced: Approvals). A
  stronger table applies at once; a weaker one waits 72 hours with a notice, and each owner or admin can cancel it
  alone. The step-up settings are parts of the table: to turn one off waits too. While a class needs a passkey, an
  owner or admin can not remove the last own passkey, and passkeys can not be turned off.
- The git hosting is GitHub (private until the soft release); the upgrade test takes the old release from there.
- The fixes of the security round SR-2026-12-06 (plan 30, S-166 to S-176): one voter can no longer stop the
  statements of the voters; the approval rules of 0.37 stay until all server nodes have 0.38; the age of the
  credential key statement uses the clock of the device and is at most 3 hours; the guards also check a lowering
  that waits; the review of a lowering names the weaker parts; the frontends take the step-up from the
  requirement of the node.

## 0.37.0

- Server nodes and the edge as Linux packages: `magrathea-server` and `magrathea-edge`, deb and rpm, tested on
  Debian 13, Ubuntu 24.04 and Fedora 43 ([Installation](doc/installation.md)).
- Automatic encrypted backups to the spool folder of the nodes, S3 and WebDAV ([Backups](doc/admin/backups.md)):
  the owner rule (a second owner), a waiting time of 72 hours for a new remote target with a notice to all owners, a
  signed header of each file (`magrathea backup verify` without the age key), the check of a second node, the alerts.
- Limits of the backups: two owners together can send the state (encrypted to their recipient) to their target
  after the waiting time; a compromised credential node reads the secrets of the targets; on WebDAV the nodes can
  delete the files; the notice is not in `magrathea status`, the tray and the native Android tab.
- The fixes of the security round SR-2026-12-05b (2 high, 11 medium, 7 low). S-157 (the frontends trust the
  credential key of one node) is open for 0.38.

## 0.36.0

- The NetworkManager VPN plugin: connect and disconnect in the network menu of the desktop; the tray adds the
  connection for its user (ADR-0072, [Daily use](doc/user/daily-use.md#connect-and-disconnect)).
- MCP shows all information of the other frontends except the sensitive fields ([MCP](doc/admin/mcp.md)).
- No password and TOTP of Magrathea for the users of an IdP: the setting `oidc.local_credentials`, `refused` for a
  new network; a network from an older release keeps `permitted`
  ([Users](doc/admin/users.md#no-password-and-totp-of-magrathea-for-the-users-of-an-idp)).
- The login with an IdP in the Android app (a Custom Tab).
- A fix of the frontends: they kept their idle connections to the agent socket, so a tray that ran for some minutes
  blocked all calls of its user ("unexpected EOF"; releases 0.33 to 0.35.1).
- The fixes of the security round SR-2026-12-05 (1 high, 2 medium, 11 low).

## 0.35.1

- The Android app reports its version (it reported "dev" since release 0.19).

## 0.35.0

- The Linux packages in the signed release, the desktop files.
- The Android device reports its kill-switch settings; the web GUI in the Android app.
- Consent documents ([Documents](doc/admin/consent.md)). The device feature `device/consent` moves to `enabled` by
  itself (the quota, then the grace period), also in a network without documents: then the agents before 0.35 get
  no new certificate; update the devices, or hold the feature ([Server nodes](doc/admin/server-nodes.md)).
- The fixes of the security round SR-2026-12-04b.

## 0.34.0

- The Linux packages for devices ([plan 42](plans/42-phase-8a-linux-for-end-users.md), ADR-0071): deb for Debian 13
  and Ubuntu 24.04, rpm for Fedora 43, apk with OpenRC for Alpine
  ([Installation](doc/installation.md#the-linux-packages)).
- The Android app shows the settings "Always-on VPN" and "Block connections without VPN" of Android
  ([Android](doc/user/android.md#use)).
- `magrathea install` refuses a device without polkit; the review of the web GUI.
- The fixes of the security round SR-2026-12-04 (1 high, 10 medium, 6 low).

## 0.33.2

- The device list operates again after the removal of a user who had a device (before, it failed for all users;
  [Users](doc/admin/users.md)).

## 0.33.1

- The OIDC login of the Android app no longer fails when the app is in the background while the browser shows the
  IdP.
- The QR scanner of the app reads the links of invitations (the QR code of the web site of the edge), not only the
  `MGJ1:` text.

## 0.33.0

A security release ([plan 41](plans/41-release-033.md)):

- A switch "connected / disconnected" in each frontend and on Android
  ([Daily use](doc/user/daily-use.md#connect-and-disconnect)).
- "Forget network": the device revokes itself and deletes its state ([Daily use](doc/user/daily-use.md#forget-network)).
- Webhooks for the events of the network ([Webhooks](doc/admin/webhooks.md)); runbooks for incidents
  ([Runbooks](doc/admin/runbooks.md)).
- The minimal build `magrathea-agent` for devices ([Installation](doc/installation.md#the-minimal-build-for-devices)).
- Polkit decides who may use the agent socket, so that a user at the screen does not need `sudo` (ADR-0069; this
  opens the socket to the user of the active local session, refer to
  [Devices](doc/admin/devices.md#who-can-join-a-host)).
- The fixes of the security round SR-2026-12-03 (1 high, 6 medium, 16 low). Its high point: a compromised
  credential node could keep the lease of the OIDC refresher for years.

## 0.32.1

- The choices of the guided onboarding in the Android app.

## 0.32.0

- The guided onboarding in the Android app, the web GUI (the page "Join a network") and the tray
  ([plan 40](plans/40-guided-onboarding.md)).
- The fixes of the security round SR-2026-12-02b.

## 0.31.0 (on the branch `release-0.31`)

A hardening release ([plan 38](plans/38-hardening-031.md)):

- The keys of a Linux device are encrypted with systemd credentials, sealed with the TPM when there is one
  (ADR-0062).
- An old server node that starts after a recovery stops before it can make a second cluster (ADR-0063).
- More replicas of the edge share the requests (ADR-0064; the Helm chart is tested on k3s with two replicas).
- The threat model ([plan 39](plans/39-threat-model.md)).
- The guided onboarding on Linux: `magrathea join` without an argument, and the TUI on a host that did not join
  ([Join a device](doc/user/join.md#the-guided-way), ADR-0065).
- The fixes of the security round SR-2026-12-02b.

## 0.30.0

- The medium and low fixes of the security round SR-2026-12-02.

## 0.29.1

- The fixes of the two high findings of the security round SR-2026-12-02: an idle device got its certificate through
  two other calls; the signer took key files of the server process into a signer with keys.
- Under the passkey policy the CLI proposes a change, and you approve it in the web GUI; the review names the
  credential nodes.

## 0.29.0

- The desktop app for Linux, `magrathea tray`: a tray icon that shows whether the device is connected or needs your
  attention, notifications, and the web GUI as its window ([Frontends](doc/frontends.md#the-tray), ADR-0061).

## 0.28.0

- A device that was not used for a long time (the idle limit, by default 30 days), and each user device at the
  latest every 180 days (the confirmation limit), needs a login of its owner on the device, or for a service device
  the confirmation of an admin (ADR-0059, [Devices](doc/admin/devices.md#the-idle-limit-and-the-confirmation-limit)).
- Direct paths first: hole punching on, NixOS options for a fixed Nebula port, the hint "should be direct"; close a
  tunnel to build it again (ADR-0060, plan 36).

## 0.27.0

- The live paths as a graph on the web GUI page "Topology", `magrathea admin paths -dot` and the TUI view "Paths".
- The device tables hide the revoked devices by default.
- A login on a device of another user shows the admin pages read-only.
- The Android app connects again after its certificate expired while the VPN was off.

## 0.26.0

- The last security backlog of plan 30: the edge trusts only the credential nodes that the voters signed
  (ADR-0058); after the update of all nodes from 0.25, run `magrathea admin node credential-roles` one time.
- New designs of the frontends: the web GUI with a grouped navigation, a header with the waiting work and a
  dashboard; the TUI with a header bar, counters, one table style and a review in sections; the Android app with a
  Material 3 theme and the tabs Home, Network, Admin and Settings.

## 0.25.1

- The fixes of a security review of the live paths.

## 0.25.0

The topology view ([plan 34](plans/34-topology.md)):

- `magrathea status -peers` shows for each tunnel of a device whether it is direct or goes through a relay.
- The web GUI page "Topology": the server nodes, the groups, the gateways and the exit nodes, the path between two
  hosts by the policy, and the live paths.
- The CLI has `admin topology`, `admin path` and `admin paths`, and MCP the tools `get_topology` and `get_paths`.
- The reports of the devices are off by default (ADR-0056).

## 0.24.0 and 0.23.1

The fixes of two external AI-made security assessments of 2026-12-01 (not an independent audit):

- 0.23.1 corrects the debug consent, SCIM (no session after a deactivation, the order of a PATCH), back-channel
  logout with a key claim such as `oid`, the SCIM token in the relay of the edge (update the edge first,
  [the edge](doc/admin/edge.md#the-update-from-release-0230-or-older)) and the queue of the edge.
- 0.24 removes the legacy mode of the signer, gives the signer its own clock and the lifetimes that the voters sign,
  makes the roles of a user wait on a new OIDC device until an approver confirms it (ADR-0057), and has a longer
  verification code. `admin node list` warns about a network with one voter.

## 0.23.0

- SCIM 2.0 through the edge ([Users](doc/admin/users.md#scim)): the IdP creates and deactivates the OIDC users and
  sends its groups; a brake holds mass deactivations for a human. This completes Phase 7
  ([plan 32](plans/32-phase-7-oidc-edge-scim.md)).

## 0.22.0 and 0.21.0

- OIDC: identity providers, identity rules in CEL, the liveness.
- The edge, the optional public component ([the edge](doc/admin/edge.md)): the discovery by domain
  (`magrathea join example.org`), access requests without a token, the OIDC redirect through the edge, back-channel
  logout and ACME.
- Tested in VM tests with Keycloak, with Pebble as the ACME CA and with a SCIM client; not tested: a real Entra ID or
  Okta tenant, and the OIDC redirect through the edge.

## 0.18.0

- The signer of a node issues only what a majority of the voters signed, and numbers its issue log, so that the
  cluster finds a certificate that is not in the log
  ([Server nodes](doc/admin/server-nodes.md#entitlements-one-compromised-node-can-not-mint-certificates)). A second
  internal review (2026-11-29) had found that one compromised server node could issue each certificate. The
  entitlements protect only with two or more voters.

## 0.17.1 and 0.17.2

- Limits against an overload of the API.

## 0.17.0

- The admin functions of the Android app, the debug mode ([The debug mode](doc/admin/debug.md)), the mode
  `auto-restricted` for new devices ([Devices](doc/admin/devices.md)) and the removal of a user
  ([Users](doc/admin/users.md)).

## 0.16.0

- All admin functions in the web GUI ([Frontends](doc/frontends.md#the-web-gui)); a change that needs new agents waits
  until most devices have them ([Server nodes](doc/admin/server-nodes.md#device-features)).

## 0.15.0

- The functions to move a network that was made by hand with Nebula
  ([the migration guide](doc/admin/migration.md)). The first release with a network in use.

## 0.13.0 and 0.14.0

- The fixes of the 46 points of an internal security review of release 0.11 (not an independent audit).
- 0.14 adds the encrypted backup and the restore of a lost network.

## Before 0.13

The releases 0.2 to 0.12 built the base: the governance in the CLI, the TUI, the overlay DNS, the MCP server, more
server nodes, subnet gateways and exit nodes, client settings, unmanaged Nebula clients, the Android client, the
local web GUI and passkeys. The list is in the status of [AGENTS.md](AGENTS.md#project) and in
[plan 05](plans/05-roadmap.md).
