# Services of a device

A service of a device makes TCP ports of a Linux device reachable in the overlay under an own name and an own
address, with its own groups: for example the GitLab of a server of a profile as `gitlab.web1.<zone>`, in the group
`share-git`. The policy admits clients to the groups of the service, not to the device. A client that reaches the
service does not reach the device itself or its other ports.

The function is off until an admin turns on the gate.

To give access to the machine itself, use a port of the host and a rule of the policy. To share an application, use
a service.

## A service or a port of the host

| | Port of the host | Service |
|---|------------------|---------|
| The policy admits clients to | the device or its groups, for the ports of the rule | the groups of the service, not the host |
| Name and address | those of the host | its own, for example `gitlab.web1.<zone>` |
| Protocols | TCP, UDP and ICMP | only TCP |
| Host | each device, and each server node | a Linux device with the capability `device/service-proxy`, not a server node |
| The application listens on | an address that the overlay reaches | a loopback address or a unix socket |
| The application sees | the overlay address of the client | a local connection; with [the identity of the caller](#the-identity-of-the-caller), also the device, the login and the groups |
| Who publishes it | an admin, with a rule | an admin, or the device inside an offer |
| What you set up | a rule of the policy | the gate, the service, its backend on the host and a rule |

Use a port of the host for:

- the access to the machine: SSH, monitoring or backups;
- UDP or ICMP;
- a host that can not run services, for example a server node or a device without Linux.

Use a service for:

- applications on one host that have different audiences;
- an application that must know its caller;
- an application whose name must not depend on the host, for example `gitlab.<zone>`;
- teams that publish their own applications inside the limits of an offer.

For example, a GitLab server can have both: `tcp/22` of the host for its admins, and a service for the web page.

**A service does not close the port of its application on the host.** When a rule of the policy also admits clients to
that port, they reach the application without the service. Let the application listen only on a loopback address or
on a unix socket, or remove the rule.

Other functions put an application into the overlay without a service of a device:

- For an application in a Kubernetes cluster, use a [Kubernetes Service](kubernetes.md).
- For an application that can not run with the agent on its host, use a [workload class](workloads.md).

## Publish a service of an admin

You need: the role owner or admin, and a Linux device of a profile with the capability `device/service-proxy` (refer
to [How a service runs](#how-a-service-runs)). A server node can not be a host.

1. Turn on the gate for the devices of profiles (critical):

   ```sh
   magrathea admin service gate profiles
   ```

2. Define the service (high). The example makes port 443 of `web1` reachable as `gitlab.web1.<zone>` and
   `gitlab.<zone>`, in the group `share-git`:

   ```sh
   magrathea admin service put -name gitlab -hosts web1 -port 443 -to share-git -zone gitlab
   ```

3. Admit the clients to the group of the service in the policy (refer to [Policy](policy.md)):

   ```text
   allow from group:dev to group:share-git tcp/443
   ```

4. On the host, root sets the local backend of the port. **A port without a backend is closed.**

   ```sh
   sudo magrathea services backend gitlab 443=127.0.0.1:8443
   ```

Check: `magrathea admin service list` shows the identity `gitlab.web1` as `runs` (refer to
[Check the state of a service](#check-the-state-of-a-service)).

To remove the service: `magrathea admin service remove gitlab` (low).

## The admin commands

```sh
magrathea admin service list                                # the gate, the offers, the services
magrathea admin service show gitlab.web1                    # one service, its identities and its ID
magrathea admin service offer -profile web -to share-web -max 3 -zone 'wiki,web*'        # critical
magrathea admin service approve wiki.web2                   # high: a service that waits
magrathea admin service remove gitlab                       # low
```

The same functions are in the web GUI (the page Services), in the TUI (the command palette) and in MCP (as proposals,
refer to [AI tools (MCP)](mcp.md)). The network document has the gate, the offers and the services of the admins,
not the services that devices publish (refer to [The configuration as a document](config.md)).

`<service>` is the name of the service, `<service>.<host>` (a service that devices publish can have the same name on
more hosts), or its ID.

### The gate

`service gate off|profiles|all`:

- `profiles` permits services on the devices of profiles. `all` also permits them on the devices of users. To turn
  the gate on is critical.
- With `off`, no service is in the overlay. The services and their addresses stay.
- With `profiles`, the services of the devices of users are not in the overlay, also the services that were active
  before the change.

### A service of an admin

`service put` sets:

- the name (a DNS label);
- the hosts (`-hosts`: devices of profiles, with the capability `device/service-proxy`);
- the TCP ports (`-port`);
- the destination-only groups (`-to`);
- the names directly in the zone (`-zone`);
- `-identity`: the [identity of the caller](#the-identity-of-the-caller) for the backends (off by default);
- `-identity-strict`: [`identity: strict`](service-identity-modes.md#identity-strict), the identity only from the
  table of the callers (off by default; needs `-identity`).

A `put` with the name of an existing service of an admin changes it; the name does not change. A `put` without
`-identity` or `-identity-strict` keeps the current value; `-identity=false` turns both off.

### An offer

`service offer -profile <name>` lets the devices of the profile publish their own services (refer to
[A service that a server publishes](#a-service-that-a-server-publishes)). **An offer is critical: its devices put hosts
into its groups.**

| Flag | Content | Default |
|------|---------|---------|
| `-to` | the groups that a service can have | |
| `-max` | the most services of one device | 5 (the offer of a group: 3) |
| `-lifetime` | the longest time until the end of a service | 0: no end (the offer of a group: 8 hours) |
| `-approval` | `admin` (each new service waits for an approver) or `none` | `admin` |
| `-zone` | the names and patterns directly in the zone | |
| `-identity` | the [identity of the caller](#the-identity-of-the-caller) for the services of the offer | off |
| `-identity-strict` | [`identity: strict`](service-identity-modes.md#identity-strict) for the services of the offer; needs `-identity` or `-own` | off |

- The offer of a group (`-group <name>`) is for the devices of its users (refer to
  [The services of the devices of users](#the-services-of-the-devices-of-users)).
- The defaults apply to a new offer. A change of an offer changes only the flags that you give; the other fields keep
  their current values.
- `service offer -clear -profile <name>` removes the offer (medium): its services stop.

### The approval

`service approve <service>` makes a service that waits active (high).

- The approval has the ports, the groups and the names that the list showed. When the host changed the service in
  the meantime, the approval is refused: look at it again.
- The approval also refuses a service when one of its new names directly in the zone is not free now (for example a
  new login or device has it).

### The policy

The policy admits clients to a group of the service, for example `allow from group:dev to group:share-git tcp/443`, or
to `device:<service>.<host>`. **The selector `any` does not select a service.**

## Check the state of a service

`magrathea admin service list`, the page Services of the web GUI, the TUI (through its command palette) and the MCP
tool `list_services` show the state of each identity. The agent of the host reports the state of the proxy at each
change, else each hour.

| State | Meaning | Next action |
|-------|---------|-------------|
| `runs` | the identity is in the overlay, and its proxy runs | none |
| `stopped` | the device is disconnected, or the unit `magrathea-services` does not run | refer to [Runbooks](runbooks-backups-and-services.md#the-proxy-of-a-service-does-not-run) |
| `fails` | the proxy stops again and again, for example without Landlock | read the log of the unit `magrathea-services` |
| `starts` | the proxy starts | wait |
| unknown | the host sent no report for two hours, or another state | examine the host |

Each state other than `runs` shows as "in the overlay, but the proxy" and the state, with the reason of the host. The
metric `magrathea_service_proxy_up` and the alert `MagratheaServiceProxyDown` are in [Monitoring](monitoring.md).

The device lists (`magrathea admin device list`, the page Devices of the web GUI, the tab Devices of the TUI and the
MCP tool `list_devices`) show each identity after the devices, with its host. The topology (`magrathea admin
topology`, the page Topology and the MCP tool `get_topology`) lists them under "Services of devices".

## How a service runs

The diagram shows the parts of a service on its host, the types of backend, and where each check of a connection is.
A backend on a unix socket gets the identity of the caller, and a backend on a TCP port gets it only with the form
`signed:` (refer to [The identity of the caller](#the-identity-of-the-caller)).

```mermaid
flowchart LR
    C["Client device<br/>Nebula certificate of the client"]
    subgraph H["Host (Linux device)"]
        subgraph U["Unit magrathea-services"]
            P["Proxy of the service<br/>Nebula in user space, certificate of the service<br/>check 1: the certificate of the client<br/>check 2: the policy (Nebula firewall)"]
            S["Supervisor<br/>check 3: the path of the socket again<br/>check 4: the uid of the process that listens"]
        end
        T["Backend on a TCP port<br/>127.0.0.1:8080<br/>signed: check 5: the signature"]
        X["Backend on a unix socket<br/>/run/wiki/magrathea.sock<br/>check 5: the peer is magrathea-services"]
    end
    C ==>|"Nebula tunnel (encrypted)"| P
    P -->|"TCP; with the form signed: the header with the identity and a signature"| T
    P -.->|"asks for a connection"| S
    S -->|"connects, gives the connection to the proxy"| X
    P -->|"header with the identity, then the data"| X
```

- Each service has one identity for each device that runs it (its host): the name `<service>.<host>`, an address of
  the overlay, and the groups of the service and `mg:device-service`. A rule of the policy must name a group of the
  service, or `device:<service>.<host>`.
- The agent of the host makes a Nebula key for each identity, records it with a statement that the device key signs,
  and gets the certificate of the identity. The certificate has the lifetime of the certificates of the host, and it
  ends never after the end of the service. A new device key of the host ends the keys of its services: the agent
  makes new keys. For a port with a `signed:` backend, the identity also has a signing key (Ed25519): it signs only
  the header for this backend.
- The unit `magrathea-services` runs one proxy process for each service: Nebula in user space with a listener for
  each port. The proxy connects each connection to the local backend of its port. The unit starts when the device has
  a service with a key and a certificate. Refer to [Installation](../installation.md) for its user and its sandbox,
  and to [The keys of a device](hosts.md#the-keys-of-a-device) for the keys of the services.
- A host runs services only when its agent reports the capability `device/service-proxy`: a Linux device with the
  unit `magrathea-services` and a kernel with Landlock (Linux 5.13 or later, with `landlock` in the list of the LSMs).
  Each proxy refuses to run without Landlock, except when the admin of the device adds `-without-landlock` to
  `magrathea services supervise` in the unit (or in a drop-in of it).
- The identity follows its host: while the host is pending, suspended, lapsed or restricted, the service is not in
  the overlay.
- A revocation of the host (also the removal of its user, or the pending expiry) ends the identities of the host: a
  service that the host published is removed, and the host leaves each service of an admin. The names are free at
  once; the addresses are held until the end of the last certificates. A new device with the name of the old host
  (for example a replacement) can publish the same services again.
- "Not in the overlay" means: no name, no rule of the policy and no new certificate. When the service can come back
  (a stop, the gate, the offer, a suspended host), its last certificate is not in the blocklist. **Root on the host
  can answer at the address of the service until the end of that certificate** (the certificate lifetime of the
  profile of the host). A removal of the service, or a revocation of the host, puts its certificates into the
  blocklist at once.

## A service that a server publishes

A device of a profile (for example a server) can publish services itself, inside the **offer** of its profile. The
offer sets:

- the groups that a service can have (destination-only groups);
- the most services of one device (1 to 100);
- the longest time until the end of a service (or no end);
- the names directly in the zone that a service can get (names or patterns, for example `wiki` or `web*`);
- if each new service waits for an approver (`admin`) or not (`none`).

The diagram shows how a service that the device publishes gets into the overlay, and where each check is:

```mermaid
sequenceDiagram
    participant R as Root on the device
    participant A as Agent of the device
    participant M as Server nodes
    participant V as Approver
    R->>A: services publish
    Note over A: Check the right to use the agent<br/>(polkit, or the pre-approval)
    A->>M: The request, signed with the device key
    Note over M: Check the signature, the time and the limits<br/>Check the request against the offer of the profile
    alt the offer requires an approver, or a name is outside the offer
        Note over M: The service waits
        V->>M: service approve (each name is checked again)
    end
    Note over M: The service is active
    A->>M: The Nebula key of the service, signed with the device key
    M-->>A: The certificate of the service
```

Root on the device publishes, changes and removes the services of the device:

```sh
sudo magrathea services publish -name wiki -port 443=127.0.0.1:8080 -to share-web -zone wiki
sudo magrathea services publish -name wiki -port 443,8443 -to share-web    # a change: the same name
sudo magrathea services remove wiki
```

- `-port` is a list of TCP ports. `<port>=<backend>` also sets the local backend of the port. A change keeps the
  backends of the ports that stay.
- `-to` is a list of groups of the offer, by name. At least one group is necessary.
- `-zone` is a list of names directly in the zone, for example `wiki.<zone>`. The service always also has the name
  `<service>.<host>`.
- The agent signs the request with the device key and sends it to a server node. The server nodes check it against
  the offer of the profile of the device. No session of a user is necessary.
- A new service is active at once, except when the offer requires an approver, or when a name directly in the zone
  is not in the names of the offer. Then the service waits for an approver of the network. Its name
  `<service>.<host>` and its address are reserved. Its new names directly in the zone are not reserved: they stay
  in the request until the approval, so a waiting service does not block a login, a device or a record. The request
  refuses a name that is not free; the approval checks each name again. When the offer has a lifetime, the time
  starts when the service becomes active.
- A change of an active service can not add a name directly in the zone outside the offer: remove the service and
  publish it again.
- The limits of a device:
  - At most the `-max` of the offer: the services of the device that are not removed.
  - At most two times that number of addresses: in use, or held after a removal. After a removal, the address is held
    until the end of the last certificate of the service (the certificate lifetime of the profile of the device).
  - At most 10 requests that publish or start a service in one hour. A stop and a removal do not count, and this
    limit does not refuse them.
  - The time of each request must be later than the time of the last applied request of the device, and inside the
    permitted clock difference.
  - The API of the server nodes allows 10 requests of a device at once, then one each 6 minutes. A stop and a removal
    have a separate limit with the same values. The automatic renewals of the host have their own limit. The metric
    `magrathea_rate_limited_total` counts the refusals (the limits `request` and `request_stop`).
- A device whose name is the login of a user (also of a removed user) can not have a service: the name
  `<service>.<host>` would be the name of a device of that user. Rename the device first. A new login can not be the
  name of a device with a service.
- A service of a device follows its offer: when the profile has no offer any more, the service is not in the overlay.
  A group that the offer does not have any more is not a group of the service any more.
- `services publish` and `services remove` need the same polkit actions as `services backend` (refer to
  [The local backends](#the-local-backends)), except inside [the pre-approval](#the-pre-approval).

### Stop, start and the end

```sh
sudo magrathea services publish -name wiki -port 443 -to share-web -for 8h   # the end: 8 hours from now
sudo magrathea services stop wiki
sudo magrathea services start wiki            # the same ports and audience again, with a new end
sudo magrathea services start -for 2d wiki
```

- `-for` is the time until the end (`30m`, `8h`, `7d`). It can not be longer than the lifetime of the offer. Without
  `-for`, the service gets the lifetime of the offer (or the end of the pre-approval).
- A stopped service is not in the overlay, but its name and its address stay reserved. The server nodes stop an
  active service at its end, and they remove a service that is stopped for 30 days.
- The agent keeps the last request of each service that it published. `services start` sends it again. A start that
  adds a group or a name outside the offer waits for an approver again.
- `services stop` needs only the right to use the agent: it makes the device safer.
- The agent stops the active services of the device when the user disconnects the device and before "Forget
  network". A restart or a crash of the agent does not stop them: the end of the service and its certificate limit
  them.
- `services list` also shows the services that the device published, with their state (`active`, `pending` or
  `stopped`), their audience and their end.
- The web GUI of the device has the same functions on the page "This device", "Services": the services in the
  network with their backends, the published services with Stop, Start and Remove, "Stop all services", the form
  Publish and the pre-approval. "Remove …" and "Stop all services …" ask first and name the effect. The TUI runs
  the commands through its command palette. MCP has no function that publishes, starts or changes a service.
- `magrathea status`, the page "This device" of the web GUI, the TUI and the tray show "this device offers N services
  in the network" while a service of the device is in the overlay. The tray item "Stop all services" stops each active
  service that the device published.

### The pre-approval

The pre-approval lets programs of the device publish and start services without the password, inside limits that
the user sets with the password:

```sh
sudo magrathea services allow -ports 3000-3999,8080 -to share-web -until 7d
sudo magrathea services allow -clear
```

- `-ports` is a list of ports and port ranges (at most 16). It can not include all ports.
- `-to` is the audience: groups of the offer.
- `-until` is the end of the pre-approval: a time from now (`8h`, `7d`), a date (`2026-12-31`) or a time in RFC 3339.
  It is at most 30 days from now.
- Inside the pre-approval, `services publish` and `services start` need only the right to use the agent: each port in
  a range, each group in the audience, and an end before the end of the pre-approval. Without `-for`, the service ends
  with the pre-approval. The ranges are also the local ports: a given backend must have a port in a range, and a
  change of an existing backend needs the polkit actions of `services backend`.
- `services allow` needs the same polkit actions as `services backend`. The pre-approval is a file of the agent. It
  protects the user against the programs of the device; the offer stays the limit of the network.

## The services of the devices of users

With the gate `all`, an offer to a group of users lets the devices of its users publish services:

```sh
magrathea admin service gate all                                              # critical
magrathea admin service offer -group devs -own -to share-dev -max 2 -lifetime 8h -approval none   # critical
```

- The offer of a group needs a `-lifetime` (an end for each service) and has no names in the zone. `-own` permits the
  audience `own`: the other devices of the same user. The policy then admits the devices of the user to the ports of
  the service; no rule is necessary.
- A user in more groups gets the union of their offers: each group and `own` of an offer, the largest `-max`, the
  longest `-lifetime`, and no approval when one offer has `-approval none`. The option `-identity` is not part of
  the union: a service of the user has the identity of the caller only when each of its groups comes from an offer
  with `-identity`.
- The name of a service of a device of a user is `<service>.<device>.<login>` in the zone, for example
  `preview.laptop.alice.home.internal`. It has no other name.
- A service of a user stops at its end, and when the device disconnects or leaves the network. While the user is
  disabled or removed, the service is not in the overlay. The user can stop and start it (refer to
  [Services of your device](../user/services.md)).
- A start that adds a group waits for an approver when the offer requires one.

## The local backends

The backend of a port is an address on the device: `127.0.0.0/8` or `::1` with a port. The agent refuses each other
address. A port without a local backend is closed: the proxy does not open it. So an admin who defines a service
can not make the device send one of its local ports to the overlay; root on the device sets the backends. A publish
on the device (`services publish`) writes a backend for each port: the given one, else the same port on `127.0.0.1`.

```sh
magrathea services list                              # the services of this device, the ports, the backends, the state
sudo magrathea services backend gitlab 443=127.0.0.1:8443
sudo magrathea services backend gitlab 443=          # no backend: the port is closed
```

- `services list` shows each service of the device: the name of the identity, its IPv4 address, its state (`key`:
  the key waits for its record; `certificate`: the certificate waits; `ready`: the proxy can run), each port with its
  backend, and the end of the service.
- `services backend` needs the polkit action `org.magrathea.agent.service` (the user who joined the host, with the own
  password) or `org.magrathea.agent.service-other` (another user: the password of an admin). Root and the user of the
  agent need no check. Refer to [Who can join a host](hosts.md#who-can-join-a-host) for the polkit actions.
- The proxy of the service gets the new backend at once (the agent writes a new generation).

A backend has one of three forms:

| Form | The backend gets |
|------|------------------|
| `127.0.0.1:8443` | the connection, without the identity of the caller |
| `unix:/run/wiki/magrathea.sock` | the connection and [the identity of the caller](#the-identity-of-the-caller), on a unix socket with an absolute path. This is the recommended form for the identity |
| `signed:127.0.0.1:8080` | the connection and the identity with a signature, on a loopback TCP port. For a backend that can not use the unix socket, for example in a container ([A backend on a TCP port](#a-backend-on-a-tcp-port)) |

**A backend on a TCP port sees each connection from a loopback address.** A program that trusts local connections (a
database with `trust` for `127.0.0.1`, an admin page for the local host) then trusts each client that the policy
admits to the service. Use a backend that requires its own authentication, or a separate port that does not trust local
connections.

## The identity of the caller

A backend on a unix socket, or on a TCP port with the form `signed:`, gets the identity of the caller at the start of
each connection: the device or the server node, the login of the user of the device, and the groups of the caller that
the rules of the service name. The backend can then decide by user or by group without a login of its own. The
format, the checks of a backend, a systemd socket unit as an example and the Go package are on the page
[The identity of the caller: the format for a backend](service-identity.md).

```sh
magrathea admin service put -name wiki -hosts web1 -port 443 -to share-web -identity    # high
magrathea admin service offer -profile web -to share-web -identity                     # critical
sudo magrathea services backend wiki 443=unix:/run/wiki/magrathea.sock                 # on the host
```

- **The option `identity`.** A service of an admin and an offer have the option (off by default). The host then gets
  the data of the callers of its services: their overlay addresses, device names, logins, groups and Nebula public
  keys. The data is for each device and server node that a rule of the policy admits to a group of the service (a
  rule with a group, a device name or `any` as the source), not only the members of a group. The review of an offer
  with the option says "the host learns the logins and devices of each source that the policy admits to these groups,
  also after a later change of the policy".
- **The mode.** In the mode `table`, the host gets a row for each caller. In the mode `certificate`, the host gets
  rows only for the callers whose rights became smaller, the server nodes, the unmanaged devices and the gateways;
  each other caller gets its identity from the certificate of its tunnel. The mode `certificate` needs the feature of
  the gate `services/identity-cert`, the end of its warm-up, and the capability `device/service-identity-cert` of the
  host. The option `identity: strict` keeps the mode `table` for a service. Refer to [A row or the
  certificate](service-identity-modes.md).
- **A later change of the policy that admits more sources gives the host their logins and devices, with the next
  configuration. The review of that change does not warn.** Before you widen a rule to a service, look at
  `admin service list` for the option.
- **The audience `own`.** A service of a device of a user with the audience `own` has the identity also without the
  option: the table then has only the devices of the same user. Without the option and without `own`, the backend
  gets the kind `unknown`, and the host gets no rows.
- **The privacy notice.** The privacy notice that Magrathea writes names the services and the offers with the option.
  A change set that turns the option on makes a new version of the notice, and the users accept it again (refer to
  [The documents that Magrathea writes](consent.md#the-documents-that-magrathea-writes)).
- **The gate.** The option needs all server nodes with the feature `services/identity`. The host must report the
  capability `device/service-identity` (a Linux device on amd64, arm64 or riscv64; the proxy refuses unix sockets with
  a seccomp filter). An older agent refuses the backend `unix:`.
- **Only the host sets the form.** `magrathea services backend` and the local web GUI set `unix:` and `signed:`; the
  admin frontends and the network document can not. Each such backend needs the polkit action
  `org.magrathea.agent.service` (or `service-other`), also inside the pre-approval.
- **The owner of the socket.** The host records the uid of the owner. When a user other than root joined the host
  through the agent socket, the owner is always that user, also when root sets the backend and also on a device of a
  profile. Else the owner is the user who sets the backend (root: 0). At each connect, the supervisor of the proxies
  compares the uid of the process that listens on the socket with the recorded uid, and refuses a difference.
  `services list` shows the recorded owner. On a host that root joined, a backend that does not run as root uses a
  socket of systemd: refer to [Go with a socket of systemd](service-identity.md#go-with-a-socket-of-systemd).
- **The path.** No symbolic link in the path; each directory is owned by root or by the owner, and no group or other
  user can write it. The agent refuses a path below `/home`, `/root`, `/run/user`, `/tmp` and `/var/tmp`: the unit
  `magrathea-services` can not see them. Use `/run/<application>/magrathea.sock`.
- **The check of the certificate.** The proxy gives the identity of the table only when the certificate of the tunnel
  of the caller confirms it: the name, the Nebula public key, the kind, the device name, and `u:<login>` for a device
  of a user (a device without a login has no `u:` group). The groups are the groups of the table that the certificate
  also has. Else the kind is `unknown`.
- **A change closes the connection.** With each new configuration of the host, the proxy computes the identity of
  each open connection again. When it changed (a group, the login, the device), the proxy closes the connection. A new
  certificate with the same values closes nothing.
- **A TCP backend without `signed:` gets no identity**: each local process can connect to a loopback port and write a
  false header.
- **The limits.** The identity is as strong as the host: root on the host can write each identity to its backends.
  A source behind a subnet gateway or a WireGuard bridge, or on a routed address, is not a caller with an identity.
  The close after a change is as late as the next configuration of the host. A change of a group that many callers
  have closes all their connections at once.

### A backend on a TCP port

The form `signed:<address>` is for a backend that can not check the user of a unix socket: a container (the user ID of
the sender is a different one there), or a program that also runs in Kubernetes. Use a unix socket when you can.

```sh
sudo magrathea services backend wiki 443=signed:127.0.0.1:8080
magrathea services identity wiki      # the values for the verifier of the backend
```

The diagram shows the parts, and where each check is:

```mermaid
sequenceDiagram
    participant A as Agent of the host
    participant N as Server node
    participant P as Proxy of the service
    participant B as Backend (TCP port)
    A->>N: Record the signing key of the service
    Note over N: Check: the host signed the record,<br/>the service is on this host
    A->>N: Request a certificate
    Note over N: Check: the permission for the identity
    N-->>A: Certificate and statement of the signing key
    Note over A: Check: a server node of the manifest signed the statement
    A->>P: Signing key and statement
    P->>B: Header with the identity and the signature
    Note over B: Check: the signature, the service, the destination,<br/>the time, the source, no copy
```

- **The backend must verify the signature.** Each local process can connect to the port. A backend that reads the
  header and does not verify it accepts false identities. The verifier is in the Go package and in the C library; the
  settings and the checks are on the page
  [A backend on the host of the proxy](service-identity.md#a-backend-on-the-host-of-the-proxy).
- **The permission** is the same as for a unix socket: the option `identity` of the service or of the offer, or the
  audience `own`.
- **The gate.** It needs all server nodes with the feature `services/identity-signed`, and a host with the capability
  `device/service-identity-tcp`.
- `services list` shows the state of the identity of each such port:

  | State | Meaning |
  |-------|---------|
  | `ready` | the proxy signs the header of each connection |
  | `waits: gate` | a server node has an older release |
  | `waits: identity off` | the service has no option `identity` and no audience `own` |
  | `waits: statement` | the host has no valid statement of a server node yet |

  In each state `waits`, the header has only the overlay addresses and no signature: the verifier of the backend
  refuses the connection.
- **Nobody checks the owner of the port.** When the backend does not run, another local process can take its port. It
  then gets the connections and the identities of the callers. With a unix socket, the supervisor refuses this.
- `admin service list` shows which hosts of a service have a signing key.
- **Before a downgrade** of the host to a release without this form, set the port to another backend. An older agent
  closes the port, and an older supervisor does not start the service, also not its other ports.

## Security

- With the credentials of systemd, the keys of the services are encrypted with their own wrapping key
  (`services-key`): Nebula of the host can not open them, and the unit `magrathea-services` can not open the keys of
  the device.
- Each proxy process gets only the keys of its own service. Before Nebula starts, the process closes its file access
  with Landlock: it can read only below `/etc`, `/run/systemd/resolve`, `/usr/share/zoneinfo` and `/nix/store` (the
  name resolution, the time zone and the program files; the file modes apply too), and it can write no file. With
  Linux 6.7 or later, its TCP connections go only to the ports of its backends and to port 53, on each address; UDP
  has no limit. A compromised proxy can read the traffic of its service and connect to these ports of the host and of
  other hosts, but it can not read a key or the state directory of the agent.
- A proxy can not open a unix socket: a seccomp filter refuses `socket` and `socketpair` with `AF_UNIX`, io_uring
  (which can make a socket past that check), and `ptrace`, `pidfd_getfd`, `process_vm_readv` and
  `process_vm_writev` (the access to another proxy of the same user). The unit `magrathea-services` also refuses the
  io_uring calls. The supervisor connects to the unix socket of a backend of the own service of the proxy and gives the
  proxy the connection: a compromised proxy can not reach the backend of another service.
- The unit `magrathea-services` hides the directories of the sockets of the host (`/run/magrathea`,
  `/run/magrathea-agent` and the sockets of a server node): a proxy can not give commands to the Nebula of the host or
  call the agent.
- The server nodes check each key statement against the device key of the host. One compromised server process can
  not set the key of a service.

## Networks with older server nodes

- The removal of the services of a revoked host needs 0.52 or later on each server node (the gate
  `check/fixes-0.52`). With older nodes, the identities of a revoked host stay until an admin removes the service or
  changes its hosts.
- With server nodes older than 0.52 (the gate `check/fixes-0.52`), a waiting service reserves its names directly in
  the zone at once.
- An agent older than 0.52 does not report the state of the proxy.
