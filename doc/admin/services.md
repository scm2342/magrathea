# Services of a device

A service of a device makes TCP ports of a Linux device reachable in the overlay under an own name and an own
address, with its own groups: for example the GitLab of a server of a profile as `gitlab.web1.<zone>`, in the group
`share-git`. The policy admits clients to the groups of the service, not to the device. A client that reaches the
service does not reach the device itself or its other ports.

The function is off until an admin turns on the gate.

## The admin commands

```sh
magrathea admin service gate profiles                       # critical: services on devices of profiles
magrathea admin service put -name gitlab -hosts web1 -port 443 -to share-git -zone git   # high
magrathea admin service offer -profile web -to share-web -max 3 -zone 'wiki,web*'        # critical
magrathea admin service list                                # the gate, the offers, the services
magrathea admin service show gitlab.web1                    # one service, its identities and its ID
magrathea admin service approve wiki.web2                   # high: a service that waits
magrathea admin service remove gitlab                       # low
```

- **The gate** `service gate off|profiles|all`: `profiles` permits services on the devices of profiles. To turn it on
  is critical. With `off`, no service is in the overlay; the services and their addresses stay.
- **A service of an admin** `service put`: the name (a DNS label), the hosts (devices of profiles, with the
  capability `device/service-proxy`), the TCP ports, the destination-only groups (`-to`), and the names directly in
  the zone (`-zone`). A `put` with the name of an existing service of an admin changes it; the name does not change.
- **An offer** `service offer -profile <name>`: the devices of the profile publish their own services (refer to
  [A service that a server publishes](#a-service-that-a-server-publishes)). `-to` lists the groups that a service can
  have, `-max` the most services of one device (default 3), `-lifetime` the longest time until the end of a service
  (default 0: no end), `-approval admin` (the default) or `none`, `-zone` the names and patterns directly in the
  zone. An offer is critical: its devices put hosts into its groups. `service offer -clear -profile <name>` removes
  it (medium): its services stop.
- **The approval** `service approve <service>`: a service that waits becomes active (high). The approval has the
  ports, the groups and the names that the list showed: when the host changed the service in the meantime, the
  approval is refused; look at it again.
- `<service>` is the name of the service, `<service>.<host>` (a service that devices publish can have the same name
  on more hosts), or its ID.
- The policy admits clients to a group of the service, for example `allow from group:dev to group:share-git tcp/443`.
  The selector `any` does not select a service.
- The same functions are in the web GUI (the page Services), in the TUI (the command palette) and in MCP (as
  proposals, refer to [AI tools (MCP)](mcp.md)). The network document has the gate, the offers and the services of
  the admins, not the services that devices publish (refer to [The configuration as a
  document](config.md)).

## How a service runs

- Each service has one identity for each device that runs it (its host): the name `<service>.<host>`, an address of
  the overlay, and the groups of the service and `mg:device-service`. The selector `any` of the policy does not
  select an identity: a rule must name a group of the service, or `device:<service>.<host>`.
- The agent of the host makes a Nebula key for each identity, records it with a statement that the device key signs,
  and gets the certificate of the identity. The certificate has the lifetime of the certificates of the host, and it
  ends never after the end of the service. A new device key of the host ends the keys of its services: the agent
  makes new keys.
- The unit `magrathea-services` runs one proxy process for each service: Nebula in user space with a listener for
  each port. The proxy connects each connection to the local backend of its port. The unit starts when the device has
  a service with a key and a certificate. Refer to [Installation](../installation.md) for its user and its sandbox,
  and to [The keys of a device](devices.md#the-keys-of-a-device) for the keys of the services.
- A host runs services only when its agent reports the capability `device/service-proxy`: a Linux device with the
  unit `magrathea-services`. A server node can not be a host.
- The identity follows its host: while the host is pending, suspended, lapsed, revoked or restricted, the service is
  not in the overlay.

## A service that a server publishes

A device of a profile (for example a server) can publish services itself, inside the **offer** of its profile. The
offer sets:

- the groups that a service can have (destination-only groups);
- the most services of one device (1 to 100);
- the longest time until the end of a service (or no end);
- the names directly in the zone that a service can get (names or patterns, for example `wiki` or `web*`);
- if each new service waits for an approver (`admin`) or not (`none`).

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
  is not in the names of the offer. Then the service waits for an approver of the network. Its name and its address
  are reserved. When the offer has a lifetime, the time starts when the service becomes active.
- A change of an active service can not add a name directly in the zone outside the offer: remove the service and
  publish it again.
- The limits: the services of a device that are not removed are at most the number of the offer. The addresses of
  the services of a device that are in use or held after a removal are at most two times that number. At most 10
  requests of a device are applied in one hour. The time of each request must be later than the time of the last
  applied request of the device, and inside the permitted clock difference.
- A service of a device follows its offer: when the profile has no offer any more, the service is not in the overlay.
  A group that the offer does not have any more is not a group of the service any more.
- `services publish` and `services remove` need the same polkit actions as `services backend` (refer to
  [The local backends](#the-local-backends)).

## The local backends

The backend of a port is an address on the device: `127.0.0.0/8` or `::1` with a port. The agent refuses each other
address. A port without a local setting goes to the same port on `127.0.0.1`.

```sh
magrathea services list                              # the services of this device, the ports, the backends, the state
sudo magrathea services backend gitlab 443=127.0.0.1:8443
sudo magrathea services backend gitlab 443=          # the default again: 127.0.0.1:443
```

- `services list` shows each service of the device: the name of the identity, its IPv4 address, its state (`key`:
  the key waits for its record; `certificate`: the certificate waits; `ready`: the proxy can run), each port with its
  backend, and the end of the service.
- `services backend` needs the polkit action `org.magrathea.agent.service` (the user who joined the host, with the own
  password) or `org.magrathea.agent.service-other` (another user: the password of an admin). Root and the user of the
  agent need no check. Refer to [Who can join a host](devices.md#who-can-join-a-host) for the polkit actions.
- The proxy of the service gets the new backend at once (the agent writes a new generation).

**The backend sees each connection from a loopback address.** A program that trusts local connections (a database
with `trust` for `127.0.0.1`, an admin page for the local host) then trusts each client that the policy admits to the
service. Use a backend that requires its own authentication, or a separate port that does not trust local
connections.

## Security

- With the credentials of systemd, the keys of the services are encrypted with their own wrapping key
  (`services-key`): Nebula of the host can not open them, and the unit `magrathea-services` can not open the keys of
  the device.
- Each proxy process gets only the key of its own service. Before Nebula starts, the process closes its file access
  with Landlock: it can read only the files of the name resolution and of the time zone. With Linux 6.7 or later, it
  can also connect only to the ports of its backends and to port 53. A compromised proxy can read the traffic of its
  service and connect to the loopback addresses of the host, but it can not read a key.
- The server nodes check each key statement against the device key of the host. One compromised server process can
  not set the key of a service.
