# Services of a device

A service of a device makes TCP ports of a Linux device reachable in the overlay under an own name and an own
address, with its own groups: for example the GitLab of a server of a profile as `gitlab.web1.<zone>`, in the group
`share-git`. The policy admits clients to the groups of the service, not to the device. A client that reaches the
service does not reach the device itself or its other ports.

The function is off until an admin turns on the gate. The admin functions are not complete yet: this page describes
the part on the device.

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
