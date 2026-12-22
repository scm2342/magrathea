# ADR-0093: Services of a device with their own identity, published inside an offer

- Status: Accepted
- Date: 2026-12-19

## Context

A Kubernetes cluster can put a Service into the overlay (ADR-0085): the Service has its own device, address, name
and groups. A server without Kubernetes is only a device. The policy names the host, the name is the name of the
host, and a rule to the host opens its network stack. A user can not show a local program to colleagues.

The owner asked for the same function on servers and, with more care, on devices of users (IDEA-0054). The owner
has two worries: the security, and a name that points to a wrong device. The owner decided on 2026-12-19 that the
strategy of MCP does not change.

Two decisions give the patterns. ADR-0085: a publication with destination-only groups and the group `mg:service`,
and a proxy in user space. ADR-0090: a host gets a second identity with a statement of its device key, and an offer
gives a group or a profile a right with a quota and an approval mode.

## Decision

- **A service is a publication of a device** (plan 61): its own Nebula identity for each service and host, with
  the groups of the service and the system group `mg:device-service`, and nothing of its host. The identity is not
  a device of the table of devices (as the bridge identity of ADR-0090), and it has no signing key: no key of a
  service can sign for a user. The groups are destination-only, and the name is never a source.
- **`any` does not select a service identity**, as a source and as a destination. A rule reaches a service only
  through a group of the service or its device name. A service identity reaches no host and no server node; the
  agent of the host makes its renewals.
- **The agent of the host runs the proxy** without privileges, with Nebula in user space. The proxy sends TCP ports
  to a backend on the loopback address.
- **The backend address is only local.** The replicated state has the ports, not the backend. An admin or a server
  node can not make a host send a local port to the overlay.
- **Three ways to make a service, one mechanism:** an admin defines it on devices of a profile; a device of a
  profile publishes it inside an offer to its profile; a device of a user publishes it inside an offer to a group
  of its user. An offer has the groups, the quota, the lifetime and the approval mode. The gate is a network
  setting, off by default.
- **The principal of a request is the device.** The device key signs the request and the key statement of the
  identity; the state machine checks both against the key of the host in the state, inside a clock window. The voters
  sign the entitlement
  of the identity (ADR-0052).
- **The names:** the device name of an identity is below the name of its host. A login and the name of a device, a
  node or a peer must not be equal, so that this subtree has one owner. A device of a profile can get names
  directly in the zone, by the rules of ADR-0091. A device of a user gets no other name: no short name, no name
  directly in the zone and no wildcard, also not with an approval.
- **The audience of a service of a user device** is `own` (the other devices of the same user, a rule of the
  compiler) or destination-only groups of the offer. A user does not write a policy rule.
- **A service of a user device has an end** and follows its host and its owner (revoked, stopped, restricted, idle,
  removed). A stopped service keeps its name and its address for 30 days.
- **The consent of the user** is on the device: the own password for each new service, or a pre-approval with a
  list of local ports, an audience and an end. The agent enforces it. It is not a control of the network, and it
  does not protect against root of the device.
- **MCP does not change** (ADR-0020): it proposes the admin operations; the MCP of a device has no tool that
  publishes a service, also not inside a pre-approval.

## Consequences

- The design had a security review before the implementation (plan 61 §15, R-01 to R-08).
- A server gets services with their own names, addresses and groups. A rule to a service opens only the ports of
  the proxy. A backend can listen only on the loopback address.
- A name of a user service has its owner in it, and only the owner can publish it again. An address is not used
  again while a certificate with it is valid, and a stopped service keeps its address. Thus an old DNS answer gives
  the same service or no connection.
- **The backend sees the loopback address as the source.** A program that trusts local connections then trusts each
  client that the policy admits. Magrathea can only warn; the PROXY header helps only a backend that reads it.
- Each service uses an overlay address and a certificate. The quota of an offer counts also the stopped services.
- An admin who wants a rule for all services must name their groups: `to any` is not sufficient. This is different
  from a Service of a cluster (ADR-0085).
- The proxy has its own user and wrapping key, so a compromised proxy does not get the key of the host.
- Root on a host (A3) gets the keys of its service identities and can publish inside the offer. It gets no group
  outside the offer and no name outside the subtree of the device. One compromised server process (A6) can not set
  a key, make a request or open a local port. One admin (A5) can not open a local port. Plan 39 gets these lines.
- Each user with a service runs a web site in the zone. All web sites of the zone are one site for cookies
  (ADR-0091); the documentation of the offers says it.
- The security conflict with the ease of use (ADR-0002): each offer has the defaults `approval: admin` and no group;
  the admin can select `approval: none`.
- Linux first. macOS and the BSDs can follow with the same design; Windows and Android are not planned.

## Related ideas

- IDEA-0054 (services of a device without Kubernetes): this ADR decides it; plan 61 is the design.
- IDEA-0053 (more sources of names, the identity of the client): easier; the forwarder is the same as the forwarder
  of the Kubernetes proxy, so the identity of the client comes for both.
- IDEA-0055 (X.509 client certificates for services): easier; a service of a device is a publication that can get a
  client CA. This decision issues no X.509 certificate.
- IDEA-0031 (a userspace mode without root): easier; the agent gets a unit with Nebula in user space.
- IDEA-0016 (the agent on routers): no change.
- IDEA-0057 (an SDK for applications): easier for the bind side (an identity for each service, offers); more
  difficult for a client identity that the device key signs (a derived identity is never a source).
