# IDEA-0031: A userspace mode without root

- Status: New
- Date: 2026-12-02
- Related ADRs: ADR-0004 (no cgo: the user-space TCP/IP stack of gvisor is pure Go), ADR-0040 (the patched Nebula
  has the package `service` with this stack)

## Idea

The agent runs Nebula with its user-space TCP/IP stack (gvisor, the package `service` of Nebula) instead of a TUN
device. No root, never: no interface, no routes, no DNS of the host. Programs reach the overlay through a SOCKS5 or
HTTP proxy of the agent on the loopback, or through ports that the user forwards (a local port to an overlay address,
and an overlay port to a local service).

## Reason

On a laptop of a company, the user often has no admin rights and can not install a service. A user who only needs,
for example, ssh to a server or a web page of the network can use this mode.

## Notes

- Not a full VPN: only the programs that use the proxy, and only the forwarded ports inbound. The firewall of the
  network applies as before (Nebula enforces it).
- The overlay DNS: the proxy resolves the names of the zone itself.
- Open points: the proxy authentication on a host with other users (a token in a file of the user); how the frontends
  show the mode; the device features of the gate (plan 23).
- gvisor is already a dependency (`go.mod`, indirect).
- IDEA-0057 (an SDK for applications): related; the same Nebula in user space, in a program instead of the agent.
