# IDEA-0082: No outbound traffic to a restricted device by default

- Status: New
- Date: 2027-01-02
- Related ADRs: ADR-0105 (the causes of a restriction), ADR-0040 (the Nebula patches 0001, 0004 and 0005)

## Idea

The default outbound rule of a host does not permit traffic to a device that has only `mg:restricted`: in place of
`any`, the host gets the groups of all hosts that are not restricted.

## Reason

A host stops an open connection of a restricted device when it sees a packet of it after the change. When neither side
sends a packet for the time of the connection tracking (12 minutes for TCP), a later packet of the host itself, for
example a TCP keepalive, starts the old connection again (S-672, SR-2027-01-02). Without an outbound rule, this is not
possible.

## Notes

- A profile with strict outbound has this property already. The documentation recommends it for important services.
- It changes the configuration of each host. Each kind of certificate needs a group in the rule: an operational device,
  a server node, a proxy, a bridge, a service, a workload and an unmanaged device. A missing group stops traffic.
- It closes the gap only for a restriction, not for the loss of one group.
- The decision needs the owner: it changes a default of the policy.
