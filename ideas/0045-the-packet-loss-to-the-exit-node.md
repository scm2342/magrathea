# IDEA-0045: The packet loss to the exit node

- Status: New
- Date: 2026-12-10
- Related ADRs: ADR-0040 (a patch of Nebula for the probe: the first patch that adds a function, not a fix),
  ADR-0002 (a fallback on loss sends the traffic outside the tunnel)

## Idea

The device measures the packet loss on the tunnel to its exit node and shows it in the status, the tray and the
device views. Later, the admin can select a fallback on a high loss (off by default).

Possible methods:

- A probe with the test packets of Nebula (`TestRequest`, `TestReply`): they pass each firewall, and each Nebula
  answers them. Nebula 1.12 has no function for this in its `Control`: a patch of Nebula on the device side
  (`Control.Probe`) sends some test packets and counts the replies. It measures both directions, for each exit
  node, also without traffic.
- The forwarder of the DNS mode full: the tries and the answers of `zone.Forward`. No patch, but it measures only
  with the DNS mode full and only when there are queries; it measures the path to the DNS servers of the admin.
- An ICMP probe through the overlay: it needs a rule of the central policy to the exit node.

## Reason

Question 435 (2026-12-10): the full tunnel without the kill switch falls back only when there is no tunnel to the
exit node for 30 s. A tunnel with a high loss stays, and the traffic and the DNS are slow. The user sees no cause.

## Notes

- The owner moved it out of release 0.41 (2026-12-10) when the method needed a decision: the probe of Nebula needs
  the first feature patch of Nebula (ADR-0040 has only bug fixes, which go away with an upstream fix; a feature
  patch stays). Before the work: decide the method, and for the probe a new ADR for feature patches of Nebula (or
  an upstream contribution).
- The Android app embeds the same Nebula: the same patch gives the value also there.
- A fallback on loss is a security choice (ADR-0002): off by default, a setting of the admin, and with a limit
  against flapping when the device roams.
