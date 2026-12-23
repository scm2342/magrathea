# IDEA-0059: A faster first connect to a peer

- Status: New
- Date: 2026-12-23
- Related ADRs: ADR-0060 (direct paths first: hole punching with delay 0), ADR-0040 (the patches of Nebula),
  ADR-0022 (the debug mode), ADR-0056 (the live paths), ADR-0096 (the reports give the data)

## Idea

Five ways to make the first connect to a peer faster. The order is the weight of the agent (2026-12-23): the most
gain for the least cost first. Do the measurement of IDEA-0058 before all of them. Its data can change the order.

1. **The handshake starts with the DNS answer.** Magrathea operates the overlay DNS. When the resolver answers a name
   of a peer without a tunnel, the agent starts the handshake to the peer at once. An application resolves the name
   before it connects: the handshake then often ends before the first TCP packet. No cost when the device is idle.
2. **The path of each peer stays in memory.** When the direct path to a peer failed the last time, the next tunnel
   starts on the relay at once and tries the direct path in the background. This is near the relay delay of
   IDEA-0028; do the two together.
3. **The tunnels start again after a change of the network.** After a change of the underlay (Wi-Fi to mobile data,
   a new Wi-Fi), the agent starts the handshakes of the tunnels that carried traffic in the last minutes at once.
   Without this, the next packet finds a dead path, and Nebula finds it out only after a test.
4. **Keepalive for a few peers, an option.** Packets each 25 s to peers that the user or the admin selects (for
   example the NAS at home), so that the NAT mappings on the path stay open. Off by default; on Android it costs
   battery and mobile data. Not for all peers: the lighthouses and the relays get more load.
5. **Other times for Nebula.** A shorter interval of the handshake tries (`handshakes.try_interval`) and of the updates
   to the lighthouse. Only after the measurement, because more packets on a bad network can make it worse.

## Reason

The first connect to a machine sometimes takes a few seconds (a remark of the owner, 2026-12-23). Hole punching
(ADR-0060) helps, but the query to the lighthouse, lost handshake packets, the change to a relay and an expired NAT
mapping still cost time.

## Notes

- Items 3 and 4 send packets when the user does nothing. They tell more about when a device is online. Write this
  into the threat model (39) before they start. The policy does not change: a tunnel carries only what the policy
  permits.
- Item 1 needs the core on Android and the agent on the other platforms to start a handshake without a packet of an
  application (the control socket of Nebula, or a small packet to the peer).
- Item 2 and IDEA-0028 can need a patch of Nebula (ADR-0040).
- Each item needs a VM test with a NAT (the topology of the test of ADR-0060).
