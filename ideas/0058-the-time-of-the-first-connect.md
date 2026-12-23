# IDEA-0058: Measure the time of the first connect to a peer

- Status: Promoted to plan 65 / ADR-0096 (Proposed; release 0.53, questions 547 to 557)
- Date: 2026-12-23
- Related ADRs: ADR-0022 (the debug mode: the consent for the data of one device), ADR-0056 (the live paths: a
  network report, off by default; its list of reported data is part of the decision), ADR-0060 (direct paths first),
  ADR-0096 (the required reports and debug grants: the consent of levels 2 and 3)

## Idea

The agent (and the core on Android) measures each new tunnel: the time from the first packet to the peer until the
tunnel carries traffic, the number of handshake tries, the path (direct or the relay), and whether the lighthouse had
an old address of the peer. Three levels of visibility, in this order:

1. **Local, always.** The device keeps the values of the last tunnels in memory. The user sees them in the view of
   the own device (CLI, tray, app). No data goes out of the device.
2. **The debug mode** (ADR-0022). The values of each peer are in the scope `network`; a histogram without the peers is
   in the scope `metrics`. The consent, the duration and the audit of the debug mode do not change.
3. **The network view** (ADR-0056). The live path report also has the time of the handshake of each tunnel. The admin
   then sees which peers or networks are slow for all devices.

The order and the weight of the agent (2026-12-23): level 1 and level 2 first, together, in one release. They give the
data for IDEA-0059 and need no new consent. Level 3 only when the data of the first two levels shows that the admin
needs a view of the whole network.

## Reason

The first connect to a machine sometimes takes a few seconds. The causes can be the query to the lighthouse, lost
handshake packets at a NAT, the change to a relay, or a lost TCP SYN that the kernel sends again after 1 s and 3 s.
Today no frontend shows which cause it is. Without a measurement, a change of IDEA-0059 is a guess.

## Notes

- Recommendation of the agent: **no separate telemetry setting.** Magrathea has two consent models for the data of a
  device: the debug mode for one device (the user decides) and the network report of ADR-0056 (an admin decides, off
  by default). A third model would make the privacy page and the threat model longer for little gain. `doc/privacy.md`
  says "no telemetry": this means data to the project. This idea sends nothing to the project either.
- The time of a handshake to a peer tells when two devices talked. The live path report already tells this, so the
  extra content of level 3 is small. But it changes the list of reported data of ADR-0056 (an Accepted ADR): level 3
  needs a new ADR.
- The values are data of the client (ADR-0014): a diagnosis, not a security decision.
- The source of the values: the handshake manager of Nebula (a log line or a counter; perhaps a small patch,
  ADR-0040) and the time of the first packet in the agent.
- Question 547 (06).
