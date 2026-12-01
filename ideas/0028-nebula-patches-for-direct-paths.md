# IDEA-0028: Nebula patches for direct paths: a later relay, and a relayed tunnel that becomes direct

- Status: New
- Date: 2026-12-02
- Related ADRs: ADR-0060 (the first step: hole punching), ADR-0040 (the patches of Nebula)

## Idea

Two patches of Nebula (plan 36 §2, the draft of 2026-12-02):

- **A relay that starts later than the direct attempt:** a setting `relay.delay` (for example 2 s): the handshake
  manager asks the relays only when the direct attempts got no answer in this time, or at once when the device knows
  no direct address of the peer.
- **A relayed tunnel that becomes direct:** the connection manager tries a direct handshake for each relayed main
  tunnel that carries traffic and whose peer has direct addresses, at most once in `relay.upgrade_interval` (for
  example 60 s); the new tunnel becomes the primary one.

Report the behavior to Nebula and offer the patches upstream after they operate here (question 249).

## Reason

Hole punching (ADR-0060) makes the first direct handshake succeed in most cases, but the relay still starts in the
same step, and a tunnel that started through a relay stays relayed until its next handshake.

## Notes

- The first tunnel without a direct path is ready about 2 s later. The patches need tests in Nebula and a VM test
  (the change to direct when the path opens; relayed when it stays closed).
- The owner decided on 2026-12-02: not in release 0.28.
