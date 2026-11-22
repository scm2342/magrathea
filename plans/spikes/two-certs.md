# Spike: two-certs

- Date: 2026-11-22
- Nebula version: 1.12.0
- Test: `nix/tests/spike-two-certs.nix` (`vm-test spike-two-certs`, approximately 2 minutes)

## Question

Can a device use a bootstrap certificate and an operational certificate with the **same key and the same IP**,
and change between them during operation (ADR-0007)? How do the lighthouse and the peers behave?

## Method

One VM, three network namespaces on a bridge:
- `a`: lighthouse and a fake Magrathea API (tcp/4443). Inbound: tcp/4443 for `mg:bootstrap` and `dev`, icmp for
  `dev`.
- `b`: the device. One key (`nebula-cert keygen`), two certificates signed for this key with the same network:
  `b-boot.crt` (group `mg:bootstrap`) and `b-op.crt` (group `dev`).
- `c`: a peer. Inbound: icmp for `dev` only.

The test copies a certificate to the path in `pki.cert` and sends SIGHUP to Nebula on `b`. It measures the time
until the access changes. All hosts have `pki.disconnect_invalid: true`. The timers have the default values.

## Result

| Step | Result |
|------|--------|
| P1: start with the bootstrap certificate | API reachable after 0.1 s. Ping to `a` and `c` blocked. |
| P2: change to the operational certificate | Ping to `c` after 3.1 s, to `a` after 4.6 s. API still reachable. |
| P3: change back to the bootstrap certificate | Ping to `a` blocked after 1.0 s, to `c` after 5.8 s. API still reachable. |
| P4: operational certificate with a lifetime of 60 s | Works, then blocked 65.9 s after signing (expiry + approximately one check interval). |
| P4: own certificate expired | The API is **not** reachable. Nebula on `b` continues with its expired certificate; the peers refuse its handshakes (`verify cert: certificate is expired`). |
| P4: change to the bootstrap certificate (SIGHUP) | API reachable after 3.6 s. |

How Nebula does it (source of 1.12.0, `pki.go`, `connection_manager.go`):
- A reload accepts a new certificate when the **networks and the curve stay the same**. Different groups are
  permitted. (A change of the networks needs a restart.)
- After the reload, the connection manager re-handshakes each tunnel whose local certificate is "not current".
  It checks a tunnel each `timers.connection_alive_interval` (default 5 s), but only when the tunnel had incoming
  traffic. Thus, peers see the new groups some seconds after the next traffic.
- With `pki.disconnect_invalid` (default true), each peer closes tunnels to expired or blocklisted certificates
  by itself, also when the device does nothing.
- The lighthouse showed no problem with the change of certificates for one IP.

## Decision

- ADR-0007 is feasible as designed. It can become Accepted.
- **The agent must change to the bootstrap certificate itself.** Nebula continues with an expired own certificate
  and does not change by itself. Rule for the agent: if the renewal did not succeed, install the bootstrap
  certificate before the operational certificate expires (proposal: 2 minutes before the expiry, plus the clock
  error that the agent knows). Then continue the renewal through the bootstrap connection.
- A change of groups reaches the peers in approximately one check interval (5 s) after the next traffic. This is
  sufficient for upgrades. A downgrade by the device is not a security control (ADR-0014): revocation uses expiry
  and the blocklist, which the peers enforce themselves (P4).
- Keep this test in `checks` as a regression test for Nebula upgrades.

## Effect on ADRs and ideas

- ADR-0007: verified. Add the rule "the agent installs the bootstrap certificate before the expiry" (plan 02).
- ADR-0027 (revocation of devices): confirmed that peers close tunnels themselves (`disconnect_invalid`, default
  true). The compiler still sets it as an invariant, so that an upstream default change has no effect.
- No effect on ideas.
