# Spike: pki-reload (hot-reload and multi-ca)

- Date: 2026-11-22
- Nebula version: 1.12.0
- Test: `nix/tests/spike-pki-reload.nix` (`vm-test spike-pki-reload`, approximately 1 minute)

## Questions

1. **hot-reload**: Can Nebula reload the firewall, the CA bundle and the blocklist (SIGHUP) without loss of the
   other tunnels? Does a removed firewall rule stop a flow that runs?
2. **multi-ca**: Do hosts with certificates from different CAs communicate when the bundle contains both CAs?
   Does a removal of a CA from the bundle close the tunnels of that CA, and only those (ADR-0006, plan 08 G7)?

## Method

One VM, three network namespaces on a bridge: `a` (lighthouse, CA_A), `b` (CA_A), `c` (CA_B). Each host trusts
the bundle CA_A + CA_B. The test changes the configuration with `jq` and sends SIGHUP. A continuous ping (5
packets per second, 50 packets) measures the loss. The test counts the handshakes before and after a reload.
`pki.disconnect_invalid: true`, default timers.

## Result

| Step | Result |
|------|--------|
| M1: b (CA_A) → c (CA_B), c → a | Operates at once. |
| H1: firewall reload on c (add a rule) during traffic | 0 of 50 packets lost, 0 new handshakes. |
| H2: firewall reload on c removes the rule of a running flow | The running flow stops after 1.1 s. A new ping is blocked. After the rule comes back, ping operates at once. |
| H3: add CA_C to the bundle of b during traffic | 0 of 50 packets lost, 0 new handshakes. |
| H4: blocklist the certificate of c on b | The running flow b → c stops after 3.7 s ("certificate is in the block list"). b → a continues. After the removal of the entry, b → c operates at once. |
| H5: remove CA_B from the bundles of a and b | b → a (same CA): 0 of 50 packets lost. Tunnels to c close ("could not find ca for the certificate"), on b and on the lighthouse a. New handshakes from c are refused. |

Notes:
- A removal takes effect at the next check of the tunnel (`timers.connection_alive_interval`, default 5 s).
  Measured: 1 to 4 s. The first run of the test checked c → a too early and saw the old tunnel. Thus, the test
  now measures the time until the block, with a timeout of 60 s.
- Conntrack does not keep a flow alive after a firewall reload removes its rule.

## Decision

- **multi-ca**: ADR-0006 is feasible. Hosts of different node CAs communicate. A removal of a node CA closes only
  the tunnels of that CA, also on the lighthouse. ADR-0006 can become Accepted.
- **hot-reload**: Policy changes (firewall), CA bundle changes and blocklist changes can be applied with SIGHUP
  without loss of other tunnels. A restricted policy has an effect on running flows within seconds. The agent
  does not need to restart Nebula for these changes.
- Expect up to one check interval (5 s) until a removal has an effect. The plans do not need a shorter time.
  `timers.connection_alive_interval` is a setting if a network needs less.
- Keep the test in `checks` as a regression test for Nebula upgrades.

## Effect on ADRs and ideas

- ADR-0006: verified (multi-CA bundle, removal of one CA).
- ADR-0027 (revocation of devices, `disconnect_invalid`): verified for the blocklist and for CA removal.
- Plan 08 G7 (safe CA bundle changes): the mechanism operates. A "compromised" removal closes the tunnels of that
  CA within seconds; the plan to issue new certificates first stays necessary for hosts of that CA.
- ADR-0009: hot reload operates through SIGHUP. The local control socket is still open for the spike re-adopt.
- No effect on ideas.
