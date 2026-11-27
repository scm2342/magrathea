# Spike: exit-node (Android)

- Date: 2026-11-27
- Nebula version: 1.12.0
- Test: `nix build .#spike-android-emulator` (`nix/android.nix`; `SpikeVpn` with the mode `full` in
  `spikes/android/app`)

## Question

Can the VpnService send all traffic of the phone into the Nebula tunnel (the full tunnel of an exit node) without
a routing loop, when the Nebula UDP socket is in the same process (plan 28, plan 10)?

## Method

- Plan 28 expected `VpnService.protect()` on the Nebula UDP socket. Nebula 1.12 has no hook for it: the UDP
  socket is made inside Nebula, and the core does not get its file descriptor.
- Thus, the spike uses `Builder.addDisallowedApplication(getPackageName())`: the traffic of the app itself (with
  the Nebula UDP socket) does not go into the VPN. All other applications use the VPN.
- The mode `full`: the routes 10.99.0.0/24 and 0.0.0.0/0 into the TUN.
- The test pings the lighthouse on the overlay (10.99.0.1) from `adb shell`, then pings the build host on the
  underlay (10.0.2.2): with the default route in the tunnel, that ping must fail (the lighthouse is no exit node).

## Result

```
MagratheaSpike: vpn mode full
MagratheaSpike: nebula started
GoLog: … msg="Handshake message received" vpnAddrs=[10.99.0.1] from=10.0.2.2:4242 certName=lighthouse …
64 bytes from 10.99.0.1: icmp_seq=1 ttl=64 time=76.8 ms
(ping 10.0.2.2) 2 packets transmitted, 0 received, 100% packet loss
```

- Nebula makes its handshake on the underlay while the default route is in the tunnel: no routing loop.
- The overlay ping succeeds; the underlay ping of the shell goes into the tunnel and fails, as expected.

## Decision

- The Android client uses `addDisallowedApplication(own package)` instead of `protect()`. A patch of Nebula for a
  socket hook is not necessary.
- Consequence: all traffic of the app is outside the VPN. The Go core talks to the API of the server nodes on
  their underlay endpoints (as the agent on Linux does for the bootstrap), not on the overlay. The stub resolver
  is in the core and gets the queries of the other applications through the TUN; this does not change.
- The kill switch stays the "always-on VPN" of Android (plan 28). With "block connections without VPN", Android
  permits the traffic of the disallowed app itself; the test on a phone (0.10d) checks this.

## Effect on ADRs and ideas

- Plan 28: the design point "protect()" changes to `addDisallowedApplication`.
- ADR-0016 (exit nodes): verified on Android too.
