# 28 – Android client (Phase 5, release 0.10)

The second platform (ADR-0013): an Android app with the Nebula core and the agent logic in Go through gomobile
(ADR-0004), and a Kotlin/Compose UI. The foundations are in ADR-0039 (questions 124 to 129).

## Decisions (questions 124 to 129)

- 124: release 0.10 is the client only. Admin and approver functions stay in Phase 6.
- 125: the minimum is Android 13 (API 33).
- 126: the signing key is ECDSA P-256 in the Android Keystore; the Nebula X25519 key is in the app storage,
  encrypted with an AES key from the Keystore.
- 127: Nix builds the `.aar` and the APK with `androidenv`; the flake accepts the Android SDK License.
- 128: the Go core in the checks on Linux, and an emulator test in `check`; a manual test on a phone for each
  release.
- 129: the application ID is `io.github.scm2342.magrathea`.

## Design

- **One process** (plan 08): the VpnService runs the Go core: Nebula with the TUN file descriptor of the
  VpnService, the control loop of the agent (renewal, the long-poll of the configuration, the bootstrap fallback),
  and the stub resolver of the overlay zone. `recover()` boundaries isolate the control loop from Nebula.
- **Go core** (`mobile/`, the package for `gomobile bind`): a small API for Kotlin: join, start with a file
  descriptor, stop, status, settings, exit node selection, login. It uses the agent packages; the platform parts
  are interfaces: the signer (the Keystore key), the key store (the wrapped X25519 key), the routes and the DNS
  servers of the VpnService.
- **Platform parts of the agent** (0.10b): `agent.Keys` (the keys in slots: current, and next for a rotation) and
  `agent.Nebula` (reload, hostmap). Linux: the key files and magrathea-nebula; Android: `mobile`, with the
  Keystore key and the in-process Nebula. The server accepts a P-256 device key when all nodes have the feature
  `key/device-p256` (state migration 12).
- **API calls on the underlay**: the app is outside its own VPN; thus the core calls the API only on the underlay
  endpoints (`UnderlayOnly`), and the dead-man check of a new configuration needs only the tunnel to a lighthouse.
- **DNS in the core** (0.10b): an app can not bind port 53, and Android sends all queries to the DNS servers of the
  VpnService. The DNS servers of the VpnService are the overlay addresses of the lighthouses; the core takes the
  UDP queries to them from the TUN before Nebula and answers the zone from `dns.json` (also without a tunnel). It
  forwards the mode full to the servers of the admin, and the other names to the DNS servers of the underlay network
  (the app gives them, `SetUnderlayDNS`). A server that the VPN routes into the tunnel (the full tunnel of an exit
  node, a server of the mode full on the overlay) never gets a query on the underlay: the core gives the query to
  Nebula with the address of that server, and the answer gets the address of the DNS server of the VpnService back
  (no DNS leak past the exit node). The servers in the local network stay on the underlay, as on Linux.
- **Routes and DNS**: the VpnService gets the overlay networks, the unsafe routes of the device, the default routes
  for the exit node (with the excluded and local networks), and the stub resolver as the DNS server with the zone
  as a search domain. A change of the routes makes a new TUN (Android has no change of the routes of a running
  VpnService); Nebula continues with the new file descriptor.
- **Exit node**: `addDisallowedApplication` of the own package keeps the traffic of the app (with the Nebula UDP
  socket) out of the tunnel (no routing loop, plan 10; Nebula has no hook for `protect()`, spike exit-node). Thus,
  the core talks to the API of the server nodes on their underlay endpoints. The kill switch is the "always-on
  VPN" and "block connections without VPN" of Android: the app shows how to turn them on; it can not turn them on
  itself. Release 0.34 (question 311): the app reads both switches from its running VPN (`isAlwaysOn`,
  `isLockdownEnabled`), shows them on the tab "Home" and keeps the last values in its preferences. The hint for the
  kill switch shows only the switches that are off. With "block connections without VPN" on, "Disconnect" asks
  first, and "Forget network" and the tab "Home" (disconnected) say that other apps have no internet. When Android
  starts the VPN before a join (the switches stay after "Clear storage"), the service stops and the join screen
  explains the blocked traffic. The texts come from the core (`KillSwitchNotice`, `DisconnectNotice`). Release 0.35:
  the device reports the two switches, and the admin sees them in the device list (information only, ADR-0014).
  Done (2026-12-04, release 0.35): `Posture.android_vpn` (`AndroidVpn`: `always_on`, `lockdown`), `Core.SetKillSwitch`
  (at each read of the app and at its start; a change sends the posture report at the next step of the loop),
  `Device.android_vpn`; the device lists show a switch that is off (`admin.KillSwitchText`: CLI, web GUI, the tab
  "Admin"), the TUI both (`admin.KillSwitchDetail`). No feature gate: the posture is information, and an older server
  node ignores the field. Tests: `TestPostureAndroidVpn`, `TestSetKillSwitch`, `TestKillSwitchText`,
  `TestKillSwitchNote`, `TestPostureReport`.
- **Join**: a join file (open with, share) or an `MGJ1:` QR code (camera, a free QR library, ADR-0039).
- **UI**: "This device" (state, addresses, server nodes, certificates, DNS, exit node), settings (simple and
  advanced mode, plan 24), the exit node selection, the login of the user (password and TOTP; plan 13).
- **Build**: `nix build .#android-aar` and `.#android-apk`; the Gradle dependencies through Nix; a build script
  without Nix for F-Droid (plan 09).

## Spikes (first)

- **gomobile**: a minimal `.aar` with the Nebula core, built by Nix; in the emulator it reads a TUN file descriptor
  from a VpnService and reaches a Nebula host.
- **exit-node (Android)**: the default routes without a routing loop (`protect()` or `addDisallowedApplication`).
- **keys**: a P-256 key in the Keystore signs a Magrathea request; an AES key in the Keystore wraps the X25519 key
  (API 33).
- **emulator in Nix**: an emulator test that a NixOS VM test or a `check` derivation can run (KVM).

## Steps

- 0.10a: the spikes, with reports in `plans/spikes/`. Done: gomobile and the emulator in Nix
  ([report](spikes/gomobile.md)), keys ([report](spikes/keys.md)), exit-node ([report](spikes/exit-node-android.md)).
- 0.10b: the Go core (`mobile/`) and its tests on Linux (a TUN file descriptor, the signer interface). Done: P-256
  device keys in the server (gated), the platform parts of the agent, `mobile.Core` (Peek, Join, VPNConfig, Start,
  Restart, Stop, Status, SetExit, SetUnderlayDNS), the Keystore keys, the in-process Nebula, the DNS in the TUN;
  `go test ./mobile` (a server node, a fake Keystore, a fake TUN).
- 0.10c: the app: VpnService, join, "This device", renewal, DNS, routes, exit node, settings, login. Done: the app
  in `android/` (AGP 9.2.1, Gradle 9.4.1, compileSdk 37.0, Compose 1.12; `nix build .#android-apk`, the Maven
  dependencies in `nix/android-deps.json`), the Keystore platform, the VpnService (always-on), join (join file,
  share, text), "This device", the exit node, the hint for the kill switch; the emulator test in `check`
  (`android-emulator`: a server node in the sandbox, the join, the tunnel, the operational certificate, a name of
  the zone). The QR code: CameraX and ZXing core (Apache 2.0; no Play services); the camera only for the scan.
  The settings (plans/24): the effective values, the overrides of the user (strings without quotes, lists with
  commas), the advanced mode with the warning; the rule of the administrator decides. The account (plans/13): the
  first credentials (the TOTP secret through the otpauth: link of the authenticator app, or typed), the login
  with a TOTP or a recovery code, the logout, new recovery codes; the session is in the app storage, bound to the
  device key and to the operating-system user `android`.
- 0.10d: the Nix build, the emulator test in `check`, the F-Droid metadata and the signing of the APK, the
  documentation, release 0.10.0. Done: `android-release` (unsigned, of `VERSION`), `release-sign-android`, the build
  without Nix (`android/build-core.sh`, tested; Gradle without Nix not tested), the fastlane metadata, the draft of
  the F-Droid metadata (plan 09).

## Field findings

### "Connected" without names (the report of 2026-12-27; S-620, question 623)

Two reports of 2026-12-28 from the code; none of them is confirmed as the cause of the field report. S-620: a Nebula
that does not start with the new TUN left the VPN without a reader (fixed in 0.57). Question 623: the app has no
fallback when the exit node does not answer. A log of the phone ("Share the logs") shows which path failed: "Nebula did
not start with the new TUN", or the failures of the path `tunnel` or `underlay` of the resolver.

The fallback comes in release 0.58 (question 623, option A), with the rule of `gateway.Keeper` on Linux:

- The core watches the tunnel to the exit node while one is in use, and starts it when it is not there. After 30 seconds
  without the tunnel and without the kill switch, `vpnSettings` has no default routes, the names outside the zone go to
  the resolver of the network (`exit_full`), and the app makes a new TUN. With the tunnel, both come back.
- With the kill switch, or with "Block connections without VPN" of Android, no change: the traffic stops.
- A new TUN starts all tunnels again: the core must not count this restart as a loss of the exit node (no flapping).
- The tab Home, the status and the diagnosis data say that the traffic goes directly.
- Tests: the core with a false exit node (the loss, the return, the kill switch, a restart), `android-emulator` if it
  can stop an exit node, and a test on a phone. `doc/admin/routing.md` and `doc/user/android.md` change with it.

### No DNS on a new Wi-Fi without the exit node (2026-12-21; questions 534 and 535)

The owner's phone, the app of release 0.51. Not reproduced, the cause is not confirmed.

- At home with the exit node: all worked. On the Wi-Fi at work the app showed "connected", but names did not
  resolve. "No exit node": still no internet. Disconnect: the internet worked. Connect again without the exit node:
  no internet. The exit node again: the internet worked. Thus the failure is repeatable on that network and occurs
  only without the exit node; the change of the network while connected is not the cause.
- The path (checked in the code on 2026-12-22): Android sends all queries to the DNS servers of the VpnService (the
  overlay addresses of the lighthouses, `dnsAddrs`); the core takes them from the TUN (`mobile/dns.go`).
  `resolver.route()` sends a name outside the zone to the DNS servers of the underlay (`SetUnderlayDNS`), on the
  sockets of the app, **unless `vpnSettings.inTunnel(server)` is true**: then the query goes into Nebula. Without the
  exit node the routes of the VpnService are the overlay networks and all `tun.unsafe_routes`, and there are no
  excluded routes: `gateway.LocalNetworks()` is excluded only with a full tunnel (`mobile/vpn.go`). With the exit
  node and `dns.servers`, the queries go to the servers of the admin (the mode full).
- **H1 (most probable):** the DNS server of the work Wi-Fi is in an unsafe route of the network (for example a route
  to the home LAN behind a subnet gateway, `192.168.0.0/16` or `10.0.0.0/8`). The query then goes through Nebula to
  the subnet gateway, nobody answers, and each name times out. Android also sends the rest of the work LAN into the
  tunnel: the VPN routes win over the directly connected network. On Linux the longer prefix wins, so a connected
  `/24` wins over a `/16` unsafe route.
- **H2:** the core has no or old underlay DNS servers (`setUpstream`). Less probable: a new connect registers the
  network callback again, and it delivers the current `LinkProperties`.
- **H3:** the work Wi-Fi gives only IPv6 or link-local DNS servers (`fe80::1%wlan0`); `route()` sends a query into
  the tunnel only to a server of the same IP version.
- **The diagnosis was not possible remotely.** A debug session would show "connected, DNS split, tunnels up". The
  resolver logs nothing; the underlay DNS servers and the routes of the VpnService are in no scope; the logs of the
  core and of Nebula go only to logcat; a user without adb can not export a log. The diagnosis data is question 535
  (plan 11 §3, "Diagnosis data").
- Next: the facts of the owner (the DNS servers of the work Wi-Fi, the unsafe routes of the network, `exit.dns` and
  `dns.servers` of the phone, a logcat during a failure if possible). If H1 is confirmed: a failing test first
  (`mobile/vpn_test.go`, `mobile/dns_test.go`), then the fix of question 534.
- Done (2026-12-22): question 534 in `mobile/vpn.go` (`excludeConnected`) and the app; the overlay networks always stay
  in the tunnel (a default of the agent: a local network does not take the addresses of the network).

### The own VPN as the underlay (2026-12-23; S-485, question 546)

The owner's phone (GrapheneOS, release 0.52, Wi-Fi, the exit node) showed four overlap warnings on the tab Home: the
overlay networks `10.23.42.0/24` and `fdf5:b9a9:1ccc::/64` overlap themselves and the local networks `10.0.0.0/8` and
`fc00::/7`. These are the addresses, the routes and the excluded routes of the own VPN.

- The cause: `watchUnderlay()` used `registerDefaultNetworkCallback`. For the app that owns a VPN, Android gives the
  VPN as the default network (`addDisallowedApplication` controls the traffic of the app; it does not hide the VPN).
  `mobile/underlay_test.go` gives exactly the four warnings from the networks of the VPN.
- The effects: false warnings (also in the posture report and the device lists of the admins); the DNS servers of the
  VPN (the overlay addresses of the lighthouses) were the upstream servers of the resolver; without an exit node, a
  nested unsafe route went out of the tunnel (S-485); the fix of question 534 had no effect (the core never got the
  networks of the Wi-Fi); the scope `network` showed the VPN as the underlay.
- The fix (0.52.1): the app requests the best network with internet that is not a VPN
  (`registerBestMatchingNetworkCallback` on an own thread) and logs only its interface and transport; the core ignores
  a list with an own overlay address or a DNS server of the VPN. The VM test `android-emulator` checks that the
  underlay is not the VPN.
- The field finding of 2026-12-21: with the DNS servers of the VPN as upstream servers, `resolver.route()` sends each
  name outside the zone through Nebula to a server node; in the mode split its stub refuses it. This is a new
  hypothesis H4 for "No DNS" without the exit node. H1 to H3 stay open until the owner tests 0.52.1 on the Wi-Fi at
  work.
