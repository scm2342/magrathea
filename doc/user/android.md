# Android

The app is a client: it joins a network, but it does not run a server node. It has some admin functions (refer to
"Admin" below; the other admin functions are in the web GUI, the TUI and the CLI). It needs
Android 13 (API 33) or later, and all server nodes on release 0.10 or later.

## Get the app

- Get the APK of the release (`magrathea-<version>.apk`, signed by the owner of the project; F-Droid comes after
  the move to a public host), and install it ("install unknown apps" for the file manager or the browser). Not
  tested on a phone yet: the test of the app runs in the Android emulator (the check `android-emulator`).
- Or build it: `nix build .#android-release` (the release APK, unsigned: sign it with `apksigner`, or use
  `release sign` of the devshell, `release/README.md`) or `nix build .#android-apk` (the debug APK). Without Nix:
  `android/build-core.sh` (Go, `patch`, the Android SDK and NDK), then Gradle 9.4.1 in `android/` (not tested).

## Join

1. Get an invitation: on another device of yours, in the TUI ("This device", key `a`) or the GUI ("Add a
   device"); or from your admin (`magrathea admin token create -user alice -out phone.mgjoin`).
2. In the app: "Scan QR code", "Open join file" (for example from a share of the file), or paste the `MGJ1:` text.
   Compare the network fingerprint with the one of the administrator, then "Join". The app shows the verification
   code; with the approval mode `approval`, an admin compares it and approves.
3. "Connect": Android asks for the VPN permission once. The phone then has the overlay addresses, the routes of
   its policy and the names of the zone.

## Use

- **Always-on VPN and kill switch**: in the settings of Android, "VPN", Magrathea: "Always-on VPN" starts the app
  after a reboot; "Block connections without VPN" is the kill switch. The app can not turn them on itself; when
  the network needs a kill switch, "This device" shows a hint.
- **Exit node**: "This device" lists the exit nodes of the offer; the choice is the same as `magrathea exit`.
  With the full tunnel, the local network stays local unless the setting `exit.local_network` is `block`.
- **Settings**: the same settings as `magrathea settings` (simple, and advanced after a warning).
- **Debug mode** (release 0.17): "This device", "Debug mode": turn it on for 1, 4 or 24 hours with the scopes (and
  the queries of MCP sessions, if you want), or off. It needs the connection. The section shows the newest queries.
  The same as `magrathea debug` (refer to [The debug mode](../admin/debug.md)).
- **Update necessary**: when the app is too old for the network, "This device" shows a card with the date. Install
  the new release of the app before that date, else the phone gets no new certificate after it (refer to
  [Daily use](daily-use.md#the-status-of-your-device)).
- **Account**: the first credentials of the user (password and TOTP, and the recovery codes), the login, the
  logout. The phone needs a login for the credentials and the admin functions.
- **Admin** (release 0.17): "Add a device" makes a token for one new device of yours, valid 24 hours, and shows its
  QR code; "Devices that wait" approves (or promotes an auto-restricted device) or rejects a device, with its
  verification code; "Proposed change sets" approves or rejects a proposal. Each change shows the review of the
  server node first; risk medium and higher needs your password and the TOTP code (a step-up). The other admin
  functions (for example the policy) are in the web GUI, the TUI and the CLI.

## How it works

- The app is outside its own VPN: it reaches the server nodes on their public endpoints (as at the join), and
  Nebula sends its packets past the tunnel. Thus, the phone needs the endpoints of the join descriptor or of the
  API of a node on the underlay.
- DNS: the DNS servers of the VPN are the overlay addresses of the lighthouses; the app answers the names of the
  zone itself (also without a tunnel), and sends the other names to the DNS servers of the network of the phone
  (with the full tunnel: through the exit node, when the VPN routes the server into the tunnel).
- The signing key of the device is in the Android Keystore.

## Tested

The emulator test `android-emulator` covers the join, the tunnel, the operational certificate and a name of the
zone. The Go tests cover the key rotation with a P-256 key, and the Keystore keys, the DNS, the settings and the
account of the core against a server node, the debug mode of the core (on, off, the MCP consent), and the admin
functions of the core ("add device" with its review, the lists). The scan of a QR code, the renewal, the account,
the settings, the debug mode and the admin screen in the app on a phone are not tested yet.
