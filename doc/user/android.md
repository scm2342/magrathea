# Android

The app is a client: it joins a network, but it does not run a server node. It has some admin functions (refer to
"Admin" below; from release 0.35, the app also has the web GUI with all other admin functions, "Web GUI" below). It
needs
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
2. In the app: "Scan QR code" (the QR code of an invitation: the `MGJ1:` text, a join link, or the invitation of the web
   site of your organization, `https://<edge>/n/<network>/j`; from release 0.33.1, before only the `MGJ1:` text; the app
   says when a code is not an invitation), "Open join file" (for example from a share of the file), or enter the `MGJ1:`
   text, a join link, or the domain of your organization (`acme.org`, or `acme.org/prod`; release 0.32), then
   "Continue". The app asks the questions of the guided way ([Join a device](join.md#the-guided-way-release-031)): the
   network of a domain, the way to join (the login at the identity provider of your organization, or an access request),
   the name of the device, and the confirmation with the network fingerprint and whether it is verified (compare it with
   your admin; "not verified" when it came from the web site of a domain). The app shows the verification code; with the
   approval mode `approval`, or for an access request, an admin compares it and approves.
   - The login at the IdP (release 0.32): through the edge of your organization when it has one, else with a link back
     to the app on the phone (the IdP must accept it), else with a code for another device. The app opens the login
     page in the browser of the phone; after the login, go back to the app: it continues by itself.
   - An access request continues when the app opens again (it lives 7 days): the app shows the network and asks
     "Continue the request" (the code again, then the decision; no second request) or "Start again".
3. "Continue", then "Connect" on the tab "Home": Android asks for the VPN permission once. The phone then has the
   overlay addresses, the routes of its policy and the names of the zone.

## The screens

The app has a bar with tabs at the bottom (release 0.26):

- **Home**: the status card with the connection switch: "Connected", "Connecting" or "Not connected", the number
  of peers with a direct path and through a relay ("3 direct", "via n1: 1"), and the exit node in use. Below it:
  the hints (update necessary, kill switch), the exit node, and the buttons "Connect" or "Disconnect". From release
  0.33, "Disconnect" is the switch of the user ([Daily use](daily-use.md#connect-and-disconnect-release-033)): the
  app sends one last report "disconnected by the user", and your admin sees the device so. When your network keeps
  the device always on (the setting `connection.user_disconnect`), the app shows "Always on" and has no
  "Disconnect". This is not a security control: the settings of Android can always stop the VPN. A stop by Android
  (for example, another VPN app) is not a disconnect of the user.
- **Network**: the peers of this device (the tunnels), each with its path: "direct", "via n1" (through the relay
  `n1`) or "no path yet". The filters "All", "Direct" and "Relay". A tap on a peer shows its path card (for
  example `pixel → n1 → nas`). Below: the addresses of this device, the DNS and the certificates.
- **Admin**: only for a user with the role `owner`, `admin` or `approver` (the server nodes check the roles of each
  change; the tab is not a control). Refer to "Admin" below.
- **Settings**: the account, the debug mode, "Add a device" (for a user without the Admin tab), the network
  settings, "Forget network" (release 0.33), and the versions of the app and the core. "Forget network" asks for the
  name of the network and for the lock of the phone (PIN, pattern or biometric; a phone without a screen lock: only
  the name), then works as `magrathea forget` ([Daily use](daily-use.md#forget-network-release-033)): the phone
  revokes itself, and the app deletes its state and its Keystore keys and shows the join. Without a server node, the
  app asks again and shows the text for an admin (with "Copy the text"). Not tested on a phone yet (the Go core:
  unit tests). From release 0.35, the group "Advanced" has "Open the web GUI" (below).

The app uses the colors of the wallpaper (Android 12 and later; else a teal scheme), light or dark as the system.
Each status has an icon and a text, not only a color. Each control has a touch area of 48dp or more; TalkBack reads
the status card as one switch ("VPN", "Connected"), each peer as one item with its path, and the verification code
and the fingerprint character by character.

## Use

- **Always-on VPN and kill switch**: in the settings of Android, "VPN", Magrathea: "Always-on VPN" starts the app
  after a reboot; "Block connections without VPN" is the kill switch. The app can not turn them on itself. From
  release 0.34, the tab "Home" shows both switches while the VPN runs; when the network needs a kill switch and a
  switch is off, the tab "Home" shows a hint with the button "VPN settings". With "Block connections without VPN"
  on, other apps have no internet while Magrathea is disconnected: "Disconnect" asks first, and the tab "Home" says
  it. Android keeps both switches after "Forget network" and after "Clear storage" (only an uninstall removes them):
  when Android starts the VPN before a join, the join screen says that other apps can have no internet until the
  join and "Connect". From release 0.35, the app reports both switches to the admins of the network: they see when
  a switch is off ([Devices](../admin/devices.md#the-kill-switch-of-android-release-035)).
- **Exit node**: the tab "Home" lists the exit nodes of the offer; the choice is the same as `magrathea exit`.
  With the full tunnel, the local network stays local unless the setting `exit.local_network` is `block`.
- **Network settings** (the tab "Settings"): the same settings as `magrathea settings` (simple, and advanced
  after a warning).
- **Debug mode** (release 0.17): the tab "Settings", "Debug mode": turn it on for 1, 4 or 24 hours with the scopes
  (and the queries of MCP sessions, if you want), or off. It needs the connection. The screen shows the newest
  queries.
  The same as `magrathea debug` (refer to [The debug mode](../admin/debug.md)).
- **Update necessary**: when the app is too old for the network, the tab "Home" shows a card with the date. Install
  the new release of the app before that date, else the phone gets no new certificate after it (refer to
  [Daily use](daily-use.md#the-status-of-your-device)).
- **Account** (the tab "Settings"): the first credentials of the user (password and TOTP, and the recovery
  codes), the login, the logout. The phone needs a login for the credentials and the admin functions.
- **Admin** (release 0.17; the tab "Admin"): "Add a device" makes a token for one new device of yours, valid 24
  hours, and shows its QR code (a user without the Admin tab finds it in the tab "Settings"). "Devices" lists the
  devices that wait: approve (or promote an auto-restricted device) or reject a device, with its verification code.
  "Changes" lists the proposed change sets with their risk: approve or reject a proposal. Each change shows the
  review of the server node first; risk medium and higher needs your password and the TOTP code (a step-up). The
  other admin functions (for example the policy) are in the web GUI (also in the app, below), the TUI and the CLI.
  The screens with secrets (the TOTP secret, the recovery codes, the QR code of "Add a device") are not in
  screenshots and in the image of the recent apps (release 0.35, `FLAG_SECURE`).
- **Web GUI** (release 0.35, plan 46; an advanced function): the tab "Settings", group "Advanced", "Open the web
  GUI", or the link at the end of the tab "Admin". It shows for a user with a login and the role `owner`, `admin`,
  `approver`, `viewer` or `debugger`. A warning comes first: the web GUI has all admin functions of the network and
  is made for a large screen. The app shows the pages of the web GUI of Linux ([Frontends](../frontends.md#the-web-gui))
  in its own screen, with the same session as the app: a login in one is a login in the other. The limits:
  - No passkeys and no login with an IdP: log in with the password and the TOTP code. A change that needs a passkey
    (the step-up policy `webauthn`) shows "approve it in the web GUI on a computer".
  - No page "This device": the tabs Home, Network and Settings have its functions.
  - A download (a join file, a backup, the files of an unmanaged device) opens the file picker of Android: you
    select the place. A join file is a secret of the value of a token.
  - The web GUI stops after 5 minutes in the background, after 15 minutes without use, at the close of the screen,
    at the logout and at "Forget network". The screen then shows "The web GUI stopped" and "Open again".
  - The screen is not in screenshots, in screen recordings or in the image of the recent apps (`FLAG_SECURE`).
  - Other apps on the phone can not use it: the link (with its single-use secret) does not leave the app, and the
    screen sends requests only to the web GUI of this start (ADR-0076).

## How it works

- The app is outside its own VPN: it reaches the server nodes on their public endpoints (as at the join), and
  Nebula sends its packets past the tunnel. Thus, the phone needs the endpoints of the join descriptor or of the
  API of a node on the underlay.
- DNS: the DNS servers of the VPN are the overlay addresses of the lighthouses; the app answers the names of the
  zone itself (also without a tunnel), and sends the other names to the DNS servers of the network of the phone.
  While an exit node is in use and the setting `dns.servers` has servers, the other names go to these servers
  through the exit node. Without `dns.servers`, the names can fail while an exit node is in use (tested on a phone,
  release 0.27): ask the admin to set `dns.servers` (refer to [Routing](../admin/routing.md#exit-nodes)).
- The signing key of the device is in the Android Keystore.
- The agent of the app runs only while the VPN is on: it renews the certificates then. When the VPN was off for
  longer than the lifetime of the operational certificate (about 1.4 days with an outage budget of 24 hours),
  "Connect" first renews it through the endpoints of the server nodes (at most 15 seconds), from release 0.26.1.
  When no server node answers, the app uses the bootstrap certificate (90 days) until the next renewal. When the
  bootstrap certificate is expired too, the app says so: connect to the internet and try again, or join again.
- From release 0.28, the tab Network has "Reconnect" for the selected peer: the app closes the tunnel, and the next
  packet builds it again (for example to leave a relay when a direct path is possible; refer to
  [Daily use](daily-use.md#close-a-tunnel-release-028)). Disconnect and Connect close all tunnels.
- From release 0.28, the card "Confirm this device" on Home asks you to log in (the tab Settings, Account) after a
  long time without use or at the latest every 180 days (refer to [Daily use](daily-use.md#the-status-of-your-device)).

## Tested

The emulator test `android-emulator` covers the join (from release 0.32 through the guided onboarding of the core), the
tunnel, the operational certificate, a name of the zone, and the tabs: "Connected" on Home, the peer `n1` with the path
"direct" on Network, the Admin tab for the owner (its output has a screenshot of each tab). The Go tests cover the key
rotation with a P-256 key, and the Keystore keys, the DNS, the settings and the account of the core against a server
node, the debug mode of the core (on, off, the MCP consent), and the admin functions of the core ("add device" with its
review, the lists), and the start with an expired operational certificate (the renewal, the bootstrap certificate
without a server node, the message when all are expired). The Go tests of the core cover the guided onboarding (the
questions, the answers, the result). The login at an IdP, an access request and the domain in the app on a phone are not
tested yet (a row in plan 14 is necessary); the scan of a QR code, the renewal, the account, the settings, the debug
mode, the admin screen and the tabs in the app on a phone are not tested yet. The web GUI in the app (release 0.35):
the emulator test opens it after the login of the owner (the warning, the pages in the dump of the screen),
checks `FLAG_SECURE`, sends the request of another app to its port (HTTP 404 without text), and closes it with the
back key (the port closes); the Go tests of the core cover the link, the session, the downloads, the stops and the
requests of another app. Not tested on a phone yet: the login and the changes in the web GUI, the layout, the file
picker, the stop in the background (plan 14).