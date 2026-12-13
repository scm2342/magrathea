# Android

The app is a client: it joins a network, but it does not run a server node. It has some admin functions (refer to
"Admin" below), and the web GUI with all other admin functions ("Web GUI" below). It needs Android 13 (API 33) or
later.

## Get the app

- Get the APK of the release (`magrathea-<version>.apk`, signed by the owner of the project), and install it
  ("install unknown apps" for the file manager or the browser). Check it first on a computer, as the other files of
  the release ([Get the release](../installation.md#get-the-release)): the signature of `SHA256SUMS`, then the line
  of the APK:

  ```sh
  minisign -Vm SHA256SUMS -P RWTKfJh+BtQAflNta1hU8IbuOMJnuGvONiFbWCAJ+yUZm9lJAkMUpGHu
  grep ' magrathea-<version>.apk$' SHA256SUMS | sha256sum -c        # "OK"
  ```

  Android then refuses each update that another key signed. The APK of the release is tested by hand on one phone
  (`adb install`); the installation through a file manager is not tested. The automatic test of the app runs in the
  Android emulator (the check `android-emulator`).
- Or build it: `nix build .#android-release` (the release APK, unsigned: sign it with `apksigner`, or use
  `release sign` of the devshell, `release/README.md`) or `nix build .#android-apk` (the debug APK). Without Nix:
  `android/build-core.sh` (Go, `patch`, the Android SDK and NDK), then Gradle 9.4.1 in `android/` (not tested).

## Join

1. Get an invitation: on another device of yours, in the TUI ("This device", key `a`) or the GUI ("Add a
   device"); or from your admin (`magrathea admin token create -user alice -out phone.mgjoin`).
2. In the app: "Scan QR code" (the QR code of an invitation: the `MGJ1:` text, a join link, or the invitation of the web
   site of your organization, `https://<edge>/n/<network>/j`; the app says when a code is not an invitation), "Open
   join file" (for example from a share of the file), or enter the `MGJ1:` text, a join link, or the domain of your
   organization (`example.org`, or `example.org/prod`), then "Continue". The app asks the questions of the guided way
   ([Join a device](join.md#the-guided-way)): the
   network of a domain, the way to join (the login at the identity provider of your organization, or an access request),
   the name of the device, and the confirmation with the network fingerprint and whether it is verified (compare it with
   your admin; "not verified" when it came from the web site of a domain). The app shows the verification code; with the
   approval mode `approval`, or for an access request, an admin compares it and approves.
   - The login at the IdP: through the edge of your organization when it has one, else with a link back
     to the app on the phone (the IdP must accept it), else with a code for another device. The app opens the login
     page in a Custom Tab of the browser of the phone (else in the browser); after the login, go back to the app: it
     continues by itself.
   - An access request continues when the app opens again (it lives 7 days): the app shows the network and asks
     "Continue the request" (the code again, then the decision; no second request) or "Start again".
3. "Continue", then "Connect" on the tab "Home": Android asks for the VPN permission once. The phone then has the
   overlay addresses, the routes of its policy and the names of the zone.

## The screens

The app has a bar with tabs at the bottom:

- **Home**: the status card with the connection switch: "Connected", "Connecting" or "Not connected", the number
  of peers with a direct path and through a relay ("3 direct", "via n1: 1"), and the exit node in use. Below it:
  the hints (update necessary, kill switch), the exit node, and the buttons "Connect" or "Disconnect".
  "Disconnect" is the switch of the user ([Daily use](daily-use.md#connect-and-disconnect)): the app sends one last
  report "disconnected by the user", and your admin sees the device so. When your network keeps the device always on
  (the setting `connection.user_disconnect`), the app shows "Always on" and has no "Disconnect". This is not a security
  control: the settings of Android can always stop the VPN. A stop by Android (for example, another VPN app) is not a
  disconnect of the user.
- **Network**: the peers of this device (the tunnels), each with its path: "direct", "via n1" (through the relay
  `n1`) or "no path yet". The filters "All", "Direct" and "Relay". A tap on a peer shows its path card below it (for
  example `pixel → n1 → nas`) and "Reconnect". Below: the addresses of this device, the DNS and the certificates
  (with a warning "expired on <date>" for an expired certificate).
- **Admin**: only for a user with the role `owner`, `admin` or `approver` (the server nodes check the roles of each
  change; the tab is not a control). Refer to "Admin" below.
- **Settings**: the account, the debug mode, "Add a device" (for a user without the Admin tab), the client
  settings, "Forget network", the versions of the app and the core, and "Licenses" (the licenses of the other
  software in the app). "Forget network" asks for the name of the
  network and for the lock of the phone (PIN, pattern or biometric; a phone without a screen lock: only the name),
  then works as `magrathea forget` ([Daily use](daily-use.md#forget-network)): the phone
  revokes itself, and the app deletes its state and its Keystore keys and shows the join. Without a server node, the
  app asks again and shows the text for an admin (with "Copy the text"). Not tested on a phone yet (the Go core:
  unit tests). The group "Advanced" has "Open the web GUI" (below).

The app uses the colors of the wallpaper (Android 12 and later; else a teal scheme), light or dark as the system.
Each status has an icon and a text, not only a color. Each control has a touch area of 48dp or more; TalkBack reads
the status card as one switch ("VPN", "Connected"), each peer as one item with its path, and the verification code
and the fingerprint character by character.

## Use

- **Always-on VPN and kill switch**: in the settings of Android, "VPN", Magrathea: "Always-on VPN" starts the app
  after a reboot; "Block connections without VPN" is the kill switch. The app can not turn them on itself. The tab
  "Home" shows both switches while the VPN runs; when the network needs a kill switch and a
  switch is off, the tab "Home" shows a hint with the button "VPN settings". With "Block connections without VPN"
  on, other apps have no internet while Magrathea is disconnected: "Disconnect" asks first, and the tab "Home" says
  it. Android keeps both switches after "Forget network" and after "Clear storage" (only an uninstall removes them):
  when Android starts the VPN before a join, the join screen says that other apps can have no internet until the
  join and "Connect". The app reports both switches to the admins of the network: they see when a switch is off
  ([Devices](../admin/devices.md#the-kill-switch-of-android)). An agent of an app older than 0.35 does not report
  them.
- **Exit node**: the tab "Home" lists the exit nodes of the offer; the choice is the same as `magrathea exit`.
  With the full tunnel, the local network stays local unless the setting `exit.local_network` is `block`.
- **Client settings** (the tab "Settings"): the same settings as `magrathea settings` (simple, and advanced
  after a warning). A setting with a fixed set of values (for example `dns.mode` or `log.level`) has a list to
  choose from; a list of values (for example `routes.excluded`) is text, separated by commas. "Save" applies the
  value.
- **Debug mode**: the tab "Settings", "Debug mode": turn it on for 1, 4 or 24 hours with the scopes
  (and the queries of MCP sessions, if you want), or off. It needs the connection. The screen shows the newest
  queries. "Grants of this phone", "Show the grants of this phone": read the grants of your network for this phone
  (the debug grant, the carrier grant and the locked settings), and accept or withdraw each (the lock of the phone).
  When an admin starts a session under the grant, the phone shows a notification with "End now" (Android asks for
  the permission of the notifications at the acceptance), the tab "Home" shows a card, and "Debug mode" has "End now".
  The same as `magrathea debug` (refer to [The debug mode](../admin/debug.md)).
- **Update necessary**: when the app is too old for the network, the tab "Home" shows a card with the date. Install
  the new release of the app before that date, else the phone gets no new certificate after it (refer to
  [Daily use](daily-use.md#the-status-of-your-device)).
- **Account** (the tab "Settings"): the first credentials of the user (password and TOTP, and the recovery
  codes), the login, the logout. The phone needs a login for the credentials and the admin functions. A user with
  an account at an IdP has "Log in with <IdP>": the login page opens in a Custom Tab of the browser, and the IdP
  sends it back to the app. When the network accepts no password and TOTP of Magrathea for the users of an IdP
  (`oidc.local_credentials refused`), the screen offers only the login with the IdP. A user without a role sees
  "This device needs no login" first: the device works without a session; "Set up a login anyway" shows the setup.
- **Admin** (the tab "Admin"): "Devices" lists the devices that wait: approve (or promote an auto-restricted
  device) or reject a device, with its verification code. "Changes" lists the proposed change sets with their risk:
  approve or reject a proposal (your own proposal shows "Your proposal"). Below the lists, "Add a device" makes a
  token for one new device of yours, valid 24 hours, and shows its QR code and its text (a user without the Admin
  tab finds it in the tab "Settings"). Each change shows the review of the server node first, and the button of the
  review has the name of the action (for example "Approve"); risk medium and higher needs your password and the
  TOTP code (a step-up). The other admin functions (for example the policy) are in the web GUI (also in the app,
  below), the TUI and the CLI. The screens with secrets (the TOTP secret, the recovery codes, the QR code of "Add a
  device") are not in screenshots and in the image of the recent apps (`FLAG_SECURE`).
- **Web GUI** (an advanced function): the tab "Settings", group "Advanced", "Open the web
  GUI", or the link at the end of the tab "Admin". It shows for a user with a login and the role `owner`, `admin`,
  `approver`, `viewer` or `debugger`. A warning comes first: the web GUI has all admin functions of the network and
  is made for a large screen. The app shows the pages of the web GUI of Linux ([Frontends](../frontends.md#the-web-gui))
  in its own screen, with the same session as the app: a login in one is a login in the other. The limits:
  - No passkeys, and no login with an IdP in the web GUI: log in in Account (with the password and the TOTP code, or
    with the IdP); the web GUI uses that session. A change that needs a passkey
    (the step-up policy `webauthn`) shows "approve it in the web GUI on a computer".
  - No page "This device": the tabs Home, Network and Settings have its functions.
  - A download (a join file, a backup, the files of an unmanaged device) opens the file picker of Android: you
    select the place. A join file is a secret of the value of a token.
  - The web GUI stops after 5 minutes in the background, after 15 minutes without use, at the close of the screen,
    at the logout and at "Forget network". The screen then shows "The web GUI stopped" and "Open again".
  - The screen is not in screenshots, in screen recordings or in the image of the recent apps (`FLAG_SECURE`).
  - Other apps on the phone can not use it: the link (with its single-use secret) does not leave the app, and the
    screen sends requests only to the web GUI of this start.

## How it works

- The app is outside its own VPN: it reaches the server nodes on their public endpoints (as at the join), and
  Nebula sends its packets past the tunnel. Thus, the phone needs the endpoints of the join descriptor or of the
  API of a node on the underlay.
- DNS: the DNS servers of the VPN are the overlay addresses of the lighthouses; the app answers the names of the
  zone itself (also without a tunnel), and sends the other names to the DNS servers of the network of the phone.
  While an exit node is in use and the setting `dns.servers` has servers, the other names go to these servers
  through the exit node. Without `dns.servers`, the names can fail while an exit node is in use (tested on a
  phone): ask the admin to set `dns.servers` (refer to [Routing](../admin/routing.md#exit-nodes)).
- The signing key of the device is in the Android Keystore.
- The agent of the app runs only while the VPN is on: it renews the certificates then. When the VPN was off for
  longer than the lifetime of the operational certificate (about 1.4 days with an outage budget of 24 hours),
  "Connect" first renews it through the endpoints of the server nodes (at most 15 seconds).
  When no server node answers, the app uses the bootstrap certificate (90 days) until the next renewal. When the
  bootstrap certificate is expired too, the app says so: connect to the internet and try again, or join again.
- The tab Network has "Reconnect" for the selected peer: the app closes the tunnel, and the next packet builds it
  again (for example to leave a relay when a direct path is possible; refer to
  [Daily use](daily-use.md#reconnect-a-tunnel-magrathea-tunnel-close)). Disconnect and Connect close all tunnels.
- The card "Confirm this device" on Home asks you to log in (the tab Settings, Account) after a
  long time without use or at the latest every 180 days (refer to [Daily use](daily-use.md#the-status-of-your-device)).

## Tested

The emulator test `android-emulator` covers the join (through the guided onboarding of the core), the tunnel, the
operational certificate, a name of the zone, and the tabs: "Connected" on Home, the peer `n1` with the path "direct" on
Network, the Admin tab for the owner (its output has a screenshot of each tab). The Go tests cover the key rotation with
a P-256 key, and the Keystore keys, the DNS, the settings and the account of the core against a server node, the debug
mode of the core (on, off, the MCP consent), and the admin functions of the core ("add device" with its review, the
lists), and the start with an expired operational certificate (the renewal, the bootstrap certificate without a server
node, the message when all are expired). The Go tests of the core cover the guided onboarding (the questions, the
answers, the result). The login at an IdP, an access request and the domain in the app on a phone are not tested yet;
the scan of a QR code, the renewal, the account, the settings, the debug mode, the admin screen and the tabs in the app
on a phone are not tested yet. The web GUI in the app: the emulator test opens it after the login of the owner (the
warning, the pages in the dump of the screen), checks `FLAG_SECURE`, sends the request of another app to its port (HTTP
404 without text), and closes it with the back key (the port closes); the Go tests of the core cover the link, the
session, the downloads, the stops and the requests of another app. Not tested on a phone yet: the login and the changes
in the web GUI, the file picker, the stop in the background. The emulator test checks that the page starts below
the status bar.
