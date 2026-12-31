# Android

The app is a client: it joins a network, but it does not run a server node. It has some admin functions ("Admin"
below), and the web GUI with all other admin functions ("Web GUI" below). It needs Android 13 (API 33) or later.

## Get the app

- Get the APK of the release (`magrathea-<version>.apk`, signed by the owner of the project), and install it
  ("install unknown apps" for the file manager or the browser). First check it on a computer, as the other files of the
  release ([Get the release](../installation.md#get-the-release)): the signature of `SHA256SUMS`, then the line of the
  APK:

  ```sh
  minisign -Vm SHA256SUMS -P RWTKfJh+BtQAflNta1hU8IbuOMJnuGvONiFbWCAJ+yUZm9lJAkMUpGHu
  grep ' magrathea-<version>.apk$' SHA256SUMS | sha256sum -c        # "OK"
  ```

  Android then refuses each update that another key signed. The APK of the release is tested by hand on one phone
  (`adb install`). The installation through a file manager is not tested. The automatic test of the app runs in the
  Android emulator (the check `android-emulator`).
- Or build it: `nix build .#android-release` (the release APK, unsigned: sign it with `apksigner`, or use `release
  sign` of the devshell, `release/README.md`) or `nix build .#android-apk` (the debug APK). Without Nix:
  `android/build-core.sh` (Go, `patch`, the Android SDK and NDK), then Gradle 9.4.1 in `android/` (not tested).

## Join

1. Get an invitation: on another device of yours, in the TUI ("This device", key `a`) or the GUI ("Add a device");
   or from your admin (`magrathea admin token create -user alice -out phone.mgjoin`).
2. In the app, use one of these, then "Continue":
   - "Scan QR code": the QR code of an invitation (the `MGJ1:` text, a join link, or the invitation of the web site of
     your organization, `https://<edge>/n/<network>/j`). The app says when a code is not an invitation. When you
     refuse the camera, the scanner has "Allow the camera" and "Open the app settings" (Android does not ask again
     after the second refusal).
   - "Open join file", for example from a share of the file.
   - Type the `MGJ1:` text, a join link, or the domain of your organization (`example.org`, or `example.org/prod`).

   The app asks the questions of the guided way ([Join a device](join.md#the-guided-way)): the network of a domain, the
   way to join (the login at the identity provider of your organization, or an access request), the name of the
   device, and the confirmation with the network fingerprint and whether it is verified. Compare the fingerprint with
   your admin. The app shows the verification code. With the approval mode `approval`, or for an access request, an
   admin compares it and approves.
   - The login at the IdP goes through the edge of your organization when it has one; else with a link back to the app
     on the phone (the IdP must accept it); else with a code for another device. The app opens the login page in a
     Custom Tab of the browser of the phone (else in the browser). After the login, go back to the app: it continues by
     itself.
   - An access request lives 7 days and continues when the app opens again. The app shows the network and asks
     "Continue the request" (the code again, then the decision; no second request) or "Start again".
3. "Continue", then "Connect" on the tab "Home". Android asks for the VPN permission once. The phone then has the
   overlay addresses, the routes of its policy and the names of the zone.

A phone is in one network. When you share or open an invitation on a phone that has a network, the app says so: use
"Forget network" first to join another network.

## The screens

The app has a bar with tabs at the bottom:

- **Home**: the status card with the connection switch ("Connected", "Connecting", "Disconnecting" or "Not
  connected"), the number of
  peers with a direct path and through a relay ("3 direct", "via n1: 1"), and the exit node in use. Below: the hints
  (update necessary, routes and the local network, documents, debug session, confirm this device, kill switch), the
  exit node, and "Connect" or "Disconnect". The hints with a place have a button to it: "Open Documents", "Open
  Debug mode", "Log in" (Account) and "VPN settings".
  - After "Connect" or "Disconnect", the card shows "Connecting" or "Disconnecting" with a progress bar at once, and
    the switch and the button wait until the start or the stop is complete (a start can first renew the certificate:
    at most 15 seconds).
  - "Disconnect" is the switch of the user ([Daily use](daily-use.md#connect-and-disconnect)). The app sends one last
    report, and your admin sees the device as "disconnected by the user".
  - When your network keeps the device always on (the setting `connection.user_disconnect`), the app shows "Always on"
    and has no "Disconnect". This is not a security control: the settings of Android can always stop the VPN.
  - A stop by Android (for example, by another VPN app) is not a disconnect of the user.
- **Network**: the peers of this device (the tunnels), each with its path: "direct", "via n1" (through the relay `n1`)
  or "no path yet". The filters "All", "Direct" and "Relay". A tap on a peer shows its path card (for example `pixel →
  n1 → nas`) and "Reconnect". "New tunnels": the tunnels that this device started, the newest first, each with the
  time until it carried traffic (the same lines as `magrathea status -peers`, refer to
  [Daily use](daily-use.md#the-status-of-your-device)). A restart of the VPN deletes them. Below: the addresses of this
  device, the DNS and the certificates (an expired certificate shows "expired on <date>").
- **Admin**: only for a user with the role `owner`, `admin` or `approver`. The server nodes check the roles of each
  change; the tab is not a control. Refer to "Admin" below.
- **Settings**: the account, "Documents", the debug mode, "Add a device" (for a user without the Admin tab), the client
  settings, "Forget network", the versions of the app and the core, and "Licenses" (the licenses of the other software
  in the app). The group "Advanced" has "Open the web GUI" (below).
  - "Forget network" asks for the name of the network and for the lock of the phone (PIN, pattern or biometric; a
    phone without a screen lock: only the name). Then it works as `magrathea forget`
    ([Daily use](daily-use.md#forget-network)): the phone revokes itself, and the app deletes its state and its
    Keystore keys, the copies of the last shared capture and logs, and shows the join. Without a server node, the app
    asks again and shows the text for an admin (with "Copy the text"). Not tested on a phone yet (the Go core: unit
    tests).

The app uses the colors of the wallpaper (Android 12 and later; else a teal scheme), light or dark as the system. Each
status has an icon and a text, not only a color. Each control has a touch area of 48dp or more. TalkBack reads the
status card as one switch ("VPN", "Connected"), each peer as one item with its path, and the verification code and the
fingerprint character by character. TalkBack also reads an error and a change of the connection state when they
show. While a screen waits for the server nodes, it shows a progress indicator with a text (for example "Asking the
server nodes …"), and a list shows "No device waits" or "No documents." only after the answer. With a large font or
a narrow screen, the rows of buttons wrap, the text of a dialog scrolls, and the QR code becomes smaller.

## Use

- **Always-on VPN and kill switch**: in the settings of Android, "VPN", Magrathea. "Always-on VPN" starts the app after
  a reboot. "Block connections without VPN" is the kill switch. The app can not turn them on itself.
  - The tab "Home" shows both switches while the VPN runs. When the network needs a kill switch and a switch is off,
    the tab "Home" shows a hint with the button "VPN settings".
  - With "Block connections without VPN" on, other apps have no internet while Magrathea is disconnected.
    "Disconnect" asks first, and the tab "Home" says it.
  - Android keeps both switches after "Forget network" and after "Clear storage"; only an uninstall removes them. When
    Android starts the VPN before a join, the join screen says that other apps can have no internet until the join and
    "Connect".
  - The app reports both switches to the admins of the network: they see when a switch is off
    ([Devices](../admin/devices.md#the-kill-switch-of-android)). An agent of an app older than 0.35 does not report
    them.
- **"The VPN stopped"** on the tab "Home": the app could not start Nebula after a change of its settings. The message
  has the reason. Other apps use the network directly until you connect again, or have no internet with "Block
  connections without VPN" on.
- **Exit node**: the tab "Home" lists the exit nodes of the offer. The choice is the same as `magrathea exit`.
  - When the exit node is not reachable for 30 seconds, the internet traffic and the names of other apps go directly.
    The tab "Home" says it. They go through the exit node again when it is reachable.
  - With a kill switch (of the network, or "Block connections without VPN"), nothing goes directly: other apps have no
    internet and no names. Select another exit node or, when the network permits it, "No exit node".
  - With the full tunnel, the local network stays local unless the setting `exit.local_network` is `block`.
- **Client settings** (the tab "Settings"): the same settings as `magrathea settings` (simple, and advanced after a
  warning). A setting with a fixed set of values (for example `dns.mode` or `log.level`) has a list. A list of values
  (for example `routes.excluded`) is text, separated by commas. "Save" applies the value; the card of the setting
  shows "Saved." or the error. "Reset" removes your change of one setting. "Remove all my changes …" shows only after
  a change, and asks for a confirmation first; the advanced mode does not change.
- **Documents** (the tab "Settings", "Documents"): the documents of your network with their state (for example
  "Accept it before <date>"). "Read" shows the text and the attachments.
  - "I accept this version": the phone signs the acceptance with its key.
  - "Withdraw my acceptance" asks first. When the document is required, your devices are restricted until you accept
    it again.
  - The screen shows each attachment (for example the certificate of the CA of the web sites of your network), but
    does not save it.
  - A grant (the debug grant or the reporting grant) has no "I accept" here: accept it in "Debug mode", "Grants of
    this phone".
  - When a document waits, the tab "Home" shows the card "Documents". Refer to [Documents](documents.md).
- **Debug mode** (the tab "Settings", "Debug mode"): turn it on for 1, 4 or 24 hours with the scopes (and, if you
  want, the queries of MCP sessions), or off. It needs the connection. The screen shows the newest queries. When your
  client settings always permit MCP sessions, the box of MCP sessions is checked and fixed, and the screen says so.
  - "Grants of this phone", "Show the grants of this phone": read the grants of your network for this phone (the debug
    grant, the reporting grant, the carrier grant and the locked settings), and accept or withdraw each (with the lock
    of the phone).
  - When an admin starts a session under the grant, the phone shows a notification with "End now" (Android asks for
    the permission of the notifications at the acceptance), the tab "Home" shows a card, and "Debug mode" has "End now".
    Under a grant without your end of a session, the notification and "Debug mode" have no "End now": only the
    withdrawal of the grant ends the session. A session longer than one day gives a new notification each day.
  - A debug grant or a reporting grant in the documents (for example a required one): accept it in "Debug mode",
    "Grants of this phone". The screen "Documents" does not accept a grant.
  - The functions are the same as `magrathea debug` ([The debug mode](../admin/debug.md)).
  - "Share the logs" (the section "Logs"): the newest log lines of the app (the core, the agent and Nebula; the level
    info and higher, at most 256 KiB) as the file `magrathea-log.txt`, through the share sheet of Android, after a
    question. Only the app that you select can read the file. The lines have the addresses and the names of devices
    of your network and the addresses of the local network, but no keys and no names that you looked up. It works also
    without the connection (the lines since the start of the app).
  - "Local diagnostic capture": record much data of the phone into a file on the phone for 30 minutes, 2 hours or
    24 hours, for a problem that the logs do not show. Nothing goes to the server nodes. The capture has the log lines
    of the app at the level debug (also in logcat while the capture runs), the network events of Android (a network
    is available or lost, its capabilities and its link properties, the start and the stop of the VPN), the DNS
    queries of the VPN with their names, the new tunnels and a snapshot each minute and at each event. Most data comes
    while the VPN is on; the capture also runs while the VPN is off. While it runs and the VPN is on, a notification
    shows it, with "Stop". After the end, "Share the capture" gives the file `magrathea-capture.jsonl.gz` to an app that
    you select, after a question and the lock of the phone. The app keeps a copy of the shared file in its cache until
    "Delete the capture", the next start or "Forget network"; the app that got the file keeps its own copy. "Delete
    the capture" deletes the file and that copy. A new capture replaces the old file. When the client setting
    `debug.capture` is `deny`, the section says so and has no "Start". The file and its limits: [The local diagnostic
    capture](../admin/debug.md#the-local-diagnostic-capture).
- **Routes and the local network**: when a route of your network overlaps the Wi-Fi or the mobile network of the
  phone, the tab "Home" shows a card with the route, the local network and which part stays local
  ([Routing](../admin/routing.md#a-route-that-overlaps-a-local-network)).
- **Update necessary**: when the app is too old for the network, the tab "Home" shows a card with the date. Install the
  new release of the app before that date, else the phone gets no new certificate after it
  ([Daily use](daily-use.md#the-status-of-your-device)).
- **Account** (the tab "Settings"): the first credentials of the user (password, TOTP and the recovery codes), the
  login, the logout, and "Make new recovery codes" (the old codes stop). The phone needs a login for the credentials
  and the admin functions. The setup asks for the new password two times (12 characters or more).
  - A user with an account at an IdP has "Log in with <IdP>": the login page opens in a Custom Tab of the browser, and
    the IdP sends it back to the app.
  - With `oidc.local_credentials refused`, the network accepts no password and TOTP of Magrathea for the users of an
    IdP, and the screen offers only the login with the IdP.
  - A user without a role sees first that a login is necessary only for the admin functions and when the network has a
    confirmation limit of 24 hours or shorter. "Set up a login anyway" shows the setup. With such a limit, the screen
    shows the setup at once.
  - When the network access of the phone ends soon or ended, Account shows the login (also while the login is still
    valid) and, after the login, its result (for example "Network access until 17:30.").
- **Admin** (the tab "Admin"):
  - "Devices" lists the devices that wait: approve (or promote an auto-restricted device) or reject a device, with its
    verification code. "Confirm …" confirms an idle service device.
  - "Changes" lists the proposed change sets with their risk: approve or reject a proposal (your own proposal shows
    "Your proposal").
  - "Add a device", below the lists, makes a token for one new device of yours, valid 24 hours, and shows its QR code
    and its text. They show one time: "Close" asks first. A user without the Admin tab finds it in the tab "Settings".
  - Each change shows the review of the server node first. The button of the review has the name of the action (for
    example "Approve"). Risk medium and higher needs your password and the TOTP code (a step-up).
  - The other admin functions (for example the policy) are in the web GUI (also in the app, below), the TUI and the
    CLI.
  - The screens with secrets (the TOTP secret, the recovery codes, the QR code of "Add a device") are not in
    screenshots and in the image of the recent apps (`FLAG_SECURE`).
- **Web GUI** (an advanced function): the tab "Settings", group "Advanced", "Open the web GUI", or the link at the end
  of the tab "Admin". It shows for a user with a login and the role `owner`, `admin`, `approver`, `viewer` or
  `debugger`. A warning comes first: the web GUI has all admin functions of the network and is made for a large screen.
  The app shows the pages of the web GUI of Linux ([Frontends](../frontends.md#the-web-gui)) in its own screen, with
  the same session as the app: a login in one is a login in the other. The limits:
  - No passkeys, and no login with an IdP in the web GUI. Log in in Account (with the password and the TOTP code, or
    with the IdP); the web GUI uses that session. A change that needs a passkey (the step-up policy `webauthn`) shows
    "approve it in the web GUI on a computer".
  - No page "This device": the tabs Home, Network and Settings have its functions.
  - A download (a join file, a backup, the files of an unmanaged device) opens the file picker of Android: you select
    the place. Then the app says "Saved" or why the file was not saved. A join file is a secret of the value of a
    token.
  - A file field (for example the CA certificate of an announcement on the page Documents) opens the file picker of
    Android: you select the file. Not tested on a phone yet. Else add the file in the web GUI on a computer, or with
    `magrathea admin document put -attach` ([Documents](../admin/consent.md#a-ca-certificate-for-the-web-sites)).
  - The web GUI stops after 5 minutes in the background, after 15 minutes without use (text that you type into a field
    counts as a use), at the close of the screen, at the logout and at "Forget network". The screen then
    shows "The web GUI stopped" and "Open again".
  - The screen is not in screenshots, in screen recordings or in the image of the recent apps (`FLAG_SECURE`).
  - Other apps on the phone can not use it: the link (with its single-use secret) does not leave the app, and the
    screen sends requests only to the web GUI of this start.

## How it works

- The app is outside its own VPN. It reaches the server nodes on their public endpoints (as at the join), and Nebula
  sends its packets past the tunnel. Thus the phone needs the endpoints of the join descriptor or of the API of a node
  on the underlay.
- DNS: the DNS servers of the VPN are the overlay addresses of the lighthouses. The app answers the names of the zone
  itself (also without a tunnel), and sends the other names to the DNS servers of the network of the phone. While an
  exit node is in use and the setting `dns.servers` has servers, the other names go to these servers through the exit
  node. Without `dns.servers`, the names can fail while an exit node is in use (tested on a phone): ask the admin to
  set `dns.servers` ([Routing](../admin/routing.md#exit-nodes)).
- The signing key of the device is in the Android Keystore.
- The screens read the status of the core and the user (a call to a server node, each minute) only while the app is
  on the screen. When no server node answers, the app tries again after 2 seconds, then less often, at most after 1
  minute.
- The agent of the app runs only while the VPN is on, and renews the certificates then.
  - When the VPN was off for longer than the lifetime of the operational certificate (about 1.4 days with an outage
    budget of 24 hours), "Connect" first renews it through the endpoints of the server nodes (at most 15 seconds).
  - When no server node answers, the app uses the bootstrap certificate (90 days) until the next renewal.
  - When the bootstrap certificate is expired too, the app says so: connect to the internet and try again, or join
    again.
- "Reconnect" in the tab Network closes the tunnel to the selected peer, and the next packet builds it again (for
  example to leave a relay when a direct path is possible;
  [Daily use](daily-use.md#reconnect-a-tunnel-magrathea-tunnel-close)). Disconnect and Connect close all tunnels.
- The card "Confirm this device" on Home asks you to log in ("Log in" opens Account) after a long time without use
  or at the latest every 180 days ([Daily use](daily-use.md#the-status-of-your-device)). With a confirmation limit of
  24 hours or shorter, Home shows the end of the network access in the local time of the phone; the card "Network
  access" and a notification show at the start of the last quarter of the limit and at the end. With the client
  setting `connection.end_session`, the question before "Disconnect" says that the next connect needs a login.

## Tested

- The emulator test `android-emulator` covers:
  - the join (through the guided onboarding of the core), the tunnel, the operational certificate, a name of the zone;
  - the tabs: "Connected" on Home, the peer `n1` with the path "direct" on Network, the Admin tab for the owner (its
    output has a screenshot of each tab), and the touch area of 48dp of each control on the tabs;
  - the web GUI in the app: it opens it after the login of the owner (the warning, the pages in the dump of the
    screen), checks `FLAG_SECURE`, sends the request of another app to its port (HTTP 404 without text), and closes it
    with the back key (the port closes). It checks that the page starts below the status bar.
- The Go tests of the core cover:
  - the key rotation with a P-256 key, the Keystore keys and the DNS;
  - the settings and the account against a server node;
  - the debug mode (on, off, the MCP consent);
  - the local diagnostic capture (the start without the VPN, the level of logcat, the network events, the DNS
    queries with their names, the export and the delete);
  - the admin functions ("add device" with its review, the lists);
  - the start with an expired operational certificate: the renewal, the bootstrap certificate without a server node,
    and the message when all are expired;
  - the guided onboarding (the questions, the answers, the result);
  - the web GUI (the link, the session, the downloads, the stops and the requests of another app).
- Not tested on a phone yet: the login at an IdP, an access request and the domain in the app; the scan of a QR code,
  the renewal, the account, the settings, the debug mode, the local diagnostic capture (its section, its notification
  and the share), the admin screen and the tabs; in the web GUI, the login and
  the changes, the file picker of a download and of a file field, and the stop in the background.
- Not tested at all (no phone, no emulator test, no unit test of the app): the network access with a confirmation
  limit of 24 hours or shorter, that is the card "Network access" on Home, its two notifications, the login on
  Account with a valid session and its result, the time in the local time of the phone, and the question before
  "Disconnect" with `connection.end_session`. The Go core of these functions has unit tests.
