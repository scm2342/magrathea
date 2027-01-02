# Android

The app is a client: it joins a network, but it does not run a server node. It has some admin functions
([Admin functions](#admin-functions)), and the web GUI with all other admin functions
([The web GUI in the app](#the-web-gui-in-the-app)). It needs Android 13 (API 33) or later.

## Get the app

You need: a computer with `minisign`, to check the APK.

1. Get the APK of the release (`magrathea-<version>.apk`, signed by the owner of the project).
2. On the computer, check it as the other files of the release
   ([Get the release](../installation.md#get-the-release)): the signature of `SHA256SUMS`, then the line of the APK.

   ```sh
   minisign -Vm SHA256SUMS -P RWTKfJh+BtQAflNta1hU8IbuOMJnuGvONiFbWCAJ+yUZm9lJAkMUpGHu
   grep ' magrathea-<version>.apk$' SHA256SUMS | sha256sum -c
   ```

   The output of the second command ends with `OK`.
3. Install the APK on the phone. Permit "install unknown apps" for the file manager or the browser.

Android then refuses each update that another key signed. Not tested: the installation through a file manager.

To build the app yourself, refer to [Build the app yourself](#build-the-app-yourself).

## Join

You need: an invitation and the network fingerprint, or the domain of your organization.

1. Get an invitation: on another device of yours, in the TUI (**This device**, key `a`) or the GUI (**Add a
   device**). Or ask your admin for an invitation.
2. In the app, use one of these, then **Continue**:
   - **Scan QR code**: the QR code of an invitation (the `MGJ1:` text, a join link, or the invitation of the web site
     of your organization, `https://<edge>/n/<network>/j`). The app says when a code is not an invitation.
   - **Open join file**, for example from a share of the file.
   - Type the `MGJ1:` text, a join link, or the domain of your organization (`example.org`, or `example.org/prod`).
3. Answer the questions of the guided way ([Join a device](join.md#the-guided-way)): the network of a domain, the way
   to join, and the name of the device.
4. Compare the network fingerprint with your admin, and tell whether it is verified. The app shows the verification
   code. With the approval mode `approval`, or for an access request, an admin compares it and approves.
5. Tap **Continue**, then **Connect** on the tab **Home**. Android asks for the VPN permission once.

The phone then has the overlay addresses, the routes of its policy and the names of the zone.

A phone is in one network. When you share or open an invitation on a phone that has a network, the app says so. To
join another network, use [Forget network](#forget-network) first.

### The camera

When you refuse the camera, the scanner has **Allow the camera** and **Open the app settings**. Android does not ask
again after the second refusal.

### The login at your organization, access requests

The way to join is the login at the identity provider (IdP) of your organization, or an access request.

- The login at the IdP goes through the edge of your organization when it has one. Else it uses a link back to the app
  on the phone (the IdP must accept it). Else it uses a code for another device.
- The app opens the login page in a Custom Tab of the browser of the phone (else in the browser). After the login, go
  back to the app: it continues by itself.
- An access request lives 7 days and continues when the app opens again. The app shows the network and asks
  **Continue the request** (the code again, then the decision; no second request) or **Start again**.

## The screens

The app has a bar with tabs at the bottom:

- **Home**: the status card, the hints, the exit node, and **Connect** or **Disconnect**
  ([The tab Home](#the-tab-home)).
- **Network**: the peers of this device (the tunnels), each with its path: `direct`, `via n1` (through the relay `n1`)
  or `no path yet`. The filters **All**, **Direct** and **Relay**. A tap on a peer shows its path card (for example
  `pixel → n1 → nas`) and **Reconnect**. **New tunnels** shows the tunnels that this device started, the newest first,
  each with the time until it carried traffic. These are the same lines as `magrathea status -peers`
  ([Daily use](daily-use.md#the-status-of-your-device)). A restart of the VPN deletes them. Below: the addresses of
  this device, the DNS and the certificates (an expired certificate shows `expired on <date>`).
- **Admin**: only for a user with the role `owner`, `admin` or `approver`. **The server nodes check the roles of each
  change; the tab is not a control.** Refer to [Admin functions](#admin-functions).
- **Settings**: the account, **Documents**, the debug mode, **Add a device** (for a user without the tab **Admin**),
  the client settings, **Forget network**, the versions of the app and the core, and **Licenses** (the licenses of the
  other software in the app). The group **Advanced** has **Open the web GUI**.

Each status has an icon and a text, not only a color. Each control has a touch area of 48dp or more. TalkBack reads
the status card as one switch, each peer as one item with its path, and the verification code and the fingerprint
character by character.

### The tab Home

The status card has the connection switch (`Connected`, `Connecting`, `Disconnecting` or `Not connected`), the
number of peers with a direct path and through a relay (`3 direct`, `via n1: 1`), and the exit node in use.

- After **Connect** or **Disconnect**, the card shows `Connecting` or `Disconnecting` with a progress bar at once. The
  switch and the button wait until the start or the stop is complete. A start can first renew the certificate: at
  most 15 seconds.
- **Disconnect** is the switch of the user ([Daily use](daily-use.md#connect-and-disconnect)). The app sends one last
  report, and your admin sees the device as "disconnected by the user".
- When your network keeps the device always on (the setting `connection.user_disconnect`), the app shows `Always on`
  and has no **Disconnect**. **This is not a security control: the settings of Android can always stop the VPN.**
- A stop by Android (for example, by another VPN app) is not a disconnect of the user.

The hints show below the card. The hints with a place have a button to it: **Open Documents**, **Open Debug mode**,
**Log in** (Account) and **VPN settings**.

| Hint | Meaning and next step |
|------|-----------------------|
| `The VPN stopped` | The app could not start Nebula after a change of its settings. The message has the reason. Other apps use the network directly until you connect again, or have no internet with **Block connections without VPN** on. |
| Update necessary | The app is too old for the network. The card shows a date. Install the new release of the app before that date, else the phone gets no new certificate after it ([Daily use](daily-use.md#the-status-of-your-device)). |
| Routes and the local network | A route of your network overlaps the Wi-Fi or the mobile network of the phone. The card shows the route, the local network and which part stays local ([Routing](../admin/routing.md#a-route-that-overlaps-a-local-network)). |
| **Documents** | A document waits ([Documents](#documents)). |
| **Restricted** | A gatekeeper of your organization restricted the phone, or it needs a new report of the phone before a date. The card has the same lines as `magrathea status`: the gatekeeper, the time, its message with the label "not verified", and the help of your admins ([A gatekeeper restricted your device](problems.md#a-gatekeeper-restricted-your-device)). The app does not open an address from these texts. |
| Debug session | An admin started a debug session ([Debug mode](#debug-mode)). |
| **Confirm this device** | Log in (**Log in** opens Account): after a long time without use, or at the latest every 180 days ([Daily use](daily-use.md#the-status-of-your-device)). |
| **Network access** | Your network has a confirmation limit of 24 hours or shorter. The card shows at the start of the last quarter of the limit and at the end, with a notification. Log in in Account. |
| Kill switch | The network needs a kill switch, and a switch of Android is off ([Kill switch](#always-on-vpn-and-kill-switch)). |

With a confirmation limit of 24 hours or shorter, **Home** shows the end of the network access in the local time of
the phone. With the client setting `connection.end_session`, the question before **Disconnect** says that the next
connect needs a login.

## Always-on VPN and kill switch

The app can not turn these switches on itself. Set them in the settings of Android:

1. Open the settings of Android, **VPN**, Magrathea.
2. Turn on **Always-on VPN**: Android starts the app after a reboot.
3. Turn on **Block connections without VPN**: this is the kill switch.

The tab **Home** shows both switches while the VPN runs. When the network needs a kill switch and a switch is off, the
tab **Home** shows a hint with the button **VPN settings**.

- With **Block connections without VPN** on, other apps have no internet while Magrathea is disconnected.
  **Disconnect** asks first, and the tab **Home** says it.
- Android keeps both switches after **Forget network** and after **Clear storage**. Only an uninstall removes them.
  When Android starts the VPN before a join, the join screen says that other apps can have no internet until the join
  and **Connect**.
- **The app reports both switches to the admins of the network**: they see when a switch is off
  ([Devices](../admin/devices.md#the-kill-switch-of-android)). An app older than 0.35 does not report them.

## Exit node

The tab **Home** lists the exit nodes of the offer. The choice is the same as `magrathea exit`.

- When the exit node is not reachable for 30 seconds, the internet traffic and the names of other apps go directly.
  The tab **Home** says it. They go through the exit node again when it is reachable.
- With a kill switch (of the network, or **Block connections without VPN**), nothing goes directly: other apps have no
  internet and no names. Select another exit node or, when the network permits it, **No exit node**.
- With the full tunnel, the local network stays local unless the setting `exit.local_network` is `block`.
- Without the setting `dns.servers`, names can fail while an exit node is in use ([DNS](#how-it-works)).

## Client settings

The tab **Settings** has the same settings as `magrathea settings` (simple, and advanced after a warning).

- A setting with a fixed set of values (for example `dns.mode` or `log.level`) has a list. A list of values (for
  example `routes.excluded`) is text, separated by commas.
- **Save** applies the value. The card of the setting shows `Saved.` or the error.
- **Reset** removes your change of one setting.
- **Remove all my changes …** shows only after a change, and asks for a confirmation first. The advanced mode does not
  change.

## Documents

The tab **Settings**, **Documents**, shows the documents of your network with their state (for example `Accept it
before <date>`). **Read** shows the text and the attachments. When a document waits, the tab **Home** shows the card
**Documents**. Refer to [Documents](documents.md).

- **I accept this version**: the phone signs the acceptance with its key.
- **Withdraw my acceptance** asks first. When the document is required, your devices are restricted until you accept
  it again.
- The screen shows each attachment (for example the certificate of the CA of the web sites of your network), but does
  not save it.
- A grant (the debug grant or the reporting grant) has no **I accept** here, also when it is required. Accept it in
  **Debug mode**, **Grants of this phone**.

## Debug mode

The tab **Settings**, **Debug mode**. The functions are the same as `magrathea debug`
([The debug mode](../admin/debug.md)).

- Turn it on for 1, 4 or 24 hours with the scopes (and, if you want, the queries of MCP sessions), or off. It needs
  the connection. The screen shows the newest queries.
- When your client settings always permit MCP sessions, the box of MCP sessions is checked and fixed, and the screen
  says so.

### The grants of this phone

**Grants of this phone**, **Show the grants of this phone**: read the grants of your network for this phone (the
debug grant, the reporting grant, the carrier grant and the locked settings). Accept or withdraw each, with the lock
of the phone.

When an admin starts a session under the grant:

- The phone shows a notification with **End now**. Android asks for the permission of the notifications at the
  acceptance.
- The tab **Home** shows a card, and **Debug mode** has **End now**.
- Some grants do not let you end a session. Then the notification and **Debug mode** have no **End now**: only the
  withdrawal of the grant ends the session.
- A session longer than one day gives a new notification each day.

### Share the logs

**Share the logs** (the section **Logs**) gives the newest log lines of the app as the file `magrathea-log.txt`,
through the share sheet of Android, after a question.

- The lines come from the core, the agent and Nebula: the level info and higher, at most 256 KiB.
- Only the app that you select can read the file.
- **The lines have the addresses and the names of devices of your network and the addresses of the local network**,
  but no keys and no names that you looked up.
- It works also without the connection (the lines since the start of the app).

### Local diagnostic capture

**Local diagnostic capture** records much data of the phone into a file on the phone, for 30 minutes, 2 hours or
24 hours. Use it for a problem that the logs do not show. **Nothing goes to the server nodes.**

- **The file has the DNS names that the phone looked up and the addresses of the local networks.** Share it only with
  a person that you trust.
- The capture also runs while the VPN is off, but most data comes while the VPN is on. While it runs and the VPN is
  on, a notification shows it, with **Stop**.
- After the end, **Share the capture** gives the file `magrathea-capture.jsonl.gz` to an app that you select, after a
  question and the lock of the phone.
- The app keeps a copy of the shared file in its cache until **Delete the capture**, the next start or **Forget
  network**. The app that got the file keeps its own copy.
- **Delete the capture** deletes the file and that copy. A new capture replaces the old file.
- When the client setting `debug.capture` is `deny`, the section says so and has no **Start**.

The contents of the file and its limits: [The local diagnostic capture](../admin/capture.md).
For a problem that you can not explain, refer to
[Messages and problems](problems.md#a-problem-that-you-can-not-explain).

## Account

The tab **Settings** has the account: the first credentials of the user (password, TOTP and the recovery codes), the
login, the logout, and **Make new recovery codes** (the old codes stop). The phone needs a login for the credentials
and the admin functions. The setup asks for the new password two times (12 characters or more).

- A user with an account at an IdP has **Log in with <IdP>**. The login page opens in a Custom Tab of the browser,
  and the IdP sends it back to the app.
- With `oidc.local_credentials refused`, the network accepts no password and TOTP of Magrathea for the users of an
  IdP. The screen offers only the login with the IdP.
- A user without a role sees first that a login is necessary only for the admin functions and when the network has a
  confirmation limit of 24 hours or shorter. **Set up a login anyway** shows the setup. With such a limit, the screen
  shows the setup at once.
- When the network access of the phone ends soon or ended, Account shows the login, also while the login is still
  valid. After the login, it shows the result (for example `Network access until 17:30.`).

Refer to [Your account](account.md).

## Forget network

**Forget network** (the tab **Settings**) works as `magrathea forget` ([Daily use](daily-use.md#forget-network)).

1. Tap **Forget network**.
2. Type the name of the network.
3. Unlock with the lock of the phone (PIN, pattern or biometric). A phone without a screen lock asks only for the
   name.

The phone revokes itself. The app deletes its state and its Keystore keys, and the copies of the last shared capture
and logs. Then it shows the join. Without a server node, the app asks again and shows the text for an admin (with
**Copy the text**).

## Admin functions

The tab **Admin** has these functions:

- **Devices** lists the devices that wait. Approve (or promote an auto-restricted device) or reject a device, with its
  verification code. **Confirm …** confirms an idle service device.
- **Changes** lists the proposed change sets with their risk. Approve or reject a proposal (your own proposal shows
  `Your proposal`).
- **Add a device**, below the lists, makes a token for one new device of yours, valid 24 hours. It shows its QR code
  and its text one time: **Close** asks first. A user without the tab **Admin** finds it in the tab **Settings**.

Each change shows the review of the server node first. The button of the review has the name of the action (for
example **Approve**). Risk medium and higher needs your password and the TOTP code (a step-up).

**The screens with secrets (the TOTP secret, the recovery codes, the QR code of Add a device) are not in screenshots
and in the image of the recent apps** (`FLAG_SECURE`).

The other admin functions (for example the policy) are in the web GUI (also in the app), the TUI and the CLI.

## The web GUI in the app

The web GUI is an advanced function. It shows for a user with a login and the role `owner`, `admin`, `approver`,
`viewer` or `debugger`.

1. Open the tab **Settings**, group **Advanced**, **Open the web GUI**. Or use the link at the end of the tab
   **Admin**.
2. Read the warning: the web GUI has all admin functions of the network and is made for a large screen.

The app shows the pages of the web GUI of Linux ([The web GUI](../web-gui.md)) in its own screen. It uses
the same session as the app: a login in one is a login in the other.

The limits:

- No passkeys, and no login with an IdP in the web GUI. Log in in Account (with the password and the TOTP code, or
  with the IdP); the web GUI uses that session. A change that needs a passkey (the step-up policy `webauthn`) shows
  `approve it in the web GUI on a computer`.
- No page **This device**: the tabs **Home**, **Network** and **Settings** have its functions.
- A download (a join file, a backup, the files of an unmanaged device) opens the file picker of Android: you select
  the place. Then the app says `Saved` or why the file was not saved. **A join file is a secret of the value of a
  token.**
- A file field (for example the CA certificate of an announcement on the page **Documents**) opens the file picker of
  Android: you select the file. Else add the file in the web GUI on a computer, or with
  `magrathea admin document put -attach` ([Documents](../admin/device-grants.md#a-ca-certificate-for-the-web-sites)).
- The web GUI stops after 5 minutes in the background, after 15 minutes without use (text that you type into a field
  counts as a use), at the close of the screen, at the logout and at **Forget network**. The screen then shows
  `The web GUI stopped` and **Open again**.

The protections:

- **The screen is not in screenshots, in screen recordings or in the image of the recent apps** (`FLAG_SECURE`).
- **Other apps on the phone can not use it**: the link (with its single-use secret) does not leave the app, and the
  screen sends requests only to the web GUI of this start.

## How it works

- The app is outside its own VPN. It reaches the server nodes on their public endpoints (as at the join), and Nebula
  sends its packets past the tunnel. Thus the phone needs the endpoints of the join descriptor or of the API of a
  server node on the underlay.
- DNS: the DNS servers of the VPN are the overlay addresses of the lighthouses. The app answers the names of the zone
  itself (also without a tunnel), and sends the other names to the DNS servers of the network of the phone. While an
  exit node is in use and the setting `dns.servers` has servers, the other names go to these servers through the exit
  node. Without `dns.servers`, the names can fail while an exit node is in use: ask the admin to set `dns.servers`
  ([Routing](../admin/routing.md#exit-nodes)).
- **The signing key of the device is in the Android Keystore.**
- The screens read the status of the core and the user (a call to a server node, each minute) only while the app is
  on the screen. When no server node answers, the app tries again after 2 seconds, then less often, at most after 1
  minute.
- The agent of the app runs only while the VPN is on, and renews the certificates then.
  - When the VPN was off for longer than the lifetime of the operational certificate (about 1.4 days with an outage
    budget of 24 hours), **Connect** first renews it through the endpoints of the server nodes (at most 15 seconds).
  - When no server node answers, the app uses the bootstrap certificate (90 days) until the next renewal.
  - When the bootstrap certificate is expired too, the app says so: connect to the internet and try again, or join
    again.
- **Reconnect** in the tab **Network** closes the tunnel to the selected peer, and the next packet builds it again
  (for example to leave a relay when a direct path is possible;
  [Daily use](daily-use.md#reconnect-a-tunnel-magrathea-tunnel-close)). **Disconnect** and **Connect** close all
  tunnels.

## Not tested

- Not tested on a phone: the login at an IdP, an access request and the domain in the app; the scan of a QR code, the
  renewal, the account, the settings, the debug mode, the local diagnostic capture (its section, its notification and
  the share), **Forget network**, the admin screen and the tabs. In the web GUI: the login and the changes, the file
  picker of a download and of a file field, and the stop in the background.
- Not tested at all: the network access with a confirmation limit of 24 hours or shorter. That is the card **Network
  access** on **Home**, its two notifications, the login on Account with a valid session and its result, the time in
  the local time of the phone, and the question before **Disconnect** with `connection.end_session`. The Go core of
  these functions has unit tests.
- Not tested at all: the card **Restricted** on **Home**. The Go core of its lines has a unit test.

## Build the app yourself

- `nix build .#android-release` builds the release APK, unsigned. Sign it with `apksigner`, or use `release sign` of
  the devshell (`release/README.md`).
- `nix build .#android-apk` builds the debug APK.
- Without Nix (not tested): `android/build-core.sh` (Go, `patch`, the Android SDK and NDK), then Gradle 9.4.1 in
  `android/`.
