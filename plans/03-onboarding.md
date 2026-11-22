# 03 – Onboarding

Goal: A user has only the Magrathea client. In less than one minute, the user has a device that operates and
has the correct permissions.

## Procedure

```
1. The user installs the Magrathea client.
2. The client receives a join descriptor (QR | file | link | domain | OIDC).
3. The client makes an identity key pair. The private key never leaves the device.
4. The client sends enroll(join credential, public key, device data) to a server (public HTTPS).
5. The server applies the approval mode. The device state becomes active, pending or quarantined.
6. The server allocates an IP. It issues a bootstrap certificate, the CA bundle and the configuration.
   If the device is active, the server also issues an operational certificate.
7. The client starts Nebula. After this step, all communication goes through the overlay.
```

## Join descriptor

All channels use the same data structure. QR, file and link are only different encodings.

```json
{
  "v": 1,
  "network": "acme-prod",
  "endpoints": ["https://lh1.acme.org:4242", "https://lh2.acme.org:4242"],
  "pins": ["sha256/…"],            // optional TLS or cluster-root pin
  "token": "mgj_…",                // optional; if it is not there, OIDC is necessary
  "oidc": { "issuer": "https://sso.acme.org", "client_id": "magrathea" }   // optional
}
```

The descriptor contains more than one endpoint. Thus, enrollment operates when one server node is not
available.

The endpoints can be IP addresses. If an endpoint has no public TLS certificate, `pins` are mandatory
(ADR-0024). The configuration after the enrollment contains the lighthouses. Thus, the descriptor contains only
the enrollment endpoints. Usually these are the same hosts.

### Without a public web presence

Only the file and the QR code are available. The join link, the landing page and `.well-known` need a public
web presence. The QR code then contains `MGJ1:` and the descriptor (refer to 13). Only the Magrathea app and
`magrathea join` read this format. We do not use a custom URL scheme, because other apps can register it and
get the token. Magrathea signs each file and each `MGJ1:` QR code.

| Channel | Encoding | Typical use |
|---------|----------|-------------|
| **QR code** | the join link (refer to *Join link*), or `MGJ1:<base45 descriptor>` without a join host | phones, or a laptop that shows a QR code for a headless machine |
| **File** | `acme.mgjoin` (JSON; the cluster root can sign it) | MDM, provisioning scripts, USB stick |
| **Join link** | `https://join.acme.org/j#<descriptor>` (refer to *Join link*) | invitation to a user by email or chat |
| **Domain** | The user types `acme.org`. The client downloads `https://acme.org/.well-known/magrathea`. This descriptor has no token (OIDC or "request access") | self-service for an organization |
| **OIDC** | The descriptor names an issuer. The server is the OIDC client (ADR-0026). GUI clients use the browser with a loopback redirect to the agent. TUI and headless clients use the **device authorization grant** (they show a code and a URL, or a QR code). The new device does not need access to the IdP | organizations with SSO |

CLI examples:
```
magrathea join ./acme.mgjoin
magrathea join 'MGJ1:6BFOXN*TS0BI$ZD…'   # text from an MGJ1 QR code
magrathea join 'https://join.acme.org/j#v1.eyJu…'
magrathea join acme.org            # .well-known + OIDC device flow
magrathea join --qr                # desktop: shows a QR code; the phone app scans it and approves this device
```

## Join link (with or without Magrathea installed)

The join link and the QR code are **one HTTPS URL**. The URL has two functions:
- It continues the onboarding when Magrathea is installed.
- It shows the installation when Magrathea is not installed.

The QR code contains the same URL. Thus, the camera app of a phone can open it.

### Format

```
https://join.acme.org/j#v1.<base64url(compact join descriptor, with token)>
```

- **The token and the descriptor are in the URL fragment (`#…`).** A browser does not send the fragment to the
  server. It also does not send the fragment in the `Referer` header. Thus:
  - The web server, proxies and logs never see the token.
  - Link previews in chat and email apps, and link scanners, do not see the token.
- The descriptor in the fragment contains all endpoints and pins. Thus, the enrollment does not depend on the
  join host. The join host only supplies the landing page.
- A GET request on the join URL never consumes a token. Only the enrollment API call consumes a token. This call
  includes the public key of the device.

### Flow

```
user opens the link (click or QR scan)
 ├─ Magrathea installed, Android      → Android App Link opens the app directly with the full URL
 ├─ Magrathea installed, iOS (later)  → Universal Link opens the app directly
 └─ otherwise                          → browser opens the landing page
       landing page detects the platform (User-Agent Client Hints; the user can change the selection)
        ├─ Android → buttons: F-Droid, APK download (Google Play when available)
        │            after the installation: button "Continue in app" (intent URL with the full link)
        ├─ Linux   → install instructions (Nix, later deb/rpm), then:  magrathea join '<full link>'
        ├─ macOS   → brew install …, then the same command
        ├─ Windows → scoop install …, then the same command
        └─ other   → link to the documentation
```

- The landing page is a **static page**. It reads the fragment in the browser (JavaScript) and puts the full link
  into the commands and the "Continue" button. Without JavaScript, the page shows the instructions and tells the
  user to copy the link.
- Each Magrathea node supplies the landing page and the files for App Links
  (`/.well-known/assetlinks.json`, later `/.well-known/apple-app-site-association`). The join host name points
  to more than one node. The admin can also put the static page on a different web server.
- `assetlinks.json` contains the fingerprints of all signing keys of the app (our key, and the F-Droid key if
  F-Droid signs).
- **No deferred deep link.** We do not send the link through an app store (for example, the Google Play Install
  Referrer). That would give the token to the store. Instead, the landing page stays open. After the
  installation, the user taps "Continue in app". The user can also scan the QR code again.
- On desktops, there is no app link. The landing page shows the command. At a later time, a desktop URL handler
  is possible (refer to 06).

### Confirmation before the enrollment

A link from an attacker can connect a device to the network of the attacker. With `full` DNS or a `required`
exit node, the attacker could then see the traffic of the device. Thus:

- Before the enrollment, the client always shows a confirmation screen with:
  - the name of the organization and the network;
  - the join host and the endpoints;
  - the effects: "This network can use your DNS" or "This network sends all your internet traffic through …".
- The user must confirm. The client never enrolls automatically from a link.
- If the device is already in a different network, the client shows a clear warning.
- If the cluster root signs the descriptor, the client shows the organization as verified.

## Tokens

- **User tokens** belong to one user. The new device belongs to that user and receives the groups of the user.
  A user token is for one device or for a maximum number of devices. It has an expiry date.
- **Profile tokens** belong to one profile, for example "build-server" or "kiosk". Use them for service
  machines and fleet machines that have no human owner. They are for more than one device, for example for
  autoscaling. They have a rate limit.
- Magrathea keeps only a hash of each token. The QR codes and links contain the token. Magrathea records each
  use of a token in the audit log.

## Approval modes

Set the approval mode on each token, each OIDC rule or each profile.

| Mode | Result after enrollment |
|------|-------------------------|
| `auto` | The device becomes active immediately. It receives the groups of the owner or the profile. |
| `auto-restricted` | The device becomes active with a restricted set of groups (for example, `mg:new-device`: only internet and DNS). This continues for N days or until an admin promotes the device. |
| `holding` | The device becomes **quarantined**. It receives only the bootstrap certificate: it can connect to Magrathea and to nothing else. An admin must assign groups or a profile. |
| `approval` | The device becomes **pending**. This is the same as `holding`, but Magrathea notifies an approver (web, Android push, TUI). With one click, the approver gives the device the permissions of the owner or the profile. |
| `deny` | Magrathea records the request but issues nothing. Use this mode, for example, for unknown OIDC users on `.well-known`. |

OIDC rules map claims to results. Examples:
- `groups contains "eng"` → profile `developer`, mode `auto`.
- `email ends with @acme.org` → mode `approval`.
- All other users → `deny`.

A device in the mode `holding` can also log in through OIDC after the enrollment ("enroll first, log in
later"). The OIDC rules then give the groups or the profile (refer to 13).

During the wait, the client shows the state. Example: "Approval by IT is necessary – device code K7Q-2LM". The
client uses its bootstrap connection to find the approval. A new join is not necessary.

## Enrollment without quorum

Enrollment must also operate when the Raft cluster has no quorum. Refer to
[08-resilience.md](08-resilience.md), G3, and [07-storage.md](07-storage.md).

- Profile tokens and OIDC rules operate without quorum. The node uses its leased IP pool and its local token
  counter.
- Single-use user tokens require quorum. Without quorum, Magrathea cannot make sure that a token is used only
  one time. The client then shows a clear error message.

## More devices for a user

On an enrolled device (TUI, web or Android), the user selects **"add device"**. Magrathea makes a single-use user
token with a short lifetime. It shows the token as a QR code, a link or a file. The device limit and the approval
mode of the admin also apply to this token.
