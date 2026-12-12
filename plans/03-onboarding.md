# 03 – Onboarding

Goal: A user has only the Magrathea client. In less than one minute, the user has a device that operates and
has the correct permissions.

## Procedure

```
1. The user installs the Magrathea client.
2. The client receives a join descriptor (QR | file | link | domain | OIDC).
3. The client makes its keys: the Nebula key and the signing key (refer to 02). The private keys never leave
   the device.
4. The client sends enroll(join credential, public keys, proof of possession, device data) to a server (HTTPS
   with pins or a public certificate).
5. The server applies the approval mode. The device state becomes active, pending or quarantined.
6. The server allocates an IP. It issues a bootstrap certificate, the cluster manifest and the configuration.
   If the device is active, the server also issues an operational certificate.
7. The client starts Nebula. After this step, all communication goes through the overlay.
```

## Join descriptor

All channels use the same data structure. QR, file and link are only different encodings.

```json
{
  "v": 1,
  "network": "acme-prod",
  "endpoints": ["https://lh1.example.org:4242", "https://lh2.example.org:4242"],
  "pins": ["sha256/…"],            // optional TLS or cluster-root pin
  "token": "mgj_…",                // optional; if it is not there, OIDC is necessary
  "oidc": { "issuer": "https://sso.example.org", "client_id": "magrathea" }   // optional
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
| **File** | `acme.mgjoin` (JSON, signed like all descriptors) | MDM, provisioning scripts, USB stick |
| **Join link** | `https://join.example.org/j#<descriptor>` (refer to *Join link*) | invitation to a user by email or chat |
| **Domain** | The user types `example.org`. The client downloads `https://example.org/.well-known/magrathea`. This descriptor has no token (OIDC or "request access") | self-service for an organization |
| **OIDC** | The descriptor names an issuer. The server is the OIDC client (ADR-0026). GUI clients use the browser with a loopback redirect to the agent. TUI and headless clients use the **device authorization grant** (they show a code and a URL, or a QR code). The new device does not need access to the IdP | organizations with SSO |

CLI examples:
```
magrathea join ./acme.mgjoin
magrathea join 'MGJ1:6BFOXN*TS0BI$ZD…'   # text from an MGJ1 QR code
magrathea join 'https://join.example.org/j#v1.eyJu…'
magrathea join example.org            # .well-known + OIDC device flow
magrathea join --qr                # desktop: shows a QR code; the phone app scans it and approves this device
```

## Join link (with or without Magrathea installed)

The join link and the QR code are **one HTTPS URL**. The URL has two functions:
- It continues the onboarding when Magrathea is installed.
- It shows the installation when Magrathea is not installed.

The QR code contains the same URL. Thus, the camera app of a phone can open it.

### Format

```
https://join.example.org/j#v1.<base64url(compact join descriptor, with token)>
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
 ├─ scan with the Magrathea app       → the app reads the link directly
 └─ otherwise                          → browser opens the landing page
       landing page detects the platform (User-Agent Client Hints; the user can change the selection)
        ├─ Android → button "Continue in app" (intent URL with the full link);
        │            if the app is not installed: buttons F-Droid, APK download (Google Play when available)
        ├─ Linux   → install instructions (Nix, later deb/rpm), then:  magrathea join '<full link>'
        ├─ macOS   → brew install …, then the same command
        ├─ Windows → scoop install …, then the same command
        └─ other   → link to the documentation
```

- The landing page is a **static page**. It reads the fragment in the browser (JavaScript) and puts the full link
  into the commands and the "Continue" button. Without JavaScript, the page shows the instructions and tells the
  user to copy the link.
- Each Magrathea node supplies the landing page. The join host name points to more than one node. The admin
  can also put the static page on a different web server.
- **Only join hosts of the organization.** We do not operate a central join page. Thus, no third party can change
  the page and read tokens, and Magrathea does not depend on a service of ours.
- **No App Links.** Android App Links (and iOS Universal Links) operate only for host names in the manifest of the
  app. One app for all organizations cannot list the join hosts of all organizations. Thus, the landing page
  uses the "Continue in app" button: an intent URL with the package name of the app. The package name prevents
  other apps from receiving the link.
- The landing page reads the token in the browser. Thus, the operator of the landing page and each script on
  the page can read the token. The page must not load scripts from other hosts. It has a strict Content Security
  Policy.
- **No deferred deep link.** We do not send the link through an app store (for example, the Google Play Install
  Referrer). That would give the token to the store. Instead, the landing page stays open. After the
  installation, the user taps "Continue in app". The user can also scan the QR code again.
- On desktops, there is no app link and no URL handler. The landing page shows the command. A URL handler would
  need a privileged local action, and websites could call it.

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
- The client stores the network fingerprint from the descriptor as the trust anchor of the network. After the
  enrollment, the client verifies the cluster manifest (refer to 02): with an offline root, the root key must
  sign it. Without an offline root, the chain of manifests must start at the fingerprint, and each manifest must
  have the signatures of a majority of the voters in the manifest before it. If not, the client stops and
  deletes the enrollment (ADR-0027).
- The `oidc` field in the descriptor is only a display value. The server configuration decides the IdP. The
  client opens only the URLs that the server sends through the pinned connection.

### Signatures on join links

The join link contains the same signed descriptor as the file and the `MGJ1:` QR code. All channels have a
signature. The client refuses a descriptor without a valid signature.

The node that makes the token signs the descriptor with its node key. With an offline root, the descriptor also
contains a short root signature over this node key. Thus, the client can verify the organization before the
enrollment. Without an offline root, the client verifies the node key after the enrollment, through the chain of
manifests (trust on first use). The `.well-known` descriptor is the
exception: HTTPS with a public certificate on the domain of the organization protects it. From Phase 7 (question
63), it also carries the signed manifest chain: a client that knows the network fingerprint checks it; a client
without one trusts the web PKI at its first join.

## Tokens

- **User tokens** belong to one user. The new device belongs to that user and receives the groups of the user.
  A user token is for one device or for a maximum number of devices. It has an expiry date.
- **Profile tokens** belong to one profile, for example "build-server" or "kiosk". Use them for service
  machines and fleet machines that have no human owner. They are for more than one device, for example for
  autoscaling. They have a rate limit.
- Magrathea keeps only a hash of each token. The QR codes and links contain the token. Magrathea records each
  use of a token in the audit log.
- Tokens have at least 128 bits of random data. Thus, a fast hash (SHA-256) is sufficient.
- The creation of a token is a change set. Its risk class depends on the token (refer to 11): a single-use user
  token is `low` for the own user. A multi-use profile token with the mode `auto` is `high`.

## Access requests without a credential

The `.well-known` descriptor has no token. Without OIDC, the user can only "request access". Anybody who knows
the domain can do this. Thus (ADR-0027):
- The server records the request with the public keys of the device. It allocates **no IP** and issues **no
  certificate**.
- The client asks for the result through the enrollment endpoint, with signed requests (refer to 02).
- When an approver approves the request, the server allocates the IP and issues the certificates.
- Requests without a credential have a strict rate limit and expire after 7 days. The approver sees the device
  code (refer to *Verification codes*).

## Approval modes

Set the approval mode on each token, each OIDC rule or each profile.

| Mode | Result after enrollment |
|------|-------------------------|
| `auto` | The device becomes active immediately. It receives the groups of the owner or the profile. |
| `auto-restricted` | The device becomes active with a restricted set of groups (`mg:new-device`). The compiler gives this group only the overlay DNS and the Magrathea API. The admin can give it more with normal policy rules, for example an exit node. This continues for 7 days (configurable) or until an admin promotes the device. Then, without a promotion, the device becomes pending (question 136). Who can use it (question 145): owners and admins in their tokens and profiles; the devices of users without a role instead of `approval` when a setting of the network permits it (default off). |
| `holding` | The device becomes **quarantined**. It receives only the bootstrap certificate: it can connect to Magrathea and to nothing else. An admin must assign groups or a profile. |
| `approval` | The device becomes **pending**. This is the same as `holding`, but Magrathea notifies an approver (web, Android push, TUI). With one click, the approver gives the device the permissions of the owner or the profile. |
| `deny` | Magrathea records the request but issues nothing. Use this mode, for example, for unknown OIDC users on `.well-known`. |

OIDC rules map claims to results. From the design of Phase 7 (refer to 32, §7; ADR-0055), the OIDC rules are the
**identity rules** in CEL: `deny` (wins), `grant` (the groups, a union), and `enroll` (the mode and the profile of
a new device, the first match). Examples:
- `enroll corp if '"eng" in claims.groups' mode auto profile developer`.
- `enroll corp if 'claims.email.endsWith("@example.org")' mode approval`.
- No matching `enroll` rule → the user can not enroll.

A device in the mode `holding` can also log in through OIDC after the enrollment ("enroll first, log in
later"). The identity rules then give the groups (refer to 13 and 32).

A pending or quarantined device expires after 30 days (configurable). Magrathea then deletes the device and puts
its bootstrap certificate on the blocklist. The IP becomes free when that certificate expires.

**Approval by the user:** A user can approve an own new device (for example, from an "add device" token), if the
mode of the token permits it. With the mode `approval`, only approvers decide. The user needs a step-up and must
compare the verification code.

During the wait, the client shows the state. Example: "Approval by IT is necessary – device code K7Q-2LM". The
client uses its bootstrap connection to find the approval. A new join is not necessary.

Notification in Phase 2 (question 80): no web GUI and no app yet. The TUI shows a badge, `magrathea admin device
list` shows pending devices first, each pending device makes an audit event, and the metric
`magrathea_devices{state="pending"}` lets Prometheus send an alert. A webhook is IDEA-0009.

### Verification codes

The device code comes from a hash of the public keys of the device. The approver UI shows the same code. The
approver must compare the code with the code on the device, or with the code that the user tells through a
different channel. This also applies to `magrathea join --qr`: the desktop and the phone show the same code, and
the user confirms on the phone. Thus, an attacker cannot get approval for a different device with a false QR
code (ADR-0027).

### OIDC device authorization grant: phishing

An attacker can start a device grant and send the user code to a victim. If the victim logs in, the device of
the attacker gets the groups of the victim. This is a known attack on the device grant. Thus (ADR-0027):
- After a device-grant login, the server shows the device name, the platform and the verification code on all
  other enrolled devices of the user. If the user has another device, the user must confirm there.
- If the user has no other device, the mode of the OIDC rule applies. The admin can set `approval` for these
  first devices.
- The device grant has a short lifetime (default: 10 minutes). The server records each device-grant login in
  the audit log.
- The admin can turn off the confirmation for each OIDC rule. This is the less secure option (ADR-0002).

## Enrollment without quorum

Enrollment must also operate when the Raft cluster has no quorum. Refer to
[08-resilience.md](08-resilience.md), G3, and [07-storage.md](07-storage.md).

- Profile tokens and OIDC rules operate without quorum. The node uses its leased IP pool and its local token
  counter. This is on by default. The admin can turn it off for each profile or OIDC rule. A leaked multi-use
  token can then be used on each node up to the part of the limit of that node.
- An OIDC rule without quorum (refer to 32, §5.3; question 210): a new device of a user that the state knows and
  that is not lapsed gets only the bootstrap certificate and waits as pending until the quorum is back. The first
  login of a new user, a resume after a lapse and the storage of a new refresh token need quorum.
- Single-use user tokens require quorum. Without quorum, Magrathea cannot make sure that a token is used only
  one time. The client then shows a clear error message.

## More devices for a user

On an enrolled device (TUI, web or Android), the user selects **"add device"**. Magrathea makes a single-use user
token with a short lifetime. It shows the token as a QR code, a link or a file. The device limit and the approval
mode of the admin also apply to this token.
