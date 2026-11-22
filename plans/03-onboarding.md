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

| Channel | Encoding | Typical use |
|---------|----------|-------------|
| **QR code** | `magrathea://join?d=<base64url(descriptor)>` | phones, or a laptop that shows a QR code for a headless machine |
| **File** | `acme.mgjoin` (JSON; the cluster root can sign it) | MDM, provisioning scripts, USB stick |
| **Join link** | `https://join.acme.org/j/<token>`. The page shows install instructions and a deep link. The client can also download the descriptor from this URL | invitation to a user by email or chat |
| **Domain** | The user types `acme.org`. The client downloads `https://acme.org/.well-known/magrathea`. This descriptor has no token (OIDC or "request access") | self-service for an organization |
| **OIDC** | The descriptor names an issuer. GUI clients use the browser with PKCE. TUI and headless clients use the **device authorization grant** (they show a code and a URL, or a QR code) | organizations with SSO |

CLI examples:
```
magrathea join ./acme.mgjoin
magrathea join https://join.acme.org/j/mgj_abc123
magrathea join acme.org            # .well-known + OIDC device flow
magrathea join --qr                # desktop: shows a QR code; the phone app scans it and approves this device
```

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
