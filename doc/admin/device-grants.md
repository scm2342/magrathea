# Device grants and CA certificates

This page is for admins who need the acceptance of a device, not only of a user: the carrier grant, the locked
settings, and the CA certificate for the web sites of the network. The common mechanism of the documents (publish, the
gate, who accepted) is in [Documents](consent.md).

## The grants of a device

The carrier grant and the locked settings have one document each, with a version for each device of a user.
Magrathea writes the text from the roles of the device (its routes as a gateway, its exit nodes) or from its locks.
Your text (`-text-file`, optional, at most 8 KiB) comes first.

- The locks are the settings with the rule `locked` that an admin set for the device.
- The grant does not cover `exit.mode`, `exit.nodes` and `listen.*`: they are always locked.
- Service devices, server nodes and unmanaged devices need no grant.

```sh
magrathea admin feature enable device/carrier-grant     # critical: the agents of an earlier release can not accept it
magrathea admin document put -type carrier -title "Carry the traffic of others" -required
magrathea admin document put -type locked-settings -title "Locked settings" -required -grace 7d
magrathea admin document require <doc> off               # the network does not require the grant (high)
```

- `-required` needs the device feature `device/carrier-grant` or `device/locked-grant` in the phase `enabled`. These
  features stay in their phase until the first document of their type exists.
- The user accepts on the device: `magrathea consent accept carrier` (or `locked-settings`), the page "Grants of
  this device" of the web GUI, or the Android app (refer to
  [Documents](../user/documents.md#the-grants-of-this-device)).
- **The agent of the device applies only the roles and the locks of its own copy of the acceptance: a server node can
  not make a grant larger.**

### The carrier grant

- When the carrier grant is required, the server nodes offer a route or an exit node of a device of a user only when
  the device accepted a version with it.
- A new route or exit node of the device makes a new version. The accepted roles stay, and the new one waits.
- A withdrawal stops all roles at once.
- A new network has the carrier grant, required. A network that exists has none: create it to turn it on.

### The locked settings

- When the locked settings are required, a lock applies only when the device accepted a version with the key and the
  value. Until then, the user can change the setting.
- A device that does not accept the version of its locks is restricted after the grace period. The grace period
  starts at the first step of the gate that sees the version.
- A withdrawal ends the locks, and the device is restricted at once.
- **The locks are not a security control: the user controls the device.**

## A CA certificate for the web sites

The web sites of your network can have certificates of a private CA. A browser accepts them only when the device
trusts the root certificate of the CA. An announcement can carry this certificate as an **attachment**: Magrathea
checks it, shows what it is, and gives the users a file. **Magrathea does not install it on the devices.**

Prerequisites: the zone of the network has two or more labels, and OpenSSL 3 for the example.

1. Make a root with the limits of [The rules for the certificate](#the-rules-for-the-certificate). This example is
   for the zone `home.internal` and the overlay `10.87.0.0/16` (the VM test `consent` uses this command):

   ```sh
   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout root.key -out root.pem -days 3650 \
     -subj "/CN=Home web sites" \
     -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
     -addext "extendedKeyUsage=serverAuth" \
     -addext "nameConstraints=critical,permitted;DNS:home.internal,permitted;IP:10.87.0.0/255.255.0.0"
   ```

2. Keep `root.key` offline. Sign an intermediate CA for each place that makes certificates, with the same limits or
   smaller ones (refer to [HTTPS for the web sites](https.md)).
3. Write the text for the users (refer to [A model text](#a-model-text)), and publish the announcement:

   ```sh
   magrathea admin document put -type announcement -title "The CA of our web sites" -text-file ca.txt \
     -attach ca-certificate=root.pem -attach-label "Root of home.internal"
   ```

4. Read the review. It shows what the server nodes read: a root or an intermediate CA, the subject, the SHA-256
   fingerprint, the validity, and the permitted names and addresses. The risk class is high. When the network has two
   or more owners, a second owner approves it (an admin can not).

The users see the section "Attachments" of the document a few minutes after the approval (refer to
[How the devices check an attachment](#how-the-devices-check-an-attachment)).

To change or remove the certificate:

```sh
magrathea admin document put -id <doc> -attach ca-certificate=new-root.pem   # a new root: a new version
magrathea admin document put -id <doc> -no-attachments                       # the next version without it
```

- `document retire` ends the display. It does not remove the certificate from the devices: tell the users in the
  text how to remove it.
- Do not put a certificate into the text of a document. The users read: a certificate of the network is always an
  attachment, with the text of Magrathea under it.

### The limits of the attachments

- Only an announcement that is not required can have attachments (`document require` refuses it).
- At most 4 attachments, each with a label of at most 60 characters. `-attach-label` gives the label of the `-attach`
  at the same position (default "CA certificate").
- With `-id`, a version without `-attach` keeps the attachments.

### The rules for the certificate

The file is a PEM file with one certificate (at most 16 KiB). The server nodes accept it only with all of these
properties:

- X.509 version 3, a CA: the basic constraints are critical with `CA:TRUE`; the key usage has `keyCertSign` (and
  `cRLSign`), and nothing else.
- The extended key usage `serverAuth`, and nothing else.
- Critical name constraints: at least one permitted DNS name, each one the zone of the network or a name below it
  (lower case, no dot at the start). For the IP addresses: each permitted range in an overlay range of the network, or
  the exclusion of `0.0.0.0/0` and `::/0`. No other name type.
- The key: ECDSA P-256 or P-384, Ed25519, or RSA with 2048 bits or more. The signature: SHA-256, SHA-384 or SHA-512
  (not RSA-PSS), or Ed25519.
- No extension other than these and the key IDs. A subject of printable or UTF-8 strings without control characters.
- Valid now. The start of the validity can be up to 5 minutes in the future, because the clocks of computers differ.

An intermediate CA with these limits is also accepted. The zone of the network must have two or more labels. The
review warns when the zone is not below `internal`, `home.arpa`, `local` or `test`: make sure that your organization
owns the domain.

A certificate of a web site has no common name, or a common name in the zone: GnuTLS and Windows refuse a common name
of free text under these limits. A web site for Windows has a DNS name, not only an IP address.

### How the devices check an attachment

Each hour, the voters sign a statement with the versions that have attachments. The agent of a device gives an
attachment to a frontend only when a statement of more than half of the voters has the version. The agent also makes
its own check with the zone and the overlay ranges of the device. **Thus one server node can not give another file.**
A new version waits some minutes for the next statement.

### The platforms

**The trust store of the device enforces the limits, not Magrathea.** A frontend offers "save" only on a platform that
enforces them. The browsers Chrome and Firefox on macOS and the trust setting "Secure Sockets Layer (SSL)" in a
keychain are not tested:

| Platform | Tested | Limits enforced | Save |
|----------|--------|-----------------|------|
| Linux | OpenSSL 3.5.9, curl 8.23.0, GnuTLS 3.8.14, Firefox 162.0 (NSS 3.125.1), Chromium 159, Go | yes | yes |
| Windows 11 | Schannel, curl.exe, Edge | yes | yes |
| macOS 27.2.1 | Security.framework (the engine of Safari) | yes for web sites; for programs only with the trust setting "Secure Sockets Layer (SSL)" alone (not tested) | yes |
| Android 13 | the trust store of the user | no: the name constraints are not applied | no |
| OpenBSD, FreeBSD | not tested | unknown | no |

On a platform without "save", the frontend shows the fields and this text: "On this platform, a certificate of this
kind is not limited to the web sites of the network. Magrathea does not offer it here." Use the device management of
these devices, or a public CA.

### A model text

A model text for the announcement (change the names):

> Our web sites in home.internal use certificates of our own CA. Save the attached certificate, and add it to the
> trust store of your device, only for web sites:
>
> - Linux: the trust store of the system (for example `sudo trust anchor --store <file>` on Fedora and Arch). Firefox
>   has its own store: Settings, Privacy & Security, Certificates, View Certificates, Authorities, Import; select
>   only "Trust this CA to identify websites".
> - Windows: double-click the file, "Install Certificate", "Current User", the store "Trusted Root Certification
>   Authorities".
> - macOS: double-click the file (the login keychain). In Keychain Access, open the certificate, Trust: set "Secure
>   Sockets Layer (SSL)" to "Always Trust", and keep "no value specified" for the other uses.
>
> When you leave the network, remove the certificate from the trust store (and from Firefox).

Magrathea does not test the steps of the model text for the trust stores. The test of the table used the command-line
tools of each platform.

## Networks with older server nodes

- Attachments need the feature `consent/attachments-1` (release 0.51) on all server nodes. A device with an older
  agent does not get a version with attachments.
