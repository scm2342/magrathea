# Documents: terms of use and announcements

An admin publishes a **document**: a title and a plain text. Each user of the network accepts it on one of the own
devices. The device key signs the acceptance, and the acceptance has the session of the user. The server nodes record
it in the replicated state, with the hash of the version that the user saw. A **required** document that a user did
not accept restricts the devices of the user after a grace period: they reach only the server nodes, until the user
accepts.

There are thirteen types: five acknowledgements for users, three grants for devices, the attestation of a role, and
four types for the governance of the network (the access review, break-glass, the approval of a device, the backup
keys):

| Type | Use |
|------|-----|
| `terms` | The terms of use (an acceptable use policy) of your organization. |
| `announcement` | A notice with a read receipt; required or not. `-display-for <d>`: an announcement that is not required is not shown after this time (the records stay). An announcement that is not required can carry a CA certificate (refer to [A CA certificate for the web sites](#a-ca-certificate-for-the-web-sites)). |
| `guest` | The access of a contractor or a guest: required (`-required`) and with an end (`-valid`). After the end, the devices of the user are restricted at the next step of the leader (about each hour; not without a quorum), without a grace period. |
| `privacy` | The privacy notice: Magrathea writes the text from the settings of the network (refer to [The documents that Magrathea writes](#the-documents-that-magrathea-writes)). |
| `exit-notice` | The notice before the full tunnel: Magrathea writes the text from the exit offers with the mode `required`. It applies only to the devices of such an offer. |
| `debug-grant` | The debug grant: after a device accepts it, an admin can start a debug session on the device in its limits. Never required. Refer to [the debug mode](debug.md#the-debug-grant). |
| `carrier` | The carrier grant: a device of a user carries the traffic of others (a gateway or an exit node) only after it accepts. Refer to [The grants of a device](#the-grants-of-a-device). |
| `locked-settings` | The locked settings: a lock of a setting of a device of a user applies only after the device accepts it. Required: the gate after the grace period. Refer to [The grants of a device](#the-grants-of-a-device). |
| `role` | The attestation of a role (`-target role:<role>`): each holder attests the duties of the role. Refer to [The attestation of a role](#the-attestation-of-a-role). |
| `access-review` | The access review: in each period, an owner confirms each user with a role. Refer to [The access review](#the-access-review). |
| `break-glass` | The reason of a break-glass approval. Refer to [Break-glass and device approvals](#break-glass-and-device-approvals). |
| `device-approval` | The approval of a device: "I compared the verification code with the person". Refer to [Break-glass and device approvals](#break-glass-and-device-approvals). |
| `backup-key` | The holders of the backup keys prove their keys. Refer to [The backup keys](#the-backup-keys). |

The legal value of an acceptance is a question of your organization. Magrathea records who accepted which text (the
hash) and when, and keeps the signed records.

## Publish a document

```sh
magrathea admin document put -title "Terms of use" -text-file terms.txt            # a new document (it prints its ID)
magrathea admin document put -id <doc> -text-file terms.txt  # the next version (the other settings stay)
magrathea admin document require -grace 7d <doc> on                                 # required, 7 days to accept
magrathea admin document require <doc> off
magrathea admin document put -type guest -required -valid 30d -target group:guests -title "Guests" -text-file g.txt
magrathea admin document retire <doc>
```

- The text: plain text, at most 32 KiB of UTF-8. New lines and tabs are permitted; other control characters and
  controls of the text direction are not. The title: one line, at most 120 bytes. All frontends show the text as
  text: a URL in it is not a link.
- `-target network` (the default) or `-target group:<name>` (the users of the group, and the users of the devices of
  the group).
- `-valid <duration>`: an acceptance ends after this time (at least one day, at most 3 years). Then the user must
  accept again, without a grace period.
- A new title or text makes a new version with a new hash, and each user accepts again. A change of only `-target`,
  `-required`, `-grace` or `-valid` makes no new version. With `-id`, the flags that you do not give keep the values
  of the document. The page "Documents" of the web GUI keeps them too (its buttons change them).
- The risk classes: a document that is not required is medium. A required document, `require`, the retirement of
  a required document, and an announcement with an attachment are high. `enforce` is critical. Each change set shows its review first (refer to [Changes and
  audit](changes.md)).
- A network has at most 32 documents that are not retired. A retired document is not shown; its versions and records
  stay.

## A CA certificate for the web sites

The web sites of your network can have certificates of a private CA. A browser accepts them only when the device
trusts the root certificate of the CA. An announcement can carry this certificate as an **attachment**: Magrathea
checks it, shows what it is, and gives the users a file. Magrathea does not install it on the devices.

```sh
magrathea admin document put -type announcement -title "The CA of our web sites" -text-file ca.txt \
  -attach ca-certificate=root.pem -attach-label "Root of home.internal"
magrathea admin document put -id <doc> -attach ca-certificate=new-root.pem   # a new root: a new version
magrathea admin document put -id <doc> -no-attachments                       # the next version without it
```

- Only an announcement that is not required can have attachments (`document require` refuses it). At most 4
  attachments, each with a label of at most 60 characters. `-attach-label` gives the label of the `-attach` at the
  same position (default "CA certificate"). With `-id`, a version without `-attach` keeps the attachments.
- The file is a PEM file with one certificate (at most 16 KiB). The server nodes accept it only with all of these
  properties:
  - X.509 version 3, a CA: the basic constraints are critical with `CA:TRUE`; the key usage has `keyCertSign` (and
    `cRLSign`), and nothing else;
  - the extended key usage `serverAuth`, and nothing else;
  - critical name constraints: at least one permitted DNS name, each one the zone of the network or a name below it
    (lower case, no dot at the start); for the IP addresses, each permitted range in an overlay range of the network,
    or the exclusion of `0.0.0.0/0` and `::/0`; no other name type;
  - the key: ECDSA P-256 or P-384, Ed25519, or RSA with 2048 bits or more; the signature with SHA-256, SHA-384 or
    SHA-512 (not RSA-PSS), or Ed25519;
  - no extension other than these and the key IDs; a subject of printable or UTF-8 strings without control
    characters; valid now (the start of the validity can be up to 5 minutes in the future, because the clocks of
    computers differ).
- The zone of the network must have two or more labels. The review warns when the zone is not below `internal`,
  `home.arpa`, `local` or `test`: make sure that your organization owns the domain.
- An intermediate CA with these limits is also accepted.
- The risk class is high. When the network has two or more owners, a second owner approves it (an admin can not). The
  review shows what the server nodes read: a root or an intermediate CA, the subject, the SHA-256 fingerprint, the
  validity, and the permitted names and addresses.
- All server nodes need release 0.51 (the feature `consent/attachments-1`). A device with an older agent does not
  get a version with attachments.
- Each hour, the voters sign a statement with the versions that have attachments. The agent of a device gives an
  attachment to a frontend only when a statement of more than half of the voters has the version, and only after its
  own check with the zone and the overlay ranges of the device. Thus one server node can not give another file. A new
  version waits some minutes for the next statement.
- `document retire` ends the display. It does not remove the certificate from the devices: tell the users in the
  text how to remove it.
- Do not put a certificate into the text of a document. The users read: a certificate of the network is always an
  attachment, with the text of Magrathea under it.

A root with these limits for the zone `home.internal` and the overlay `10.87.0.0/16` (OpenSSL 3; the VM test
`consent` uses this command):

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout root.key -out root.pem -days 3650 \
  -subj "/CN=Home web sites" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "extendedKeyUsage=serverAuth" \
  -addext "nameConstraints=critical,permitted;DNS:home.internal,permitted;IP:10.87.0.0/255.255.0.0"
```

- Keep `root.key` offline. Sign an intermediate CA for each place that makes certificates, with the same limits or
  smaller ones (refer to [HTTPS for the web sites](https.md)).
- A certificate of a web site has no common name, or a common name in the zone: GnuTLS and Windows refuse a common
  name of free text under these limits. A web site for Windows has a DNS name, not only an IP address.

### The platforms

The trust store of the device enforces the limits, not Magrathea. A frontend offers "save" only on a platform that
enforces them (the test of 2026-12-19). The browsers Chrome and Firefox on macOS and the trust setting
"Secure Sockets Layer (SSL)" in a keychain are not tested:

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

The steps in the model text for the trust stores are not tested by Magrathea; the test of the table used the
command-line tools of each platform.

## The grants of a device

The carrier grant and the locked settings have one document each, with a version for each device of a user.
Magrathea writes the text from the roles of the device (its routes as a gateway, its exit nodes) or from its locks.
The locks are the settings with the rule `locked` that an admin set for the device. The grant does not cover
`exit.mode`, `exit.nodes` and `listen.*`: they are always locked. Your text (`-text-file`, optional, at most 8 KiB)
comes first.
Service devices, server nodes and unmanaged devices need no grant.

```sh
magrathea admin feature enable device/carrier-grant     # critical: the agents of an earlier release can not accept it
magrathea admin document put -type carrier -title "Carry the traffic of others" -required
magrathea admin document put -type locked-settings -title "Locked settings" -required -grace 7d
magrathea admin document require <doc> off               # the network does not require the grant (high)
```

- **The carrier grant, required:** the server nodes offer a route or an exit node of a device of a user only when the
  device accepted a version with it. A new route or exit node of the device makes a new version: the accepted roles
  stay, and the new one waits. A withdrawal stops all roles at once. A new network has the carrier grant, required. A
  network that exists has none: create it to turn it on.
- **The locked settings, required:** a lock applies only when the device accepted a version with the key and the
  value. Until then, the user can change the setting. A device that does not accept the version of its locks is
  restricted after the grace period. The grace period starts at the first step of the gate that sees the version. A
  withdrawal ends the locks, and the device is restricted at once. The locks are not a security control:
  the user controls the device.
- The agent of the device applies only the roles and the locks of its own copy of the acceptance: a server node can
  not make a grant larger.
- `-required` needs the device feature `device/carrier-grant` or `device/locked-grant` in the phase `enabled`. These
  features stay in their phase until the first document of their type exists.
- The user accepts on the device: `magrathea consent accept carrier` (or `locked-settings`), the page "Grants of
  this device" of the web GUI, or the Android app (refer to
  [Documents](../user/documents.md#the-grants-of-this-device)).

## The attestation of a role

```sh
magrathea admin document put -type role -target role:admin -title "The duties of an admin" -text-file duties.txt \
  -required -grace 14d
```

- There is one document for each role: `owner`, `admin`, `approver`, `viewer`, `debugger`, `monitor`. The holder
  attests it with `magrathea consent accept <document>` (a step-up: the password and the TOTP code, or a passkey).
- Required: a new role of a user is **pending** until the user attests it. A pending role can not act. After a new
  version and its grace period, the role of each holder without the attestation **lapses** at the next step of the
  gate (about each hour). The attestation brings it back. A withdrawal lapses the role at once. The webhook event is
  `role.lapsed`.
- A pending or lapsed role still counts for four-eyes ("two or more owners or admins"), but it can not approve. Thus a
  lapse never makes four-eyes weaker. It can block an approval; then break-glass stays possible.
- The last owner whose role acts never lapses.
- These changes are critical, and only owners approve them:
  - The attestation off (`require <doc> off`, or `document put` without `-required`) or retired. The states end.
    For `document put` without `-required`, all server nodes need release 0.42 or later (the gate
    `check/fixes-0.42`); an older node calculates medium.
  - A longer grace period of a required attestation.
  - A new version (another title or text) of a required attestation: each holder gets the grace period again.
- The target of an attestation does not change. To attest another role, retire the document and make a new one.

## The access review

```sh
magrathea admin document put -type access-review -title "Access review" -required -valid 90d -grace 14d
magrathea admin review show                    # the list and its hash
magrathea admin review confirm bob             # high, only owners: bob keeps his roles for this period
```

- `-valid` is the period (30 to 365 days, default 90 days), counted from the time when the review became required.
  Another period starts the periods again from that time. Magrathea writes the list of the users with a role; a
  change of the roles makes a new version.
- For a required review, another period or a longer grace period is critical, and only owners approve it, as the
  review off. This also applies to a longer grace period of a required attestation of a role. Else the persons whom
  the review checks could move their own lapse. All server nodes need release 0.41 or later for this (the gate
  `check/fixes-0.41`).
- In each period, an owner confirms each entry (also on the page of the document in the web GUI), or removes the
  roles (`magrathea admin user roles`). When the network has two or more owners, an owner does not confirm the own
  entry.
- After the period and the grace period, the roles of each entry without a confirmation in the period lapse (the
  state `review`) at the next step of the gate. The role owner does not lapse. Only a confirmation brings the roles
  back, not the attestation of the holder: the review is the control of the owners. The webhook event is
  `role.lapsed`.
- A confirmation counts for one period. A confirmation in the grace period of a period without a confirmation is late
  for that period and counts only for it. When that period has a confirmation, the new one counts for the current
  period. All server nodes need release 0.44 or later for this (the gate `check/fixes-0.44`). Until then, a late
  confirmation also counts for the next period.
- A confirmation does not replace the attestation of a role. A role without its required attestation stays `lapsed`
  until the holder attests it. When the review is retired or no longer required, the state `review` ends.
- A confirmation needs the approval of a second owner or admin (high, four-eyes). When no other owner or admin acts
  (for example, the review lapsed all admins of a network with one owner), the owner confirms alone.
- The user list (`magrathea admin user list`, the web GUI, the TUI, MCP) shows a role that does not act with its
  state: `admin (pending)`, `(lapsed)` or `(review)`.

## Break-glass and device approvals

```sh
magrathea admin document put -type break-glass -title "Break-glass" -text-file bg.txt -required
magrathea change approve -root-key root.key -reason "the second admin is on a plane" <change set>
magrathea admin document put -type device-approval -title "Approvals" -text-file approvals.txt -required
magrathea admin device approve -code 7K3M-Q2XA tablet
```

- **Break-glass:** when the attestation `break-glass` is required, a break-glass approval with the offline root has
  the reason of the owner (one line, at most 500 characters) and the hash of the version that the owner read. The
  root key signs both. The owner writes the reason in the same step: the path never waits for another person. The
  alert `alert.break_glass` and the audit log have the reason; `magrathea root sign` (the offline signer) shows it.
- **The approval of a device:** when the attestation `device-approval` is required, the approver compares the
  verification code with the person and types it. Upper or lower case and the dash are optional. Type it here:
  - the CLI: `-code`;
  - the web GUI: the field at "Approve" on the page Devices;
  - the TUI: the question after `a` in the tab Devices.

  The state machine compares it with the code of the device. The Android app has no field for it: it shows the
  refusal. MCP refuses to propose the approval, because an AI tool can not compare the code with the person.
  Approve in the CLI, the web GUI or the TUI.
- The attestation covers each device that waits for an approval (pending or quarantined). An approved access request
  then makes a pending device, also with the mode `auto` or `auto-restricted`: approve it with the code after the
  request. The attestation does not cover the promotion of an auto-restricted device or the confirmation of an OIDC
  device (`device confirm-oidc`): these devices are already in the network and have no code to compare.
- Both types have the target network, one document each, and no end. Off or retired: critical, only owners.

## The backup keys

```sh
magrathea admin document put -type backup-key -title "Backup keys" -text-file keys.txt -required -valid 180d
magrathea admin backup key-holder age1pq1… bob          # high, only owners ("-": no holder)
magrathea consent backup-key show                    # bob: the challenge of his recipient
age -d -i bob-backup.key challenge.age               # outside Magrathea: prints the code
magrathea consent backup-key attest -recipient age1pq1… -code ABCD2345    # medium (the step-up)
```

- In each period (`-valid`, 30 to 365 days, default 180 days), each holder proves the key of a backup recipient.
- An owner names a holder for each recipient of the backups (also on the page Advanced of the web GUI, "Backup").
- In the web GUI, the page of the backup-key document shows each recipient with its holder, its state and the
  challenge. It has the form to attest the code (as `consent backup-key show` and `attest`).
- When the attestation is required and the proof of a holder is older than the period, the leader encrypts a random
  code of 8 characters to the recipient with age, about each hour. The challenge is valid for 7 days. The key never
  comes to Magrathea. The holder needs a role that reads the network (the backup status).
- A missing proof is a warning of the backup status (`magrathea admin backup show`, the web GUI). Magrathea removes no
  recipient, because a removal could lose the backups.
- A server node knows the code: the control finds a lost key, not a compromised node.

## The documents that Magrathea writes

The privacy notice (`-type privacy`) tells the users what the network records about them. Magrathea writes it from
the settings. Each part names its setting and value, for example "The network records the time when your devices
were last seen. The admins see it. (setting: presence, on)". It names the presence, the path reports, the audit
retention, the debug mode and the debug grant, the webhook and its events, the automatic backups, the identity
providers and SCIM, the exit offers, the identity of the caller and the telemetry export.

The part of the identity of the caller counts the services and the offers with the option `identity`
([Services](services.md)) and the namespace entries of Kubernetes clusters with `identity=`
([Kubernetes](kubernetes.md)). It tells the users that the host of such a service (or its cluster) keeps the login,
the device names, the groups, the overlay addresses and the keys of each user whom the policy admits, also before a
connection. A workload class with the option `identity` ([Workload classes](workloads.md)) has a part of its own:
each instance of its application keeps the same list. Thus a change set that turns the identity on makes a new
version, and its review warns. The part needs the feature
`consent/privacy-2` on all server nodes (`magrathea admin feature list`). When this feature becomes enabled and a
service already has the identity, the notice gets a new version at once.

The notice before the full tunnel (`-type exit-notice`) names, for each exit offer with the mode `required`, its
profile or group, its exit nodes and its kill switch. It applies to a device when such an offer selects its profile, a
group of the device or a group of its user. This is also true when an offer with a higher priority gives another mode.

```sh
magrathea admin document put -type privacy -title "What the network records" [-text-file intro.txt]
magrathea admin document put -type exit-notice -title "Your traffic and the exit node"
```

- The text file is optional (at most 8 KiB) and comes before the text of Magrathea. The target is always `network`.
- A network has at most one document of each of the two types.
- A change set that changes a setting in the text makes a new version, and each user accepts again. Its review says
  it ("a new version … of the privacy document"). The activation of a backup target makes a new version too.
- A required document of these types also needs the device feature `device/consent-generated` in the phase
  `enabled`. The frontends of release 0.40 or later check the hash of a written text; an earlier frontend can not
  accept it.

## The gate

- A document can be required only when the device feature `device/consent` is in the phase `enabled`. Else an older
  agent would be restricted without a notice. `magrathea admin feature list` shows the phase;
  `magrathea admin feature enable device/consent` enables it at once (critical). Agents and apps of release 0.35 or
  later have the feature. When the feature is enabled, a device without it (an agent older than 0.35) gets no
  certificate (refer to [Server nodes](server-nodes.md#device-features)).
- A device of a user who did not accept a required document shows the notice in the frontends. `magrathea status`
  shows: `Documents:   1 document to accept before <date>; after it, this device is restricted (magrathea consent
  list)`. The deadline is the publication of the version plus the grace period.
  When the device joined later, the deadline is the join plus the grace period.
- After the deadline, the leader restricts the device with the next freshness statement of the voters (about each
  hour). Each operational certificate of the device with other groups goes on the blocklist, and its new certificate
  has only the group `mg:restricted`. The device reaches only the API of the server nodes, so that the user can
  accept. The policy can not select `mg:restricted`, and a rule with `device:<name>` does not apply to a restricted
  device.
- When the user accepts, the restriction ends at once. The device renews its certificate with its groups in the next
  minutes.
- `magrathea admin document enforce <doc>` ends the grace period at once (critical): the same change set restricts
  each device that waits for the document.
- Without a quorum there is no step: no device becomes restricted, and no acceptance can be recorded. A restricted
  device stays restricted until the quorum is back (the secure default).
- The gate counts only the active devices of users. Server nodes, unmanaged devices and service devices (devices of
  a profile without a user) wait for no user document.
- The minimal build `magrathea-agent` (Alpine) has no `magrathea consent`. Its user accepts on another device: an
  acceptance is for all devices of the user.

## Who accepted

```sh
magrathea admin consent list                       # each document: the version, accepted, waiting, restricted
magrathea admin consent show [-version <n>] [-missing] <doc>
magrathea admin consent export -format csv <doc>   # or json
```

- `show` lists each acceptance and withdrawal (the time, the user, the device, the version). It also lists the users
  who did not accept the version (their deadline, or "restricted").
- `export` gives each record with the signed body, the signature and the public key of the device. An auditor checks
  the signature (purpose `consent`) without access to the network.
- The reading roles (`owner`, `admin`, `approver`, `viewer`) see this view. A user sees only the own documents
  (`magrathea consent list`).
- The audit log has the events `consent.accept` and `consent.withdraw`, and `consent.restricted` for each device that
  the step of the leader restricts. The webhook event `consent.restricted` and the metric
  `magrathea_consent_restricted_devices` tell the admins about a restriction. Refer to the runbook
  [Devices restricted by the documents](runbooks.md#devices-restricted-by-the-documents).

## The frontends

- The web GUI, page "Documents" (group "My device"):
  - for each user: the own documents (read, accept, withdraw);
  - for the reading roles: the documents of the network with their counts, "Publish a document" (each type, also the
    limits of a debug grant), "Required" (with the grace period), "Retire", "Enforce now", who accepted, an older
    version with its text ("Version", as `consent show -version`), and the export of the records of all versions
    ("Export the signed records" as JSON, "Export as CSV");
  - the form "Publish a document" has up to four fields "CA certificate N (PEM file)" with a label, and "No
    attachments (the next version has none)";
  - a document with attachments shows the section "Attachments" (after the check of the agent) and the button "Save
    the certificate".
- The web GUI, page "This device": the line about the documents that wait.
- The tray: the event "A document waits for your acceptance" (a warning sign before a deadline, a notification once
  a day; on the page "Desktop"). A click opens the page "Documents".
- The TUI: the line about the documents that wait, and the view Documents (your documents; with a read role, also
  the documents of the network). In the view Documents, `a` shows the attachments after the check of the agent, and
  `s` saves one into a new file. The command palette has `-attach` for `admin document put`.
- The Android app: the tab Settings, "Documents" (read, accept, withdraw; the attachments without save), and a card
  on the tab Home.
- MCP: `consent_list_documents`, `consent_status` and `consent_export` read. `propose_document_put`,
  `propose_document_require`, `propose_document_retire` and `propose_document_enforce` propose changes that a person
  approves. The documents show their attachments (the fields and the fingerprint) only after the check of the agent
  of the device of the MCP server; without that check (no agent, an older agent, a refusal), only the type, the
  label and the reason. `propose_document_put` takes attachments (`attachments`, `no_attachments`). An AI tool can
  not accept for a person.

The guided onboarding has no step for the documents (the grace period starts at the join).
