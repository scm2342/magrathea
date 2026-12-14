# Documents: terms of use and announcements

An admin publishes a **document**: a title and a plain text. Each user of the network accepts it on one of the
own devices. The acceptance is signed by the device key and has the session of the user; the server nodes record it
in the replicated state, with the hash of the version that the user saw. A **required** document that a user did not
accept restricts the devices of the user after a grace period: they reach only the server nodes, until the user
accepts.

There are five types of acknowledgements, all for users, three grants for devices, the attestation of a role, and
four types for the governance of the network (the access review, break-glass, the approval of a device, the backup
keys):

| Type | Use |
|------|-----|
| `terms` | The terms of use (an acceptable use policy) of your organization. |
| `announcement` | A notice that the users read, with a read receipt; required or not. `-display-for <d>`: an announcement that is not required is not shown after this time (the records stay). |
| `guest` | The access of a contractor or a guest: required (`-required`) and with an end (`-valid`). After the end, the devices of the user are restricted at the next step of the leader (about each hour; not without a quorum), without a grace period. |
| `privacy` | The privacy notice: Magrathea writes the text from the settings of the network (below). |
| `exit-notice` | The notice before the full tunnel: Magrathea writes the text from the exit offers with the mode `required`; it applies only to the devices of such an offer. |
| `debug-grant` | The debug grant: a device accepts it, and then an admin can start a debug session on it in its limits. Never required. Refer to [the debug mode](debug.md#the-debug-grant). |
| `carrier` | The carrier grant: a device of a user carries the traffic of others (a gateway or an exit node) only after it accepts. Required: the network requires the grant (a new network has it). Refer to [The grants of a device](#the-grants-of-a-device). |
| `locked-settings` | The locked settings: a lock of a setting of a device of a user applies only after the device accepts it. Required: the gate after the grace period. Refer to [The grants of a device](#the-grants-of-a-device). |
| `role` | The attestation of a role (`-target role:<role>`): the duties of the role, which each holder attests with a step-up. Required: a new role is pending until the attestation, and after a new version a role without it lapses. Refer to [The attestation of a role](#the-attestation-of-a-role). |
| `access-review` | The access review: Magrathea writes the list of the users with a role; in each period, an owner confirms each entry. Refer to [The access review](#the-access-review). |
| `break-glass` | The reason of a break-glass approval: the text of the admin; required: a break-glass approval has the reason of the owner. Refer to [Break-glass and device approvals](#break-glass-and-device-approvals). |
| `device-approval` | The approval of a device: "I compared the verification code with the person"; required: the approver types the code. Refer to [Break-glass and device approvals](#break-glass-and-device-approvals). |
| `backup-key` | The holders of the backup keys: each holder proves the key of a backup recipient in each period (`-valid`, default 180 days). Refer to [The backup keys](#the-backup-keys). |

The legal value of an acceptance is a question of your organization. Magrathea records who accepted which text
(the hash) and when, and keeps the signed records.

## Publish a document

```sh
magrathea admin document put -title "Terms of use" -text-file terms.txt            # a new document (it prints its ID)
magrathea admin document put -id <doc> -text-file terms.txt  # the next version (the other settings stay)
magrathea admin document require -grace 7d <doc> on                                 # required, 7 days to accept
magrathea admin document require <doc> off
magrathea admin document put -type guest -required -valid 30d -target group:guests -title "Guests" -text-file g.txt
magrathea admin document retire <doc>
```

- The text is plain text: at most 32 KiB of UTF-8, new lines and tabs, no other control characters and no control
  of the text direction. The title has one line and at most 120 bytes. All frontends show the text as text:
  a URL in it is not a link.
- `-target network` (the default) or `-target group:<name>` (the users of the group, and the users of the devices of
  the group).
- `-valid <duration>`: an acceptance ends after this time (at least one day, at most 3 years); then the user must
  accept again, without a grace period.
- A new title or text makes a new version with a new hash: each user accepts again. A change of only `-target`,
  `-required`, `-grace` or `-valid` makes no new version. With `-id`, the flags that you do not give keep the values
  of the document; the page "Documents" of the web GUI keeps them too (its buttons change them).
- The risk classes: a document that is not required: medium; a required one, `require`, and the retirement of a
  required document: high; `enforce`: critical. Each change set shows its review first (refer to [Changes and
  audit](changes.md)).
- A network has at most 32 documents that are not retired. A retired document is not shown, and its versions and
  records stay.

## The grants of a device

The carrier grant and the locked settings have one document each, and a version for each device of a user: Magrathea
writes the text from the roles of the device (its routes as a gateway, its exit nodes) or from its locks (the
settings with the rule `locked` that an admin set for it; not `exit.mode`, `exit.nodes` and `listen.*`, which are
always locked). Your text (`-text-file`, optional, at most 8 KiB) comes before it. Service devices, server nodes and
unmanaged devices need no grant.

```sh
magrathea admin features enable device/carrier-grant     # critical: the agents of an earlier release can not accept it
magrathea admin document put -type carrier -title "Carry the traffic of others" -required
magrathea admin document put -type locked-settings -title "Locked settings" -required -grace 7d
magrathea admin document require <doc> off               # the network does not require the grant (high)
```

- **The carrier grant, required:** the server nodes offer a route or an exit node of a device of a user only when the
  device accepted a version with it. A new route or exit node of the device is a new version: the accepted roles stay,
  the new one waits. A withdrawal stops all roles at once. A new network has the carrier grant, required; a network
  that exists has none (create it to turn it on).
- **The locked settings, required:** a lock applies only when the device accepted a version with the key and the
  value; until then, the user can change the setting. A device that does not accept the version of its locks is
  restricted after the grace period, which starts at the first step of the gate that sees the version. The withdrawal:
  the locks end, and the device is restricted at the next step. The locks are not a security control: the user
  controls the device.
- The agent of the device applies only the roles and the locks of its own copy of the acceptance: a server node can
  not make a grant larger.
- `-required` needs the device feature `device/carrier-grant` or `device/locked-grant` in the phase enabled. These
  features stay where they are until the first document of their type exists.
- The user accepts on the device: `magrathea consent accept carrier` (or `locked-settings`), the page "Grants of
  this device" of the web GUI, the Android app (refer to [Documents](../user/documents.md#the-grants-of-this-device)).

## The attestation of a role

```sh
magrathea admin document put -type role -target role:admin -title "The duties of an admin" -text-file duties.txt \
  -required -grace 14d
```

- One document for each role: `owner`, `admin`, `approver`, `viewer`, `debugger`, `monitor`. The holder attests it
  with `magrathea consent accept <document>` (a step-up: the password and the TOTP code, or a passkey).
- Required: a new role of a user is **pending** until the user attests it; a pending role can not act. After a new
  version and its grace period, the role of each holder without the attestation **lapses** at the next step of the
  gate (about each hour); the attestation brings it back. A withdrawal lapses the role at once. The webhook event
  `role.lapsed`.
- A pending or lapsed role still counts for four-eyes ("two or more owners or admins"), but it can not approve: a
  lapse never makes four-eyes weaker; it can block an approval, and then break-glass stays.
- The last owner whose role acts never lapses.
- The attestation off (`require <doc> off`, or `document put` without `-required`) or retired: critical, and only
  owners approve it. The states end. A longer grace period of a required attestation: critical, only owners too.
  For `document put` without `-required`, this needs release 0.42 or later on all server nodes (the gate
  `check/fixes-0.42`); an older node calculates medium.
- The target of an attestation does not change: to attest another role, retire the document and make a new one.
- A new version (another title or text) of a required attestation of a role gives each holder the grace period
  again: critical, and only owners approve it.

## The access review

```sh
magrathea admin document put -type access-review -title "Access review" -required -valid 90d -grace 14d
magrathea admin review show                    # the list and its hash
magrathea admin review confirm bob             # high, only owners: bob keeps his roles for this period
```

- `-valid` is the period (30 to 365 days, default 90 days), counted from the time when the review became required.
  Another period starts the periods again from that time. Magrathea writes the list of the users with a role; a
  change of the roles makes a new version.
- Another period or a longer grace period of a required review (also of a required attestation of a role: a longer
  grace period) is critical, and only owners approve it, as the review off: else the persons whom the review checks
  could move their own lapse. This needs release 0.41 or later on all server nodes (the gate `check/fixes-0.41`).
- In each period, an owner confirms each entry (also on the page of the document in the web GUI), or removes the
  roles (`magrathea admin user roles`). An owner does not confirm the own entry when the network has two or more
  owners.
- After the period and the grace period, the roles of each entry that nobody confirmed in the period lapse (the
  state `review`), at the next step of the gate; not the role owner. Only a confirmation brings them back (not the
  attestation of the holder): the review is the control of the owners. The webhook event `role.lapsed`.
  A confirmation counts for one period. A confirmation in the grace period of a period that has no confirmation is
  late for that period, and counts only for it; when that period has a confirmation, the new one counts for the
  current period. This needs release 0.44 or later on all server nodes (the gate `check/fixes-0.44`); before, a late
  confirmation also counted for the next period.
  A confirmation does not replace the attestation of a role: a role whose required attestation the holder did not
  attest stays `lapsed` until the holder attests it. When the review is retired or no longer required, the state
  `review` ends.
- A confirmation needs the approval of a second owner or admin (high, four-eyes), but not when no other owner or admin
  acts (for example, the review lapsed all admins of a network with one owner): then the owner confirms alone.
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
  the reason of the owner (one line, at most 500 characters) and the hash of the version that the owner read, both
  signed by the root key. The owner writes it in the same step: the path never waits for another person. The alert
  `alert.break_glass` and the audit log have the reason; `magrathea root sign` (the offline signer) shows it.
- **The approval of a device:** when the attestation `device-approval` is required, the approver compares the
  verification code with the person and types it: `-code` in the CLI, the field at "Approve" on the page Devices of
  the web GUI, the question after `a` in the tab Devices of the TUI (upper or lower case, with or without the dash).
  The state machine compares it with the code of the device. The Android app has no field for it: it shows the
  refusal. MCP refuses to propose the approval (an AI tool can not compare the code with the person); approve in the
  CLI, the web GUI or the TUI.
  The attestation covers each device that waits for an approval (pending or quarantined). An approved access request
  then makes a pending device, also with the mode `auto` or `auto-restricted`: approve it with the code after the
  request. It does not cover the promotion of an auto-restricted device and the confirmation of an OIDC device
  (`device confirm-oidc`): these devices are already in the network, and they have no code to compare.
- Both have the target network, one document each, and no end. Off or retired: critical, only owners.

## The backup keys

```sh
magrathea admin document put -type backup-key -title "Backup keys" -text-file keys.txt -required -valid 180d
magrathea admin backup key-holder age1pq1… bob          # high, only owners ("-": no holder)
magrathea consent backup-key show                    # bob: the challenge of his recipient
age -d -i bob-backup.key challenge.age               # outside Magrathea: prints the code
magrathea consent backup-key attest -recipient age1pq1… -code ABCD2345    # medium (the step-up)
```

- An owner names a holder for each recipient of the backups (also on the page Advanced of the web GUI, "Backup").
- In the web GUI, the page of the backup-key document shows each recipient with its holder, its state and the
  challenge, and has the form to attest the code (as `consent backup-key show` and `attest`).
- When the attestation is required and the proof of a holder is older than the period, the leader encrypts a random
  code of 8 characters to the recipient with age, about each hour; the challenge is valid for 7 days. The key never
  comes to Magrathea. The holder needs a role that reads the network (the backup status).
- A missing proof is a warning of the backup status (`magrathea admin backup show`, the web GUI). No recipient is
  removed: a removal could lose the backups.
- A server node knows the code: the control finds a lost key, not a compromised node.

## The documents that Magrathea writes

The privacy notice (`-type privacy`) tells the users what the network records about them. Magrathea writes it from
the settings, and each part names its setting and value, for example "The network records the time when your devices
were last seen. The admins see it. (setting: presence, on)". It names the presence, the path reports, the audit
retention, the debug mode and the debug grant, the webhook and its events, the automatic backups, the identity
providers and SCIM, the exit offers and the telemetry export.

The notice before the full tunnel (`-type exit-notice`) names, for each exit offer with the mode `required`, its
profile or group, its exit nodes and its kill switch. It applies to a device when such an offer selects its profile, a
group of the device or a group of its user (also when an offer with a higher priority gives another mode).

```sh
magrathea admin document put -type privacy -title "What the network records" [-text-file intro.txt]
magrathea admin document put -type exit-notice -title "Your traffic and the exit node"
```

- The text file is optional (at most 8 KiB): it comes before the text of Magrathea. The target is always `network`.
- A network has at most one document of each of the two types.
- A change set that changes a setting in the text makes a new version: each user accepts again. Its review says it
  ("a new version … of the privacy document"). The activation of a backup target makes a new version too.
- A required document of these types also needs the device feature `device/consent-generated` in the phase
  `enabled`: the frontends of release 0.40 or later check the hash of a written text; an earlier frontend can not
  accept it.

## The gate

- A document can be required only when the device feature `device/consent` is in the phase `enabled`
  (`magrathea admin features list`; `magrathea admin features enable device/consent` enables it at once, critical):
  else an older agent would be restricted without a notice. Agents and apps of release 0.35 or later have the feature.
  Note: when the device feature is enabled, a device without it (an agent older than 0.35) gets no certificate
  (the rule of all device features, refer to [Server nodes](server-nodes.md#device-features)).
- A device of a user who did not accept a required document shows the notice: `magrathea status` ("Documents: 1 to
  accept before <date>"), and the frontends. The deadline is the publication of the version (or the join of the
  device, when later) plus the grace period.
- After the deadline, the leader restricts the device with the next freshness statement of the voters (about each
  hour): each of its operational certificates with other groups goes on the blocklist, and its new certificate has only
  the group `mg:restricted`. It reaches only the API of the server nodes, so that the user can accept. The policy can
  not select `mg:restricted`, and a rule with `device:<name>` does not apply to a restricted device.
- When the user accepts, the restriction ends at once, and the device renews its certificate with its groups in the
  next minutes.
- `magrathea admin document enforce <doc>` ends the grace period at once (critical): each device that waits for the
  document is restricted in the same change set.
- Without a quorum there is no step: no device becomes restricted, and no acceptance can be recorded. A restricted
  device stays restricted until the quorum is back (the secure default).
- The gate counts only the active devices of users. Server nodes, unmanaged devices and service devices (devices of
  a profile without a user) wait for no user document.
- The minimal build `magrathea-agent` (Alpine) has no `magrathea consent`: its user accepts on another device (an
  acceptance is for all devices of the user).

## Who accepted

```sh
magrathea admin consent list                       # each document: the version, accepted, waiting, restricted
magrathea admin consent show [-version <n>] [-missing] <doc>
magrathea admin consent export -format csv <doc>   # or json
```

- `show` lists each acceptance and withdrawal (the time, the user, the device, the version) and the users who did
  not accept the version (their deadline, or "restricted").
- `export` gives each record with the signed body, the signature and the public key of the device: an auditor checks
  the signature (purpose `consent`) without access to the network.
- The reading roles (`owner`, `admin`, `approver`, `viewer`) see this view. A user sees only the own documents
  (`magrathea consent list`).
- The audit log has the events `consent.accept` and `consent.withdraw`, and `consent.restricted` for each device that
  the step of the leader restricts. The webhook event `consent.restricted` and the metric
  `magrathea_consent_restricted_devices` tell the admins about a restriction; the runbook "Devices restricted
  by the documents".

## The frontends

- The web GUI: the page "Documents" (group "My device"): the own documents (read, accept, withdraw) and, for the
  reading roles, the documents of the network with their counts, "Publish a document" (each type, also the limits of a
  debug grant), "Required" (with the grace period), "Retire", "Enforce now", who accepted, an older version with
  its text ("Version", as `consent show -version`), and the export of the records of all versions ("Export the signed
  records" as JSON, "Export as CSV").
- The tray: the event "A document waits for your acceptance" (a warning sign before a deadline, a notification once
  a day; on the page "Desktop"); a click opens the page "Documents".
- The TUI: the line about the documents that wait, and the view Documents (your documents; with a read role, also
  the documents of the network).
- The page "This device" of the web GUI: the line about the documents that wait.
- The Android app: the tab Settings, "Documents" (read, accept, withdraw), and a card on the tab Home.
- MCP: `consent_list_documents`, `consent_status` and `consent_export` read; `propose_document_put`,
  `propose_document_require`, `propose_document_retire` and `propose_document_enforce` propose changes that a person
  approves. An AI tool can not accept for a person.

The guided onboarding has no step for the documents (the grace period starts at the join).
