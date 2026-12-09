# Documents: terms of use and announcements

An admin publishes a **document**: a title and a plain text. Each user of the network accepts it on one of the
own devices. The acceptance is signed by the device key and has the session of the user; the server nodes record it
in the replicated state, with the hash of the version that the user saw. A **required** document that a user did not
accept restricts the devices of the user after a grace period: they reach only the server nodes, until the user
accepts.

There are five types of acknowledgements, all for users, and one grant for devices:

| Type | Use |
|------|-----|
| `terms` | The terms of use (an acceptable use policy) of your organization. |
| `announcement` | A notice that the users read, with a read receipt; required or not. `-display-for <d>`: an announcement that is not required is not shown after this time (the records stay). |
| `guest` | The access of a contractor or a guest: required (`-required`) and with an end (`-valid`). After the end, the devices of the user are restricted at the next step of the leader (about each hour; not without a quorum), without a grace period. |
| `privacy` | The privacy notice: Magrathea writes the text from the settings of the network (below). |
| `exit-notice` | The notice before the full tunnel: Magrathea writes the text from the exit offers with the mode `required`; it applies only to the devices of such an offer. |
| `debug-grant` | The debug grant: a device accepts it, and then an admin can start a debug session on it in its limits. Never required. Refer to [the debug mode](debug.md#the-debug-grant). |

The legal value of an acceptance is a question of your organization. Magrathea records who accepted which text
(the hash) and when, and keeps the signed records.

## Publish a document

```sh
magrathea admin document put -title "Terms of use" -text-file terms.txt            # a new document (it prints its ID)
magrathea admin document put -id <doc> -text-file terms.txt  # the next version (the other settings stay)
magrathea admin document require -grace 168h <doc> on                               # required, 7 days to accept
magrathea admin document require <doc> off
magrathea admin document put -type guest -required -valid 720h -target group:guests -title "Guests" -text-file g.txt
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
- The gate counts only the active devices of users. Server nodes, unmanaged clients and service devices (devices of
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
  reading roles, the documents of the network with their counts, "Publish a document", "Required", "Retire",
  "Enforce now", who accepted, and "Export the signed records".
- The tray: the event "A document waits for your acceptance" (a warning sign before a deadline, a notification once
  a day; on the page "Desktop"); a click opens the page "Documents".
- The TUI and the page "This device" of the web GUI: the line about the documents that wait.
- The Android app: the tab Settings, "Documents" (read, accept, withdraw), and a card on the tab Home.
- MCP: `consent_list_documents` and `consent_status` (read only: an AI tool can not accept for a person).

The TUI has no view of the documents of the network, and the guided onboarding has no step for the documents (the
grace period starts at the join).
