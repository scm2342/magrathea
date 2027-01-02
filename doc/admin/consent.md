# Documents: terms of use and announcements

An admin publishes a **document**: a title and a plain text. Each user of the network accepts it on one of the own
devices. A **required** document that a user did not accept restricts the devices of the user after a grace period:
they reach only the server nodes, until the user accepts.

The device key signs the acceptance, and the acceptance has the session of the user. The server nodes record it in the
replicated state, with the hash of the version that the user saw. The legal value of an acceptance is a question of
your organization. Magrathea records who accepted which text (the hash) and when, and keeps the signed records.

## The types

The documents for users:

| Type | Use |
|------|-----|
| `terms` | The terms of use (an acceptable use policy) of your organization. |
| `announcement` | A notice with a read receipt; required or not. It can carry a CA certificate ([Device grants and CA certificates](device-grants.md#a-ca-certificate-for-the-web-sites)). |
| `guest` | The access of a contractor or a guest: required and with an end ([Guests](#guests)). |
| `privacy` | The privacy notice: Magrathea writes the text ([The documents that Magrathea writes](#the-documents-that-magrathea-writes)). |
| `exit-notice` | The notice before the full tunnel: Magrathea writes the text ([The documents that Magrathea writes](#the-documents-that-magrathea-writes)). |

The other types use the same mechanism. Their pages tell how to use them:

| Type | Use | Page |
|------|-----|------|
| `debug-grant` | After a device accepts it, an admin can start a debug session on the device in its limits. Never required. | [The debug grant](debug.md#the-debug-grant) |
| `carrier` | A device of a user carries the traffic of others (a gateway or an exit node) only after it accepts. | [The grants of a device](device-grants.md#the-grants-of-a-device) |
| `locked-settings` | A lock of a setting of a device of a user applies only after the device accepts it. | [The grants of a device](device-grants.md#the-grants-of-a-device) |
| `role` | Each holder of a role attests the duties of the role. | [The attestation of a role](governance-documents.md#the-attestation-of-a-role) |
| `access-review` | In each period, an owner confirms each user with a role. | [The access review](governance-documents.md#the-access-review) |
| `break-glass` | The reason of a break-glass approval. | [Break-glass and device approvals](governance-documents.md#break-glass-and-device-approvals) |
| `device-approval` | The approval of a device: "I compared the verification code with the person". | [Break-glass and device approvals](governance-documents.md#break-glass-and-device-approvals) |
| `backup-key` | The holders of the backup keys prove their keys. | [The backup keys](governance-documents.md#the-backup-keys) |

## Publish a document

Prerequisites: the device feature `device/consent` is `enabled` for a required document (refer to
[The gate](#the-gate)).

1. Publish the text. The command prints the ID of the document:

   ```sh
   magrathea admin document put -title "Terms of use" -text-file terms.txt
   ```

2. To make it required, with 7 days to accept:

   ```sh
   magrathea admin document require -grace 7d <doc> on
   ```

3. Read the review of each change set (refer to [Changes and audit](changes.md)).
4. Check the counts: `magrathea admin consent list` (refer to [Who accepted](#who-accepted)).

The flags of `document put`:

- `-target network` (the default) or `-target group:<name>` (the users of the group, and the users of the devices of
  the group).
- `-valid <duration>`: an acceptance ends after this time (at least one day, at most 3 years). Then the user must
  accept again, without a grace period.
- `-display-for <d>`: an announcement that is not required is not shown after this time. The records stay.

### Change or end a document

```sh
magrathea admin document put -id <doc> -text-file terms.txt  # the next version (the other settings stay)
magrathea admin document require <doc> off
magrathea admin document retire <doc>
```

- A new title or text makes a new version with a new hash, and each user accepts again.
- A change of only `-target`, `-required`, `-grace` or `-valid` makes no new version.
- With `-id`, the flags that you do not give keep the values of the document. The page "Documents" of the web GUI
  keeps them too (its buttons change them).
- A retired document is not shown. Its versions and records stay.

### Limits and risk classes

- The text: plain text, at most 32 KiB of UTF-8. New lines and tabs are permitted; other control characters and
  controls of the text direction are not.
- The title: one line, at most 120 bytes.
- **All frontends show the text as text: a URL in it is not a link.**
- A network has at most 32 documents that are not retired.
- The risk classes:
  - medium: a document that is not required;
  - high: a required document, `require`, the retirement of a required document, and an announcement with an
    attachment;
  - critical: `enforce`.

### Guests

A `guest` document gives the access of a contractor or a guest for a limited time. It is required and has an end:

```sh
magrathea admin document put -type guest -required -valid 30d -target group:guests -title "Guests" -text-file g.txt
```

After the end, the devices of the user are restricted without a grace period. The restriction comes at the next step
of the leader (about each hour), and not without a quorum.

## The documents that Magrathea writes

Magrathea writes the text of two types from the settings of the network. Your text file is optional (at most 8 KiB)
and comes before the text of Magrathea.

```sh
magrathea admin document put -type privacy -title "What the network records" [-text-file intro.txt]
magrathea admin document put -type exit-notice -title "Your traffic and the exit node"
```

- The target is always `network`. A network has at most one document of each of the two types.
- A change set that changes a setting in the text makes a new version, and each user accepts again. Its review says
  it ("a new version … of the privacy document"). The activation of a backup target makes a new version too.
- A required document of these types also needs the device feature `device/consent-generated` in the phase
  `enabled`.

### The privacy notice

The privacy notice (`-type privacy`) tells the users what the network records about them. Each part names its setting
and value, for example "The network records the time when your devices were last seen. The admins see it. (setting:
presence, on)". It names:

- the presence, the path reports and the audit retention;
- the debug mode and the debug grant;
- the webhook and its events, and the automatic backups;
- the identity providers and SCIM;
- the exit offers;
- the identity of the caller and the telemetry export;
- the [gatekeepers](gatekeepers.md) (their verdicts and the data of their scope) and the gatekeepers that read the
  presence.

The part about the identity of the caller counts the services and the offers with the option `identity`
([Services](services.md)) and the namespace entries of Kubernetes clusters with `identity=`
([Kubernetes](kubernetes.md)). **It tells the users that the host of such a service (or its cluster) keeps the login,
the device names, the groups, the overlay addresses and the keys of each user whom the policy admits, also before a
connection.** A workload class with the option `identity` ([Workload classes](workloads.md)) has a part of its own:
each instance of its application keeps the same list. Thus a change set that turns the identity on makes a new
version, and its review warns.

The part about the gatekeepers comes with the first gatekeeper. Thus a change set that creates or revokes a gatekeeper,
or changes its right `presence`, makes a new version of the notice.

### The notice before the full tunnel

The notice before the full tunnel (`-type exit-notice`) names, for each exit offer with the mode `required`, its
profile or group, its exit nodes and its kill switch. It applies only to a device when such an offer selects its
profile, a group of the device or a group of its user. This is also true when an offer with a higher priority gives
another mode.

## The gate

The gate restricts the devices of a user who did not accept a required document in time. This diagram shows the states
of a device for one required document:

```mermaid
stateDiagram-v2
    [*] --> Waiting: a required version
    Waiting --> Accepted: the user accepts
    Waiting --> Restricted: the deadline, or enforce
    Restricted --> Accepted: the user accepts
    Accepted --> Waiting: a new version
    Accepted --> Restricted: the acceptance ends (-valid)
```

- A document can be required only when the device feature `device/consent` is in the phase `enabled`. Else an older
  agent would be restricted without a notice. `magrathea admin feature list` shows the phase.
  `magrathea admin feature enable device/consent` enables it at once (critical). When the feature is enabled, a device
  without it gets no certificate (refer to [Server nodes](server-nodes.md#device-features)).
- A device of a user who did not accept a required document shows the notice in the frontends. `magrathea status`
  shows: `Documents:   1 document to accept before <date>; after it, this device is restricted (magrathea consent
  list)`.
- The deadline is the publication of the version plus the grace period. When the device joined later, the deadline is
  the join plus the grace period. The guided onboarding has no step for the documents.
- After the deadline, the leader restricts the device with the next freshness statement of the voters (about each
  hour).
- `magrathea admin document enforce <doc>` ends the grace period at once (critical): the same change set restricts
  each device that waits for the document.
- When the user accepts, the restriction ends at once. The device renews its certificate with its groups in the next
  minutes.

What a restriction does:

- Each operational certificate of the device with other groups goes on the blocklist. Its new certificate has only
  the group `mg:restricted`.
- **The device reaches only the API of the server nodes**, so that the user can accept. An open connection stops only at
  a destination with release 0.60 or later ([The open connections](gatekeepers.md#the-open-connections)).
- The policy can not select `mg:restricted`, and a rule with `device:<name>` does not apply to a restricted device.

Exceptions:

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
- **The reading roles (`owner`, `admin`, `approver`, `viewer`) see this view. A user sees only the own documents**
  (`magrathea consent list`).
- The audit log has the events `consent.accept` and `consent.withdraw`, and `consent.restricted` for each device that
  the step of the leader restricts.
- The webhook event `consent.restricted` and the metric `magrathea_consent_restricted_devices{cause="consent"}` tell
  the admins about a restriction. A device can also have the restriction of a [gatekeeper](gatekeepers.md); each cause
  ends alone. Refer to the runbook
  [Devices restricted by the documents](runbooks-devices.md#devices-restricted-by-the-documents).

## The frontends

- The web GUI, page "Documents" (group "My device"):
  - for each user: the own documents (read, accept, withdraw);
  - for the reading roles: the documents of the network with their counts, and who accepted. The actions are "Publish
    a document" (each type, also the limits of a debug grant), "Required" (with the grace period), "Retire" and
    "Enforce now". "Version" shows an older version with its text (as `consent show -version`). "Export the signed
    records" (JSON) and "Export as CSV" export the records of all versions;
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
- MCP:
  - `consent_list_documents`, `consent_status` and `consent_export` read.
  - `propose_document_put`, `propose_document_require`, `propose_document_retire` and `propose_document_enforce`
    propose changes that a person approves. `propose_document_put` takes attachments (`attachments`,
    `no_attachments`).
  - The documents show their attachments (the fields and the fingerprint) only after the check of the agent of the
    device of the MCP server. Without that check (no agent, an older agent, a refusal), MCP shows only the type, the
    label and the reason.
  - **An AI tool can not accept for a person.**

## Networks with older server nodes

- The feature `device/consent`: agents and apps of release 0.35 or later have it. When it is enabled, an agent older
  than 0.35 gets no certificate.
- The part of the privacy notice about the identity of the caller needs the feature `consent/privacy-2` on all server
  nodes (`magrathea admin feature list`). When this feature becomes enabled and a service already has the identity,
  the notice gets a new version at once.
- The frontends of release 0.40 or later check the hash of a text that Magrathea writes. An earlier frontend can not
  accept a required `privacy` or `exit-notice` document.
