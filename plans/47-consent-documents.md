# 47 – Consent documents: acknowledgements, grants and attestations

This plan is the design of IDEA-0038. An admin publishes a **document**. A user, a device or the holder of a role
**accepts** it. The acceptance is signed and recorded in the replicated state. A **gate** applies when a required
acceptance is missing. The owner decided the main points on 2026-12-04 (questions 326 to 328, plan 06); ADR-0077
records the decision. ADR-0077 supersedes ADR-0022 for one point: the start of a debug session under a grant.

Release 0.35 has the steps a and b (§12, question 344); release 0.40 has the steps c to g (questions 383 and 424).
Each step is complete with its tests and its documentation.

## 1. Goals

- An organization can show its terms of use and its notices to each user, and can prove who accepted which text and
  when. The hash of the accepted version identifies the text.
- Magrathea itself tells the users what the network records about them (the privacy notice of §5.2). The text comes
  from the settings, thus it stays correct when the settings change.
- A support team can open debug sessions on user devices without a confirmation for each session, but only in limits
  that the user accepted and that the agent of the device enforces (§6.1). This is not a blank consent.
- The owner of a device agrees before the device carries the traffic of other hosts (§6.2), and a user knows which
  settings the admin locks (§6.3).
- A role is active only when its holder accepted its duties, and an owner confirms the role holders periodically
  (§7). Roles do not lapse silently, and they do not stay silently.
- All of it is off by default (ADR-0002). A network without required documents operates as before.

Not goals:

- The legal value of an acceptance. This is the question of the organization. The documentation says it (§10).
- MDM. A consent opens only functions of Magrathea that the protocol already limits. It never gives keys, traffic
  content or commands on a device, and it does not replace four-eyes, the step-up or the offline root.
- Rich text. Documents are plain text (§3.2).

## 2. The terms

| Term | Meaning |
|------|---------|
| Document | A title, a plain text, a kind, a type, a target and the settings of the gate. Each change makes a new **version** with a new **hash**. |
| Kind | `acknowledgement` (text only; §5), `grant` (limits that the agent enforces; §6), `attestation` (a statement of a role holder; §7). |
| Type | The use of the document, for example `terms`, `privacy`, `debug-grant` or `access-review` (the table of §3.1). |
| Target | The devices or users that the document selects: the network, a profile, a group, or a role. |
| Accepter | Who accepts (question 327): the **user** (once for all devices of the user), the **device** (with its device key), or the **role holder**. The type sets the accepter. |
| Acceptance | A record: the document, the hash of its version, the accepter, the time, and an optional end. Signed (§4). |
| Required | A setting of the document: a missing acceptance starts the gate. Not required: the acceptance is only a read receipt. |
| Gate | The notice, the grace period, then the restriction (question 326; §4.4). |

## 3. The documents

### 3.1 The types

| Kind | Type | Accepter | Text from | Effect of a missing acceptance (when required) | Section |
|------|------|----------|-----------|-----------------------------------------------|---------|
| acknowledgement | `terms` | user | the admin | the gate | 5.1 |
| acknowledgement | `privacy` | user | Magrathea (and an optional text of the admin before it) | the gate | 5.2 |
| acknowledgement | `exit-notice` | user | Magrathea | the gate (only devices with `exit.mode` `required`) | 5.3 |
| acknowledgement | `guest` | user | the admin; with an end | the gate; the end of the acceptance ends the access | 5.4 |
| acknowledgement | `announcement` | user | the admin | none (a read receipt); or the gate when required | 5.5 |
| grant | `debug-grant` | device | the admin (the limits); Magrathea (the text of the limits) | no debug session without the user (as today) | 6.1 |
| grant | `carrier` | device | Magrathea | the device is not a gateway or an exit node | 6.2 |
| grant | `locked-settings` | device | Magrathea | the gate; the locks of a new version wait | 6.3 |
| grant | `reporting` | device | the admin (the classes and the settings); Magrathea (the text) | the gate when required; else the device sends no report | 6.4, plan 65 §3 |
| attestation | `role` | role holder | the admin | the role lapses (§7.1) | 7.1 |
| attestation | `access-review` | an owner | Magrathea (the list of the role holders) | the roles that nobody confirmed lapse | 7.2 |
| attestation | `break-glass` | an owner | the admin; the reason from the owner | no break-glass approval without the reason | 7.3 |
| attestation | `backup-key` | the holder of a backup recipient | Magrathea | an alert to the owners (no lapse) | 7.4 |
| attestation | `device-approval` | the approver | the admin | no approval without the attestation | 7.5 |

- The table is fixed in the binary. A new type is a new feature of the state machine (§11).
- One network has at most 32 documents that are not retired, and at most one document of each of the types
  `privacy`, `exit-notice`, `carrier`, `locked-settings`, `access-review`, `break-glass`, `backup-key` and
  `device-approval`. A technical default (decided by the agent).

### 3.2 The text (no HTML, no URL that the client loads)

- The title has at most 120 characters, the text at most 32 KiB of UTF-8. The state machine refuses a control
  character (except a new line and a tab), a control of the text direction and bytes that are not UTF-8: the check of
  `internal/textsafe`, but as a refusal, not as an escape. A fuzz target covers the check.
- All frontends show the text as plain text: the CLI through a pager without the raw mode, the TUI as text, the web
  GUI as a text node (`white-space: pre-wrap`, never `innerHTML`), the Android app in a `TextView` without
  `Html.fromHtml` and without `autoLink`. A URL in the text stays text: no frontend makes it a link, and no client
  loads it. Thus a document can not run a script and can not track who read it.
- The tray shows only the title in its menu and its notification. A click opens the page of the document in the web
  GUI.

### 3.3 The version and the hash

- The hash is SHA-256 over the canonical protobuf encoding of `DocumentVersion`: the network ID, the document ID, the
  kind, the type, the title, the text, the limits of a grant, the version number and, for a generated text, the
  version of the generator. Thus an acceptance of one network or one document is not valid for another.
- Each publication of a new text or new limits makes a new version. A change of only the gate settings (the grace
  period, required or not) makes no new version: the users do not accept again.
- A user accepts again only when the version (the hash) of a required document changes, not at each connection (a
  default of the lead, 2026-12-04).
- The state keeps each version that an acceptance names, also after a new version, so that the proof stays exact.
  A version without an acceptance goes after the retention of the audit log (plan 11).

### 3.4 The target

- `network` (all users or devices of the network), `profile:<name>` (the devices of the profile; for a user
  document: the users with a device of the profile), `group:<name>` (the users or devices of the group), and
  `role:<role>` (only attestations of the type `role`).
- The gate counts only the devices that a document can reach: not the server nodes (also not as participants,
  `node:`), not the unmanaged clients (no agent; plan 25), and not the devices without a user for a user document.
  The admin view shows them as "not applicable".
- A service device (a device of a profile) accepts a device document through its local admin: `magrathea consent
  accept <document> -hash <full hash>` as root, or `magrathea join -accept <hash>,...`. The full hash proves that the
  local admin saw this version (§9.1).

### 3.5 The publication

- An admin publishes a document with a change set: operation `PutDocument` (the document and its first or next
  version), `SetDocumentRequired` (required on or off, the grace period), and `RetireDocument`. The numbers of the
  operations come at the implementation (other plans add operations at the same time).
- The risk classes:

| Operation | Class |
|-----------|-------|
| `PutDocument` of a document that is not required, `RetireDocument` of such a document | medium |
| `PutDocument` of a required document (a new version: all accepters must accept again) | high |
| `SetDocumentRequired` on, or a shorter grace period | high |
| `SetDocumentRequired` off, `RetireDocument` of a required document | high |
| a document of the kind `grant` of the type `debug-grant` (each operation) | high, only owners approve (§6.1) |
| a debug grant of the generator version 3 with a session without an end or without the end by the user | critical, only owners approve (plan 65 §5) |
| a document of the type `reporting` (each operation); a version that is wider in one setting | high, only owners; critical (plan 65 §3.3) |
| an attestation of the types `role`, `access-review`, `break-glass` and `device-approval`: on | high |
| the same: off, or a longer period | critical, only owners approve |
| "enforce now" (§4.4) | critical |

- "Only owners approve" is the approval rule of plan 44 (the targets of the automatic backup): each approval must
  come from a user with the role `owner`, and from two different owners when the network has two or more. This plan
  uses the same rule; it does not make another one. The reason: an admin must not alone write the limits that the
  admins later use (§6.1), and must not alone turn off a control of the governance (§7).
- The review of a change set shows the number of accepters that must accept again and the earliest deadline. A
  change of a setting that changes a generated text (§5.2, §5.3, §6.2, §6.3, §7.2) shows the same warning in its
  review, because it makes a new version.
- MCP can read the documents and can propose a document (a proposal with the human approval of F31). MCP can not
  accept, withdraw or attest: an AI agent does not give the consent of a person.

## 4. The acceptance and the gate

### 4.1 Who accepts (question 327)

- **A user** accepts the documents of the kind `acknowledgement` once for all devices. The acceptance is signed by
  the device key of the device where the user is logged in, and has the session of the user (the node-signed session
  token, as an approval of a change set; plan 19). The state machine checks the session: an active node, the user,
  the device, not revoked. A step-up is not necessary for an acknowledgement.
- **A device** accepts a grant with its device key, because its agent enforces the limits. On a user device the
  user decides it; the acceptance also has the session of the owner of the device when the agent has one. On a
  service device the local admin decides it (§3.4).
- **A role holder** attests with the session and a step-up (an attestation changes what the role can do).

### 4.2 The record

- A new sign purpose `consent` (ADR-0027: one purpose for each kind of signature). The signed body
  `Acceptance`: the network ID, the document ID, the hash, the accepter (the user ID or the device ID), the device
  ID, the time, the end (0: none), and the action (`accept` or `withdraw`).
- The agent sends it through a new agent RPC `RecordConsent`; the node submits it as a new node command
  `RECORD_CONSENT`. The state machine checks the signature, the session, the hash against a version of the document,
  the target, and the time (at most 5 minutes in the future; not older than the last record of the same accepter and
  document). Each record is an audit event (`consent.accept`, `consent.withdraw`) in the hash chain (F22).
- A node can not make an acceptance: it has no device key and no session of the user. A node can delay or drop a
  record (A6); the user then sees the state "not recorded" in the frontend.
- Rate limit: as the renewals of a device (a token bucket of the node).

### 4.3 The notice

- The configuration bundle gets the list of the documents that wait for the device or its user: the document ID,
  the kind, the type, the title, the hash and the deadline. The text is not in the bundle: the agent gets it with
  a new agent RPC `GetDocument` and checks it against the hash.
- The agent shows the notice in `magrathea status` ("Documents: 1 to accept before <date>"), and gives it to the
  TUI, the web GUI, the tray (a new event of plan 37 §3.3: attention yes, notification on, once per day) and the
  Android app (a notification).
- The guided onboarding (plan 40, ADR-0065) shows the required documents of the network as a step of the join,
  before the device is active. The user can accept them there; else the grace period starts at the join.

### 4.4 The gate (question 326)

- **The phases of a device:** `ok` → `notice` → `restricted`. A new node command `CONSENT_STEP` of the leader, with
  each new freshness statement of the voters (ADR-0043, about each hour), as `DeviceExpiryStep` (plan 29) and
  `DeviceFeatureStep` (plan 23): the time of the step is the time of a majority of the voters, not of one node. The
  state machine decides with the state only.
  - `ok` → `notice`: a required document of the device or its user has no acceptance of the current version. The
    deadline is the later of the publication of the version and the join of the device, plus the grace period of the
    document (default 7 days, 1 day to 90 days).
  - `notice` → `restricted`: the first step after the deadline.
  - `notice` or `restricted` → `ok`: the record of the missing acceptances (`RECORD_CONSENT`), at once, without a
    step.
- **The restriction.** The device stays `active`. The state machine marks it (`consent_restricted_since_ms`) and
  puts its operational certificates on the blocklist, as the lapse of an OIDC user (plan 32 §2.4). The agent renews
  and gets a certificate with only the new reserved group `mg:restricted`. The compiler gives each server node an
  inbound rule for `mg:restricted` at the API port, as for `mg:new-device` (plan 29). The policy can not select
  `mg:restricted` (as the other `mg:` groups): the device reaches only the server nodes, so that the user can accept,
  and the overlay DNS of the device answers its own view. The entitlements of the voters (ADR-0052) include the
  group.
- **The end of the restriction.** The agent renews at once after the record, as after the promotion of an
  `auto-restricted` device, and gets the full groups again.
- **"Enforce now".** An admin can end the grace period of a document at once (critical, with a review that lists the
  devices that become restricted), as "enable at once" of the device features (plan 23). The VM tests use it.
- **Without quorum** there is no step: no device becomes restricted, and no acceptance can be recorded. A
  restricted device stays restricted until the quorum comes back. This is a conflict of security and resilience
  (ADR-0002); the secure option is the default. The device still reaches the server nodes and keeps its tunnels to
  them.
- The device lists of all frontends show "restricted: documents" with the document titles; the work count of the
  admins counts the restricted devices.

### 4.5 The expiry and the withdrawal

- **The end of an acceptance.** A document can set the end of its acceptances: a fixed date or a duration after the
  acceptance (at most 3 years). After the end, the acceptance is missing: the gate starts without a grace period,
  because the end is known. The notice shows 14 days before the end (as the confirmation limit, ADR-0059).
- **The withdrawal.** The accepter can withdraw an acceptance at each time, in each frontend (`magrathea consent
  withdraw <document>`). The withdrawal is signed and recorded as the acceptance. The document states the result,
  and the frontend shows it before the withdrawal. The results:
  - a required acknowledgement: the device is restricted at once (no grace period: the user selected it; plan 65 §6,
    question 564, with the gate `check/grant-required`; before it, at the next step);
  - a required grant (`debug-grant`, `reporting`; plan 65 §6): the same, the device is restricted at once;
  - a debug grant: the agent ends the session and refuses the queries at once, locally (§6.1);
  - a reporting grant: the device sends no report from then on, and the server nodes delete its stored values (plan
    65 §4.1);
  - a carrier grant: the agent stops the gateway or the exit node at once (§6.2);
  - a role attestation: the role lapses at once (§7.1). The last active owner can not withdraw.
- An admin can not withdraw an acceptance for a user. An admin can retire the document.

### 4.6 The view of the admins

- For each document and version: who accepted and when, who withdrew, who did not accept (with the deadline and the
  phase), and the accepters that are not applicable. Filters: the document, the version, the phase, the user.
- `magrathea admin consent list`, `admin consent show <document> [-version N] [-missing]`, `admin consent export
  <document> -format csv|json` (for an auditor; the records with the hashes and the signatures, so that a third
  party can check them with the public keys of the devices). The web GUI page "Documents" (in "Governance"), a view
  in the TUI, and the MCP tools `consent_list_documents` and `consent_status` (read only).
- Who reads it: the reading roles of plan 19 (`owner`, `admin`, `approver`, `viewer`). A user sees only the own
  acceptances and the documents of the own devices.
- Metrics: `magrathea_consent_missing{document}` (the accepters in `notice`), `magrathea_consent_restricted_devices`,
  and the alert `MagratheaConsentDeadline` (fewer than 3 days to a deadline). Webhook events (ADR-0068):
  `consent.restricted` and `role.lapsed`, with fixed words and without the text of the document.

## 5. The acknowledgements

### 5.1 The terms of use

The base case: the admin writes the text (an acceptable use policy). A user document of the type `terms`. A network
can have more than one (for example one for each profile).

### 5.2 The privacy notice that Magrathea makes

- A pure function of the state model (a new package `internal/consent`) makes the text from the settings: the
  presence and the last time seen (plan 33), the underlay addresses in the live paths and the topology (ADR-0056,
  `SetPathReports`), the posture data (plan 24), the audit events and their retention (plan 11), the debug mode and
  the debug grants (§6.1), the webhooks (ADR-0068: which events go to an outside receiver), the automatic backups and
  their targets (plan 44), the OIDC claims that the state keeps and SCIM (plan 32), the exit nodes (§5.3).
- Each part of the text names the setting and its value, for example "The network records the time when your
  devices were last seen. The admins see it. (setting: presence, on)".
- The admin can add an own text before the generated text (at most 8 KiB). The hash includes both and the version
  of the generator.
- The state machine makes the text in the change set that changes a setting, thus all nodes get the same hash. A new
  release that changes the generator makes a new generator version, behind its own feature gate (§11): the text of
  the network changes only when all nodes have the new generator.
- Only the settings in the text change the version. The review of such a change set shows "a new version of the
  privacy notice: N users must accept again".

### 5.3 The notice before the full tunnel

- A generated user document of the type `exit-notice`: "All the traffic of this device goes through the exit node
  <names>. The operator of the exit node can see and record it. The kill switch is <on or off>."
- It applies to the devices whose effective setting `exit.mode` is `required` (plan 24). A device with `default-on`
  shows the same text once as a local notice, without a record (a technical default by the agent).

### 5.4 The access of a contractor or a guest

- A user document of the type `guest` with an end of the acceptance (§4.5). The access of the user ends with the
  acceptance: after the end, the devices of the user are restricted, without a grace period.
- The invitation link and the access request through the edge (plan 32 §5.2 and §5.5) show the required documents of
  the network before the request. The edge bundle (signed by the nodes, purpose `edge-bundle`) carries the title, the
  text and the hash; the edge can not change them (A8). The request records the hashes that the requester accepted,
  signed with the key of the request. At the activation, the state machine makes the acceptances of the new user
  from them; the approver of the request sees them.

### 5.5 Announcements with a read receipt

- A user document of the type `announcement`, usually not required: "update your client before <date>", the
  rotation of the CA, a maintenance. The acceptance is a read receipt ("I have read it").
- Usually it has an end of display: after it, the frontends do not show it. The admin view keeps the receipts.

## 6. The grants

All grants are device documents. The agent keeps the signed grant in its data directory (`agent.json`) and checks
each action against its own copy, not against the copy of the state. A server node can not make a grant larger
(ADR-0014, A6). On Linux, the acceptance of a grant needs the new polkit action `org.magrathea.agent.grant` (the own
password of the user, as `forget`; ADR-0069); on Android the lock of the phone, as "Forget network".

### 6.1 The debug grant (the first grant; ADR-0077, question 328)

- **The limits** (the admin sets them in the document; the agent and the state machine have the same maxima):
  - the longest session (default 2 hours, at most 24 hours);
  - the scopes (a subset of `state`, `network`, `logs`, `metrics`; default `state,network`);
  - the queries of MCP sessions (default no);
  - the pause after the user ended a session (default 24 hours, at least 1 hour): no session of an admin in this
    time;
  - the end of the grant (optional, at most 365 days after the acceptance).
- **The text.** Magrathea makes the text of the limits ("An admin can open debug sessions on this device of at most 2
  hours. A debugger can read: the state, the network. No MCP. You can end a session at each time."), and the admin can
  add an own text before it.
- **The acceptance.** On the device, also as a step of the guided onboarding (plan 40). The agent signs the
  acceptance with the device key and keeps the grant: `DebugState.Grant` (the hash and the limits), as the consent of
  a service device (S-37, plan 30). Without a grant, nothing changes: only the user turns on a session (ADR-0022).
- **The start.** An owner or an admin starts a session with operation 54 `SetDebugSession` (risk medium, the
  step-up). Today the state machine refuses it for a device with a user (S-01). With the feature gate of §11 it
  accepts it when the device has an acceptance of the current version of a debug grant, and the session is in the
  limits: the time, the scopes, the MCP flag, no pause, the grant not ended. The audit event names the admin and the
  grant.
- **The device.** The agent gets the session in its long-poll. It checks the session against its own grant. It
  answers only in the limits, also when the state has a larger session (a negative test, §9). It shows a
  notification: the desktop through the tray ("An admin started a debug session on this device until <time>"; the
  action "End now"), the Android app (a notification with "End now"), and `magrathea status`. The notification has no
  name of the admin (the desktop can show it on the lock screen; plan 37); `magrathea debug status` and the web GUI
  show the name.
- **The end by the user.** `magrathea debug off`, the key `D` of the TUI, the web GUI, the tray action, the Android
  action. The agent stops the answers at once, locally, then signs a `DebugSession` with the end now and reports it.
  The pause starts. Polkit: the action `use` (the end is the safe direction).
- **The debuggers.** The queries stay as in release 0.17: the role `debugger`, the audit event of each query, the
  answer of at most 256 KiB, the data read-only, never keys, tokens, traffic or remote commands (ADR-0022).
- **Who approves the grant document.** Only owners (§3.5): else one admin writes the limits and then uses them.
- **The new limits (plan 65 §5, ADR-0096; the generator version 3).** The network can require the grant. The end by
  the user is a setting (default yes); the longest session can be "no end"; the end of the grant is a date or none;
  the pause applies only when the user can end a session. Each session of an admin under the version 3 needs a
  statement of the voters (the purpose `admin-session`); the agent answers only while it has a statement of at most 3
  hours. The agent takes the end of the grant only from the hashed limits. The notice of a long session repeats each
  day, and 14 days before the end of the grant the device shows the end.
- **Service devices** keep `debug service on [-scope] [-for]` (S-37). A later change can make it a local grant; not
  in this plan.

### 6.2 A device that carries the traffic of others

- A generated device document of the type `carrier`: "This device can work as a subnet gateway for <routes> or as an
  exit node for <groups>. The traffic of other users then goes through this device. You can stop it at each time."
- When the network requires it, an assignment of a **user device** as a gateway or an exit node (plan 24, question
  102) becomes effective only after the acceptance of the device: the agent does not start the forward rules and the
  NAT without the grant, and the compiler does not offer the routes or the exit node of the device to other hosts
  until the state has the acceptance. A service device and a server node (plan 27) need no carrier grant.
- A new route or a new exit group makes a new version: the agent keeps the old roles of the accepted version and
  waits with the new ones.
- The withdrawal stops the role at once on the device; the compiler removes the offer at the next configuration.
- The relays are only server nodes today (ADR-0051). If a device relay comes later, it uses this grant.
- Today an admin can make a user device a gateway or an exit node without the agreement of the user (plan 24). This
  plan keeps it as the default (off by default); the open question C1 (§13) asks whether the carrier grant is the
  default.

### 6.3 Locked settings

- A generated device document of the type `locked-settings`: the list of the settings that the admin locks for the
  device (the rule `locked`, plan 24; for example the DNS mode, the kill switch, the exit node) and their values.
- When the network requires it, the agent applies the lock of a setting only when the accepted version lists the
  setting. A new lock waits: the setting applies with the rule `simple` until the acceptance; after the deadline the
  gate restricts the device. `locked` is a compliance setting, not a security control (ADR-0014); thus the wait is
  not a weaker security.
- The withdrawal: the locks do not apply, and the device is restricted at the next step.

### 6.4 Later grants

The reporting grant (`reporting`, plan 65 §3, ADR-0096) is the first later grant: the devices send the classes of the
grant to the server nodes on a schedule. The design is in plan 65.

The posture data (if Magrathea collects more of it), a remote "Forget network" and the automatic update of the
agent can use the same mechanism. Each is a new type with its own design; not in this plan.

## 7. The attestations

### 7.1 The acceptance of a role

- An attestation of the type `role` with the target `role:<role>` (`owner`, `admin`, `approver`, `viewer`,
  `debugger`): the duties of the role, written by the admin.
- When it is required, a new role of a user (`SetUserRoles`) is **pending** until the user attests (with a step-up).
  A pending role can not act. Thus nobody becomes an approver without knowing it.
- A new version: the holders attest again in the grace period; else the role **lapses** at the step (question 326).
  A lapsed role comes back with the attestation of the holder (the role was given with four-eyes; the lapse is not a
  removal).
- **Four-eyes stays.** A pending or lapsed role counts for the rule "two or more active users with `owner` or
  `admin`" (plan 19), but it can not approve. Thus a lapse never makes four-eyes weaker; it can only block an
  approval, and then the break-glass path (ADR-0035) stays.
- The last active owner never lapses; the owner gets the notices only.

### 7.2 Access reviews

- An attestation of the type `access-review` with a period (default 90 days, 30 to 365 days). Magrathea makes the
  document: the list of the users with a role, and their roles. The hash binds to the list.
- In each period, an owner confirms each entry, or removes it (a normal `SetUserRoles`, critical). An owner can not
  confirm the own entry when the network has two or more owners. `magrathea admin review show|confirm`, the web GUI,
  the TUI.
- After the period and the grace period, each entry that nobody confirmed lapses (as §7.1). The owners never lapse
  through a review; an owner entry that nobody confirmed gets an alert. A lapsed entry comes back only with the
  confirmation of an owner (high, the step-up), because the review is the control of the owners. The confirmation
  does not replace the attestation of §7.1: a role without the attestation of its current version stays lapsed. The
  retirement of the review, or "not required", ends the lapses of the review (S-221).
- This is a general form of the confirmation limit of devices (plan 35, ADR-0059) for the roles. It is a usual
  control of ISO 27001 and SOC 2; the documentation does not claim a certification.

### 7.3 The reason of a break-glass approval

- An attestation of the type `break-glass`: the text of the admin ("I use break-glass only when ..."). When it is
  required, a `root_approval` (ADR-0035, plan 19) must contain the hash and a reason of the owner (1 to 500
  characters, the rules of §3.2), signed with the approval. The audit event and the security alert have the reason.
- The owner writes the reason in the same step as the root signature: the path never waits for another person.

### 7.4 The recipients of the backup

- An attestation of the type `backup-key` for the recipients of the backup (ADR-0046) and of the automatic backups
  (plan 44). Each recipient gets an optional holder (a user).
- The proof of possession: a node encrypts a random code of 8 characters to the age recipient. The holder decrypts
  it with the own key outside Magrathea (`age -d`), and enters the code: `magrathea consent attest backup-key
  -recipient <name> -code <code>`. The key never comes to Magrathea. The code is valid for 7 days.
- The period: default 180 days. A missing attestation gives an alert to the owners, a webhook event and a warning in
  the backup status; no recipient is removed automatically (a removal could lose the backups). A decision by the
  agent: this attestation has no gate.

### 7.5 The approval of a device

- An attestation of the type `device-approval`: "I compared the verification code with the person" (plans/03).
- When it is required, `ApproveDevice` contains the hash and the verification code that the approver typed. The
  state machine compares the code with the code of the device. The CLI, the TUI, the web GUI and the Android admin
  screen ask for it.
- It covers each device that waits (pending or quarantined). An approved access request makes a pending device when
  the attestation is required, with each mode (S-220). The promotion of an auto-restricted device and
  `ConfirmOidcDevice` have no code: the device is already in the network; the docs say it.

## 8. Security

ADR-0002 (security first; off by default), ADR-0014 (the control is on a host that the client does not control),
plan 39 (the attackers). Step a adds the row "Consent documents" to the table of plan 39 §4.

| Attacker | What it can try | The control | What stays |
|----------|-----------------|-------------|------------|
| A3, a malicious device | an acceptance for another user or device | the device key and the session of the user; the state machine checks both | a device can accept for its own user |
| A4, a user without a role | to avoid the gate | the server nodes enforce the gate with the certificate groups | none: a client that ignores the notice is restricted |
| A5, an admin | a broad debug grant; a quiet withdrawal of the roles of others | only owners approve a grant document; the maxima in the binary; the user sees the limits; a lapse does not reduce the four-eyes count | an owner can publish a broad grant within the maxima; the users see it |
| A6, one node | a larger debug session; a false acceptance; a false restriction | the agent checks its own grant; a node has no device key or session; the step needs the time of the voters | a node can delay or drop a record, and refuse a renewal (as today) |
| A7a, another OS user | to accept a grant for the user | polkit `grant` (the own password), on Android the lock | the user of the session accepts acknowledgements with `use` |
| A7b, malware of the user | to accept a grant | the password of polkit `grant` | malware with the password of the user can accept |
| A8, the edge | a change of the text of a guest document | the edge bundle is signed by the nodes; the request signs the hash | the operator reads the text in transit |
| any | a script or a tracker in a document | plain text only, no links, no loaded URL; the text check of §3.2 | the text can contain a URL that a person copies by hand |

- A consent opens only functions that the protocol already limits (§1). The debug grant never gives keys, tokens,
  traffic or commands.
- The gate fails closed without quorum for a restricted device and does not start without quorum (§4.4).
- The records are personal data. The privacy notice (§5.2) lists them; the export is only for the reading roles.

## 9. Tests

A bug fix includes a failing test first (AGENTS.md). The tests of each step are in §12.

### 9.1 Go tests

- `internal/fsm`: the documents (the text check, the limits, the risk classes, "only owners approve"); the records
  (the signature, the session, a wrong hash, a hash of another network, an old time, the withdrawal); the step (the
  phases, the deadline from the time of the voters, "enforce now", no step without quorum); the restriction (the
  blocklist, `mg:restricted`, the policy refuses the group); the roles (pending, lapsed, the four-eyes count, the
  last owner); the access review; the break-glass reason; the approval code; `TestFeatureGate` and `TestKnownOps`
  with the new features and operations.
- `internal/consent`: the generator of §5.2, §5.3, §6.2 and §6.3 (the same text on each run; each setting changes
  the text); the fuzz target `FuzzDocumentText` of the text check (`check` runs it shortly).
- `internal/server` through the API (the test cluster): a user accepts on one device and the other device leaves
  `notice`; a restricted device renews and gets only `mg:restricted`; it accepts and gets its groups back; a guest
  acceptance ends; a carrier assignment waits for the grant.
- `internal/agent`: the debug grant (a session in the state that is longer or has more scopes than the grant: the
  agent refuses; the pause; the end by the user stops the answers before the report); the carrier grant (no forward
  rules without it; the withdrawal stops them); the locked settings (a new lock waits); `GetDocument` refuses a text
  with another hash.
- The frontends: the CLI (the pager, `-hash`), `internal/tui`, `internal/gui` (the page, the text as a text node, no
  link), `internal/tray` (the event, the action "End now"), `mobile/` (`TestCore`: accept, withdraw, the debug
  notification).

### 9.2 VM tests (plan 14, ADR-0032)

| Test | Content |
|------|---------|
| `consent` | an admin publishes required terms; a device shows the notice; "enforce now"; the device is restricted (it reaches the server nodes, not another device); the user accepts with the CLI; the tunnel to the other device works again; the withdrawal; the admin view and the export |
| `debug-grant` | a device accepts a debug grant at the join; an admin starts a session; the debugger reads the state; a query out of the scope is refused by the agent; the user ends the session; the admin can not start a new one in the pause; the tray notification (`tray-query.py`) |
| `consent-roles` (or an extension of `governance`) | a pending role can not approve; a lapsed role counts for four-eyes; an access review lapses an entry; a break-glass approval with the reason |
| `gateway-exit` (an extension) | a user device as an exit node waits for the carrier grant; the withdrawal stops the exit |
| `edge` (an extension) | an access request shows the guest document; the new user has the acceptance |
| `gui` (an extension) | the page "Documents" and the acceptance in the web GUI; the gallery of the skill `gui-review` |

- The Android app: the Go core tests, and a test on a phone by hand (the notification, "End now"), recorded in the
  table of plan 14.
- The upgrade test of the next release checks that a cluster with an old node refuses the new operations (the gate).
- Each test prints its diagnostic data into the log.

## 10. Documentation

- `doc/admin/consent.md` (new): the documents, the types, the targets, the gate, the expiry and the withdrawal, the
  admin view and the export, the risk classes. A clear statement: "Magrathea records who accepted which text and
  when. The legal value of this record is a question for your organization, not for Magrathea."
- `doc/user/documents.md` (new): how to read, accept and withdraw a document in each frontend; what "restricted"
  means and how to end it; the debug grant and how to end a session.
- Changes: `doc/admin/debug.md` (the debug grant, the start by an admin), `doc/admin/users.md` (the role
  acceptance, the access review), `doc/admin/routing.md` (the carrier grant), `doc/admin/client-settings.md` (the
  locked settings), `doc/admin/changes.md` (the break-glass reason, "only owners approve"), `doc/admin/devices.md`
  (the restriction of the gate, the approval attestation), `doc/admin/edge.md` (the documents in the invitation and
  the access request), `doc/admin/webhooks.md` and `doc/admin/monitoring.md` (the events, the metrics, the alert),
  the backup page of plan 44 (the key check), `doc/user/security.md` (the privacy notice), `doc/user/android.md`,
  `doc/concepts.md` (a short section), `doc/frontends.md`, and the status of `README.md`.

## 11. Compatibility and the feature gates (plan 23)

The numbers of the new operations, fields, command types and migrations of this plan are in the table of the numbers
of release 0.40 (plan 43 §8.1): operations 94 to 99, `Approval` fields 11 to 13, command types from 59, migrations
from 65.

Each new behaviour of the state machine has a feature gate, so that a voter of an older release does not get a
different result during a rolling update:

| Feature | Content |
|---------|---------|
| `op/<n>` | the new operations (`PutDocument`, `SetDocumentRequired`, `RetireDocument`, "enforce now", the confirmation of the access review) |
| `cmd/<n>/1` | the new node commands `RECORD_CONSENT` and `CONSENT_STEP` |
| `check/consent` | the documents of the kind `acknowledgement`, the gate, `mg:restricted`, the restriction in the renewal |
| `consent/privacy-1` | the generator of the privacy notice, version 1 (each later version: a new feature) |
| `check/debug-grant` | operation 54 for a user device with a grant (ADR-0077) |
| `check/carrier-grant`, `check/locked-grant` | the grants of §6.2 and §6.3 |
| `check/role-attestation`, `check/access-review` | §7.1 and §7.2 (the pending and lapsed roles in `require` and in the four-eyes count) |
| `check/break-glass-reason`, `check/approval-attestation`, `check/backup-key` | §7.3 to §7.5 |
| `check/grant-required`, `check/reporting`, `check/admin-session` | plan 65 (release 0.53): a required grant and the withdrawal at once, the reporting grant, the statement of the voters for a session of an admin |

- **Device features** (plan 23): `device/consent` (the agent shows documents and records acceptances),
  `device/debug-grant`, `device/carrier-grant`, `device/locked-grant` and `device/reporting` (plan 65). A document can
  be required only when the device feature that shows it is `enabled` (else an old agent is restricted without a
  notice). A user document needs `device/consent`; the user can accept on each device of the user that has it.
- A migration adds the tables of the documents, the versions and the records, the field of the restriction of a
  device, and the state of a role.
- A network without required documents does not change: the gate counts nothing.

## 12. Steps

| Step | Release | Content | Tests |
|------|---------|---------|-------|
| a | 0.35 | the base: documents (acknowledgements), versions, targets, the user acceptance, the gate with `mg:restricted`, the expiry, the withdrawal, "enforce now"; the CLI of both sides with the pager; the admin view and the export; the terms of use; the row of plan 39; `doc/admin/consent.md`, `doc/user/documents.md` | §9.1 (fsm, consent, server); the VM test `consent` |
| b | 0.35 | the frontends: the TUI, the web GUI (the page "Documents"), the tray (the event), the Android app, MCP (read and propose); the guided onboarding (plan 40) | the frontend tests; `gui`; the Android core; the phone by hand |
| c | 0.40 | the generated documents: the privacy notice, the notice before the full tunnel; the announcements; the guest document with its end, in the invitation and the access request of the edge | `internal/consent`; the VM test `edge` (extension) |
| d | 0.40 | the debug grant (ADR-0077): the limits, the acceptance with the device key, operation 54 for user devices, the checks of the agent, the notifications, the end and the pause | `internal/agent`; the VM test `debug-grant` |
| e | 0.40; done: the types `carrier` and `locked-settings` with a version for each device (question 423), migration 69, the filter of the compiler and of the issuance, the bundle flags, the gate of the locks, the carrier grant of a new network, the agent copy and its view, `magrathea consent accept carrier`, the page "Grants of this device", the Android list | the carrier grant and the locked settings | `TestCarrierGrant`, `TestLockedGrant` (fsm), `TestRoutes` (server), `TestGrantView` (agent), `TestCarrierGrantPage` (gui); the VM test `gateway-exit` (extension) |
| f | 0.40 (question 424); done: the attestation of a role (pending, lapsed, the view acting_roles, migration 70), the access review (the generated list, operation 94 ConfirmAccessEntry, the lapse once for each period, migration 71), the webhook event role.lapsed, `magrathea admin review show|confirm`, the page of the review, the states in the user list | the acceptance of a role and the access reviews | `TestRoleAttestation`, `TestAccessReview` (fsm), `TestReviewConfirm` (gui); the VM test `governance` (extension: a pending role) |
| g | 0.40 (question 424); done: §7.3 (the reason in the root approval), §7.5 (the code in ApproveDevice), §7.4 (the holders, BACKUP_KEY_CHALLENGE, AttestBackupKey; migration 72); tests `TestBreakGlassReason`, `TestApprovalAttestation`, `TestBackupKey`, `TestBackupKeyChallenge`, `TestEncryptText`, `TestApproveWithCode`; the VM test `governance` (break-glass with the reason) | the break-glass reason, the approval attestation, the key check of the backup recipients (after plan 44) | `internal/fsm`, `internal/server`; `consent-roles` |

- The steps go in the order of the table. Step a comes first; the other steps need it. Step b can come in the same
  release as step a. Step g needs the recipients of plan 44 for §7.4; §7.3 and §7.5 do not.
- Before each release with a step of this plan: a security round (the skill `security-round`), because the plan
  changes controls (the gate, the debug mode, the roles).

Done (2026-12-04): step a, and the web GUI of step b. Operations 78 to 81 (`PutDocument`, `SetDocumentRequired`,
`RetireDocument`, `EnforceDocument`), the node commands 53 (`RECORD_CONSENT`) and 54 (`CONSENT_STEP`), migration 57,
the sign purpose `consent`, the device feature `device/consent`, `internal/consent` (the text check and the hash),
`magrathea consent` and `magrathea admin document|consent`, the line "Documents:" of `magrathea status`, the page
"Documents" of the web GUI, `doc/admin/consent.md`, `doc/user/documents.md`, the row of plan 39. Tests:
`TestDocumentChecks`, `TestConsentGate`, `FuzzDocumentText`, `TestBundleDocuments`, `TestDocumentsPage`; the VM test
`consent`. Defaults of the agent (2026-12-04):

- The calls of the user (`ListOwnDocuments`, `GetDocument`, `RecordConsent`) and of the admins (`ListDocuments`,
  `GetDocumentStatus`) are in the `AdminService`, not in the `AgentService`: a node refuses an `AgentService` call with
  an OS user (S-70), and the frontends call with the session of the user.
- Release 0.35 has the targets `network` and `group:<name>`: a profile has no users (§3.4 `profile:` comes with the
  device documents of the grants).
- No own feature `check/consent`: the operations need `op/78`; the bundle has the documents and the server nodes accept
  `mg:restricted` only when the network has a document (the state, the same on each node).
- The blocklist of a restricted device: each operational certificate with another group than `mg:restricted` (S-111,
  SR-2026-12-04b: first by `not_before`, but the step has the time of the hour, and a renewal before its apply kept all
  groups); also the certificates of the local issue log that are not replicated yet.
- `device/consent` is the first device feature: when an admin enables it (or the quota and the grace period pass),
  an agent before 0.35 gets no certificate (plan 23). The minimal build `magrathea-agent` reports it but has no
  `magrathea consent`: its user accepts on another device.
- Not in step a: the metrics and the webhook events of §4.6 (`magrathea_consent_missing`, `consent.restricted`).

Done (2026-12-04): step b. The tray (the event `documents`: the warning sign before a deadline, a notification once a
day, without the title), the line of the documents on the page "This device" of the web GUI and in the TUI, the
Android app (the tab Settings, "Documents": read, accept with the hash of the shown version, withdraw; a card on the
tab Home), MCP (`consent_list_documents`, `consent_status`, read only). Defaults of the agent: the TUI has no view of
the documents of the network in 0.35 (the web GUI and the CLI have it); the guided onboarding shows no documents (the
user has no session during the join; the grace period starts at the join); MCP does not propose a document in 0.35.
Tests: `TestDocumentsEvent`, `TestReadTools`; the check `android-emulator`.

Done (2026-12-09): step d, the debug grant (ADR-0077). The document of the kind `grant` and the type `debug-grant`
(`PutDocument.debug_grant`, the limits in `DocumentVersion` and in its hash, the generator 1 of the text of the limits),
the node command 59 `RECORD_GRANT` (the acceptance that the device signs, with the accepter `device` and the end),
migration 65, the feature `check/debug-grant`, operation 54 for a device of a user in the limits, the agent calls
`ListGrants` and `RecordGrant`, the socket calls `ListGrants`, `SetGrant` (the polkit action `org.magrathea.agent.grant`)
and `EndDebug` (the action `use`), `magrathea debug grant`, the line `Debug:` of `magrathea status`, the tray event
`debug` with "End the debug session now", the web GUI ("This device" and the page of the grant), the Android app, and
the VM test `debug-mode`. Tests: `TestDebugGrant` (fsm), `TestDebugGrantLimits` (consent), `TestDebugGrantConsent`
(agent), `TestDebugGrantText`, `TestDebugGrantMerge` (CLI), `TestDebugGrantPage` (GUI), `TestDebugEvent` (tray),
`TestDebugNotices` (mobile). Defaults of the agent (2026-12-09):

- A network has at most one debug grant (not retired): the check of operation 54 uses "the" grant of the device.
- The targets of a grant are `network` and `group:<name>`, as the acknowledgements (§3.4: `profile:` stays open). Only a
  device of a user accepts it; a service device keeps `debug service on` (§6.1).
- A grant is never required (`SetDocumentRequired` and `EnforceDocument` refuse it): without it, nothing changes.
- The end of a grant is the validity of the acceptance (`-valid`, at most 365 days); the acceptance signs its end.
- The pause starts only when the user ends a session of an admin, not the own session of the user. The agent keeps its
  own pause (the local clock) and the start of each session of an admin that it saw: the time of the grant counts from
  the first sight, also after a restart of the agent.
- The withdrawal and the retirement end the session of an admin at once; an admin can end the session of each device
  (operation 54 off, the safe direction).
- No device feature `device/debug-grant`: an agent of an earlier release can not accept a grant (no call), thus the
  state machine never starts a session on it. The documents of the user (`ListOwnDocuments`, the gate) do not list
  grants: an app of 0.35 does not see them.
- Android: a notification of the VPN service with "End now" (S-199, SR-2026-12-09), a card on the tab Home and "End
  now" in "Debug mode".
- The audit: the change set of operation 54 names the author; its review names the grant and its version. The record of
  the grant is the audit event `consent.accept` or `consent.withdraw` with the accepter `device`.

Done (2026-12-09): step c, part 1. The types `guest`, `privacy` and `exit-notice`, the end of display of an
announcement (`PutDocument.display_until_ms`), migration 66 (`documents.display_until_ms`, `documents.own_text`), the
features `check/consent-types`, `consent/privacy-1` and `consent/exit-notice-1`, the device feature
`device/consent-generated`, the generators in `internal/consent` (`PrivacyText`, `ExitNoticeText`), the new version in
each change set and in `BACKUP_STEP` (`refreshGenerated`), the CLI (`-display-for`), the web GUI and the docs. Tests:
`TestGeneratedDocuments` (fsm), `TestGeneratedTexts` (consent). Defaults of the agent (2026-12-09):

- The notice before the full tunnel applies to a device when an exit offer with the mode `required` selects its
  profile, a group of the device or of its user, also when an offer with a higher priority gives another mode (the
  notice shows once too often, never too rarely). One text for the network names all such offers.
- The target of a generated document is `network`; a network has at most one of each type.
- A required generated document needs the device feature `device/consent-generated`: the frontends of 0.35 to 0.39
  check the hash without the generator and can not accept it.
- A guest document is always required and has an end (`-valid`); the access ends with the acceptance (§4.5, no grace).
- The end of display applies only to an announcement that is not required.
- The privacy notice does not change at the `CONSENT_STEP` (no setting in its text changes there).

Done (2026-12-09): step c, part 2 (§5.4): the enroll call `ListJoinDocuments` (public while access requests are on:
the required documents of the target `network`, not the notice before the full tunnel), `EnrollBody.accepted_documents`,
`RecordAccessRequest.enroll` (the signed body; migration 67 `access_requests.enroll_signed`), the acceptances of the user
at the approval (the accepter `request`), `magrathea join -request` with `-accept-documents`, and the accepted documents
in `access list`, the web GUI and MCP. Tests: `TestAccessRequestDocuments` (fsm), `TestAccessRequest` (server).
Defaults of the agent (2026-12-09):

- The documents come from the server nodes over the pinned TLS of the join text, not from the edge bundle: the edge can
  not change them (A8), and the edge page shows no documents. The agent checks the texts (plain text) and their hashes
  with the network ID of the manifests of the join text (S-204); the state machine accepts only the hash of a current
  version.
- The guided onboarding (`magrathea join` without arguments, the web GUI, the tray, the Android app) does not show the
  documents in 0.40: the user accepts them after the join.

Defaults of the agent for step e (2026-12-09, after question 423: a version for each device):

- **The document.** One document of each type `carrier` and `locked-settings` (kind `grant`, `PutDocument`, the target
  `network`); the admin text is optional and comes before the generated text. `required` on the carrier document
  means "the network requires the carrier grant" (no gate: the effect of §3.1); on the locked-settings document it
  means the gate of §4.4 for the devices with locks. A new network gets the carrier document, required, at its init
  (C1); a network that exists has none (off).
- **The version of a device.** `DocumentVersion` gets `device_id` and the content: `sign.v1.Carrier` (the names of
  the routes that the device carries as a gateway and of its exit nodes, sorted) or `sign.v1.LockedSettings` (the keys
  and the canonical values of the settings with the rule `locked` that apply to the device, sorted; not the keys that
  are always locked). The text, the content and the hash come from the state at each call (not in
  `document_versions`); `consent_records.version` names the version of the document (the admin text), and the new
  column `content` keeps the accepted content (migration 69). Only a managed device of a user has a version; a device
  without roles or locks has none.
- **The acceptance.** `RECORD_GRANT` as for the debug grant: the hash must be the hash of the current version of the
  device. An acceptance stays valid for its content after a new version (the agent keeps the old roles and waits with
  the new ones); a withdrawal ends it at once.
- **The effect of the carrier grant** (when required): the compiler offers a route of a gateway device of a user, or
  its exit node, only when the content of its last valid acceptance has the name. The bundle of the device says that
  the network requires the grant; then the agent starts the forward rules and the NAT only for the names in its own
  copy of the accepted content (ADR-0014). A node that says "not required" gives the behaviour before step e, not more.
- **The effect of the locked settings** (when required): a lock applies with the rule `locked` only when the accepted
  content has the key with the same value; else with the rule `simple`. The agent checks it against its own copy. The
  gate starts the grace period of a version at the first `CONSENT_STEP` that sees it (the table
  `device_grant_versions`).
- **The gates:** `check/carrier-grant`, `check/locked-grant`; the device features `device/carrier-grant` and
  `device/locked-grant` stay held until the first document of the type (question 384).
- **The frontends:** `ListGrants` gives the documents of the device with its generated text and hash; the accept and
  the withdrawal go through the calls of the debug grant (`SetGrant`, polkit `org.magrathea.agent.grant`).

Defaults of the agent for step f (2026-12-09; question 424 moved it into 0.40):

- **The attestation of a role** is a document of the kind `attestation`, the type `role`, the target `role:<role>`
  (one document for each role). The holder accepts it with `RECORD_CONSENT` (a user document; the accepter is the user,
  with the session and a step-up), as an acknowledgement.
- **The state of a role** is in the table `role_states` (user, role, state `pending` or `lapsed`, since). The rows of
  `user_roles` stay: the four-eyes count (`admins`, `owners`) counts each role in `user_roles`, so a pending or lapsed
  role never makes four-eyes weaker (§7.1). `userRoles` (the roles that act: `require`, the approvers, the owner rule)
  and the roles of a session on the server nodes leave out the roles in `role_states`.
- **Pending:** when the attestation of a role is required, `SetUserRoles` and `CreateUser` put each new role of the
  role into `role_states` as `pending`; the acceptance of the current version removes the row. **Lapsed:** the
  `CONSENT_STEP` after the grace period of a new version lapses each holder without an acceptance of it, except the
  last active owner that acts. The acceptance of the holder removes the row (the role comes back).
- **The access review** is a document of the type `access-review` with the period (`accept_valid_ms` is the period:
  30 to 365 days, default 90). Magrathea makes the text: the list of the users with a role and their roles (the
  generator), so the hash binds to the list. Operation 94 `ConfirmAccessEntry` (the user, the roles, the hash of the
  review; high, only owners; an owner can not confirm the own entry when the network has two or more owners) confirms
  an entry for the period. The step after the end of the period and the grace period lapses each entry that nobody
  confirmed, except owners (an alert `role.lapsed` instead). A lapsed entry of a review comes back only with
  `ConfirmAccessEntry` (operation 94 again), not with the attestation of the holder.
- **The gates:** `check/role-attestation` (the documents of the kind attestation, `role_states`, the user roles that
  act), `check/access-review` (operation 94 and the lapse of the review). Migration 70.
- **The frontends:** `magrathea consent accept <document>` for the holder; `magrathea admin review show|confirm`; the
  web GUI (Users: the state of each role; Documents: the review with "Confirm"); the TUI shows the state of a role.
  MCP reads the states; it can not attest or confirm (an AI agent does not give the consent of a person).
- **The webhook event** `role.lapsed` (fixed words, no text of a document), and the metric of the lapsed roles.

Defaults of the agent for step g (2026-12-09):

- **§7.3:** the attestation `break-glass` (kind attestation, the target network, one document, no end). `Approval`
  gets `break_glass_hash` (11) and `break_glass_reason` (12) in the root approval; when the attestation is required,
  `verifyRootApproval` needs the hash of its current version and a reason (one line, 1 to 500 characters). The audit
  event `alert.break_glass` and the log of the leader have the reason; `magrathea root sign` shows it. Gate
  `check/break-glass-reason`.
- **§7.5:** the attestation `device-approval` (as §7.3). `ApproveDevice` gets `attestation_hash` and
  `verification_code`; when it is required, the approval of a pending or quarantined device needs them, and the code
  of the device (the 8 digits after `check/fixes-0.24`). The promotion of an auto-restricted device needs no code (the
  person enrolled with a token). The CLI (`-code`) and the web GUI (the field at "Approve") ask for it; the TUI, the
  Android app and MCP show the refusal. Gate `check/approval-attestation`.
- **§7.4** (the backup keys): the attestation `backup-key` (as §7.3; its `-valid` is the period, default 180 days).
  Operation 95 `SetBackupKeyHolder` (the recipient, the user; high, only owners) names the holder. The node command
  `BACKUP_KEY_CHALLENGE` (60): the leader makes a random code of 8 characters for each recipient with a holder whose
  attestation is older than the period (or none), encrypts it to the recipient with age, and records the ciphertext,
  the SHA-256 of the code and the time (the code is not deterministic, so a node makes it; a node knows the code: the
  control proves the key to the owners against a lost key, not against a compromised node, as plan 47 says: an
  alert, no removal). Operation 96 `AttestBackupKey` (the recipient and the code; low; only its holder, with the
  step-up) records the attestation when the hash matches a challenge of the last 7 days. `magrathea consent
  backup-key show` prints the ciphertext (for `age -d`), `magrathea consent backup-key attest -recipient <r> -code
  <c>`. A recipient without a current attestation is a warning of the backup status (`magrathea admin backup show`, the
  web GUI). Gate `check/backup-key`; migration 72. The holder needs a reading role (the challenge is in the backup
  status).

## 13. Decided questions

The owner decided the questions on 2026-12-04, as recommended (plan 06):

- C1 (§6.2, question 339): the carrier grant is required by default in new networks (ADR-0002); in networks that
  exist it is off (an admin can turn it on), with a note in the release notes.
- C2 (§4.4, question 340): a restricted device stays restricted without quorum; the runbooks describe it.
- C3 (§7.2, question 341): the access reviews cover only the role holders; the confirmation limit (ADR-0059) covers
  the service devices.
- The reason of a break-glass approval (§7.3, question 342): ADR-0077 adds the condition to ADR-0035.

## The review of 2026-12-05 (steps c to g; release 0.40 or 0.41, questions 382 to 386)

- The schema of release 0.35 is only for the acknowledgements of users: `documents.kind` has a CHECK (a new table in a
  migration), `consent_records.user_id` is required (a service device has no user), `PutDocument` and
  `DocumentVersion` have no kind and no limits, and `consent.Hash` does not have the generator (the clients and the app
  of 0.35 check the hash again: a gate for each frontend).
- The acceptance of a device grant: a new call of the agent service that the agent signs after its local
  authorization (`RecordConsent` is in the admin service with the session of the user, S-70); `Acceptance` gets the
  kind of the accepter and the end. The polkit action `org.magrathea.agent.grant` is new; never through the path of the
  NetworkManager plugin (root with `for_user`, S-132); the rule on macOS (question 380).
- The debug grant (step d): the refusal of S-01 (`internal/fsm/debug.go`) and the place in the agent (`DebugState`,
  `debugConsent`); the grant has at most 24 hours (shorter than `MaxDebugSession`, 7 days); "only owners approve" comes
  with plan 44 in 0.37 (`check/owner-approval`).
- The holder of a backup key (§7.4): a field in `SetBackupRecipients`, added with plan 44 in 0.37.
- Guest documents through the edge: the bundle of the edge and `RecordAccessRequest` get the hashes; without them (an
  old edge), the activation keeps the user in `notice`.
- The privacy notice is also made in the steps that activate (the targets of plan 44, `CONSENT_STEP`), not only in
  change sets.
- Locked settings: the grant lists only the locks that an admin set, not the keys that are always locked
  (`exit.mode`, `exit.nodes`, `listen.*`).
- Exist already: the webhook event `consent.restricted` and the metric `magrathea_consent_restricted_devices`; still
  missing: `magrathea_consent_missing`, `role.lapsed`, the alert `MagratheaConsentDeadline`.
- The gaps: the operations of steps f and g (confirm an access review, bring back a lapsed role) with their risk
  classes; a deterministic resolver of `exit.mode` for each device in the state machine (the exit notice); the VM test
  `debug-mode` gets the grant (no new test).
- The order with plan 43: one table of the numbers first; 43 a to d; 47 d; 47 c; a security round; 43 e, f; 43 g, h;
  47 e; the security round of the release (question 383: 47 f and g in 0.41).

## 14. Related

- Questions 326 to 328, and C1 to C3 (§13); IDEA-0038.
- ADR-0002, ADR-0014, ADR-0022 (superseded for one point by ADR-0077), ADR-0027 (the sign purposes), ADR-0035
  (break-glass), ADR-0043 (the freshness statements), ADR-0046 (the backup), ADR-0051 (relays), ADR-0052 (the
  entitlements), ADR-0056 (the live paths), ADR-0059 (the confirmation limit), ADR-0065 (the onboarding engine),
  ADR-0068 (webhooks), ADR-0069 (polkit), ADR-0077.
- Plans 03 (the verification codes), 11, 19 (the roles, four-eyes), 23 (the gates, the device features), 24
  (gateways, exit nodes, `locked`), 29 (the debug mode, `auto-restricted`), 30 (S-01, S-37), 32 (the edge), 33, 34,
  35, 37 (the tray events), 39, 40, 44 (the automatic backups, "only owners approve").
- IDEA-0035 (the automatic backups: §7.4).
