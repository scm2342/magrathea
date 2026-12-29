# ADR-0077: Consent documents, the gate, and debug sessions under a grant

- Status: Accepted (2026-12-13, the owner; question 452); in part superseded by ADR-0096 (a required debug grant, the
  limits of a session, the withdrawal at once)
- Date: 2026-12-04

## Context

Organizations must inform their users (terms of use, privacy information) and must prove the acceptance. Today
this is outside Magrathea, and nobody sees which user or device accepted which text (IDEA-0038).

The debug mode (ADR-0022, plan 29) needs an action of the user for each session on a user device: "the user of the
device enables debug mode; an admin can only request it". For a support team with many devices this is slow. A
blank consent is a security regression: one server node or one `debugger` account that is not honest would read the
state, the logs and the underlay addresses of all devices (A5, A6 of plan 39).

Roles and the access of guests lapse silently or stay silently in many networks. The owner of a user device does
not agree today when an admin makes the device a gateway or an exit node (plan 24, question 102).

The owner decided on 2026-12-04 (questions 326 to 328): a missing acceptance gives a notice and a grace period, then
the device is restricted, and a role holder without the attestation loses the role; a user accepts the
acknowledgements once for all devices, and a device accepts a grant with its device key; under a debug grant an
admin starts the session, the device shows a notification, and the user can end it at each time. ADR-0002: security
first, off by default. ADR-0014: the control is on a host that the client does not control. Plan 47 has the design.

## Decision

- **Documents.** An admin publishes a document with a change set: a title and a plain text (no HTML, no URL that a
  client loads), a kind (`acknowledgement`, `grant`, `attestation`), a type, a target and the settings of the gate.
  Each new text or new limits make a new version; its hash (SHA-256 of the canonical encoding, with the network ID)
  identifies it. Some texts come from Magrathea (the privacy notice, the exit notice, the carrier grant, the locked
  settings, the access review), so they stay correct when the settings change.
- **Off by default.** A required document is a setting of the network, a profile or a group, with the risk class
  high. A network without required documents operates as before.
- **Acceptances.** A user accepts an acknowledgement once for all devices (signed by the device key with the session
  of the user). A device accepts a grant with its device key. A role holder attests with the session and a step-up.
  The records have a new sign purpose `consent`, are in the replicated state and in the audit log, and name the hash.
  A user accepts again only when the version of a required document changes, not at each connection. The accepter
  can withdraw at each time; an acceptance can have an end.
- **The gate.** The server nodes enforce it, not the client. A missing required acceptance gives a notice and a
  grace period (default 7 days), then the device is restricted: its operational certificates go on the blocklist, and
  its new certificate has only the reserved group `mg:restricted`, which reaches only the API of the server nodes.
  The step uses the time of the voters (ADR-0043). The record of the acceptance ends the restriction at once.
- **Roles.** A required role attestation makes a new role pending until the holder attests; a missing attestation
  of a new version lapses the role. An access review by the owners lapses the roles that nobody confirmed. A pending
  or lapsed role can not act, but it counts for the four-eyes rule of plan 19, so a lapse never makes four-eyes
  weaker. The last active owner never lapses.
- **Debug sessions under a grant (supersedes ADR-0022 for this point).** A user device that accepted a debug grant
  permits an owner or an admin to start a debug session (operation 54, risk medium, the step-up) in the limits of
  the grant: the longest session (at most 24 hours), the scopes, the queries of MCP, a pause after the user ended a
  session, and the end of the grant. The agent keeps the grant that it signed and checks each session and each query
  against it; a server node can not make it larger. The device shows a notification (the desktop through the tray,
  Android, `magrathea status`), and the user can end the session at each time; the end stops the answers locally,
  first. A device without a grant: the user turns on each session, as in ADR-0022. The other points of ADR-0022 stay:
  read-only, never keys, tokens, traffic or remote commands, each query in the audit log.
- **Only owners approve** the debug grant documents and a weaker setting of the role attestations, the access
  reviews, the break-glass reason and the approval attestation (the approval rule of plan 44).
- **Grants that carry traffic and locked settings.** When required, a user device works as a gateway or an exit node
  only after its carrier grant, and the agent applies only the locks that the device accepted.
- **Attestations without a lapse.** The break-glass reason is part of the root approval (ADR-0035) when required;
  the approval of a device can require the typed verification code; the holders of the backup recipients confirm
  their key with a code that they decrypt outside Magrathea, and a missing confirmation only gives an alert.
- **The limit of a consent.** A consent opens only functions that the protocol already limits. It never gives keys,
  traffic or commands, and it does not replace four-eyes, the step-up or the offline root. No MDM. The legal value of
  an acceptance is the question of the organization.

## Consequences

- An organization gets an exact proof: who accepted which version, when, signed by a key of the user or the device.
  The admin view exports it for an auditor.
- A support team needs no action of the user for each session, but the user sees each session and can end it. A
  broad grant needs the owners, and the maxima are in the binary.
- Each new behaviour of the state machine has a feature gate, and the agent parts have device features (plan 23). A
  document can be required only when the device feature that shows it is enabled.
- Ease of use: one more step in the join (the guided onboarding shows the documents), and a new acceptance after a
  change of a required text or of a setting in a generated text. The review of a change set shows how many accepters
  must accept again.
- Resilience: without quorum, no device becomes restricted, and no acceptance is recorded; a restricted device stays
  restricted until the quorum comes back (the secure option; written in plan 47 §4.4).
- The records are personal data; the privacy notice lists them.
- Attackers of plan 39: A3 (no acceptance for another user or device), A4 (the gate is on the server nodes), A5 (only
  owners approve a grant; a lapse does not weaken four-eyes), A6 (the agent checks its own grant; a node can not make
  an acceptance), A7a and A7b (the polkit action `grant` with the own password; on Android the lock), A8 (the edge
  bundle signs the text of a guest document). Step a of plan 47 adds the row "Consent documents" to plan 39 §4.
- ADR-0022: Superseded by ADR-0077 for the start of a debug session on a user device under a grant (when this ADR
  is Accepted, ADR-0022 gets the note). ADR-0035: the break-glass path stays; when the network requires it, the root
  approval also has a reason. ADR-0059: not changed; the access review is the same idea for the roles.

## Related ideas

- IDEA-0038 (consent and acknowledgement documents): this ADR decides it; plan 47 is the design.
- IDEA-0035 (automatic encrypted backups to targets): the key confirmation of the recipients (plan 47 §7.4) uses its
  recipients; the approval rule "only owners approve" comes from its plan 44.
- IDEA-0034 (declarative configuration with signed approval): documents are objects of the state; the canonical
  document of plan 43 must include them, and an acceptance stays a signature of a person, never of a file.
- IDEA-0054 (services of a device without Kubernetes): easier; the pre-approval of a user can be a grant that the
  agent enforces.
- IDEA-0075 (a local diagnostic capture): its data never goes into a scope of a session under a grant; no change of
  the text of the grant.
