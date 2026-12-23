# IDEA-0038: Consent and acknowledgement documents (terms of use, grants, attestations)

- Status: Promoted to plan 47 / ADR-0077 (2026-12-04; steps a and b in release 0.35, question 344; c to e in 0.40,
  f and g in 0.41, question 383)
- Date: 2026-12-04
- Related ADRs: ADR-0022 (the opt-in debug mode: the user turns it on; a debug grant changes this, a new ADR is
  necessary), ADR-0014 (security does not depend on the client), ADR-0002 (the secure option is the default),
  ADR-0035 (break-glass), ADR-0059 (the idle limit and the confirmation limit of devices), ADR-0096 (a grant
  `reporting`; the debug grant can be required)

## Idea

A general mechanism: an admin publishes a **document**; a user, a device or the holder of a role **accepts** it. The
acceptance is signed and recorded. A **gate** applies when the acceptance is missing.

The parts:

1. **The document**: a title, plain text (no HTML, no URLs that the client loads: no XSS, no tracking), a version
   and its hash. An admin publishes it with a change set (with four-eyes when the network uses it).
2. **The target**: the network, a profile or a group; and who accepts: each **user** (once for all devices), each
   **device**, or each holder of a **role**.
3. **The acceptance**: a record that binds to the hash, signed by the session of the user or by the key of the
   device. It is in the replicated state and in the audit log. Thus "who accepted what" is exact: the hash shows
   the text.
4. **The gate** (a server node enforces it, not the client; ADR-0014): first a notice and a grace period, then the
   state "restricted" (the device reaches only the server nodes, so that the user can still accept; as
   `auto-restricted` and the notices of the device features, plan 23). A hard block is the other option. A
   missing attestation of a role holder: the role lapses.
5. **The expiry and the withdrawal**: an acceptance can have an end (a contractor). The user can withdraw an
   acceptance at each time (audited); the document says the result (for example "restricted").
6. **All frontends** show the documents and the acceptance: the CLI (with a pager), the TUI, the web GUI, the
   Android app and the tray. A service device without a user: its local admin accepts with a CLI flag that gives
   the hash.
7. **The view of the admins**: for each document, who accepted which version and when, and who did not accept.

There are three kinds of documents.

### 1. Acknowledgements (text only)

- **Terms of use** (an acceptable use policy). The base case.
- **A privacy notice that Magrathea makes from the settings**: what the network records about the user (the
  presence and the last time seen, the underlay addresses in the live paths and the topology, the audit events, the
  debug sessions, the retention). Magrathea makes the text, thus it stays correct when the settings change.
- **Before the full tunnel**: an exit offer with the mode `required` and the kill switch: "all your traffic goes
  through the exit node; it can be recorded there".
- **The access of a contractor or a guest**: the agreement has an end; the access ends with the acceptance. The
  invitation and the access request through the edge (plan 32) show the document before the request.
- **Announcements with a read receipt**: "update your client before date X", the rotation of the CA, maintenance.

### 2. Grants (limits that the agent reads and enforces)

- **Debug sessions** (the first use case of the owner): the user accepts limits at the join, for example "an admin
  can open sessions of at most 2 hours, scopes `state,network`, no MCP". The device signs the grant with its key;
  the agent keeps it and checks each query against it (as the consent of a service device, S-37 of plan 30). A
  server node can not make it larger. An admin opens the session; the device shows a notification (desktop, tray,
  Android); the user can end it with `debug off` at each time. Not a blank consent: else one server node or one
  `debugger` account that is not honest reads the state, the logs and the underlay addresses of all devices.
- **A device of a user that carries the traffic of others**: a relay, a subnet gateway or an exit node. The owner of
  the device must agree.
- **Locked settings** (the rule `locked`: DNS, the kill switch, the exit node): the user accepts that the admin
  controls them.
- **Posture data** (the operating system, the disk encryption), if Magrathea collects more of it.
- **Later, if wanted**: a remote "Forget network", the automatic update of the agent.

### 3. Attestations (by the holders of a role, often periodic)

- **The acceptance of a role**: a new `owner`, `approver` or `debugger` accepts the duties of the role before the
  role is active. Thus nobody becomes an approver without knowing it.
- **Access reviews** (recertification): every N days an owner confirms "these users have these roles"; else the
  role lapses. A usual control of ISO 27001 and SOC 2; a general form of the confirmation limit (plan 35,
  ADR-0059).
- **Break-glass**: a signed statement of the reason (ADR-0035).
- **The recipients of the backup**: they confirm periodically that they still have their age key (refer to
  IDEA-0035).
- **The approval of a device**: "I compared the verification code with the person" as an explicit attestation.

### Limits

- A consent only opens what the protocol already limits. It never gives keys, traffic or commands on a device, and
  it can not replace four-eyes, the step-up or the offline root.
- No MDM: the grants are only for the functions of Magrathea.
- The server enforces the gate; the client only shows the text (ADR-0014). The agent enforces the limits of a grant.
- Off by default (ADR-0002): a required document is a setting of the network or of a profile (a change set of the
  class high).

### Possible order

1. The base mechanism with the terms of use and the privacy notice that Magrathea makes.
2. The debug grants (a new ADR: they change ADR-0022).
3. The agreement of the owner of a device to the work as a relay or a gateway.
4. The acceptance of a role and the access reviews (more plan 19, the governance, than the devices).

## Reason

- Organizations must inform their users and must have the proof of the acceptance (terms of use, privacy
  information). Today this is outside Magrathea, and nobody sees which device or user accepted which text.
- The debug mode needs an action of the user for each session (ADR-0022). For a support team with many devices,
  this is slow; but a blank consent is a security regression. A grant with limits that the agent enforces is the
  middle way.
- Roles and access lapse silently in many networks. Attestations make them visible and auditable.

## Notes

- Open questions for the owner:
  1. Without the acceptance: the state "restricted" (recommended) or a block?
  2. The terms of use for each user, the grants for each device (recommended)?
  3. A debug session under a grant: "the admin starts it, the device shows it, the user can end it" (recommended),
     or a confirmation of the user for each session (as today)?
  4. Ask again only when the version of a required document changes (recommended), or at each connection?
- The legal value of an acceptance is the question of the organization, not of Magrathea. Write this in the
  documentation.
- More text in all frontends, and a new state for the gate.
- Effect of ADR-0022: the debug grant changes "the user of the device enables debug mode; an admin can only request
  it" for user devices. A new ADR must decide it; ADR-0022 is then "Superseded" for this point.
