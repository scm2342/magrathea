# ADR-0105: An external gatekeeper can restrict a device without a human

- Status: Proposed
- Date: 2027-01-01

## Context

A device management system (the first is the project Wonko) knows facts about a device that Magrathea does not know:
its agent was removed, its disk is not encrypted, it did not report for a long time. The system wants to remove the
network access of such a device at once, and give it back when the device is correct again, without a human
(IDEA-0079, the requirements R-1 to R-16).

Today no machine identity can start or end a restriction:

- The proposer of ADR-0073 can only propose. A human approves each change set.
- `SetDeviceState` suspended needs a human, and it is too strong: a suspended device can not show the reason.
- The restriction of the consent gate (ADR-0077, plan 47 §4.4) has the wanted effect: the new certificate has only the
  reserved group `mg:restricted`, the old operational certificates go on the blocklist, and the device still reaches
  the API of the server nodes. But only the state machine starts it, at the end of a grace period.
- No link connects a device of another system to a device of Magrathea.

A machine identity that changes the access of a device without a human is a new core concept. The owner decided the
frame on 2027-01-01 (questions 655 to 659):

- 655: IDEA-0079 goes into release 0.60.
- 656: yes, a machine identity can restrict a device and end its own restriction without a human, with these limits:
  only less access, a scope (never a server node, never the last active owner), signed verdicts and a brake in the
  state machine. The gatekeeper and the proposer share one base of a machine identity (the token, the key, the expiry,
  the authentication, the audit). Each kind has its own allow-list of procedures and its own rules in the state
  machine. The proposer only proposes; the gatekeeper applies a verdict in its scope.
- 657: the restriction is the same `mg:restricted` as the consent gate, with a list of causes for each device. Each
  cause ends alone, and the causes add up.
- 658: all requirements go into 0.60, also R-8 (the required verdict), R-9 (the presence) and R-16 (the destinations
  for the repair).
- 659: the restrictions of a revoked or expired gatekeeper end, with an alert.

The forces: ADR-0002 (security and resilience first), ADR-0014 (security does not depend on the client; Magrathea
does not evaluate a posture), ADR-0018 (no MDM in v1), ADR-0052 (the signer issues only what the voters signed),
ADR-0053 (the brake of a mass lapse), ADR-0068 (webhooks), ADR-0104 (a restriction is a reduction of the entitlement).

## Decision

1. **A base of machine identities.** A machine identity is a service identity of one network: an Ed25519 key (the
   state has only the public key), a name, an expiry (at most 365 days), the creator, and a revocation. It is not a
   user: no role, no session, no device, no approval, no secret. The server finds its key when no device has the key
   ID, and accepts only the allow-list of its kind (fail closed). Each call has the rate limits of its kind. The audit
   log names the machine identity. Two kinds exist:
   - `proposer` (ADR-0073, no change): it proposes network documents of its object types.
   - `gatekeeper` (new): it sends verdicts for the devices of its scope and reads its own verdicts and its scope.
   A key is never the key of a device or of another machine identity. The token of a gatekeeper has the prefix
   `MGK1:` (a proposer: `MGP1:`).
2. **The scope.** A gatekeeper has one scope: a group or a profile. A device is in the scope when it is a member of the
   group (directly, through its profile or through its owner) or has the profile. The state machine refuses a verdict
   for each of these: a server node, a device outside the scope, a device without an agent (an unmanaged device, the
   device of a Kubernetes Service, an instance of a workload class, a WireGuard peer), and a device whose restriction
   leaves no active owner with an operational device without a restriction. Question Q-d of plan 79 decides the
   devices that carry traffic for other hosts (a gateway, an exit node, the host of a WireGuard bridge).
3. **Only less access.** A verdict is `restrict` or `ok`. `restrict` adds the cause "this gatekeeper" to the device.
   `ok` removes only the cause of the same gatekeeper. No verdict ends the cause of the consent gate, a lapse, a
   suspension, a revocation, or the cause of another gatekeeper. A device is restricted while it has at least one
   cause (question 657). A restricted device has the effect of plan 47 §4.4: the certificate has only `mg:restricted`,
   the old operational certificates go on the blocklist, and the device reaches only the API of the server nodes and
   the destinations for the repair (item 9).
4. **A state, signed.** A verdict is the wanted state of one device: the network ID, the device ID, `ok` or
   `restrict`, a reason code, a short text for the user, the time and an optional end. The gatekeeper signs a batch of
   verdicts with its key and the sign purpose `gatekeeper-verdict`; the batch has a number that rises. The state
   machine of each node checks the signature, the network, the number and the time again. Thus one server node alone
   can not make, change or replay a verdict. A verdict that does not change the state gives no change and no audit
   line (idempotent).
5. **The brake in the state machine** (as ADR-0053 for SCIM). When a gatekeeper restricted more devices in one hour
   than the larger of a count and a percent of its scope, the state machine holds each new `restrict` of this
   gatekeeper. It gives an alert and the webhook event `alert.gatekeeper_brake`. A human applies or drops the held
   verdicts. `ok` verdicts continue to apply.
6. **The required verdict (R-8).** A gatekeeper in the mode `required` must send a fresh `ok` for each device of its
   scope. A device without a fresh `ok` gets a notice and a grace period, then the cause "missing verdict" of this
   gatekeeper. The step uses the time of the voters (ADR-0043). The brake counts these restrictions too. An owner or an
   admin can pause the gatekeeper ("pause this gate").
7. **The human keeps control (R-12).** An owner or an admin can exempt one device from all gatekeeper causes for a
   limited time, pause a gatekeeper, and revoke it. The creation of a gatekeeper, a larger scope, a weaker brake and a
   new destination for the repair are critical, and only owners approve them (the recommendation of question Q-g of
   plan 79). The revocation and the pause are low.
   When a gatekeeper is revoked or expires, its causes end, and the state machine gives the alert
   `alert.gatekeeper_ended` (question 659).
8. **The user and the admins see the reason (R-10).** The configuration of the device lists its causes: the
   gatekeeper, since when, the text and an address for help. `magrathea status`, the tray, the Android app and the web
   GUI show them. The device list of the admins shows the causes. Webhook events and metrics report the restrictions.
   The audit log has the creation, each change of a verdict, the brake, the exemption and the end (R-11).
9. **The destinations for the repair (R-16).** A gatekeeper can name destinations (a device or a Kubernetes Service,
   with the ports) that a device with only gatekeeper causes can reach, for example the server of the device management
   system. A device with a cause of the consent gate reaches no destination for the repair.
10. **The presence (R-9).** A gatekeeper with the separate right `presence` can read when the server nodes last saw
    each device of its scope. This is personal data; the privacy notice lists it.
11. **The proof of the device ID (R-13 to R-15).** The agent signs, with the device key and the new sign purpose
    `device-proof`, a statement over the network ID, the device ID, the audience, a hash of the key of the other
    system, a nonce and the time (`magrathea device prove`). The user consents one time for each audience. The voters
    sign a statement of the current device key (`device-key`: the device ID, the key, the key epoch, an end) for each
    device in the scope of a gatekeeper. The proof contains the statement of the device and the statements of a
    majority of the voters. The public Go package `pkg/deviceproof` verifies a proof offline from the pinned network
    fingerprint and a manifest chain, as `pkg/serviceid/signed`. The device ID stays the same across key rotations; a
    new join gives a new ID.
12. **The gate.** The new state, operations and commands have the feature `gatekeeper/verdicts` of the gate (plan
    23); the display of the causes on the device has the device feature `device/restriction-causes`. The restriction
    does not depend on the device feature: the server nodes enforce it (ADR-0014).

## Consequences

- A device management system can remove and give back the access of a device in seconds, without a human, and the
  user sees why. Magrathea does not evaluate a posture (ADR-0014): a verdict is only as good as the reports of the
  other system, and root on a device can run the agent of the other system on another machine.
- **Not MDM (ADR-0018 stays).** A gatekeeper gives no settings, no commands and no software to a device. It is a
  source of a signal for the access, as an IdP (ADR-0053). The settings interface of ADR-0018 does not change.
- **Resilience.** Without quorum no restriction starts or ends (the secure option, as the consent gate). A device
  without a server node keeps its certificate until its end, but the other hosts refuse its old certificates with the
  new blocklist. A false or broken gatekeeper restricts at most the brake in one hour, never a server node and never
  the last active owner.
- **Privacy.** The verdicts, their texts and the presence are personal data. The privacy notice lists them. The text
  of a gatekeeper is plain text of at most 200 characters; a client never loads an address from it.
- **ADR-0104.** A restriction is a reduction of the entitlement (question 651): each restricted device gets a row in
  the configuration of each service with the identity until the end of the reduction (approximately 3 days with the
  defaults). The brake limits this number; plan 79 gives the limits and the risk.
- **The proposer.** The proposer code moves to the common base; its behaviour, its token and its table do not change.
- **New state and API.** New tables, a Raft command, operations, a Connect service `GatekeeperService`, two sign
  purposes, a device feature, a public package and frontends (plan 79). Plans 11, 15, 16, 19, 22, 23 and 47 and the
  documentation follow.
- **Attackers of plan 39:**
  - A1: the gatekeeper token is a new entry point. A thief can restrict devices of the scope up to the brake, read the
    verdicts and the scope (device IDs, names, key IDs), and with `presence` the presence. It can not give more access
    than the groups of a device, and it can not end another cause.
  - A3: a device can not make a verdict; the proof binds only its own device ID, with its device key.
  - A5: an admin can not create a gatekeeper alone (critical, only owners approve). An exemption is in the audit log.
  - A6: one server node can not make or replay a verdict (the signature, the number and the time are checked in the
    state machine of each node), and can not make a false statement of a device key (a majority of the voters signs
    it). It can refuse to submit a verdict; the gatekeeper uses another node.
  - A7: root on a device can sign a proof for any audience; the proof says only "this device", not "this device is
    correct".
  - A9: a device management system is a new source of a signal, as an IdP: it is trusted for the restriction of its
    scope and for nothing else.
  - Plan 39 §4 gets the row "An external gatekeeper" at the implementation (plan 79).

## Related ideas

- IDEA-0079 (an external gatekeeper): this ADR decides it; plan 79 is the design.
- IDEA-0038 (consent documents, ADR-0077): the restriction of the consent gate becomes one cause of a list; its
  behaviour does not change.
- IDEA-0036 (the OpenTofu provider): not affected; a gatekeeper is not an object of the network document, and the
  provider does not create one.
- IDEA-0077 (block the old certificate at each removal of a group): not affected; a restriction already puts the old
  operational certificates on the blocklist.
- IDEA-0076 (the identity behind a shared gateway): not affected; with the recommendation of question Q-d of plan 79,
  a device that carries traffic for other hosts is outside the scope of a gatekeeper.
- IDEA-0078 (`magrathea workload run`): not affected; an instance of a workload class is never in a scope.
