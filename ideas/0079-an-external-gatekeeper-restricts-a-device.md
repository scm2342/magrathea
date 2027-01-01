# IDEA-0079: An external gatekeeper can restrict the network access of a device

- Status: Promoted to plan 79 / ADR-0105 (release 0.60)
- Date: 2027-01-01 (a request of the project Wonko of 2026-12-30, examined against release 0.60.0 commit 26d03173)
- Related ADRs: ADR-0077 (makes it easier: the restriction of the consent gate is the wanted effect), ADR-0014 (stays:
  Magrathea does not evaluate a posture; the verdict comes from outside), ADR-0018 (no MDM in v1; this request gives
  no settings to devices, so possibly a different subject), ADR-0073 (the proposer: a model for a machine identity, but
  it can only propose), ADR-0053 (a model for the brake)

## Idea

A new kind of machine identity (working name: gatekeeper) sends a verdict for each device of its scope: `ok` or
`restrict`. `restrict` has the effect of the restriction of the consent gate (only `mg:restricted`, the old
operational certificates on the blocklist, the device still reaches the server nodes). `ok` ends only the restriction
of the same gatekeeper. The first use: a device management system (Wonko) removes the access of a laptop when its
agent was removed or is silent for too long, and gives it back when it reports again, without a human.

The requirements of the request (MUST: necessary; SHOULD: later, the interface must permit it):

- R-1 (MUST) A machine identity with one narrow power: send verdicts for its scope and read its own verdicts. Its own
  key, an expiry, the creation is critical, the revocation is low.
- R-2 (MUST) A scope (a group or a profile). Never a server node; never a device whose restriction locks out the
  last active owner.
- R-3 (MUST) Only less access. `ok` does not end a restriction of the consent gate, a lapse, a suspension, a
  revocation or another gatekeeper. All restrictions add up.
- R-4 (MUST) A brake in the state machine: more than a configured number or part of the scope in one hour stops new
  restrictions, gives an alert and needs a human.
- R-5 (MUST) A state, not an event: the wanted state of one device, a reason code, a short text for the user, a time,
  an optional end. Idempotent; a list of the current verdicts and a batch for a regular comparison.
- R-6 (MUST) Signed by the gatekeeper, with the network ID, the device ID and a rising number; one server node alone
  can not make a verdict.
- R-7 (MUST) The effect at once; `ok` gives the full groups back without a human and without a new join.
- R-8 (SHOULD) A required verdict: a device needs a fresh `ok`, else a notice, a grace period, then the restriction;
  with the brake, a long grace period and a switch "pause this gate".
- R-9 (SHOULD) The presence of the devices of its scope, as a separate right (personal data).
- R-10 (MUST) The user sees the reason in `magrathea status`, the tray, Android and the web GUI (the gatekeeper,
  since when, the text, an address for help); the admins in the device list; a webhook event and a metric.
- R-11 (MUST) The audit log has the creation, each change of a verdict, the brake and the end.
- R-12 (MUST) An owner can end a restriction for one device for a limited time, pause or revoke the gatekeeper; a rule
  for its restrictions after its revocation or expiry (the request recommends: they end, with an alert).
- R-13 (MUST) A proof of the device ID: the agent signs, with the device key and its own purpose, a statement over the
  network ID, the device ID, the audience, a hash of the key of the other system, a nonce and the time (for example
  `magrathea device prove -audience wonko -data <hash>`); the user consents one time.
- R-14 (MUST) An offline verifier (a small public Go package or a documented format, as `pkg/serviceid/signed`); it
  learns of a new device key and of a removed device.
- R-15 (MUST) A stable device ID across key rotations; a new join gives a new ID.
- R-16 (SHOULD) Named destinations that a restricted device can reach, for the repair.

## Reason

No machine identity can start or end a restriction today, and no link connects a device of another system to a
device of Magrathea. `SetDeviceState` suspended is too strong (the device can not show the reason) and needs a
human; a proposer can only propose.

## Notes

- The questions of the requester: (1) can a machine identity act without a human, when it can only decrease the
  access (the request recommends yes, with R-1 to R-4)? (2) a new cause of `mg:restricted`, or a new group (the request
  recommends the same group with a list of causes)? (3) a new ADR, because ADR-0018 excludes MDM in v1?
- Each of these is a decision of the owner: a machine identity that changes the access of a device without a human
  is a new core concept. It needs an ADR.
- The limits that both projects document: root on a device can run the other agent on another machine; a verdict is
  only as good as the reports (ADR-0014); without quorum no restriction starts or ends; a device without a server node
  keeps its certificate until its end, but the other hosts refuse it with the new blocklist.
- The acceptance criteria of the request (VM tests): a `restrict` stops a tunnel and shows the reason, `ok` gives it
  back; a repeated or old or false verdict, a device outside the scope or a server node: no change; an `ok` does not
  end a restriction of a document; the brake; the verifier refuses another audience, a changed hash and an old nonce;
  the mode "required" and "pause".
