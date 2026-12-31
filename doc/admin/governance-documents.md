# Governance documents

This page is for owners who use documents as controls of the governance: the attestation of a role, the access
review, break-glass, the approval of a device and the backup keys. The common mechanism of the documents (publish,
the gate, who accepted) is in [Documents](consent.md).

The webhook event `role.lapsed` tells you when a role stops to act because of an attestation or the review. The user
list (`magrathea admin user list`, the web GUI, the TUI, MCP) shows a role that does not act with its state:
`admin (pending)`, `(lapsed)` or `(review)`.

## The attestation of a role

Each holder of a role attests the duties of the role.

```sh
magrathea admin document put -type role -target role:admin -title "The duties of an admin" -text-file duties.txt \
  -required -grace 14d
```

- There is one document for each role: `owner`, `admin`, `approver`, `viewer`, `debugger`, `monitor`.
- The holder attests it with `magrathea consent accept <document>` (a step-up: the password and the TOTP code, or a
  passkey).
- The target of an attestation does not change. To attest another role, retire the document and make a new one.

When the attestation is required:

- A new role of a user is **pending** until the user attests it. A pending role can not act.
- After a new version and its grace period, the role of each holder without the attestation **lapses** at the next
  step of the gate (about each hour). The attestation brings it back.
- A withdrawal lapses the role at once.
- The last owner whose role acts never lapses.
- A pending or lapsed role still counts for four-eyes ("two or more owners or admins"), but it can not approve. Thus
  **a lapse never makes four-eyes weaker**. It can block an approval; then break-glass stays possible.

These changes are critical, and only owners approve them:

- The attestation off (`require <doc> off`, or `document put` without `-required`) or retired. The states end.
- A longer grace period of a required attestation.
- A new version (another title or text) of a required attestation: each holder gets the grace period again.

## The access review

In each period, an owner confirms each user with a role.

```sh
magrathea admin document put -type access-review -title "Access review" -required -valid 90d -grace 14d
magrathea admin review show                    # the list and its hash
magrathea admin review confirm bob             # high, only owners: bob keeps his roles for this period
```

- `-valid` is the period (30 to 365 days, default 90 days), counted from the time when the review became required.
  Another period starts the periods again from that time.
- Magrathea writes the list of the users with a role. A change of the roles makes a new version.
- In each period, an owner confirms each entry (also on the page of the document in the web GUI), or removes the
  roles (`magrathea admin user roles`).
- When the network has two or more owners, an owner does not confirm the own entry.
- A confirmation needs the approval of a second owner or admin (high, four-eyes). When no other owner or admin acts
  (for example, the review lapsed all admins of a network with one owner), the owner confirms alone.

When the review is required:

- Another period or a longer grace period is critical, and only owners approve it, as the review off. Else the
  persons whom the review checks could move their own lapse. The same applies to a longer grace period of a required
  attestation of a role.
- After the period and the grace period, the roles of each entry without a confirmation in the period lapse (the
  state `review`) at the next step of the gate. The role `owner` does not lapse.
- **Only a confirmation brings the roles back, not the attestation of the holder: the review is the control of the
  owners.**

Which period a confirmation counts for:

- A confirmation counts for one period.
- A confirmation in the grace period after a period without a confirmation is late. It counts only for that period.
- When that period already has a confirmation, the new confirmation counts for the current period.

A confirmation does not replace the attestation of a role. A role without its required attestation stays `lapsed`
until the holder attests it. When the review is retired or no longer required, the state `review` ends.

## Break-glass and device approvals

Two attestations make an approval record what the approver read or checked.

```sh
magrathea admin document put -type break-glass -title "Break-glass" -text-file bg.txt -required
magrathea change approve -root-key root.key -reason "the second admin is on a plane" <change set>
magrathea admin document put -type device-approval -title "Approvals" -text-file approvals.txt -required
magrathea admin device approve -code 7K3M-Q2XA tablet
```

Both types have the target network, one document each, and no end. Off or retired: critical, only owners.

### Break-glass

When the attestation `break-glass` is required, a break-glass approval with the offline root has the reason of the
owner (one line, at most 500 characters) and the hash of the version that the owner read.

- The root key signs both.
- The owner writes the reason in the same step: the path never waits for another person.
- The alert `alert.break_glass` and the audit log have the reason. `magrathea root sign` (the offline signer) shows it.

### The approval of a device

When the attestation `device-approval` is required, the approver compares the verification code with the person and
types it. Upper or lower case and the dash are optional. The state machine compares it with the code of the device.

Type the code here:

- the CLI: `-code`;
- the web GUI: the field at "Approve" on the page Devices;
- the TUI: the question after `a` in the tab Devices.

The Android app has no field for it: it shows the refusal. MCP refuses to propose the approval, because an AI tool
can not compare the code with the person. Approve in the CLI, the web GUI or the TUI.

What the attestation covers:

- Each device that waits for an approval (pending or quarantined).
- An approved access request then makes a pending device, also with the mode `auto` or `auto-restricted`: approve it
  with the code after the request.
- Not covered: the promotion of an auto-restricted device, and the confirmation of an OIDC device
  (`device confirm-oidc`). These devices are already in the network and have no code to compare.

## The backup keys

In each period, each holder proves the key of a backup recipient. **The key never comes to Magrathea.**

Prerequisites: the holder has a role that reads the network (the backup status), and the `age` tool with the backup
key.

1. Publish the document. `-valid` is the period (30 to 365 days, default 180 days):

   ```sh
   magrathea admin document put -type backup-key -title "Backup keys" -text-file keys.txt -required -valid 180d
   ```

2. Name a holder for each recipient of the backups (high, only owners; `-` for no holder). The web GUI has it on the
   page Advanced, "Backup".

   ```sh
   magrathea admin backup key-holder age1pq1… bob
   ```

3. The holder shows the challenge of the recipient:

   ```sh
   magrathea consent backup-key show
   ```

4. The holder decrypts the challenge outside Magrathea. The command prints the code:

   ```sh
   age -d -i bob-backup.key challenge.age
   ```

5. The holder attests the code (medium, the step-up):

   ```sh
   magrathea consent backup-key attest -recipient age1pq1… -code ABCD2345
   ```

The backup status (`magrathea admin backup show`, the web GUI) shows the result. In the web GUI, the page of the
backup-key document shows each recipient with its holder, its state and the challenge. It also has the form to attest
the code.

- When the attestation is required and the proof of a holder is older than the period, the leader encrypts a random
  code of 8 characters to the recipient with age, about each hour. The challenge is valid for 7 days.
- A missing proof is a warning of the backup status. Magrathea removes no recipient, because a removal could lose the
  backups.
- **A server node knows the code: the control finds a lost key, not a compromised node.**

## Networks with older server nodes

- The critical class for another period or a longer grace period of a required review or attestation needs release
  0.41 or later on all server nodes (the gate `check/fixes-0.41`).
- The critical class for `document put` without `-required` on a required attestation needs release 0.42 or later on
  all server nodes (the gate `check/fixes-0.42`). An older node calculates medium.
- The rule for a late confirmation of the review needs release 0.44 or later on all server nodes (the gate
  `check/fixes-0.44`). Until then, a late confirmation also counts for the next period.
