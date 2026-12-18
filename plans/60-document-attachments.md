# 60 – Attachments of documents: the root certificate of a private CA

Status: draft (2026-12-18), for release 0.51 (question 508). Questions 503 to 506 and 508 decided.
ADR-0092 (Proposed). This plan adds to plan 47; it does not change a decision of its ADRs.
Related: plan 59 (HTTPS for the web sites of the overlay), IDEA-0052.

## 1. Goal and scope

A network has web sites with certificates of a private CA (plan 59 §6). A browser accepts them only when the device
trusts the root certificate of the CA. The admin must give the root certificate to the users. A document (plan 47)
already goes to the right users, with a notice in each frontend and a read receipt. So a document gets
**attachments**: small files of a type that Magrathea knows. The first type is a CA certificate.

Magrathea carries the file and shows what it is. It does not install it: the trust store of a device is not a part
of a virtual network (the owner, 2026-12-18).

| In this plan | Not in this plan |
|--------------|------------------|
| attachments of a fixed list of types; the first type `ca-certificate` | files of other types, large files |
| the check of each attachment in the state machine | the agent installs a root certificate (IDEA-0052) |
| the limit of a CA certificate to the zone of the network | a CA in Magrathea |
| "show" and "save" in all frontends | the removal of a root certificate from a device |

## 2. Facts of the current code

- A document has a title and a plain text of at most 32 KiB. No frontend makes a link or loads a URL (plan 47 §3.2):
  a document can not run a script and can not track a reader.
- The hash of a version is over the canonical encoding of `DocumentVersion` (plan 47 §3.3). The agent gets the text
  with `GetDocument` and checks it against the hash of the notice.
- An announcement (plan 47 §5.5) is a user document with a read receipt, usually not required.
- A PEM certificate is text. An admin can put it into the text of a document today. The user must then copy it out
  of a pager, a text field or a `TextView`, and nothing checks it.

## 3. The attachments

### 3.1 The model

- A version of a document has at most 4 attachments. Each attachment has a type, a label (at most 60 characters,
  the text check of plan 47 §3.2) and the content (at most 16 KiB). The limits are technical defaults (decided by the
  agent).
- **The types are a fixed list in the binary (question 504).** The state machine parses each attachment by its
  type and refuses a content that it can not parse. No type is "a file". A new type is a new feature with its gate.
- Only a document of the type `announcement` can have an attachment in this plan. A technical default (decided by
  the agent): the other types with a text of the admin (`terms`, `guest`) follow when someone needs it.
- The attachments are in `DocumentVersion`, so the hash of the version covers them. A new attachment is a new
  version: the users get the notice again. This is the rotation of a root certificate.
- `GetDocument` gives the attachments with the text. The agent and the frontends check all of it against the hash.

### 3.2 The reason for typed attachments

Plan 47 keeps active content out of a document. A file without a type brings it back: one admin (A5) can send a
program, a `.desktop` file or an HTML file to all users, and the users trust it because the network sent it. With
typed attachments:

- the state machine accepts only a content that it parsed completely (no data after the end, one object);
- the frontends show the parsed fields and make the file name themselves (§5): the admin sets no file name and no
  extension;
- no frontend opens an attachment or gives it to another program. The user saves it and uses it.

### 3.3 The type `ca-certificate`

The admin gives a PEM file with one certificate. The frontend sends the DER bytes. The state machine accepts it only
with all of these properties:

- X.509 version 3, a CA (`basicConstraints` critical with `cA`), the key usage `keyCertSign`;
- the key: ECDSA P-256 or P-384, Ed25519, or RSA with 2048 bits or more; the signature not with MD5 or SHA-1;
- valid at the time of the change set; the end of the validity is in the review;
- **name constraints that are critical (question 505):**
  - at least one permitted DNS subtree, and each permitted DNS subtree is the zone of the network or below it;
  - the IP addresses: each permitted range is in an overlay range of the network, or the certificate excludes
    `0.0.0.0/0` and `::/0`. A certificate without a constraint for IP addresses is refused: RFC 5280 limits only the
    name types that have a constraint;
  - no permitted email address, URI or directory name outside these rules. The exact table is a part of step (a).
- an extended key usage, if it has one, only with `serverAuth` and `clientAuth`.

- **The reason.** A device that trusts a root accepts each certificate of it. An admin who also controls an exit
  node could then read the TLS traffic of the users. With the limits, the certificate is good only for the names of
  the zone and the addresses of the overlay. The check is on the server nodes, not on the client (ADR-0014). The
  devices enforce the limits: the current browsers and TLS libraries check critical name constraints.
- An intermediate CA with these limits is also accepted. A certificate that is not a CA is refused.
- **The same result on all nodes.** The check must not depend on the Go version of a node. The check has its own
  list of the extensions that it reads, a test corpus, and a fuzz target. A change of the check is a new feature gate,
  as a new generator of plan 47.
- cert-manager makes such a root with `nameConstraints` of a Certificate (plan 59 §6.2). The documentation also has
  the commands of `openssl` and `step`.

## 4. The publication

- `magrathea admin consent put -type announcement -title … -text-file … -attach ca-certificate=<file.pem>` (`-attach`
  can repeat; `-attach-label` gives the label). The web GUI has a file field; the TUI has a field for the path. MCP
  can propose a document with an attachment (a person approves it, plan 55 §3).
- **The risk class (question 506).** `PutDocument` with an attachment of the type `ca-certificate` is high, and
  only owners approve it (the rule of plan 47 §3.5, as a debug grant). The reason: the users will put a trust anchor
  on their devices because of it.
- The review of the change set shows the parsed certificate: the subject, the SHA-256 fingerprint, the validity, the
  permitted names and addresses, and whether the certificate signed itself.
- `RetireDocument` ends the display. It does not remove a certificate from a device; the text of the admin must say
  how the user removes it. The documentation says this.

## 5. The frontends of the user

All frontends show, for each attachment: the label, the type, and the parsed fields of §4 (the fingerprint in
full). Below them a fixed text of Magrathea, not of the admin:

> A device that trusts this certificate accepts the web sites of `<permitted names>` that the admins of this network
> make. The certificate is not valid for other web sites. Magrathea does not install it.

| Frontend | Save |
|----------|------|
| CLI | `magrathea consent save <document> [-n <number>] -o <file>`; it does not replace a file |
| TUI | the key `s` on the attachment; it asks for the path |
| web GUI | a download: `Content-Disposition: attachment`, `application/octet-stream`, `nosniff` (the browser must not open an import dialog) |
| tray | the notice opens the page of the web GUI, as today |
| Android | "Save" with the file dialog of the system; the user installs a CA certificate in the settings of the phone |
| MCP | the fields and the fingerprint, read-only |

- The file name comes from the frontend: `<network name>-ca-<first 8 characters of the fingerprint>.crt`, PEM.
- The text of the admin tells the user what to do with the file on each platform. The documentation has a model
  text for Linux, Android, macOS and Windows, and for Firefox (it has its own trust store on some platforms).
- The acceptance stays "I have read it". Magrathea does not know whether a device trusts the certificate.
- Android: a CA of the user is valid for the browser, but not for the apps that do not permit it (the default from
  Android 7). The documentation says it.

## 6. Security

| Attacker (plan 39) | Attack | Control | What stays |
|--------------------|--------|---------|------------|
| A5, an admin | a root certificate to read the traffic of the users to the internet | the name constraints to the zone and the overlay, checked by the state machine; only owners approve | the web sites of the zone, for an admin who is also in the path |
| A5, an admin | a harmful file to all users | the fixed list of types; the parser; no file name of the admin; no frontend opens it | – |
| a server node (A6) or the path | another certificate than the approved one | the hash of the version covers the attachments; the agent checks it | – |
| a person with the key of the CA | certificates for names of the zone | the limits; the rotation is a new version | until each user removed the old root |
| any | a certificate that the parsers of two nodes read differently | the own list of extensions, the corpus, the fuzz target, the gate | – |

- The owners of a network with such a document can make web sites in the zone that the devices accept. They could
  already change the names of the zone and the policy; the new part is that a browser shows no warning.
- A device that left the network keeps the root. The limits make it harmless outside the overlay: the names of the
  zone do not resolve there. The documentation still tells the user to remove it.

## 7. Compatibility and the gate

- The feature gate `consent/attachments-1` (plan 23): `PutDocument` with an attachment needs it.
- An older agent computes the hash without the attachments and refuses the version. Thus the server node does not
  put a version with attachments into the notices of a host with an older agent; the view of the admins shows these
  devices as "not applicable (the version of the agent)". The same rule as the generators of plan 47 §11.
- A migration adds the table of the attachments.
- The network document (plan 43) has the object type `documents`. A document there gets the key `attachments`: the
  type, the label and, for `ca-certificate`, the PEM text. A document with the key needs the gate.

## 8. Tests

- Unit tests: the limits (the number, the size, the label); each rule of §3.3 with a certificate that breaks only
  this rule; the corpus; the hash with and without attachments; an older agent; the risk class and the owner rule;
  the file name; the download headers of the web GUI; `consent save` does not replace a file.
- A fuzz target for the check of a CA certificate.
- The VM test `consent` gets a case: an announcement with a root certificate; a user saves it with the CLI; `curl
  --cacert` with the file accepts a server of the zone and refuses a server with a name outside the zone.
- Android: the Go core test, and the save dialog by hand on a phone (recorded as the other phone tests).

## 9. Documentation

- `doc/admin/consent.md`: attachments, the type, the limits of a CA certificate, the risk class, the model text.
- `doc/admin/https.md` (plan 59): the link from the recipe.
- `doc/user/`: how to save an attachment in each frontend, and what the fixed text means.

## 10. Steps

- (a) The state: attachments, the check of `ca-certificate` with its exact table, the gate, the migration, the
  review; the CLI of both sides.
- (b) The frontends: the TUI, the web GUI, the Android app, MCP; the tray needs no change.
- (c) The VM test, the documentation.

## 11. Decided and open questions

Decided (the owner, 2026-12-18): 503 (the root certificate goes to the users as an attachment of a document; no
installation by the agent), 504 (typed attachments), 505 (the limits of a CA certificate), 506 (only owners
approve), 508 (release 0.51, with plan 59). No open question.

## 12. Related

- ADR-0092 (this design), ADR-0014, ADR-0077 (plan 47).
- Plan 59 §6. IDEA-0052 (the agent installs a root).
