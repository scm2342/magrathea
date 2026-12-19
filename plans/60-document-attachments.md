# 60 – Attachments of documents: the root certificate of a private CA

Status: done (2026-12-19), for release 0.51 (question 508). Questions 503 to 506 and 508 to 510 decided (509 and
510 after the security review of the design, §11). ADR-0092 (Accepted).
This plan adds to plan 47; it does not change a decision of its ADRs.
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
| the check of each attachment in the state machine and in the agent | the agent installs a root certificate (IDEA-0052) |
| the limit of a CA certificate to the zone of the network | a CA in Magrathea |
| "show" and "save" in the frontends of the platforms that enforce the limit | the removal of a root certificate from a device |

## 2. Facts of the current code

- A document has a title and a plain text of at most 32 KiB. No frontend makes a link or loads a URL (plan 47 §3.2):
  a document can not run a script and can not track a reader.
- The hash of a version is over the canonical encoding of `DocumentVersion` (plan 47 §3.3).
- **A frontend gets a document from one server node** and compares it only with the hash that the same node sent
  (`admin.Client.Document`). This is sufficient for an acceptance: the state machine refuses a hash that it does not
  know. It is not sufficient for a file that the user uses: one compromised node (A6) can show another content.
- The voters sign a statement of the credential key, and the frontends get the key only from the agent, which
  checks the statement (ADR-0078).
- An announcement (plan 47 §5.5) is a user document with a read receipt, usually not required. A required document
  is also in the invitation and in the access request of the edge (plan 47 §5.4).
- The zone of a network is a DNS name that the owner sets at `server init`, also with one label. No operation
  changes it.
- A PEM certificate is text. An admin can put it into the text of a document today, with the class medium and
  without a check (§6).

## 3. The attachments

### 3.1 The model

- A version of a document has at most 4 attachments. Each attachment has a type, a label (at most 60 characters,
  the text check of plan 47 §3.2) and the content (at most 16 KiB). The limits are technical defaults (decided by the
  agent).
- **The types are a fixed list in the binary (question 504).** The state machine parses each attachment by its
  type and refuses a content that it can not parse. No type is "a file". A new type is a new feature with its gate.
- Only a document of the type `announcement` can have an attachment in this plan, and it must not be required. Thus
  no attachment is in an invitation or in a request of the edge. A technical default (decided by the agent).
- The attachments are in `DocumentVersion`, so the hash of the version covers them. A new attachment is a new
  version: the users get the notice again. This is the rotation of a root certificate.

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

- X.509 version 3, a CA (`basicConstraints` critical with `cA`), the key usage `keyCertSign` (and `cRLSign`);
- the key: ECDSA P-256 or P-384, Ed25519, or RSA with 2048 bits or more; the signature not with MD5 or SHA-1;
- valid at the time of the change set; the end of the validity is in the review. The start can be up to 5 minutes
  after that time (`cacert.StartTolerance`): the clock of the computer that made the certificate can be ahead of the
  clock of the server node (found by the VM test `consent` in the check of 2026-12-19). The end is exact;
- **an extended key usage with `serverAuth` and nothing else.** A CA without it is valid for each use on some
  platforms (on Windows: also for the signature of programs and of mail);
- **name constraints that are critical (question 505):**
  - at least one permitted DNS subtree; each one is the zone of the network or below it, in lower case, not empty,
    without a dot at the start;
  - the IP addresses: each permitted range is in an overlay range of the network, or the certificate excludes
    `0.0.0.0/0` and `::/0`. A certificate without a constraint for IP addresses is refused: RFC 5280 limits only the
    name types that have a constraint;
  - no constraint of another name type (an email address, a URI, a directory name, another name): the clients do
    not read them in the same way. These name types thus have no limit; the extended key usage limits the use to TLS
    servers, where only DNS names and IP addresses identify a server;
- only the extensions of this list, the subject and authority key IDs. Each other extension is refused;
- the subject: only printable and UTF-8 strings that pass the text check of plan 47 §3.2;
- **the zone has two or more labels.** A network with a zone such as `com` can not have this attachment. The check
  does not use the public suffix list (a list in the state machine changes with each release). The fixed text of §5
  names the permitted names, and the review warns when the zone is not below `internal`, `home.arpa`, `local` or
  `test` ("make sure that the organization owns this domain").

- **The reason.** A device that trusts a root accepts each certificate of it. An admin who also controls an exit
  node could then read the TLS traffic of the users. With the limits, the certificate is good only for the names of
  the zone and the addresses of the overlay.
- **The limit depends on the client (question 510).** The state machine checks that the certificate has the limits
  (on the server nodes, ADR-0014). But the TLS library of the device enforces them, and RFC 5280 permits a client to
  ignore the constraints of a trust anchor. This is a conflict with ADR-0014; §5.1 has the rule for it.
- An intermediate CA with these limits is also accepted. A certificate that is not a CA is refused.
- **The same result on all nodes.** The state machine does not call `crypto/x509`: its rules change with the Go
  version, and nodes of two releases run together during an update. The check is an own strict reader of DER
  (`cryptobyte`) in the module, for the fields of the list above. It has a test corpus and a fuzz target. A change
  of the check is a new feature gate, as a new generator of plan 47.
- The documentation has the commands of `openssl` and `step` for such a root (plan 59 §6.2).

### 3.4 The way to the device (question 509)

One compromised node must not give a user another certificate than the one that the owners approved.

- **The voters sign a statement** for each current version with an attachment: the network, the manifest version,
  the document, the hash of the version, the hour. The form and the checks are the statement of the credential key
  (ADR-0078): a voter signs only for its own state; each node keeps the newest statement.
- **The agent checks**, before a frontend gets an attachment: the signatures of more than half of the voters of its
  newest manifest, the hash of the version, and the check of §3.3 again, with the same code and the zone of its
  verified configuration. The fixed text of §5 comes from the parse of the agent.
- **The frontends get an attachment only from the agent** (a call of the agent socket; the Android core through
  its agent), never directly from a node. Without a valid statement, no frontend shows or saves the attachment; the
  message says why. The text of the document comes as today.
- A device that is not joined gets no attachment: the join flow and the edge show no announcements.

## 4. The publication

- `magrathea admin consent put -type announcement -title … -text-file … -attach ca-certificate=<file.pem>` (`-attach`
  can repeat; `-attach-label` gives the label). The web GUI has a file field; the TUI has a field for the path. MCP
  can propose a document with an attachment (a person approves it, plan 55 §3).
- **The risk class (question 506).** `PutDocument` with an attachment of the type `ca-certificate` is high, and
  only owners approve it (the rule of plan 47 §3.5, as a debug grant). The reason: the users will put a trust anchor
  on their devices because of it.
- The review of the change set shows the parsed certificate: the subject, the SHA-256 fingerprint, the validity, the
  permitted names and addresses, and whether the certificate signed itself. The frontend of the admin shows what the
  state machine parsed, not its own parse.
- `RetireDocument` ends the display. It does not remove a certificate from a device. The text of the admin must say
  how the user removes it; the model text has it.

## 5. The frontends of the user

All frontends show, for each attachment: the label, the type, and the parsed fields of §4 (the fingerprint in
full). Below them a fixed text of Magrathea, not of the admin:

> A device that trusts this certificate accepts the web sites of `<permitted names>` that the admins of this network
> make. The certificate is not valid for other web sites. Magrathea does not install it. Trust it only for web
> sites, and remove it when you leave the network.

| Frontend | Save |
|----------|------|
| CLI | `magrathea consent save <document> [-n <number>] -o <file>`; it does not replace a file |
| TUI | the key `s` on the attachment; it asks for the path |
| web GUI | a download: `Content-Disposition: attachment`, `application/octet-stream`, `nosniff` (the browser must not open an import dialog) |
| tray | the notice opens the page of the web GUI, as today |
| Android | only when the matrix of §5.1 permits it: "Save" with the file dialog of the system |
| MCP | the fields and the fingerprint, read-only |

- The file name comes from the frontend: `<network name>-ca-<first 8 characters of the fingerprint>.crt`, PEM.
- The text of the admin tells the user what to do with the file on each platform. The documentation has a model
  text for each platform, and for Firefox (it has its own trust store on some platforms). The model text tells the
  user to select only the trust for web sites where the platform asks.
- The acceptance stays "I have read it". Magrathea does not know whether a device trusts the certificate.

### 5.1 The platform matrix (question 510)

Step (a) has a test of each platform and browser that Magrathea supports, with a root of §3.3 in the trust store of
a user: a certificate for a name outside the zone, for an IP address outside the overlay, with the name only in the
common name, and a certificate for another use. The test is by hand where no VM has the platform; the documentation
has the table with the versions and the date.

- The result of step (a) (the spike ca-trust, 2026-12-19; `plans/spikes/ca-trust.md`):

  | Platform | Tested | Limits enforced | Save |
  |----------|--------|-----------------|------|
  | Linux | OpenSSL 3.5.9, curl 8.23.0, GnuTLS 3.8.14, Firefox 162.0 (NSS 3.125.1), Chromium 159, Go | yes | yes |
  | Windows 11 | Schannel, curl.exe, Edge, the chain for code signing | yes | yes |
  | macOS 27.2.1 | Security.framework (the engine of Safari); the browsers and the trust setting "SSL" not tested (no test by hand, the owner 2026-12-19) | yes for TLS; code signing only with the trust setting "SSL" (not tested) | yes |
  | Android 13 | the trust manager of the platform, the root in the store of the user | no: the name constraints are not applied | no |
  | OpenBSD, FreeBSD | not tested | unknown | no |

  - GnuTLS and Windows check a common name of free text against the DNS constraints: a leaf has no common name, or
    a name in the zone (the recipe of plan 59 §6.2 and the model texts).
  - Windows (Schannel) does not match a host of an IP address with the IP address of a leaf, with any CA: a web site
    of the overlay has a DNS name.
  - The model text for macOS tells the user to set the trust "Secure Sockets Layer (SSL)" only.
- **A platform that does not enforce the limits gets no "save".** The frontend there shows the fields and this
  text: "On this platform, a certificate of this kind is not limited to the web sites of the network. Magrathea does
  not offer it here." The admin uses the device management for these devices, or a public CA (plan 59 §6.1).
- The table is in the binary (the platform, not the browser: a frontend does not know the browser). The
  documentation names the browsers that are different.

## 6. Security

| Attacker (plan 39) | Attack | Control | What stays |
|--------------------|--------|---------|------------|
| A5, an admin | a root certificate to read the traffic of the users to the internet | the limits, checked by the state machine and by the agent; only owners approve; no "save" where the platform does not enforce them | a client program that ignores the limits on a platform that enforces them |
| A5, an admin | a root for the signature of programs or mail | the extended key usage `serverAuth` only | a client that ignores it |
| A5, an admin | a harmful file to all users | the fixed list of types; the strict reader; no file name of the admin; no frontend opens it | – |
| A5, an admin | a certificate as PEM in the text of an announcement (class medium, no check) | none in the state machine. The documentation of the users says: a certificate of the network is always an attachment with the text of Magrathea | a user who follows the text |
| A6, one server node | another certificate than the approved one | the statement of the voters; the agent checks the certificate again (§3.4) | a majority of the voters |
| a person with the key of the CA | certificates for names of the zone | the limits; the root offline (plan 59 §6.2); the rotation is a new version | until each user removed the old root |
| any | a certificate that two nodes read differently | the own reader, the list of extensions, the corpus, the fuzz target, the gate | – |
| any | a subject that copies the name of a known CA, or control characters | the text check; the frontends show the fingerprint and the permitted names first | a user who reads only the name |

- The owners of a network with such a document can make web sites in the zone that the devices accept. They could
  already change the names of the zone and the policy; the new part is that a browser shows no warning.
- A refusal of PEM in the text of a document is not in this plan: another encoding or a link in the text gives the
  same result, and the refusal would look like a control.
- **A device that left the network keeps the root.** Outside the overlay, the local network answers for the names
  of the zone. A person with the key of the CA on the same local network (a former admin, a reader of a Secret of a
  cluster) can then show a web site of the zone with a valid certificate, and get cookies and passwords that the
  browser has for it. Thus the removal is necessary; the fixed text and "Forget network" (plan 41) say it.

## 7. Compatibility and the gate

- The feature gate `consent/attachments-1` (plan 23): `PutDocument` with an attachment needs it. The statement of
  the voters needs voters with this release, as ADR-0078.
- An older agent computes the hash without the attachments and refuses the version. Thus the server node does not
  put a version with attachments into the notices of a host with an older agent; the view of the admins shows these
  devices as "not applicable (the version of the agent)". The same rule as the generators of plan 47 §11.
- A migration adds the table of the attachments.
- The network document (plan 43) has the object type `documents`. A document there gets the key `attachments`: the
  type, the label and, for `ca-certificate`, the PEM text. A document with the key needs the gate.

## 8. Tests

- Unit tests: the limits (the number, the size, the label); each rule of §3.3 with a certificate that breaks only
  this rule; the corpus (also certificates that `crypto/x509` of two Go versions reads differently); the hash with
  and without attachments; the statement (too few voters, an old hour, another hash, another network); the agent
  refuses a certificate that a node gives with a correct hash but without the limits; an older agent; a required
  announcement with an attachment; the risk class and the owner rule; the file name; the download headers of the
  web GUI; `consent save` does not replace a file; no "save" on a platform of the table.
- A fuzz target for the reader of a CA certificate.
- The VM test `consent` gets a case: an announcement with a root certificate; a user saves it with the CLI; `curl
  --cacert` with the file accepts a server of the zone and refuses a server with a name outside the zone; a node
  that gives another certificate gets a refusal of the agent.
- The platform matrix of §5.1. Android: the Go core test, and the save dialog by hand on a phone when the matrix
  permits it.

## 9. Documentation

- `doc/admin/consent.md`: attachments, the type, the limits of a CA certificate, the risk class, the model text, the
  platform table.
- `doc/admin/https.md` (plan 59): the link from the recipe.
- `doc/user/`: how to save an attachment in each frontend, what the fixed text means, how to remove the root, and
  that a certificate of the network is always an attachment.

## 10. Steps

- (a) The platform matrix (§5.1), before the other steps: its result can change §5.
- (b) The state: attachments, the reader of `ca-certificate`, the gate, the migration, the review; the statement of
  the voters and the check of the agent; the CLI of both sides.
- (c) The frontends: the TUI, the web GUI, the Android app, MCP; the tray needs no change.
- (d) The VM test, the documentation.

Steps (a) to (d) are done (2026-12-19). The technical defaults of the code (decided by the agent):

- **The reader** (`internal/cacert`): the key usage has `keyCertSign` and, if there, only `cRLSign`; RSA-PSS is
  refused (its parameters can name SHA-1); the point of an ECDSA key must be on the curve (the first fuzz run found
  it). The documentation has the command of `openssl` for a root; `step` is not in it (not tested).
- **One statement for all versions** (`internal/attstmt`, the purpose `attachments`, the cluster protocol
  `magrathea-attach/1`): the body has the SHA-256 of the sorted hashes of the current versions with attachments, not
  one statement for each version. The node gives the set with the statement (`GetAttachmentStatement`); the agent
  compares the set with the hash of the statement. Without attachments in the state there is no statement.
- **The way to the frontend:** the frontend gets the document from a node as before and gives it to the agent
  (`CheckAttachment` on the agent socket). The agent checks the hash of the version, the statement, the hash in the
  set, and the certificate again: the zone of its verified configuration and the overlay ranges of its host
  certificate. The frontends show and save only the answer of the agent (the parsed fields, the PEM, the file name).
- **An older agent:** the agent of release 0.51 reports the capability `device/consent-attachments`; a device without
  it does not get a version with attachments. The view of the admins shows its user as "waiting" (an announcement
  with an attachment is never required); there is no state "not applicable".
- **§7 corrected:** the network document (plan 43) has no object type for documents, so it gets no key
  `attachments`.
- **The VM test** `consent` has the case of §8 without "a node that gives another certificate": the unit test
  `TestVerifyAttachment` of the agent has it (another certificate with its own hash, a set that the voters did not
  sign, no statement, another zone).

## 11. The security review of 2026-12-18 and the questions

A Fable agent reviewed the design of commit 6a629030 (R-01 to R-20; the findings of plan 59 are in its §12). The
corrections are in the text above.

| Finding | Correction |
|---------|------------|
| R-01 (high): one compromised node gives a user another root, with the fixed text of Magrathea | the statement of the voters, the check of the agent, attachments only through the agent, not in the join flow (§3.1, §3.4); question 509 |
| R-03 (high): not each client enforces the name constraints of a root that a user installed | the platform matrix as the first step; no "save" on a platform that fails; the conflict with ADR-0014 (§3.3, §5.1); question 510 |
| R-04 (high): a root without an extended key usage; name types without a constraint | `serverAuth` only, mandatory; only DNS and IP constraints; the form of a DNS constraint (§3.3) |
| R-12: the same result on all nodes had no method | an own strict reader, a list of extensions, no `crypto/x509` in the state machine (§3.3) |
| R-13: PEM in the text of an announcement | not refused, with the reason; the documentation of the users (§6) |
| R-15: the zone can be a public suffix | two or more labels; the warning; the names in the fixed text (§3.3). No public suffix list |
| R-16: "harmless outside the overlay" was wrong | §6; the removal is necessary |
| R-19: the subject is a text of the admin | the text check, the string types (§3.3) |

Decided (the owner, 2026-12-18): 503 (the root certificate goes to the users as an attachment of a document; no
installation by the agent), 504 (typed attachments), 505 (the limits of a CA certificate), 506 (only owners
approve), 508 (release 0.51, with plan 59). After the review (the owner, 2026-12-18): 509 (the statement of the
voters and the check of the agent), 510 (no "save" on a platform that does not enforce the limits). No open
question.

## 12. Related

- ADR-0092 (this design), ADR-0014, ADR-0077 (plan 47), ADR-0078 (the statement of the voters).
- Plan 59 §6. IDEA-0052 (the agent installs a root).
