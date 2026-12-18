# ADR-0092: Typed attachments of documents; a CA certificate only for the zone

- Status: Accepted (the owner, 2026-12-18)
- Date: 2026-12-18

## Context

The web sites of the overlay can have certificates of a private CA (ADR-0091). The devices must trust its root
certificate. The owner does not want Magrathea to change the trust store of a device: that is not a function of a
virtual network (question 503). A document of plan 47 already reaches the right users with a notice and a read
receipt, so the root certificate can be an attachment of a document.

ADR-0077 and plan 47 keep active content out of a document: plain text, no links. A file of any type breaks this.
A root certificate is also a strong object: a device that trusts it accepts each certificate that it signs.

## Decision

1. A version of a document can have attachments. The hash of the version covers them.
2. The types of attachments are a fixed list in the binary. The state machine parses each attachment by its type
   and refuses all other content. There is no type for a file without a known format (question 504).
3. The first type is `ca-certificate`. The state machine accepts it only with critical name constraints (the DNS
   names only in the zone of the network, the IP addresses only in the overlay ranges or none; question 505), with
   the extended key usage `serverAuth` only, and only when the zone has two or more labels. The check is an own
   strict reader; it does not depend on the Go version of a node.
4. A document with a CA certificate is of the risk class high, and only owners approve it (question 506).
5. The voters sign a statement of each version with an attachment, as ADR-0078. The agent checks the statement and
   the certificate again. The frontends get an attachment only from the agent (question 509).
6. The frontends show the parsed fields and a fixed text of Magrathea, and they save the file with a name that
   they make. No frontend opens or installs an attachment. The agent does not change a trust store.
7. A frontend offers "save" only on a platform where a test showed that the platform enforces the limits of such
   a root (question 510).

## Consequences

- Advantages: the root certificate reaches the users through a channel that a majority of the voters signs; the
  admins see who got it; a rotation is a new version.
- Disadvantages: a reader of X.509 in the state machine; a new statement of the voters; the save function in each
  frontend; the user installs the certificate by hand; an older agent does not get such a document; a platform
  without the enforcement gets nothing from this function.
- A root certificate without the limits can not go through this channel. The admin distributes such a root with
  another tool.
- **Conflict with ADR-0014.** The state machine checks that the certificate has the limits. The TLS library of the
  device enforces them, and RFC 5280 permits a client to ignore the constraints of a trust anchor. Thus the limit
  of the damage depends on the client. The platform test and the rule of decision 7 reduce the conflict; they do
  not remove it (a program with its own TLS library on a tested platform).
- Security (plan 39): A5 (an admin) can not send a harmful file, and can not send a root for other names or other
  uses. A5 can still put a certificate as text into an announcement; nothing checks that text. A6 (one node) can
  not give a user another certificate. With the approval of the owners, the admins can make web sites in the zone
  that the browsers accept without a warning. A person with the key of the CA has the same power until each user
  removed the root, also outside the overlay on the same local network.
- Conflict of security and ease of use (ADR-0002): the refusal of a root without limits, and no "save" on some
  platforms. The secure option is the only option here; the admin has other tools.
- The design had a security review on 2026-12-18 (plan 60 §11).

## Related ideas

- IDEA-0052 (the agent installs a root certificate): easier in the technique (the checked certificate is in the
  state), but this decision says that the agent does not install it. The idea needs a new decision.
- IDEA-0051 (names of a public domain in the overlay): no change; with a public CA, no root goes to the devices.
- IDEA-0038 (consent and acknowledgement documents): no change; the idea is promoted (plan 47).
- IDEA-0055 (X.509 client certificates for services): no change; a client CA is not a root that a device trusts.
