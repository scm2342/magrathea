# ADR-0092: Typed attachments of documents; a CA certificate only for the zone

- Status: Proposed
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
   and refuses all other content. There is no type for a file without a known format (question 504, open).
3. The first type is `ca-certificate`. The state machine accepts it only with critical name constraints: the DNS
   names only in the zone of the network, the IP addresses only in the overlay ranges or none (question 505, open).
4. A document with a CA certificate is of the risk class high, and only owners approve it (question 506, open).
5. The frontends show the parsed fields and a fixed text of Magrathea, and they save the file with a name that
   they make. No frontend opens or installs an attachment. The agent does not change a trust store.

## Consequences

- Advantages: the root certificate reaches the users through a channel that the nodes sign; the admins see who got
  it; a rotation is a new version; Magrathea can not become a tool for the inspection of TLS to the internet.
- Disadvantages: a parser of X.509 in the state machine, which must give the same result on all nodes; the save
  function in each frontend; the user installs the certificate by hand; an older agent does not get such a document.
- A root certificate without name constraints can not go through this channel. The admin distributes such a root
  with another tool.
- Security (plan 39): A5 (an admin) can not send a harmful file, and can not send a root for names outside the
  zone. With the approval of the owners, the admins can make web sites in the zone that the browsers accept without
  a warning. A person with the key of the CA has the same power until each user removed the root.
- Conflict of security and ease of use (ADR-0002): the refusal of a root without limits. The secure option is the
  only option here; the admin has other tools for another root.

## Related ideas

- IDEA-0052 (the agent installs a root certificate): easier in the technique (the checked certificate is in the
  state), but this decision says that the agent does not install it. The idea needs a new decision.
- IDEA-0051 (names of a public domain in the overlay): no change; with a public CA, no root goes to the devices.
- IDEA-0038 (consent and acknowledgement documents): no change; the idea is promoted (plan 47).
