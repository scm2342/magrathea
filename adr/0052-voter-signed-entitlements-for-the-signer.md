# ADR-0052: The signer issues only certificates with an entitlement that the voters signed

- Status: Accepted
- Date: 2026-11-29

## Context

The security review of 2026-11-29 (S-01, question 177): the signer process of a server node (ADR-0049) issues each
certificate that its server process asks for. An attacker who controls the process `magrathea server` of one node
can thus get a certificate for each device name, address and group, and pass each rule of the policy; all devices
trust the CA of each node (ADR-0006). The signer can not use the state of its own node as the proof: the server
process of the same node writes it. The manifest chain is a trust anchor that the server can not change: it is
signed by the offline root, or by a majority of the voters (ADR-0035, ADR-0048). Question 178 decided the design.

## Decision

- **Entitlements.** For each device and each server node, the state has an entitlement: the ID, the name, the
  overlay addresses, the unsafe networks, the groups and the Nebula public key (which came into the state with a
  proof of the device: the enrollment or a key rotation). After a change is committed, each voter signs the new
  entitlements with its vote key; the signed entitlements are in the state. The signer issues a certificate only
  with an entitlement that a majority of the voters of the current manifest signed, and only with its content.
- **Renewals need no quorum.** An entitlement stays valid until a newer one replaces it; a renewal uses the
  existing one. A new device or a change of groups waits for the signatures of the voters (some seconds).
- **Enrollment without quorum** (plan 07): the voters also sign each profile token (its profile and groups) and the
  IP pool lease of each node. Without quorum, the signer of a node issues for a new device only with the proof of
  the token (the device knows the token secret, F21) and an address from the lease of its node.
- **Detection (S-01a).** The signer numbers each certificate and signs the line of its issue log; the server
  replicates the signed lines; the state machine of each node reports a gap in the numbers as an anomaly (a metric,
  an audit event), and an alert comes when a node issues nothing while its devices renew elsewhere.
- **The switch.** On for each network when all nodes have release 0.18 (behind the feature gate); an admin can turn
  it off (a critical change). The secure option is the default (ADR-0002).

## Consequences

- One compromised server process can no longer mint certificates for devices, addresses or groups that the state
  does not give, and a certificate that it issues outside the log shows as a gap.
- The protection needs two or more voters: with one voter, that node is the majority. The documentation and
  `node list` say it.
- An attacker with root on a server node (the signer user, the key) is not stopped; this is a limit of each CA.
- A short wait for new grants; renewals and enrollments with profile tokens work without quorum as before.
- The signer needs the manifest chain and the network fingerprint, and verifies signatures of the voters.
- Plans 07, 23 and 30 follow; IDEA-0004 (constrained node CAs) stays an idea.

## Related ideas

IDEA-0004 (constrained node CAs) is related: Nebula CA constraints would add a second, weaker limit.

IDEA-0021 (voter-signed entitlements of OIDC users) adds a kind of entitlement: a new OIDC device without quorum.

IDEA-0046 (hosted server nodes for other organizations) and IDEA-0047 (one cluster for many tenants) are easier:
a provider or an operator with a minority of the voters can not issue certificates.

IDEA-0054 (services of a device without Kubernetes) and IDEA-0055 (X.509 client certificates for services) each add
a kind of entitlement: a publication of a host, and a client certificate for a service.
