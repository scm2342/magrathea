# IDEA-0046: Hosted server nodes and a hosted edge for other organizations

- Status: Parked
- Date: 2026-12-13
- Related ADRs: ADR-0024 (adds a rule: no function depends on a hosted service, and no function is only in it),
  ADR-0042 and ADR-0052 (make it easier: a provider with a minority of the nodes is a contained party), ADR-0054
  (makes the edge easy to host; its accepted risks assume that the operator is the organization), ADR-0002 (the
  secure variant is the default of an offer)
- Also related: IDEA-0005 (an operator that makes one edge for each organization), IDEA-0047 (one cluster for many
  tenants: the other way to the same aim), plan 01 (the non-goal "not a multi-tenant SaaS" stays: one instance for
  each customer), plan 39 (the attackers A6 and A8 are the model of the provider)

## Idea

A provider (a person, or an organization that could be made for this purpose) operates server nodes and, as an
option, the edge and an IdP for other organizations. The aim is to recover the costs. Magrathea stays free and
open: each person can make the same offer with the same software.

Each customer has its own network and its own instances (a server, a signer and Nebula for each node). Three
variants, from the least trust to the most:

| Variant | The provider is | Notes |
|---------|-----------------|-------|
| The edge only | the operator of the edge (A8) | no secret of a network; trusted for the SCIM tokens, the passkey origin and the landing page |
| A minority of the nodes (one voter, or non-voters that are not credential nodes) | one server node (A6) | the default of an offer: the provider can read the state and can delay answers, but can not issue certificates |
| All nodes | the majority of the voters | full trust: the provider can issue certificates; an offline root at the customer limits only the changes of the nodes |

## Reason

Many small organizations and persons have no host with a public address and a good uptime. A node of a provider
gives them a lighthouse and a relay. With a minority of the nodes, the provider does not get the control of the
network: this is a property that other hosted overlay networks do not have.

## Notes

- Not checked: voters of the customer behind a NAT, with only the node of the provider on a public address.
- The software for the offer is a separate program (it can be open too): the sign-up, the instances, the
  upgrades, the monitoring, the backups (plan 44), the metering of the relay traffic.
- The first admin: a procedure in which the provider never has the first admin credential or the root key. Not
  checked how far the first node of today is from this.
- The way out: the customer adds its own nodes and removes the nodes of the provider (the commands exist). No
  lock-in.
- Isolation: one VM for each customer is the strong variant. Containers on one host are cheaper, but all CA keys
  are then behind one kernel. The ports of a node are settings, thus many instances can use one address.
- No exit nodes on hosted nodes: the provider would carry the internet traffic of the customers and get the abuse
  reports.
- The edge: one instance for each organization (question 199). The host name is in the domain of the customer (a
  CNAME to the provider). Host names below one domain of the provider have one registrable domain (a risk for the
  RP ID of the passkeys), and the passkeys break when the customer leaves. Question 198 accepted the passkey origin
  because the operator is the organization: an offer needs a new statement of this risk.
- A hosted IdP (for example Keycloak) is the most expensive part to operate, and it adds trust: the IdP decides
  who a user is (A9). An organization that wants single sign-on has an IdP in most cases; the others use the local
  users. If offered: one instance for each customer, and identity rules that require an approval.
- Outside the software: the legal form and the taxes, the terms and a limit of the liability, a data processing
  agreement (the state has personal data), the telecommunications law of the country, the handling of abuse and of
  incidents. The outage budget (ADR-0007) helps a small provider: the overlay runs while the management is down.
- The time: after the soft release (plan 48). The README says that Magrathea is early software.
