# IDEA-0047: One cluster for many tenants, with shared lighthouses

- Status: Parked
- Date: 2026-12-13
- Related ADRs: ADR-0006 (one CA for each node: with tenants, one CA for each node and each tenant), ADR-0027
  (accepts the leak of the lighthouse queries: with tenants, the leak goes across tenants), ADR-0042 and ADR-0052
  (make it possible that no single operator can issue certificates), ADR-0024 (adds a rule: Magrathea must not
  depend on such a cluster), ADR-0014 (each tenant rule is enforced on the nodes and on the host that receives)
- Also related: plan 01 (blocks it: the non-goal "Magrathea is not a multi-tenant SaaS"; this idea needs a new ADR
  and the agreement of the owner), IDEA-0003 (the group check of the lighthouse queries: more important here),
  IDEA-0004 (the same mechanism: Nebula CA constraints), IDEA-0046 (one instance for each customer: possible with
  the code of today)

## Idea

One cluster serves many tenants. Independent operators each operate one or more of its server nodes, which are
also the shared lighthouses and relays. An operator can be a person, or an organization without profit that is
made for this purpose. A tenant admin manages only the network of the tenant.

The rule between tenants: a tenant can permit traffic from the devices of another tenant to its own devices. A
tenant can not make another tenant permit its traffic.

- A rule belongs to one tenant. Its destination is only the devices of this tenant. Its source can be a group of
  another tenant (for example `acme/engineers`).
- A tenant admin puts only the devices of the tenant into the groups of the tenant.
- Nebula applies the firewall on the host that receives, with the groups in the certificate of the sender. Thus
  tenant A decides who reaches A, and tenant B decides who is in the groups of B. With strict outbound, B also
  decides if its devices can go to A.

Two ways to make the boundary:

| | Group prefix `tenant/group`, one set of CAs | One CA for each tenant, rules pinned to the CA |
|---|---|---|
| The boundary is enforced by | a check of the name in the state machine and in the signer | Nebula on each host (the CA in the rule, the trust bundle) |
| An error in the check | goes across tenants | stays in the tenant |
| Traffic between tenants | each two hosts can make a handshake; the firewall drops | a peering: the two tenants trust the CA of the other; then the rules of the receiver decide |
| A false address | the check again | the CA of a tenant is limited to the prefix of the tenant |

The recommendation is one CA for each tenant; the prefix is then only the shown name. Neither way protects a
tenant against the operators: the signers on the nodes have the CA keys.

## Reason

A person or a small organization gets a network without a server of its own. The costs of the lighthouses and the
relays are shared. With voters of different operators, no single operator can issue certificates (the signer needs
the entitlements of a majority of the voters, ADR-0052).

## Notes

- A spike must check the assumptions about Nebula: a CA that is limited to networks and groups, a firewall rule
  that is pinned to a CA, and a lighthouse for hosts of different CAs.
- One certificate for each lighthouse: a Nebula instance has one certificate. The lighthouses need an
  infrastructure CA that each tenant trusts, and no rule of a tenant gives a right to it.
- One address space: the overlay addresses are unique across all tenants. The operator gives each tenant a prefix
  (easy with IPv6). A tenant does not select its own CIDR.
- The leak: a lighthouse answers the queries of each peer. Tenant A can learn the underlay addresses of the hosts
  of tenant B. The fix is IDEA-0003 (upstream Nebula).
- The relays carry only encrypted traffic. The risks are the costs of the bandwidth and one tenant that uses too
  much: quotas for each tenant.
- Raft is not Byzantine fault tolerant. The containment (ADR-0042, ADR-0043, ADR-0052) is for one bad node; a
  majority of the voters is trusted.
- Each node has the full state in clear: each operator sees the users, the e-mail addresses and the presence of
  each tenant, and a credential node sees the passwords at a login. Tenants use OIDC or passkeys. The operators
  need an agreement about the personal data.
- The size of the change: the tenant is a new layer above almost each object (roles, change sets and approvals,
  the audit log, DNS zones, routes, IdPs, quotas, backups) and in all frontends. The settings of the cluster (the
  nodes, the voters, the feature gate, the upgrades) go to an operator role that a tenant admin never has.
- The trust anchor: the network fingerprint and the manifest chain belong to the shared cluster. A tenant can not
  leave with its network (IDEA-0046 has a way out).
- The effect of a fault: an error in the state machine, or a cluster without quorum, hits all tenants at the same
  time.
- The first step without this idea: operators run a minority of the nodes of single-tenant networks (IDEA-0046).
