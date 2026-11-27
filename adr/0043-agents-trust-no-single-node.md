# ADR-0043: An agent trusts no single node for its configuration and its manifest

- Status: Accepted
- Date: 2026-11-27

## Context

The security review of release 0.11.0 (findings F06, F09 and F28, plan 30) showed: an agent applies the
configuration bundle that one node sends; only the TLS pin of that node authenticates it. The bundle has no limits
(each Nebula setting, the DNS zone, the routes), an older bundle can replace a newer one, and the CA bundle comes
from the node, not from the signed manifest. The agent keeps the endpoints of its join descriptor, prefers the last
node that answered, and learns new manifests only from it. A manifest has no freshness. Thus one compromised (or
removed) node controls its agents. ADR-0027 (item 1) promises that one compromised node is contained.

## Decision

- **Local checks** (each agent): the agent makes `nebula.yml` from a typed allowlist of the settings of the bundle
  (the firewall rules, the routes of the settings, the lighthouses, the relays, the DNS of the zone of the network);
  other Nebula keys are refused. A bundle with a lower configuration version than the applied one is refused. The
  CA bundle comes from the signed manifest.
- **Agreement** (question 148): with two or more nodes in the manifest, the agent applies a new compiled
  configuration only when a second node gives the same hash of it. The compiled configuration of a host is the same
  on each node (the compiler is deterministic, plan 17). Without the agreement, the agent keeps the current
  configuration; Nebula continues (ADR-0007, the outage budget). The certificates are not part of the hash: each
  node signs with its own CA. The admin can turn the agreement off for the network (a setting, risk critical).
- **Manifest** (question 149): the agent asks two nodes for the newest manifest and takes the highest valid
  version. It drops the endpoints of its join descriptor that are not in the current manifest.
- **Freshness**: each hour, each voter signs a statement "manifest version N is current at time T"; a statement is
  valid with the signatures of a majority of the voters of version N. A node serves the newest statement with the
  manifest. When the newest statement of an agent is older than 7 days, the agent asks each node of the manifest and
  alerts (the posture report, the status).

## Consequences

- One compromised node can not change the firewall rules or the Nebula settings of its agents alone, and a removed
  node loses its agents within 7 days at most. A majority of compromised voters still can (as with all Raft
  decisions).
- A cost in availability (ADR-0002: security first): when only one node is reachable, an agent keeps its current
  configuration until a second node answers. The renewal of the certificates is not affected.
- Each agent asks two nodes: twice the requests of the configuration check (small: a hash).
- Plans 18 (the agent), 23 (the cluster) and 30 (release 0.14) follow.

## Related ideas

None.
