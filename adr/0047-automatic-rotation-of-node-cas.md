# ADR-0047: The automatic rotation of the CA of a server node

- Status: Accepted
- Date: 2026-11-28

## Context

The CA of a server node lives 2 years. Question 51 and plan 08 (G7, item 2) decided: the node starts the rotation 6
months before the end; the new CA is in the CA bundle one lifetime L before the node signs with it; L is the largest
lifetime of all profiles. Finding F11 of the security review (plan 30) showed that Magrathea has no rotation: a node
must be replaced before the end of its CA. A manifest change needs the signatures of a majority of the voters, or of
the offline root (ADR-0044); a node is not a user and can not make a change set.

## Decision

- A manifest node has a second CA certificate, `next_ca_certificate`. The CA bundles of the devices and of the
  nodes contain both CAs of each node. An expired CA can stay in a bundle: Nebula ignores it with a warning, and a
  bundle without a filter by time is the same on each host, also when the clocks are different.
- 180 days before the end of its newest CA, the node makes a new CA key on its host and sends the node command
  `ProposeCARotation` with the next manifest: in its node, the next CA becomes the current CA (when there is one) and
  the new CA becomes the next CA. The state machine checks the edit, the new CA, and that the CA that leaves the
  manifest has expired: a CA leaves only when no valid certificate of it can exist.
- Without an offline root, each voter signs the proposed manifest automatically (`SignCARotation`), as in the
  signature round of plan 23; with a majority, the state machine accepts it. With an offline root, the root must
  sign: `magrathea admin node rotate-ca <node>` (a change set, operation 44 `ApproveCARotation`, risk high), and node
  list and the metrics warn until it is signed.
- The node signs with the next CA only when L has passed since the state machine accepted the manifest (the time of
  the entry, in `node_cas.since_ms`). L is the largest lifetime of a certificate in the network: of the profiles
  (plan 08 G4), of the unmanaged devices (ADR-0036) and of the node certificates (30 days). After L, each host that
  still has a valid certificate renewed at least once and got the CA bundle with the new CA.
- One manifest change for each rotation: there is no second change to remove the old CA. The next rotation removes
  it, 18 months later, when it has expired.

## Consequences

- A node with an expiring CA needs no admin in a network without an offline root. With an offline root, the admin
  has 180 days to sign; after the end of the old CA, the node issues no certificates until the root signs (the
  other nodes continue).
- An expired CA stays in the manifest and in the bundles until the next rotation (Nebula logs a warning).
- The manifest format has a new field (an older agent ignores the next CA; an agent of release 0.14 or newer is
  necessary for the overlap). The commands are behind the feature gate.
- Plans 08, 16, 30 and the documentation of the server nodes follow. Supersedes nothing: it implements question 51.

## Related ideas

None.
