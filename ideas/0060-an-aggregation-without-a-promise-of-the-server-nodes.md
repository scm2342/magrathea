# IDEA-0060: An aggregation of the reports without a promise of the server nodes

- Status: New
- Date: 2026-12-23
- Related ADRs: ADR-0096 (the level `anonymous` is a promise of the server nodes), ADR-0014 (security does not depend
  on the client)

## Idea

The devices send the values of an `anonymous` class so that the server nodes can add them but can not read the value
of one device: for example secret sharing between two server nodes of different operators, or a protocol of the kind
of Prio. The server nodes then see only the sums of a cell, and the minimum group size is a property of the protocol.

## Reason

In plan 65 the device sends its `anonymous` values with its identity to a node, and the nodes promise to keep only
the aggregates. A compromised node (A6) can keep the values of each device. The generated text must say that the
anonymity is a promise.

## Notes

- Needs at least two parties that do not work together; in a network of one operator this is not true.
- A large cost: new cryptography (ADR-0094 is the other cryptography work), the histograms of plan 65 §3.2 as shares.
- Not before the reports of plan 65 operate and show a need.
