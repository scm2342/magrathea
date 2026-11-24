# Spike: raftcluster

- Date: 2026-11-24
- Nebula version: not used (hashicorp/raft v1.8.0, Go 1.27.4)
- Test: `spikes/raftcluster` (`go test -v` in the devshell; a separate Go module, not in `check`)

## Question

Does hashicorp/raft operate between server nodes over mutual TLS on the API port, split by ALPN, with pinned
node keys and node IDs as Raft addresses, also for a partition, the loss of 2 of 3 voters and a new node that
needs a snapshot (plan 23)?

## Method

Four nodes in one process, each with a TLS listener on loopback. A connection with the ALPN protocol
`magrathea-raft/1` goes to the Raft `NetworkTransport` (a `StreamLayer`); all other connections go to an HTTP
server (the API). Both sides need a certificate whose SPKI hash is in the "manifest" of the test (mutual TLS with
pins). Raft addresses are the node IDs; a `ServerAddressProvider` resolves them. A fault switch in each stream
layer refuses and closes the connections to selected nodes (a partition). The FSM adds numbers; the snapshot is
its state. Timeouts: 300 ms (the test), a snapshot after 20 entries, 5 trailing logs.

## Result

| Check | Result |
|-------|--------|
| R1 bootstrap one voter, `AddVoter` two more; 10 entries replicate | works (leader after about 0.4 s) |
| R2 HTTP on the same TLS port (ALPN `http/1.1`) | works |
| R3 a client certificate that is not in the manifest | refused |
| R4 the leader loses its connections | a new leader after about 0.4 s; writes continue |
| R5 partition 2/1 | the majority writes; the minority refuses writes; after the repair, it catches up |
| R7 a new non-voter after a snapshot (the old log is gone) | it gets the snapshot and the log after it |
| R6 loss of 2 of 3 voters | no writes; `raft.RecoverCluster` with the survivor alone makes writes possible again, with its state |

The spike passed three times in a row.

## Decision

- The design of plan 23 is possible: Raft and the API share the TLS port by ALPN; mutual TLS with the pins of the
  manifest authenticates the nodes; node IDs stay the Raft addresses (07).
- `server recover --from-local` can use `raft.RecoverCluster` with a configuration of only the local node
  (08 G8).
- Not covered here (VM tests in step 0.6i): real networks and Nebula between nodes, the fallback to the public
  endpoint, the SQLite snapshot of Magrathea.

## Effect on ADRs and ideas

None.
