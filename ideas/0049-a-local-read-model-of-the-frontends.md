# IDEA-0049: A local read model for the frontends on a slow link

- Status: New
- Date: 2026-12-17
- Related ADRs: ADR-0014 (the read model only shows data; it is not a security control), ADR-0021 (a change set
  has a base revision: the server refuses a change that was made on old data), ADR-0025 (the read model is in the
  same binary as the frontends; it does not change this decision), ADR-0002 (ease of use against more data at rest
  on the device)

## Idea

The frontends on a device (the web GUI, the TUI, MCP, the tray) read the data of the network from a local read model
and not with a call to a server node for each page. There are two steps:

1. **The last answer at once.** The local backend of the frontends keeps the last answer of each read call. A page
   shows it immediately, with its age ("data from 40 s ago"), and asks the server node again in the background. When
   the new answer arrives, the page shows it.
2. **A view that the changes keep up to date.** The agent subscribes to the changes of the state after a Raft index
   (as `WatchConfig` does for the configuration of the device). It keeps a view in memory, and all frontends read
   from it. Only the changes cross the network.

Writes do not change: a change set, the step-up and the approvals go to a server node as before.

## Reason

The field observation of 2026-12-17: a large upload filled the uplink of the device. The round trip to the server
node and to hosts outside the overlay was 1.0 s to 1.5 s, because of the queue in the uplink. Calls that the agent
answered took 6 ms to 21 ms. Calls that a server node answered took 3.6 s (`list_server_nodes`) and 5.7 s
(`list_devices`). The web GUI was slow on each page.

Each call to a server node uses a new HTTP client and closes its connection at the end (`internal/devclient`,
`internal/agent`; plan 30, S-04 and release 0.17.2). Thus each call needs a TCP and a TLS handshake: at least three
round trips. On a slow or congested link (a mobile network, a conference network, plan 49), each round trip costs
much time.

## Notes

- Measure first. Count the round trips of one page of the web GUI (the calls of the page, one after the other or at
  the same time, and the handshakes of each call). Fewer calls for each page, or calls at the same time, can give a
  large part of the gain with little work.
- The connection for each call is a decision of release 0.17.2: one shared transport for all clients made dials of
  the agent hang (plan 30). A connection that stays open for the read model must not bring back this problem, and
  must stay in the limits of S-04 (connections and long-polls for each source).
- Old data: each page shows the age of its data. A stale view has a clear state, as `max_replica_staleness` on the
  server nodes (refer to 08). An admin must not decide on old data without a sign of it. A change set already has a
  base revision (ADR-0021): the server refuses a change set when the state changed after it.
- Data at rest: today the device keeps only the manifests, its configuration and the cache of the overlay zone
  (refer to 08, G5a). A read model keeps devices, users and audit data on a laptop or a phone. Keep it in memory
  only, and only the data that the role of the user can read. A new session, a logout or a user switch deletes it.
- Step 1 does not need a change of the API. Step 2 needs a new watch call on the server nodes, with a limit for each
  device (as S-04 for `WatchConfig`), and a feature gate.
- A full replica of the state on the device (a non-voter) is not part of this idea: it puts the state of the network
  on a host that the network does not control (ADR-0014).
- The read model does not help with the cause of a full uplink. Queue control on the router (SQM with cake or
  fq_codel) helps all traffic: DNS, ssh and the writes too. Recommend it in the documentation of slow links.
