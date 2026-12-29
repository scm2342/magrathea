# ADR-0103: A local diagnostic capture beside the debug mode

- Status: Proposed
- Date: 2026-12-29

## Context

The debug mode (ADR-0022) gives a debugger a small set of data of a device through the server nodes: the scopes
`state`, `network`, `logs` and `metrics`, at most 256 KiB, from rings in memory. The debug grant (ADR-0077) and the
user documentation promise what the data contains, for example no names of DNS queries. The data is only there while
the device can reach the server nodes, and a restart or many new lines lose the old lines.

The owner wants as much data as possible to examine a bug of the network on the own devices (2026-12-29, IDEA-0075,
plan 75). A separate debug build changes the case: on Android it has another signature and another application ID,
thus it is another VPN app with another enrollment. A separate tool can not see the VPN of the app on Android without
root.

## Decision

1. The release build has a **local diagnostic capture**. The user of the device starts it on the device, for a
   limited time (default 30 minutes, at most 24 hours). It writes the log of the agent and of Nebula at the level
   `debug`, the events of the underlay network, snapshots of the host configuration, the new tunnels, the DNS queries
   with their names (question 641) and the metrics into one file on the device.
2. **Nothing of the capture goes to the server nodes.** The user exports the file and selects the receiver. The
   scopes of the debug mode and the text of the debug grant do not change. An admin can not start a capture.
3. Start and export need the rights of a change of the settings on the device (on Android, the lock of the phone).
   Stop and delete need only the right to use the agent.
4. The client setting `debug.capture` (`allow`, `deny`; default `allow`) lets an admin forbid the capture for a
   profile or lock it (question 645). It is not a control (ADR-0014).
5. No packet headers in the first release (question 642). On Android, the lines at the level `debug` go to logcat
   only while a capture runs; the lines at the level info and higher go there as before (question 643). No MCP tool
   (question 644).

## Consequences

- A bug of the network can be examined on the build and the device where it occurs, also across an outage and a
  restart of the agent.
- The device has a new file with sensitive data (the names that the device looked up, the addresses of the local
  networks and of the peers). Its protection is the protection of the state folder of the agent; the export warns
  about its content. The threat model (plan 39) gets this asset.
- The parity rule of the frontends (plan 55) has an exception: no MCP tool for the capture.
- A capture at the level `debug` costs CPU and storage while it runs; the time and the size limit (64 MiB) limit it.

## Related ideas

- IDEA-0075 (a local diagnostic capture): this ADR promotes it (plan 75).
- IDEA-0074 (a debug query that waits for an offline device): its note about the log lines of an outage in a file is
  answered by the capture for the local case; the remote case stays.
- IDEA-0073 (the answer of an earlier debug query): no change.
