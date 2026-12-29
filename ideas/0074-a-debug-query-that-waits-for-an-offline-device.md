# IDEA-0074: A debug query that waits for an offline device

- Status: New
- Date: 2026-12-29
- Related ADRs: ADR-0022 (the debug mode: no change of the decision; the query keeps its life of one hour), ADR-0103
  (the local capture keeps the lines of an outage for the local case)

## Idea

Let a debugger send a query to a device that is offline, and get the answer when the device is online again:

- `-wait` of `magrathea admin debug <scope>` accepts up to the life of the query (1 hour), not only some minutes.
  The web GUI and MCP get the same limit, or they start the query and show the answer later (IDEA-0073).
- Optional: a notification (for example a webhook or an event of the GUI) when the answer comes.
- Optional: the query of the scope `logs` asks for the lines since a time (for example the start of the outage), so
  that the answer has the lines of the outage first.

## Reason

A device that has a network problem can not answer while the problem continues. The interesting data (the log lines
of the outage) is in the memory of the device: the last 2000 lines of the agent and the last 1000 lines of Nebula.
When the device is online again, an early answer has the most of these lines; a late answer can lose them to newer
lines.

## Notes

- A long wait keeps a connection to a server node open: poll with a growing delay, as `admin.Client.DebugQuery` does
  now.
- The session must still be open when the device answers. A session of an admin under the debug grant also needs the
  statement of the voters (at most 3 hours old); the device gets it again after the outage.
- Possible larger change: keep the log lines of an outage on the device in a file, so that a restart of the agent
  does not lose them. This changes the data that the device keeps: examine it against the privacy page and the text
  of the debug grant.
- Related to IDEA-0073 (the answer of an earlier query).
