# IDEA-0073: The answer of an earlier debug query

- Status: New
- Date: 2026-12-29
- Related ADRs: ADR-0022 (the debug mode: no change of the decision; it only shows an answer that the state already
  keeps), ADR-0103 (no change)

## Idea

Show the answer of an earlier debug query by its ID, in all frontends:

- The CLI: `magrathea admin debug answer <query ID>`. It reads the answer once, or waits with `-wait`.
- The web GUI: the page Debug lists the queries of the caller of the last hour, with the state (waits, answered,
  refused) and a link to each answer.
- MCP: a tool that reads the answer of a query ID.
- The TUI, for the parity of the frontends.

The API already has the call `GetDebugAnswer` (internal/server/debug.go). The state keeps a query and its answer for
one hour (`DebugQueryLife`).

## Reason

When the device is offline, the CLI stops after `-wait` (default 60 s) with "no answer of the device … (query
<ID>; is the device online?)". The device can still answer in the hour, when it is online again, but no frontend
shows that answer. The debugger must send a new query, and does not see the time of the old one.

## Notes

- Only the debugger of the query may read its answer (as now in `GetDebugAnswer`); check it again for the list of the
  GUI.
- The answer is data of the device: not trusted. The same escapes of the control characters apply.
- Related to IDEA-0074 (a long wait for an offline device).
