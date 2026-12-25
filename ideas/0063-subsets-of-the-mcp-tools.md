# IDEA-0063: Subsets of the MCP tools and progress notifications

- Status: New
- Date: 2026-12-25
- Related ADRs: ADR-0020 (no change: a subset only removes tools; the server stays read and propose only)

## Idea

`magrathea mcp` registers only a subset of its tools:

- A flag `-tools` with groups (for example `read`, `propose`, `debug`, `reports`) or the names of the areas (users,
  devices, routes, DNS, …). A flag `-read-only` is the same as `-tools read`.
- An option to send the tools without their output schemas, and shorter descriptions (one note for each group, not
  in each tool).
- `doc/admin/mcp.md` gives the number of the tools and the size of the tool list.
- Progress notifications: when the client sends a progress token, a slow tool (a debug query that waits for the
  device) sends a notification each few seconds.

## Reason

The usability round (plan 67, MCP-03, MCP-07) measured about 150 tools and 190 KB for `tools/list`. Most clients put
all definitions into the context of each conversation (about 45,000 tokens). Some clients and model APIs have a
maximum number of tools below this number. A user who wants an AI that only reads can not remove the propose tools.

## Notes

- Question 584 (2026-12-25): the owner decided "tool subsets later (an idea)".
- The parity rule of plan 55 stays: each function has its tool; a subset is a selection of the client, not a gap.
- The tool names stay (plan 67 §6, MCP-16): a client permission names the tools, and a group of `-tools` must not
  depend on a rename.
- The deadline of each tool call and the wait text of the debug tools are in release 0.54 (plan 67 B9); this idea
  adds only the notifications.
