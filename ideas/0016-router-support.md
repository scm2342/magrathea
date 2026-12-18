# IDEA-0016: The agent on routers (OpenWrt)

- Status: New
- Date: 2026-11-28
- Related ADRs: ADR-0030 (the order of the platforms), ADR-0016 (subnet gateways and exit nodes), ADR-0036
  (routers with a plain Nebula today), ADR-0089 and ADR-0090 (a router with WireGuard can use a bridge without the
  agent)

## Idea

The Magrathea agent on routers, first OpenWrt: a small build (the build tag `agent`: only the agent and Nebula),
or the external mode with the Nebula package of OpenWrt; an OpenWrt package with a basic UCI configuration and no
LuCI page at first. The main use is a router as a subnet gateway or an exit node. OPNsense and pfSense later with
the FreeBSD agent (Phase 8).

## Reason

Routers are natural subnet gateways and exit nodes. Today they can only join as unmanaged clients with a plain
Nebula and long-lived certificates (ADR-0036, IDEA-0013).

## Notes

- Question 64 (2026-11-28): not in the roadmap now.
- The size of one Go binary with the server, the TUI, the GUI and MCP is possibly larger than the free flash of
  small routers.
- Spike cross-sqlite: the agent with Nebula is approximately 8 MiB (stripped). On mips, a router can be an agent,
  a gateway or a lighthouse, but not a Magrathea node (no SQLite).
- OpenWrt 24 and newer use apk packages; older versions use ipk.
- IDEA-0013 (a renewal helper for unmanaged routers) is a smaller step in the same direction.
