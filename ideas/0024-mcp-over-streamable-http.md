# IDEA-0024: MCP over Streamable HTTP with OAuth 2.1 on the server nodes

- Status: Parked
- Date: 2026-12-01
- Related ADRs: ADR-0020 (the MCP server: stdio today; Streamable HTTP on each server node was the plan), ADR-0026
  (sessions bound to a device key), ADR-0027 (bearer tokens for MCP), ADR-0024 (the public web presence is optional)

## Idea

The MCP endpoint on each server node through Streamable HTTP, with OAuth 2.1 (PKCE): the Magrathea server is the
authorization server, and the login is local or OIDC (plan 32 §9). The stdio MCP server of release 0.5 stays.

## Reason

MCP clients on other hosts (and AI tools that do not run on an enrolled device) can use Magrathea without a local
agent.

## Notes

- Question 221 (2026-12-01) moved it out of Phase 7.
- First spike S7-2: which MCP clients accept which TLS (a pinned certificate, a private CA, ACME on the node).
- IDEA-0018 (MCP through the public web presence and the catalogs) builds on it.
