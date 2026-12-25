# ADR-0020: Embedded MCP server

- Status: Accepted
- Date: 2026-11-22

## Context

Users and admins work more and more with AI tools. Developers also need a good way to examine the system. An MCP
server gives AI tools access to Magrathea.

## Decision

- Embed an MCP server from the start, with the official Go SDK.
- Transports: stdio (`magrathea mcp`, `magrathea mcp --local`) and Streamable HTTP (`/mcp` on each server node,
  by default only through Nebula, OAuth 2.1).
- The MCP server offers what the user can do. A session has the permissions of its user, or fewer.
- Read and analyze tools need no approval. Tools that change something only make a change proposal (ADR-0021).
- Secrets never go through MCP. Approval and enabling the debug mode are not available through MCP.

## Consequences

- AI tools can explain and diagnose the network without risk.
- A human must review each change. Prompt injection cannot change the network directly.
- The MCP tools come from the API definition. Thus, they stay the same as the API.
- MCP data goes to the LLM provider of the user. The admin can hide some fields.
- Refer to `plans/11-mcp-changes-and-debugging.md`.

## Related ideas

- IDEA-0008 (network topology view): the MCP server can supply the same map as a resource.
- IDEA-0010 (devshell command run-cluster with MCP): the MCP server examines a local test network.
- IDEA-0018 (MCP and the AI and API catalogs on the public web presence): a public way to the Streamable HTTP
  endpoint for hosted AI tools; it must keep the rules of this ADR (read and propose only) and must not end the
  TLS connection outside the server nodes.
- IDEA-0063 (subsets of the MCP tools and progress notifications): a subset only removes tools; the rules of this
  ADR stay.
- IDEA-0024 (MCP over Streamable HTTP with OAuth 2.1 on the server nodes; out of Phase 7, question 221).
- IDEA-0054 (services of a device without Kubernetes): one part is impossible without a new decision: MCP would
  apply a change (a service inside a pre-approval of the user) without a person.
