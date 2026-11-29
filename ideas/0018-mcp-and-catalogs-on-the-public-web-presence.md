# IDEA-0018: MCP and the AI and API catalogs on the public web presence

- Status: New
- Date: 2026-11-29
- Related ADRs: ADR-0020 (the MCP endpoint through Streamable HTTP is on each server node, by default only through
  Nebula: this idea adds a public way to it), ADR-0024 (the public web presence is optional and each part is
  separate: this is one more part, off by default), ADR-0026 (admin sessions are bound to the device key: a hosted
  AI client has no device key), ADR-0027 (bearer tokens for MCP are permitted, because many clients do not support
  DPoP: a public endpoint makes a stolen token more useful), ADR-0014 (no control on the client: the catalogs are
  only data for the client)
- Also related: ADR-0054 (the edge: MCP through it is not part of Phase 7), ADR-0053 (more difficult: the liveness
  of the user is the only control of a session without a device key)

## Idea

Let AI tools that do not run on an enrolled device use the MCP server, and let them find it:
- **MCP through the public web presence.** A hosted AI client (it runs at the provider of the AI tool) cannot be
  in the overlay. The public component of the network gives it a way to the MCP endpoint of the server nodes.
- **The catalogs.** The public component serves an API catalog (`/.well-known/api-catalog`, RFC 9727) and an AI
  catalog (a list of the MCP servers of a domain; a draft, not a stable standard on 2026-11-29). A tool that knows
  only the domain then finds the MCP endpoint.

We are not sure that we want this. Hosted AI clients are not a goal now (the user, 2026-11-29).

## Reason

- Today, an AI tool needs a device in the network: `magrathea mcp` through stdio (plan 22), or the Streamable HTTP
  endpoint through Nebula (plan 11, Phase 7). Some AI tools run only at their provider.
- The user enters the URL of an MCP server by hand. A catalog removes this step.

## Notes

- **Do not end the TLS connection on the public component.** A relay that reads HTTP (as for SCIM and the OIDC
  redirect in the Phase 7 design) would see the bearer tokens and all answers: the devices, the users, the policy
  and the audit log. A person who controls the public component could then read the configuration and make
  proposals as the admin. A possible design: the server nodes connect out to the public component, and it
  forwards the encrypted connection by the host name (TLS passthrough). The key of the certificate stays on the
  server nodes. The cost: a tunnel in the public component, and an ingress that can pass TLS through.
- **The limit of the damage.** MCP reads and proposes; it never approves a proposal and never reads a private key
  or the value of a join token (plan 22, ADR-0020). A stolen token thus gives the configuration and false
  proposals, not a change of the network.
- **The login.** MCP through HTTP needs an OAuth authorization server with a login page (plan 11). On a public
  host, permit only the OIDC login: a password and a TOTP code of a local user must not go through a public page.
- **The provider of the AI tool** holds the token and sees the data, also with a perfect public component
  (ADR-0020 says it for the LLM provider of the user).
- **The catalogs show the attack surface.** They tell each crawler that the domain has an MCP server for the
  administration of a network. The other APIs of Magrathea are not for other parties (pins, requests signed by
  the device), so an API catalog has not much to list.
- **A false catalog.** A person who controls the public component can change a catalog and send the AI tool of an
  admin to a false MCP server. A token that is bound to its audience (RFC 8707) limits the theft of the token; the
  false server can still give false data to the AI tool.
- If we do it: the catalogs are static files that the cluster publishes, off by default, and only when the public
  MCP endpoint is on. They are at fixed paths at the root of the host, as `.well-known/magrathea`.
- The OAuth metadata documents (RFC 9728, RFC 8414) are not part of this idea: MCP through HTTP needs them
  wherever the endpoint is.
- Depends on: the Streamable HTTP endpoint and the public component of Phase 7.
