# AI tools (MCP)

`magrathea mcp` is an MCP server through stdio for an AI tool on this device (for example Claude Code or another
MCP client). It uses the session of `magrathea login` and has the permissions of the user, never more. The AI can
read and analyze the network and propose changes; a human approves each change.

Example configuration of an MCP client:

```json
{ "mcpServers": { "magrathea": { "command": "magrathea", "args": ["mcp"] } } }
```

## Tools

- Read tools: `whoami`, `device_status`, `list_devices`, `list_users`, `list_groups`, `get_policy`,
  `list_certificate_expiry`, `list_audit_events`, `list_revisions`, `list_proposals`, `list_dns_records`,
  `list_server_nodes`, `list_routes`, `list_exit_nodes`, `get_topology` and `get_paths`, `list_settings`, `get_features`
  (the versions and the feature gate), `export_config` and `config_status` (the configuration as a document and its
  drift; the document itself only with `-show names`, [The configuration as a document](config.md)),
  `consent_list_documents` and `consent_status` (the documents and who accepted them; an AI tool can not accept), and
  the telemetry of a server node: `get_metrics`, `tail_logs`, `get_traces`.
- MCP shows all information that the other frontends show, except the sensitive fields (refer to "Privacy"). For
  example, `list_devices` has the agent version, the key protection and the Android kill switch; `list_server_nodes`
  has the CA, the node keys and the settings of the network; `device_status` has all of the status of the tray. More
  read tools: `list_profiles`, `get_rollout`, `list_idps`, `list_idp_groups`, `get_scim_state`, `list_edges`,
  `list_access_requests`, `get_webhook`, `backup_status` (the targets of the automatic backups, never a secret),
  `approvals_status` (the approval requirements of each risk class, and a lowering that waits), `get_revision`,
  `list_own_documents` and `list_own_credentials`.
- Analyze tools: `explain_reachability` ("can laptop reach db on tcp/22?": the Nebula rules and the policy lines
  that permit it, or the reason why not), `preview_policy` (the effects and the risk class of a policy draft;
  nothing changes) and `plan_config` (what a network document changes, with the review; nothing changes).
- Propose tools: `propose_policy`, `propose_device_groups`, `propose_device_approve`, `propose_device_confirm`
  (an idle service device), `propose_device_revoke`, `propose_device_rename`, `propose_dns_record_add`,
  `propose_dns_record_remove`, `propose_route`, `propose_route_remove`, `propose_exit_node`, `propose_exit_offer`,
  `propose_setting`, `propose_group_users`, `propose_node_groups`, `propose_node_strict_outbound`, and
  `propose_join_token`. `propose_device_approve` is refused when the network requires the attestation
  `device-approval` (refer to [Documents](consent.md#break-glass-and-device-approvals)): a person compares the
  verification code and approves the device.
- Debug tools (refer to [The debug mode](debug.md)): `debug_list_clients`, `debug_get_state`,
  `debug_get_network`, `debug_get_logs`, `debug_get_metrics` and `debug_compare_with_expected` (the configuration
  that the device reports against the configuration that the server node compiled for it). They need the role
  `debugger` and a debug session that permits MCP sessions (`magrathea debug on -mcp` on the device).

## The documentation for the AI tool

`magrathea mcp` gives the AI tool this documentation from the binary: the tool
`read_documentation` (the list of the pages, or one page), the tool `search_documentation` (the sections with all
the words of a query, or a regular expression: the page, the section, the line and the lines around it), and each
page as a resource `magrathea://doc/<path>`. The instructions of the server tell the AI tool where the policy
language and the risk classes are, and to search first. The pages are those of your release, also without a network.

## Approve a proposal

A proposal changes nothing: it waits until you review and approve it with `magrathea change show <ID>` and
`magrathea change approve <ID>`, or in the TUI and the GUI (Changes). The AI can not approve it. The proposal shows
where it comes from (`mcp: <client name>`, a name that the client sets). The rules of the risk classes stay
(step-up, four-eyes).

- The approval of such a proposal needs your password and TOTP code (or a passkey in the GUI) for this change set,
  also for a low change: a program with your session file (for example an AI agent with a shell) does not have
  them. Without a terminal: `magrathea change approve -password-file <file> <ID>`, with the TOTP code on stdin.
- An AI agent with a shell can also run `magrathea admin` itself, with your session. To stop this, turn on
  `magrathea admin auth step-up-each-change on` (refer to [Users and authentication](users.md#step-up-policies)).
- `propose_join_token` proposes a token for a new device. The value of the token never goes to the AI: it stays in
  a file of your user on this device (mode 0600). After your approval, `magrathea change approve <ID>` prints the
  join text, the TUI and the web GUI show the QR code, and `magrathea admin token show <token ID>` shows it again (the
  web GUI: "Profiles and tokens", "Show a join token").
- When you approve one of two proposals, the other one is in conflict: `magrathea change rebase <ID>` proposes it
  again (and withdraws the old one), or `magrathea change reject <ID>` removes it.

## Privacy

- `magrathea mcp -local`: only the state of this device (`device_status`) and the documentation, without a login.
- The display names of users, and the name that a person claims in an access request, are hidden; `-show names`
  shows them to the AI. The email addresses (of users, and the one that a person claims in an access request) and the
  key of the IdP account of a user (it can be an email address) are hidden; `-show email` shows them
  (`-show names,email` shows both). The operations of a revision (`get_revision`) follow the same rules, and never
  show sealed values, secrets, hashes or URLs.
- Secrets never go through MCP: keys, the values of join tokens, the client secrets of IdPs, the SCIM tokens, and the
  URL and the secret of the webhook (`get_webhook` only tells whether one is set: a URL can contain a token).

The VM test `mcp` covers the read, analyze and propose tools, the join token and `-local`; the work with a real AI
tool is not tested.
