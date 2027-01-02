# AI tools (MCP)

`magrathea mcp` is an MCP server (stdio) for an AI tool on this device, for example Claude Code or another MCP
client. It has the permissions of your user, never more. The AI reads and analyzes the network and proposes changes.
A person approves each change.

## Connect an AI tool

Before you start, log in with `magrathea login`. `magrathea mcp` uses this session.

1. Add the server to the configuration of your MCP client. An example:

   ```json
   { "mcpServers": { "magrathea": { "command": "magrathea", "args": ["mcp"] } } }
   ```

2. To check the connection, ask the AI tool to call the tool `whoami`. It gives your user, your roles and the device.

## Approve a proposal

A proposal changes nothing until you review and approve it. The AI can not approve it.

```sh
magrathea change show <ID>       # the operations, the origin and the risk class
magrathea change approve <ID>    # asks for your password and TOTP code
magrathea change reject <ID>     # refuses the proposal
```

The result of the tool gives these commands with the ID. In the TUI and the web GUI, use Changes. The proposal shows
its origin (`mcp: <client name>`; the client sets the name). The rules of the risk classes stay (step-up, four-eyes).

- **The approval of a proposal of MCP needs your password and TOTP code (or a passkey in the GUI) for this change
  set, also for a low change.** A program with your session file (for example an AI agent with a shell) does not have
  them. Without a terminal: `magrathea change approve -password-file <file> <ID>`, with the TOTP code on stdin.
- **An AI agent with a shell can also run `magrathea admin` itself, with your session.** To stop this, run
  `magrathea admin auth step-up-each-change on` ([Users and authentication](users.md#step-up-policies)).
- When you approve one of two proposals, the other one is in conflict. `magrathea change rebase <ID>` proposes it
  again and withdraws the old one. `magrathea change reject <ID>` removes it.
- `propose_join_token` proposes a token for a new device. **The value of the token never goes to the AI:** it stays
  in a file of your user on this device (mode 0600). After your approval, `magrathea change approve <ID>` prints the
  join text, and the TUI and the web GUI show the QR code. `magrathea admin token show <token ID>` shows it again
  (web GUI: "Profiles and tokens", "Show a join token").

## Tools

The MCP client shows each tool with its description. The tools are in these groups:

| Group | What the tools do | Examples |
|-------|-------------------|----------|
| Read | The state of the network and of this device. MCP shows all information of the other frontends, except the sensitive fields ([Privacy](#privacy)). | `whoami`, `device_status`, `list_devices`, `get_policy`, `list_audit_events`, `get_topology`, `get_paths`, `get_features`, `export_config` |
| Telemetry | The telemetry of the server nodes ([Monitoring](monitoring.md)). | `get_metrics`, `tail_logs`, `get_traces` |
| Analyze | Calculations that change nothing. | `explain_reachability` ("can laptop reach db on tcp/22?"), `preview_policy`, `plan_config`, `test_identity_rules` |
| Propose | One tool for each change of the CLI, except the changes of [What MCP does not propose](#what-mcp-does-not-propose). | `propose_policy`, `propose_device_approve`, `propose_route`, `propose_join_token` |
| Reports | The data of the [reporting grant](reports.md). | `reports_aggregates`, `reports_device`, `list_own_report_reads` |
| Debug | The data of a device in the [debug mode](debug.md). | `debug_list_clients`, `debug_get_state`, `debug_compare_with_expected` |
| Documentation | The pages of this documentation. | `read_documentation`, `search_documentation` |

The names of the tools are `list_<things>`, `get_<thing>` or `propose_` with the words of the CLI command. The names
do not change, because the permissions of an MCP client name them.

### Filters and limits of the large lists

Each answer of a large list gives `total` (the entries that match) and `truncated` (the answer has only the first
`limit` of them).

| Tool | Filters | `limit` |
|------|---------|---------|
| `list_devices` | `state` (as the state filter of the CLI; default `current`: all devices except the revoked ones), `owner`, `group`, `name` (the start of the name) | default 200, at most 2000 |
| `list_users`, `list_groups` | `name` (the start of the name) | default 200, at most 2000 |
| `list_audit_events` | `hours`, `action` (the start of the action), `actor`, `target`; `chain` adds `seq`, `hash` and `prev_hash` | default 100, at most 1000; the newest first |
| `list_proposals` | `state`: `proposed` (default), `conflict`, `applied`, `rejected` or `expired` | |

Other filters: `tail_logs` has `component`; `consent_list_documents` shows the retired documents with `retired`;
`consent_status` shows an older version with `version`. The times are in UTC.

### Rules of the tools

- The input schema of each tool has only the fields of the tool, its subject as a required field, and the valid
  values of each closed set (`enum`, for example `A`, `AAAA` or `CNAME` for a DNS record). The server refuses another
  value before the tool runs.
- Each tool call has a deadline of 30 s. Then the tool gives an error that names the cause.
- A debug query waits up to 45 s for the answer of the device (its deadline is 55 s). The common timeout of an MCP
  client is 60 s.
- The debug tools need the role `debugger` and a debug session that permits MCP sessions (`magrathea debug on -mcp`
  on the device).
- **`reports_device` and the debug queries (`debug_get_state`, `debug_get_network`, `debug_get_logs`,
  `debug_get_metrics`) leave a trace that other users see.** They do not have the read-only hint, so an AI tool that
  asks before a change also asks before these calls. `reports_device` first makes a read ticket and an audit event.
- When the network requires the attestation `device-approval`, `propose_device_approve` is refused. A person compares
  the verification code and approves the device ([Documents](governance-documents.md#break-glass-and-device-approvals)).
- `propose_document_put` can not give the debug grant to MCP sessions: the next version of a grant through MCP turns
  this setting off.
- `propose_workload_token_create`: the value of the token stays on the device of MCP. After the approval,
  `magrathea admin token show <token ID>` gives the join text.
- `propose_wireguard_peer_add` and `propose_wireguard_peer` (rekey) take only the public key of the client.
- `propose_service_offer` keeps the current values of the fields that the input does not have. No tool publishes a
  service on a device.
- `list_wireguard`: a user without a read role sees only the own peers. `get_wireguard_config` gives the WireGuard
  file of a peer without the private key.
- `backup_status`, `list_workload_classes`, `get_workload_class_join_text` and `get_invitation` never give a secret
  or a token.
- `consent_list_documents` and `consent_status` show the documents and who accepted them. An AI tool can not accept a
  document.
- `export_config` gives the document itself only with `-show names` ([The configuration as a document](config.md)).
- `list_gatekeepers` gives the reason and the text of a held cause as `text_not_verified`: the gatekeeper wrote
  them, and Magrathea did not check them ([Gatekeepers](gatekeepers.md)).

### All tools

The permissions of an MCP client name the tools. This is the full list:

- Read: `whoami`, `device_status`, `list_devices`, `list_users`, `list_groups`, `list_profiles`, `get_policy`,
  `get_rollout`, `list_certificate_expiry`, `list_audit_events`, `list_revisions`, `get_revision`, `list_proposals`,
  `get_change_set`, `list_proposers`, `list_dns_records`, `list_server_nodes`, `list_routes`, `list_exit_nodes`,
  `get_topology`, `get_paths`, `list_settings`, `get_features`, `export_config`, `config_status`, `approvals_status`,
  `backup_status`, `get_webhook`.
- Identity providers and the edge: `list_idps`, `list_idp_groups`, `get_idp_descriptor`, `get_scim_state`,
  `list_edges`, `list_access_requests`, `get_invitation`.
- Documents and own data: `consent_list_documents`, `consent_status`, `consent_export` (JSON or CSV),
  `list_own_documents`, `list_own_credentials`, `list_own_report_reads`.
- Kubernetes, workloads, WireGuard and services: `list_k8s_clusters`, `list_workload_classes`,
  `get_workload_class_join_text`, `list_wireguard`, `get_wireguard_config`, `list_services`.
- Gatekeepers: `list_gatekeepers`.
- Telemetry, reports and debug: `get_metrics`, `tail_logs`, `get_traces`, `reports_aggregates`, `reports_device`,
  `debug_list_clients`, `debug_get_state`, `debug_get_network`, `debug_get_logs`, `debug_get_metrics`,
  `debug_compare_with_expected`.
- Analyze: `explain_reachability`, `preview_policy`, `plan_config`, `test_identity_rules`.
- Propose, devices: `propose_device_approve`, `propose_device_confirm`, `propose_device_revoke`,
  `propose_device_rename`, `propose_device_groups`, `propose_device_suspend`, `propose_device_activate`,
  `propose_device_confirm_oidc`, `propose_device_idle`, `propose_idle_defaults`, `propose_device_presence`,
  `propose_device_limit`, `propose_device_settings`, `propose_join_token`.
- Propose, users, groups and profiles: `propose_user_create`, `propose_user_disable`, `propose_user_enable`,
  `propose_user_remove`, `propose_user_idp`, `propose_user_remove_credentials`, `propose_user_idle`,
  `propose_user_device_limit`, `propose_group_create`, `propose_group_users`, `propose_group_idp`,
  `propose_group_idle`, `propose_profile_put`, `propose_profile_idle`.
- Propose, identity providers and the edge: `propose_idp_put`, `propose_idp_remove`, `propose_idp_scim_token_remove`,
  `propose_idp_scim_hold`, `propose_idp_local_credentials`, `propose_idp_membership`, `propose_edge_attach`,
  `propose_edge_detach`, `propose_access_requests`, `propose_access_approve`, `propose_access_deny`.
- Propose, server nodes and features: `propose_node_groups`, `propose_node_strict_outbound`, `propose_node_relay`,
  `propose_node_routing`, `propose_node_settings`, `propose_feature_settings`, `propose_feature_hold`,
  `propose_feature_enable`.
- Propose, policy and routing: `propose_policy`, `propose_rollout_continue`, `propose_dns_record_add`,
  `propose_dns_record_remove`, `propose_route`, `propose_route_remove`, `propose_exit_node`,
  `propose_exit_node_remove`, `propose_exit_offer`, `propose_setting`, `propose_path_reports`,
  `propose_unmanaged_gate`, `propose_unmanaged_add`, `propose_unmanaged_renew`.
- Propose, changes and configuration: `propose_change_rebase`, `propose_change_rollback`, `propose_config_manage`,
  `propose_config_unmanage`, `propose_proposer_revoke`, `propose_audit_retention`, `propose_webhook_remove`.
- Propose, Kubernetes and workloads: `propose_k8s_cluster_put`, `propose_k8s_cluster_remove`,
  `propose_k8s_service_remove`, `propose_workload_class_put`, `propose_workload_class_remove`,
  `propose_workload_class_suspend`, `propose_workload_class_resume`, `propose_workload_token_create`,
  `propose_workload_token_revoke`.
- Propose, WireGuard and services: `propose_wireguard_range`, `propose_wireguard_gate`,
  `propose_wireguard_bridge_put`, `propose_wireguard_bridge_remove`, `propose_wireguard_bridge_rekey`,
  `propose_wireguard_offer`, `propose_wireguard_peer_add`, `propose_wireguard_peer`, `propose_service_gate`,
  `propose_service_put`, `propose_service_remove`, `propose_service_offer`, `propose_service_approve`.
- Propose, gatekeepers: `propose_gatekeeper_set`, `propose_gatekeeper_pause`, `propose_gatekeeper_resume`,
  `propose_gatekeeper_revoke`, `propose_gatekeeper_decide`, `propose_device_exempt`, `propose_device_unexempt`.
- Propose, only off: `propose_debug_session_off`, `propose_debug_allowed_off`, `propose_reports_service_off`.
- Propose, documents: `propose_document_put`, `propose_document_require`, `propose_document_retire`,
  `propose_document_enforce`.
- Documentation: `read_documentation`, `search_documentation`.

## The documentation for the AI tool

`magrathea mcp` gives the AI tool the documentation of your release from the binary, also without a network:

- the tool `read_documentation`: the list of the pages, or one page;
- the tool `search_documentation`: the sections with all the words of a query, or a regular expression (the page, the
  section, the line and the lines around it);
- each page as a resource `magrathea://doc/<path>`.

The instructions of the server tell the AI tool where the policy language and the risk classes are, and to search
first.

## Privacy

- `magrathea mcp -local`: only the state of this device (`device_status`) and the documentation, without a login.
- The display names of users are hidden, and the name that a person claims in an access request. `-show names` shows
  them to the AI.
- The email addresses are hidden: of users, and the one that a person claims in an access request. The key of the IdP
  account of a user is hidden too (it can be an email address). `-show email` shows them. `-show names,email` shows
  both.
- The operations of a revision (`get_revision`) follow the same rules. They never show sealed values, secrets, hashes
  or URLs.
- **Secrets never go through MCP:** keys, the values of join tokens, the client secrets of IdPs, the SCIM tokens, and
  the URL and the secret of the webhook. `get_webhook` only tells whether a webhook is set, because a URL can contain
  a token.
- The reports: `reports_aggregates` and `reports_device` give data only when the version of the reporting grant
  permits MCP sessions (`-mcp`). **Then `reports_device` gives the identified values of the devices of other users to
  the AI tool and to its provider.** Each read is an audit event with the name of the AI tool, and the users see it
  ([Reports](reports.md)).

## What MCP does not propose

MCP does not propose the changes that control the guard rails of MCP itself, the changes that need the offline root
key, and the changes with a secret. Do these changes yourself, in the CLI, the TUI or the web GUI.

Guard rails and trust:

- the authentication: `admin auth methods`, `admin auth step-up-critical`, `admin auth step-up-each-change`;
- the approval requirements: `admin approval set`, `admin approval cancel`;
- the approval and the rejection of a change set;
- the roles: `admin user roles`, `admin user create -roles`, and the roles of a new user of an access request. A new
  user without a role is a proposal;
- the identity rules and the roles of IdP devices: `admin idp rules set`, `admin idp role-device`;
- the trust of the server nodes and of the root: `admin root set`, `admin node endpoints`,
  `admin node config-agreement`, `admin node entitlements`, `admin node add`, `admin node promote|demote|remove`,
  `admin node rotate-ca`, `admin node rotate-keys`, `admin node credentials`, `admin node credential-roles`,
  `admin node recommendation apply`;
- a rollback or a rebase whose operations have one of these changes, or a new client secret of an IdP. MCP checks
  each operation of each proposal;
- a debug session on and the debug mode on (`admin debug session on`, `admin debug allowed on`). MCP can turn them
  off;
- the request of the reports of a service device (`admin report service <device> on`). MCP can end it.

Secrets:

- the value of a join token, a client secret of `admin idp put`, a new SCIM token, `admin webhook put`,
  `admin proposer create`, `admin unmanaged create -make-key`, the key of `admin unmanaged renew -key`,
  `admin gatekeeper create` and `admin gatekeeper rotate` (the token of a gatekeeper);
- a WireGuard key pair of the frontend (`wireguard create` and `wireguard rekey` without `-public-key`).

Actions of a person, and actions without a change set:

- `admin token create -replace` (it moves the identity of a device to a new key);
- `admin device revoke -local`, `wireguard revoke -local` and `admin device left` (the server node applies them at
  once, without a change set);
- `admin unmanaged issue` (it gives the certificate and the configuration to the device);
- `config withdraw` (only a proposer withdraws; you reject your own proposal);
- the publication of a Kubernetes Service (`admin k8s service approve`): only the operator of the cluster proposes
  it, and a person approves a request that waits;
- the acceptance of a document and the confirmation of an access review;
- the writes of backups, and `config propose` (a proposal of a network document);
- the local functions of a device: connect, disconnect, the exit node, the settings, the tunnels, "Forget network"
  and the own credentials. MCP only reads the state of the device.

The VM test `mcp` covers some read, analyze and propose tools, the join token and `-local`. The other tools have
unit tests. The work with a real AI tool is not tested.
