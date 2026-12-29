# AI tools (MCP)

`magrathea mcp` is an MCP server (stdio) for an AI tool on this device, for example Claude Code or another MCP
client. It uses the session of `magrathea login` and has the permissions of the user, never more. The AI reads and
analyzes the network and proposes changes. A person approves each change.

An example configuration of an MCP client:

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
- MCP shows all information of the other frontends, except the sensitive fields ([Privacy](#privacy)). For example,
  `list_devices` has the agent version, the key protection and the Android kill switch; `list_server_nodes` has the
  CA, the node keys and the settings of the network; `device_status` has all of the status of the tray. More read
  tools: `list_profiles`, `get_rollout`, `list_idps`, `list_idp_groups`, `get_scim_state`, `list_edges`,
  `list_access_requests`, `get_webhook`, `backup_status` (the targets of the automatic backups, never a secret),
  `approvals_status` (the approval requirements of each risk class, and a lowering that waits), `get_revision`,
  `get_change_set` (a change set with its origin, its operations and its approvals), `list_proposers`,
  `list_k8s_clusters` (the Kubernetes clusters, their Services and the values of the Helm chart; each namespace
  entry also as `entry` in the syntax of `propose_k8s_cluster_put`, whose `namespaces` replaces the list),
  `list_workload_classes` (the workload classes of dark services and their open tokens, never a value),
  `get_workload_class_join_text` (the join text of a class with a Kubernetes ServiceAccount; it has no token),
  `list_wireguard` (the WireGuard ranges, the gate, the bridges, the offers and the peers; a user without a read role
  sees only the own peers), `get_wireguard_config` (the WireGuard file of a peer, without the private key),
  `list_services` (the gate of the services of devices, the offers, and the services with their identities),
  `consent_export` (as JSON or CSV), `get_invitation` (the invitation link of the edge or the join descriptor of an
  IdP: no token), `get_idp_descriptor`, `list_own_documents` and `list_own_credentials`. `tail_logs` has the filter
  `component`; `consent_list_documents` shows the retired documents with `retired`; `consent_status` shows an older
  version with `version`.
- The large lists have filters and a limit. Each answer gives `total` (the entries that match) and `truncated` (the
  answer has only the first `limit` of them):
  - `list_devices`: `state` (the state filter of the CLI: default `current`, all devices except the revoked ones),
    `owner`, `group`, `name` (the start of the name) and `limit` (default 200, at most 2000).
  - `list_users` and `list_groups`: `name` (the start of the name) and `limit` (default 200, at most 2000).
  - `list_audit_events`: `hours`, `limit` (default 100, at most 1000; the newest first), `action` (the start of the
    action), `actor` and `target`. The place of each event in the hash chain (`seq`, `hash`, `prev_hash`) comes only
    with `chain`.
  - `list_proposals`: `state` (`proposed` by default, `conflict`, `applied`, `rejected` or `expired`), with the
    state and the origin of each change set.
- `device_status` also has the notice of a device that is not active (with the verification code while it waits)
  and the fingerprint of the network, and the network access of the device: its state (`information`, `warning` or
  `ended`) and text, the confirmation limit and its layer, the owner, and the reason of a refusal. The times are in
  UTC. `list_users` gives the effective limits of the user devices of each user with their layers, `list_groups` the
  limits of each group, and `list_idps` the users whose last login at the IdP had no `auth_time`.
- The tools of the reports ([Reports](reports.md)): `reports_aggregates` (the statistics), `reports_device` (the
  identified values; first a read ticket and an audit event) and `list_own_report_reads` (who read the values of your
  devices, and who can read them now). `reports_device` and the debug queries (`debug_get_state`,
  `debug_get_network`, `debug_get_logs`, `debug_get_metrics`) do not have the read-only hint: each call leaves a trace
  that other users see, so an AI tool that asks before a change also asks before these calls.
- Analyze tools: `explain_reachability` ("can laptop reach db on tcp/22?": the Nebula rules and the policy lines
  that permit it, or the reason why not), `preview_policy` (the effects and the risk class of a policy draft;
  nothing changes), `plan_config` (what a network document changes, with the review; nothing changes) and
  `test_identity_rules` (the result of the identity rules, or of a draft, for the claims of a login).
- Propose tools: one tool for each change of the CLI, except the changes of the next section:
  - devices: `propose_device_approve`, `propose_device_confirm` (an idle service device), `propose_device_revoke`,
    `propose_device_rename`, `propose_device_groups`, `propose_device_suspend`, `propose_device_activate`,
    `propose_device_confirm_oidc`, `propose_device_idle`, `propose_idle_defaults`, `propose_device_presence`,
    `propose_device_limit`, `propose_device_settings`, and `propose_join_token` (also with `ip4`, more uses, and the
    validity of the CLI);
  - users, groups and profiles: `propose_user_create` (without a role), `propose_user_disable`,
    `propose_user_enable`, `propose_user_remove`, `propose_user_idp`, `propose_user_remove_credentials`,
    `propose_user_idle`, `propose_user_device_limit`, `propose_group_create`, `propose_group_users`,
    `propose_group_idp`, `propose_group_idle`,
    `propose_profile_put`, `propose_profile_idle`;
  - identity providers, the edge and access requests: `propose_idp_put` (without client secrets),
    `propose_idp_remove`, `propose_idp_scim_token_remove`, `propose_idp_scim_hold`, `propose_idp_local_credentials`,
    `propose_idp_membership`, `propose_edge_attach`, `propose_edge_detach`, `propose_access_requests`,
    `propose_access_approve` (a new user without a role), `propose_access_deny`;
  - server nodes and features: `propose_node_groups`, `propose_node_strict_outbound`, `propose_node_relay`,
    `propose_node_routing`, `propose_node_settings`, `propose_feature_settings`, `propose_feature_hold`,
    `propose_feature_enable`;
  - policy and routing: `propose_policy` (with `now`: without the canary phase), `propose_rollout_continue`,
    `propose_dns_record_add`, `propose_dns_record_remove`, `propose_route`, `propose_route_remove`,
    `propose_exit_node`, `propose_exit_node_remove`, `propose_exit_offer` (with `priority`), `propose_setting`,
    `propose_path_reports`, `propose_unmanaged_gate`, `propose_unmanaged_add` (with the public key),
    `propose_unmanaged_renew`;
  - changes and configuration: `propose_change_rebase`, `propose_change_rollback`, `propose_config_manage`,
    `propose_config_unmanage`, `propose_proposer_revoke`, `propose_audit_retention`, `propose_webhook_remove`;
  - Kubernetes clusters: `propose_k8s_cluster_put`, `propose_k8s_cluster_remove`, `propose_k8s_service_remove`;
  - workload classes: `propose_workload_class_put`, `propose_workload_class_remove`,
    `propose_workload_class_suspend`, `propose_workload_class_resume`, `propose_workload_token_create` (the value
    stays on the device of MCP: after the approval, `magrathea admin token show <token ID>` gives the join text) and
    `propose_workload_token_revoke`;
  - WireGuard bridges: `propose_wireguard_range`, `propose_wireguard_gate`, `propose_wireguard_bridge_put`,
    `propose_wireguard_bridge_remove`, `propose_wireguard_bridge_rekey`, `propose_wireguard_offer`,
    `propose_wireguard_peer_add` (only with the public key of the client) and `propose_wireguard_peer` (renew, rekey
    with the public key of the client, revoke, approve);
  - services of devices: `propose_service_gate`, `propose_service_put`, `propose_service_remove`,
    `propose_service_offer` (a change keeps the current values of the fields that the input does not have) and
    `propose_service_approve`. No tool publishes a service on a device;
  - the debug mode (only off): `propose_debug_session_off`, `propose_debug_allowed_off`;
  - the reports of a service device (only off): `propose_reports_service_off`;
  - documents: `propose_document_put` (a debug grant never permits MCP sessions: a next version of a grant through
    MCP turns them off), `propose_document_require`,
    `propose_document_retire`, `propose_document_enforce`.

  When the network requires the attestation `device-approval`, `propose_device_approve` is refused: a person
  compares the verification code and approves the device ([Documents](consent.md#break-glass-and-device-approvals)).
- The input schema of each tool has only the fields of the tool, its subject as a required field, and the valid
  values of each closed set (`enum`, for example `A`, `AAAA` or `CNAME` for a DNS record). The server refuses another
  value before the tool runs. A new tool is `list_<things>`, `get_<thing>` or `propose_` with the words of its CLI
  command; the names of the tools do not change, because the permissions of an MCP client name them.
- Debug tools (refer to [The debug mode](debug.md)): `debug_list_clients`, `debug_get_state`,
  `debug_get_network`, `debug_get_logs`, `debug_get_metrics` and `debug_compare_with_expected` (the configuration
  that the device reports against the configuration that the server node compiled for it). They need the role
  `debugger` and a debug session that permits MCP sessions (`magrathea debug on -mcp` on the device).
- Each tool call has a deadline of 30 s; then the tool gives an error that names the cause. A debug query waits up to
  45 s for the answer of the device (its deadline is 55 s): the common timeout of an MCP client is 60 s.

## What MCP does not propose

MCP does not propose the changes that control the guard rails of MCP itself, the changes that need the offline root
key, and the changes with a secret. Do these changes yourself, in the CLI, the TUI or the web GUI:

- the authentication: `admin auth methods`, `admin auth step-up-critical`, `admin auth step-up-each-change`;
- the approval requirements: `admin approval set`, `admin approval cancel`;
- the roles: `admin user roles`, a new user with a role (`admin user create -roles`; a new user without a role is a
  proposal), and the roles of a new user of an access request;
- the identity rules and the roles of IdP devices: `admin idp rules set`, `admin idp role-device`;
- the trust of the server nodes and of the root: `admin root set`, `admin node endpoints`, `admin node
  config-agreement`, `admin node entitlements`, `admin node add`, `admin node promote|demote|remove`, `admin node
  rotate-ca`, `admin node rotate-keys`, `admin node credentials`, `admin node credential-roles`, `admin node
  recommendation apply`;
- `admin token create -replace` (it moves the identity of a device to a new key);
- `admin device revoke -local`, `wireguard revoke -local` and `admin device left` (the server node applies them at
  once, without a change set);
- the approval and the rejection of a change set;
- a rollback or a rebase whose operations have one of these changes, or a new client secret of an IdP: MCP checks
  each operation of each proposal.
- a debug session on and the debug mode on (`admin debug session on`, `admin debug allowed on`; MCP can turn them
  off);
- the request of the reports of a service device (`admin report service <device> on`; MCP can end it);
- the secrets: the value of a join token, a client secret of `admin idp put`, a new SCIM token, `admin webhook put`,
  `admin proposer create`, `admin unmanaged create -make-key`, the key of `admin unmanaged renew -key`, a WireGuard key
  pair of the frontend (`wireguard create` and `wireguard rekey` without `-public-key`);
- `admin unmanaged issue` (it gives the certificate and the configuration to the device: a person does it) and
  `config withdraw` (only a proposer withdraws; you reject your own proposal);
- the publication of a Kubernetes Service (`admin k8s service approve`): only the operator of the cluster proposes
  it, and a person approves a request that waits;
- the acceptance of a document and the confirmation of an access review: a person does them;
- the writes of backups, and `config propose` (a proposal of a network document);
- the local functions of a device: connect, disconnect, the exit node, the settings, the tunnels, "Forget network"
  and the own credentials. MCP only reads the state of the device.

## The documentation for the AI tool

`magrathea mcp` gives the AI tool this documentation from the binary, also without a network (the pages of your
release):

- the tool `read_documentation`: the list of the pages, or one page;
- the tool `search_documentation`: the sections with all the words of a query, or a regular expression (the page, the
  section, the line and the lines around it);
- each page as a resource `magrathea://doc/<path>`.

The instructions of the server tell the AI tool where the policy language and the risk classes are, and to search
first.

## Approve a proposal

A proposal changes nothing until you review and approve it: `magrathea change show <ID>` and `magrathea change
approve <ID>`, or Changes in the TUI and the GUI. The AI can not approve it. `magrathea change reject <ID>` refuses
it. The result of the tool gives the two commands with the ID. The proposal shows its origin (`mcp: <client name>`;
the client sets the name). The rules of the risk classes stay (step-up, four-eyes).

- The approval of such a proposal needs your password and TOTP code (or a passkey in the GUI) for this change set,
  also for a low change. A program with your session file (for example an AI agent with a shell) does not have them.
  Without a terminal: `magrathea change approve -password-file <file> <ID>`, with the TOTP code on stdin.
- An AI agent with a shell can also run `magrathea admin` itself, with your session. To stop this, run
  `magrathea admin auth step-up-each-change on` ([Users and authentication](users.md#step-up-policies)).
- `propose_join_token` proposes a token for a new device. The value of the token never goes to the AI: it stays in a
  file of your user on this device (mode 0600). After your approval, `magrathea change approve <ID>` prints the join
  text, and the TUI and the web GUI show the QR code. `magrathea admin token show <token ID>` shows it again (web GUI:
  "Profiles and tokens", "Show a join token").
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
- The reports: `reports_aggregates` and `reports_device` give data only when the version of the reporting grant
  permits MCP sessions (`-mcp`). Then `reports_device` gives the identified values of the devices of other users to
  the AI tool and to its provider; each read is an audit event with the name of the AI tool, and the users see it
  ([Reports](reports.md)).

The VM test `mcp` covers some read, analyze and propose tools, the join token and `-local`. The other tools have
unit tests. The work with a real AI tool is not tested.
