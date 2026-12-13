# 22 – The MCP server through stdio (release 0.5)

The design of Phase 2, release 0.5 (question 79): `magrathea mcp` and `magrathea mcp --local`, the MCP server
through stdio (ADR-0020). The rules come from 11 (principle, tool classes, security); this document gives the
scope and the technical defaults. The Streamable HTTP endpoint with OAuth comes in Phase 7.

## Scope (questions 90 and 92)

| Command | Session | Tools |
|---------|---------|-------|
| `magrathea mcp` | the session of the CLI user (`magrathea login`), through the agent socket | read, analyze, propose |
| `magrathea mcp --local` | none; the agent socket only | the state of the own device |

Later releases add tools: 0.6 `list_server_nodes`, `get_metrics`, `tail_logs`, `get_traces` (23); 0.7
`list_routes`, `list_exit_nodes`, `propose_route`, `propose_route_remove`, `propose_exit_node`, `propose_exit_offer`;
0.8 `list_settings`, `propose_setting` (24). The README lists all tools.

| Class | Tools in 0.5 |
|-------|--------------|
| Read | devices, users, groups, policy, certificate expiry, audit log, revisions, proposals, DNS records |
| Analyze | "can A reach B on proto/port?" with the policy rules that permit it; the effects of a policy draft (preview) |
| Propose | set the policy, group members, DNS records, approve a pending device, revoke a device, rename a device, a join token for a new device |
| Local (`--local`) | the device, its certificates, the Nebula tunnels, the DNS state |
| Never | private keys, the value of a join token, approve or reject a proposal, debug |

- The MCP server is one more frontend on the client library (`internal/admin`), like the CLI and the TUI. Its
  session has the permissions of its user; the server node and the FSM check each request (ADR-0014).
- Each tool has the MCP annotations `readOnlyHint`, `destructiveHint` and `idempotentHint`.
- No debug tools (the debug mode of clients is Phase 6).

## Proposals (question 91)

- A propose tool makes a change set and submits it **without an approval**: the FSM records it as proposed
  (`ProposeChangeSet` with no approvals). The MCP process never signs an approval. Nothing changes until a human
  approves the change set in the CLI (`magrathea change approve`) or the TUI.
- The author (the user of the MCP session) can approve it; this counts as the approval of the author. The risk
  rules stay: medium needs the step-up of the author, high and critical need four-eyes as before (19).
- **A human factor for the approval** (release 0.13, F31 of plan 30; feature gate `check/human-approval`): the
  approval of a change set with an origin needs a session with a valid step-up for this change set
  (`Session.step_up_change_set` is the hash of the change set; `StepUpRequest.change_set_hash`), at each risk
  class. A process of the user with the session file (an AI agent with a shell) does not have the password and the
  TOTP code, or the passkey. `magrathea change approve` asks for them (`-password-file` and the code on stdin
  for automation); the TUI and the GUI ask for them in the review (the GUI also with a passkey). Question 141 is
  about the changes that such a process makes with the CLI itself.
- The change set records its origin: the new field `ChangeSet.origin` (signed with the change set), for example
  `mcp: Claude Code`. The client name comes from the MCP client and is not verified; the review, `change show`,
  `change list -proposed` and the TUI show it as "not verified".
- The badge of the TUI and `change list -proposed` also show the own proposals that wait for the approval of the
  author.
- The tool returns the ID of the change set and the review (risk class, effects), and the text "waits for your
  approval in the CLI or the TUI".

## Join tokens through MCP (question 90)

The value of a token must not reach the AI (11: secrets never go through MCP).

1. The MCP process (it runs as the user, on the device of the user) makes the token value, and puts only its hash
   into the change set (`CreateToken`, as the CLI does).
2. It writes the value to `<cache directory of the user>/magrathea/tokens/<token ID>` (mode 0600), and returns to
   the AI only the token ID and the change set ID.
3. After the approval, the CLI (`magrathea change approve`, and `magrathea admin token show <token ID>`) and the TUI
   (the review of the change set) find the value in that file, get the join descriptor from the node, and show the
   `MGJ1:` text (the TUI also the QR code).
4. Only the user on the same device can show the token. The file goes away when the token expires (each command
   that reads the directory removes expired files).

The token rules of question 85 apply: a user without the role `owner` or `admin` gets only a single-use token for
the own user in the mode `approval`.

## Data minimization (question 28)

- By default, the MCP server hides the email addresses and the display names of users; it shows the login and the
  ID. `magrathea mcp -show email,names` shows them for this session. The setting for each role (11) comes with the
  settings (Phase 4).
- Names, descriptions and other values that devices or users set are untrusted data (ADR-0014). The tool results
  say so in their description, and the text of the review comes from Magrathea, not from the AI (11).

## Parity with the other frontends (release 0.36, question 348)

The MCP server shows all information that the other frontends (CLI, TUI, web GUI, tray, app) show. The exceptions
are the sensitive fields:

- Secrets and sealed values: the client secret of an IdP, the URL and the secret of the webhook (a URL can contain a
  token), the hash of a token, the hash of a SCIM token.
- The ID of a session (the session itself is the credential of the CLI user).
- The value of a join token (section "Join tokens through MCP").
- The email addresses and the display names of users, also of the persons in access requests: only with
  `-show email,names` (section "Data minimization").
- Private keys never come to a frontend.

A test of `internal/mcp` (`TestParity`) walks each message of the read responses that MCP uses, and fails for a
field that MCP does not read and that is not in its list of exceptions (the sensitive fields, and the fields that
MCP shows in another form, with the reason). Thus a new field of the API is a decision: MCP shows it, or the list
says why not. Technical default: the test looks for the getter of the field (`GetAgentVersion()`) in the source of
the package; a getter of the same name in another message also counts (a limit of the test). The walk stops at the
messages of other packages (the operations of the state machine, the signed bodies). `TestParityTools` checks the
new tools and that the sensitive values do not come out. `-show email` (release 0.36) shows the email address that a
person claims in an access request.

The tools of 0.36: more fields in `list_devices` (the agent version, the key protection, the kill switch of
Android, the restriction, the disconnection, the limits and their layers), `list_users`, `list_groups`,
`list_server_nodes` (the CA, the node keys, the signer, the settings of the network), `get_features` (the device
features), `list_revisions`, `whoami`, the consent tools, `device_status` (all of the status of the tray); and the
new read tools `list_profiles`, `get_rollout`, `list_idps`, `list_idp_groups`, `get_scim_state`, `list_edges`,
`list_access_requests`, `get_webhook`, `get_revision`, `list_own_documents`, `list_own_credentials`.

Release 0.40 (plan 43 §9): MCP gets no tool to propose a network document; `export_config`, `plan_config` and
`config_status` read. A proposal of MCP in a managed object type waits as each direct change, and only break-glass
applies it.

## Audit

- Each propose tool makes a change set: the audit log has `change_set.proposed` with the origin. The start of an MCP
  session goes to the log of the client (stderr), not to the audit log of the network; read tools are not in the
  audit log (11: only propose and debug).

## Technical defaults

- SDK: `github.com/modelcontextprotocol/go-sdk` (11), the version that `go get` gives at step 0.5a; pinned in
  `go.mod`.
- The tools are in a package `internal/mcp`; each tool calls `internal/admin`. The MCP server writes nothing to
  stdout but the protocol; logs go to stderr.
- "Can A reach B": the server node compiles the policy for the current state (the same compiler as the
  configuration) and returns the inbound rules of B that match A (with the port and the protocol), and the policy
  lines that made them. A new RPC `ExplainReachability` in the admin API, with the read roles.
- The effects of a policy draft: `PreviewChangeSet` with `SetPolicy`, as the review of the CLI.

## The documentation for the AI tool (release 0.14, decision of the user, 2026-11-27; done)

The AI tool proposes better changes when it knows the policy language, the risk classes, the roles and the
behavior of the network. Thus `magrathea mcp` gives it the user documentation (`doc/`; not `plans/` and `adr/`):

- The pages are in the binary (a Go package in `doc/` with `go:embed`): they are those of the release that the AI
  tool talks to, also without a network.
- MCP resources `magrathea://doc/<page>` (for example `magrathea://doc/admin/policy.md`), and the read tool
  `read_documentation` (without an argument: the list of the pages with their titles; with a page: its text) for
  the clients without resources. The tool loads one page; the server does not put all pages into the context.
- The read tool `search_documentation` (release 0.40.1, question 434): the sections of the pages with all words of
  a query (or a regular expression, RE2): the page, the section, the line and two lines around it; at most 50
  matches. The same in the CLI: `magrathea docs search`. A plain search over the pages of the binary, no index.
- The instructions of the server (the field `instructions` of the MCP initialization): some lines (what Magrathea
  is, that a proposal needs the approval of a human, which page has the policy language).
- No security cost: the pages are public, without secrets, read only, and come from the binary, not from the
  network or a node.
- The same pages for the user without the repository (decision of the user): `magrathea docs` lists the pages,
  `magrathea docs <page>` prints one, and `magrathea docs -out <dir>` writes `README.md` and the tree of `doc/` as
  Markdown files. A link to a file outside of the embedded set (`plans/`, `adr/`, `third_party/`) becomes plain
  text with the path in the repository, so that no link of the written tree points to a missing file.
- Tests: each page and each link of `doc/` is in the embedded set; each link of the tree that `docs -out` writes
  resolves; the VM test `mcp` reads a page through the tool.

## Tests (14)

- Unit tests of the tools with a fake client library (as the TUI).
- VM test `mcp`: a test script speaks JSON-RPC to `magrathea mcp` through stdio, as an MCP client: it lists the
  tools, reads the devices, asks "can laptop reach db on tcp/22?", proposes a policy and a join token. The change
  set waits; Alice approves it in the CLI; the join text appears only in the CLI, never in the MCP answers.

## Steps of 0.5

- 0.5a (done): `magrathea mcp` with the read tools, and `magrathea mcp -local`. Technical defaults: go-sdk
  v1.8.0; typed tools (`mcp.AddTool`, the SDK makes the JSON schemas and the structured result); the tool
  descriptions say which values are untrusted; without a session, a tool returns an error with the hint
  `magrathea login`. The flag is `-local` (Go flags; `--local` also works).
- 0.5b (done): the analyze tools (`ExplainReachability`, the preview of a policy draft). Technical defaults:
  `policy.Explain` checks the inbound rules of the target that match the source (the certificate name or a group,
  the protocol, the port) and the outbound rules of the source (strict outbound). The policy lines: each rule
  compiled alone gives the target such an inbound rule; when the empty policy already gives one, it is an
  invariant of Magrathea (no line). A pending or quarantined source has the group `mg:bootstrap`. The RPC takes the
  names of devices (not revoked) or of active server nodes.
- 0.5c (done): the propose tools: change sets without an approval, `ChangeSet.origin`, the origin in the review and
  the badge. Technical defaults: `ProposeChangeSet` version 2 records a change set without approvals and checks
  the origin (at most 120 characters, no control characters); version 1 keeps its rules, so that the log of older
  releases gives the same state. A change set applies only with the approval of its author (`settle`; before 0.5,
  the author always approved first): another admin can not apply an MCP proposal alone. The server sends version
  2. `WaitsFor` (badge, "waits for you") also counts the own proposals without the approval of the author. The
  audit event `change_set.proposed` has the origin. The client name comes from the MCP initialization, without
  control characters, at most 80 characters.
- 0.5d (done): join tokens through MCP (the local token file, `admin token show`, the join text after the
  approval). Technical defaults: the client library makes the value (`ProposeJoinToken`), so that the MCP code
  never has it; the directory is `<cache directory>/magrathea/tokens` (mode 0700, files 0600;
  `$MAGRATHEA_TOKEN_DIR` replaces it); a failed proposal removes the file. The tool `propose_join_token`: the own
  user by default, or another user or a profile; mode auto for owners and admins, else approval (question 85);
  the limits of the uses and of the validity as in the CLI (plan 55 §7; until 0.42: at most 1000 uses and 168
  hours).
- Rebase (found by the VM test `mcp`): when the user approves one of two proposals, the other has an old base
  revision and is a conflict (19). `magrathea change rebase <ID>` (only the author) proposes the same operations
  again at the current revision, with the same origin, without an approval; the user reviews and approves the new
  change set. A token keeps its ID, so its value on the device stays valid. `change list -proposed` lists the own
  change sets in conflict; `change approve` of a conflict gives the hint. The automatic rebase of 11 is not in 0.5.
- 0.5e (done): VM test `mcp`, documentation (README, slides), release 0.5.0.
