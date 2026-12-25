# 55. The parity of the frontends (release 0.43)

Status: decided (questions 447 to 449, the owner on 2026-12-13). Release 0.43.

## 1. The goal

Each function of Magrathea is available in the CLI, the web GUI, the TUI and MCP. The CLI is the reference. The
exceptions are only:

- **MCP:** the rules of security in §3. MCP reads all information (question 348) and proposes changes; a human
  approves each proposal.
- **Not possible in a frontend:** a passkey (WebAuthn) needs a browser: not in the TUI. The offline root key is on
  the machine of the admin: the commands with `-root-key` stay in the CLI; the web GUI and the TUI show the command
  (as today), and they do the part without the root key (`-root-detached`, or a network without an offline root).
- **The private key of an unmanaged device** (ADR-0036, plan 29): the web GUI and the TUI do not make it and do not
  read it: `unmanaged add -make-key` and the `-key` of `unmanaged renew|issue` stay in the CLI. The frontends add a
  device with its public key, and the configuration expects the key on the device (decided by the agent in step c,
  2026-12-13: the Accepted ADR comes first).
- **The host:** the commands of the host (`install`, `uninstall`, `up`, `down`, `service`, `agent`, `nebula`,
  `hooks`, `server`, `signer`, `edge -config`, `root init|pub|sign`, `gateway rules|check`, `completion`,
  `licenses`, `docs`, `tray`, `gui`, `tui`, `mcp`) stay in the CLI.

Until 0.42 the TUI had only "the daily administration" (plan 20), the web GUI missed functions that came after
release 0.16 (plan 29), and MCP proposed only some changes (plan 22). An audit of 2026-12-13 compared each CLI command
and its flags with the three other frontends: §5 to §7 have the result.

## 2. The rule for new functions

- A new CLI command or flag of an admin or a device function comes with its form in the web GUI and the TUI and its
  tool in MCP, in the same release, or with an entry in the list of exceptions (`doc/frontends.md`, "Only in the
  CLI", with the reason).
- The test `TestFrontendParity` (cmd/magrathea) reads the command tree of the CLI and a table of the frontends (for
  each command: the page of the web GUI, the screen of the TUI, the tool of MCP, or an exception with its reason). A
  command without an entry fails the test. The table is the source of the list in `doc/frontends.md`.
- `TestParity` of MCP (question 348) stays: each field of a read response is shown in MCP or is in the list of the
  sensitive fields.
- Release 0.54 (plan 66 §4): the option `identity=` of a namespace entry is in the CLI, the web GUI, the network
  document and MCP (MCP reads it and proposes a change); the effective state is in each frontend (the TUI in the
  device tab: it has no Kubernetes view). `Device.k8s_identity` is an exception of `TestParity` (`list_k8s_clusters`
  has the state). The binary `magrathea-serviceid` (the sidecar, the probe, the test headers) and the C library are
  not frontends: no parity.

## 3. MCP: the changes that MCP does not propose (question 447)

MCP proposes each change of the CLI, except the changes that control the guard rails of MCP itself or that need the
offline root. Plan 22 (approve, reject, secrets, debug on) and plan 11 stay. The list:

- The authentication: `auth methods`, `auth step-up-critical`, `auth step-up-each-change`.
- The approval requirements: `approvals set`, `approvals cancel` (plan 50 said "MCP proposes changes as for other
  settings": changed by this decision).
- The roles: `user roles`, and `user create -roles` with a role (a new user without a role: a proposal).
- The identity rules and the roles of IdP devices: `idp rules set`, `idp role-device`.
- The trust of the nodes and the root: `root set`, `node endpoints`, `node config-agreement`, `node entitlements`,
  `node add`, `node promote|demote|remove`, `node rotate-ca`, `node rotate-keys`, `node credentials`,
  `node credential-roles`, `node recommendation apply`.
- `token create -replace` (it moves the identity of a device to a new key).
- `device revoke -local` (not a change set: the node applies it without a quorum). The same for `device left` (the
  signed statement of a device; decided by the agent in step d, 2026-12-13).
- Decided by the agent in step d (2026-12-13): `unmanaged issue` (a person gives the certificate and the
  configuration to the device) and `config withdraw` (only a proposer withdraws; a user rejects the own proposal,
  and MCP does not reject) have no tool; a debug grant of `propose_document_put` never permits MCP sessions (plan 11).
- MCP checks each operation of each proposal against this list, also the operations that a rollback or a rebase
  copies (a fix of step d).
- Unchanged from earlier plans: approve and reject a change set (plan 22, plan 11); a debug session on and the debug
  mode on (plan 11); the secrets (token values, the secret files of `idp put`, a new SCIM token, `webhook set`,
  `proposer create`, `unmanaged add -make-key`; plan 22); the acceptance of a document and the confirmation of an
  access review (plan 47); the writes of backups (plan 44); `config propose` (plan 43 §9); the local functions of a
  device (connect, disconnect, exit, settings, tunnel, forget, credentials: MCP of a device only reads, plan 11).

All other changes get a proposal tool: §7.

## 4. The TUI: generic screens and key screens (question 448)

- **A generic screen for each admin area** (users, groups, profiles, documents, server nodes, routes, exits, DNS,
  unmanaged hosts, IdPs, edges, access requests, webhooks, proposers, settings, features, approvals, backups, audit):
  a list of the objects, a detail view, and forms. The forms come from one description of each operation that the CLI
  and the TUI share (the fields, their types, the limits and the help text), so that a new flag of the CLI is also a
  field of the form. A change goes through the review of the change set and the step-up, as today.
- **Key screens by hand** where the work needs more than a form: the documents (the text, the review of the records,
  the access review), the debug mode (the session of an admin, the queries), the network configuration (the plan
  and its diff), the monitor (logs, traces, top), the settings of this device.
- **The shared description (decided by the agent in step e, 2026-12-13):** the description is the command tree of
  the CLI itself. `cmd/magrathea` gives the TUI a catalogue of its commands: the path, the synopsis of the usage
  text, and the flags of each command with their type, default and help (the `flag.FlagSet` of the command). The TUI
  shows the catalogue as the command palette (the key `:`), grouped by the area; a new command or flag of the CLI is
  at once an entry or a field of the form. A read (`list`, `show`, `status` and similar) runs in the TUI, and the TUI
  shows its output (the list and the detail view). A change runs as the CLI command in the terminal (the TUI gives
  the terminal to it, as to the editor of the policy): the review, the confirmation and the step-up are those of the
  CLI. Thus the TUI has no second implementation of an operation and of its checks. The limits of a field stay in
  the CLI: it checks the values and shows the error.
- The roles `monitor` and `debugger` get the admin view of their functions (today the admin tabs need owner, admin,
  approver or viewer: `internal/tui/data.go`).

## 5. The bug of the TUI

The TUI approves a device without the hash of the attestation `device-approval` and the verification code
(`internal/tui/actions.go`); with a required attestation, the state machine refuses the approval
(`internal/fsm/attestation.go`). MCP has the same gap. The fix: the TUI asks for the code (as the web GUI and the
CLI), and sends the code and the hash. MCP refuses the proposal of the approval when the attestation is required: the
code proves that a person compared it, and an AI tool can not attest that (as it can not accept a document). A test
first.

## 6. The web GUI: the gaps

- **Documents:** the types `debug-grant` (the limits: the longest session, the scopes, MCP, the pause, the validity),
  `carrier`, `locked-settings`, `role` (`role:<role>`), `access-review`, `break-glass`, `device-approval`,
  `backup-key`; the grace period of `require`; an older version of a document; the export as CSV; the holder of a
  backup key proves the key (`consent backup-key show|attest`).
- **Devices and access:** `device revoke -local` (with the step-up); `token show` of a token
  of an MCP proposal; the validity of `invite` and of `idp descriptor`; the roles of a new user in
  `access approve -new-user`; `user list -removed`.
- **Nodes:** `node endpoints` without an offline root.
- **IdP:** the limits of `idp put` (`-refresh-interval`, `-browser-max-age`, `-auth-max-age`, `-unreachable-grace`,
  `-unreachable-resume`, `-mass-refusal-percent`, `-mass-refusal-min`, `-logout-effect`, `-max-idp-groups`, the
  limits of SCIM) and their display; `idp rules test`.
- **The session:** `logout`; `login -user` (another user on this device).
- **Policy and changes:** `policy set -now`; the export of the paths as DOT; the number of revisions
  (`change list -n`) and the span of the audit (`audit list -since`).
- **This device:** `settings set|reset|advanced`; `debug service on|off -scope -for`.
- **The network configuration:** `config export`, `config plan`, `config propose`; check that "Reject" of the page
  Changes is `config withdraw`.
- **The monitor:** `monitor logs`, `monitor traces`, the live view of `monitor top`.
- The time limit of a debug query (`-wait`).

## 7. MCP: the gaps

- **Reads:** `proposer list`; `consent export`, `consent list -retired`, `consent show -version`; the operations and
  the origin of a change set (`change show`); `monitor logs -component`; `invite` and `idp descriptor` (not
  secrets); `idp rules test`; the OTLP setting and the redirect URI of `idp show` (to check).
- **Proposals:**
  - Tokens: `token create -ip4`; the limits of uses and validity as in the CLI.
  - Devices: `suspend`, `activate`, `confirm-oidc`, `presence`, `idle`, `idle-defaults`, `device settings`, `left`,
    (`approve` stays refused with a required attestation, §5).
  - Users and groups: `user create` (without roles), `disable`, `enable`, `remove`, `user idp`,
    `remove-credentials`, `user idle`; `group create`; `group idp` (plan 32 promised it).
  - Profiles: `profile put`, `profile idle` (plan 11 promised them).
  - IdP and edge: `idp put` (the fields that are not secrets), `idp remove`, `scim-token -remove`,
    `scim-hold approve|reject`, `local-credentials`, `membership approve|reject`; `edge attach|detach`;
    `access on|off`, `access approve|deny` (plan 32 promised them).
  - Nodes: `node relay` (plan 31 promised it), `node routing`, `node settings`; `features settings|hold|enable`.
  - Policy and routing: `policy set -now`, `rollout continue`, `exit remove`, `exit offer -priority`,
    `paths reports`, `unmanaged gate`, `unmanaged add -pubkey`, `renew`, `issue`, `audit retention`,
    `webhook remove`.
  - Changes and config: `change rebase`, `change rollback` (both make a new proposal); `config withdraw`,
    `config manage|unmanage`; `proposer revoke`.
  - Debug: `debug session off`, `debug allowed off` (both make access smaller).
  - Documents: `document put`, `require`, `retire`, `enforce` (plan 47 deferred them in 0.35).

## 8. The TUI: the gaps

The TUI writes today: approve, reject, revoke, confirm and rename a device; the groups and the strict outbound of a
node; the members of a group; the state of a user and its removal; the policy; a token of the own user; the review
of proposals. All other admin functions of the CLI are missing (113 rows of the audit), in these areas: devices
(suspend, activate, `revoke -local`, `confirm-oidc`, groups, idle limits, settings, presence, left), tokens and
invitations (all flags), access requests, users, groups, profiles, documents (admin and device), server nodes, policy
(`-now`, rollout, topology, paths), routes, exits, DNS, unmanaged hosts, the settings of the network and of the
device, the authentication, the own credentials, logout, the revisions, rebase and rollback, the network
configuration, the monitor, the debug mode (admin and device), the features, the approval requirements, the backups,
the audit, IdPs, edges, webhooks and proposers. The generic screens of §4 close most of them.

## 9. The steps of 0.43

a. The bug of §5 (TUI and MCP), with a test first.
b. `TestFrontendParity` and its table (§2), with the gaps of §6 to §8 as the known entries; each step removes its
   entries.
c. The web GUI: the documents first, then the other gaps of §6.
d. MCP: the reads and the proposals of §7; the list of §3 in `doc/admin/mcp.md`.
e. The shared description of the operations, then the generic screens of the TUI and the key screens (§4).
f. `doc/frontends.md`: the list "Only in the CLI" from the table; the tutorial and the pages of each area.
g. The VM tests: `gui` and `mcp` for the new forms and tools; a TUI test of the generic screens.
h. A security round at the end of 0.43, after all other steps (the owner, 2026-12-13), then the full check.

## Related ideas

None.
