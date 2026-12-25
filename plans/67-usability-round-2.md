# 67. The second usability round: consistency and responsiveness

Status: in implementation (2026-12-25), for release 0.54 together with plan 66 (question 588). Questions 577 to 588
decided.
Related: plan 53 (the first usability round, its checklist and questions 426 to 433), plan 55 (the parity of the
frontends), plan 29 (the frontends), ADR-0002 (ease of use is very close to security and resilience).

## 1. The goal

The frontends stay easy to use and consistent after 26 releases since plan 53, and they stay responsive with a large
network and with an unreachable server node. The second goal is new in this round: plan 53 did not examine the
responsiveness.

## 2. The method

1. A workflow of eight Fable agents (2026-12-25, commit 5bafab83). Seven reviewers, one for each area: the web GUI,
   the TUI, the CLI, MCP, the Android app, the tray and the desktop (Linux, macOS, Windows, the NetworkManager plugin,
   polkit), and the user journeys with the documentation. Each reviewer used the checklist of plan 53 §3, the rules
   of AGENTS.md and plan 55, and four questions: usability, consistency with the other frontends, the rules, and the
   responsiveness (a blocking call on a UI thread or an event loop, timeouts, progress, 2000 devices, an unreachable
   server node). All reviews were static; a reviewer ran a short benchmark or measurement only where it was
   necessary.
2. An eighth agent compared the reviews: a table of the terms (§3), the merge of findings with one cause, the batches
   (§5), the responsiveness targets (§4) and the decisions for the owner (§6).
3. The agent of the session checked the high findings TUI-01, CLI-01 and MCP-01 in the code; they hold. The reports
   are in `.cache/usability-round/` (not in git). The findings are in §8.
4. The implementation follows plan 53 §2 steps 4 and 5: a failing test first, one commit for each batch.

Result: 132 findings (5 high, the others medium, low and nit), 25 batches.

## 3. The terms (checklist rule 1 and rule 2)

Conflicts between the frontends (the full table is in the report):

| Concept | Conflict | Proposal |
|---------|----------|----------|
| Refuse a new device | the GUI and the TUI "Reject", the CLI only `device revoke`; an access request "Deny" | question 579 |
| The person who decides | "admin", "administrator", "your IT", "approver" | question 580: "your admin" for a user, "approver" only for the role |
| Put a device into the network | "join", and "Enrolled as", "not enrolled" in the CLI | "join" everywhere (question 580) |
| The sum of the devices that wait | "pending devices", but `pending` is also one state | "waiting devices" (question 580) |
| Disconnected by a user | the tray always says "by you" | the tray names the user, as the CLI and the GUI (B10) |
| An expired certificate | "0 min" in the CLI | "expired" (B10) |
| `State:` | the state directory and the device state in the CLI | `Directory:` for the directory (B10) |
| The network fingerprint | 64 hex digits, and groups of 4 | groups of 4 where a person compares it (the confirmation of each join); the 64 digits where a person copies it into a flag (`admin node list`, `server init`; scripts and the VM tests read them); each input accepts both (B10, a default of the agent) |
| The place of an approval | MCP says "CLI or TUI"; the guard says "the CLI, the TUI or the web GUI" | one text (B10) |
| Times | the dashboard of the GUI in UTC, the other pages local | local time (B10); MCP stays UTC |
| The confirmation | "Apply this change?", "Review", the verb, "…" | the verb with "…" (B10, B23) |

Consistent everywhere: Connect, Disconnect, Forget network, Add a device, Approve, Log in, the verification code,
the risk classes and the approval modes.

The terms go into one label table in the code (B10), with a test that each frontend uses it for the device states,
the roles and the actions.

## 4. Responsiveness

The main risks:

1. **An unreachable server node.** The web GUI and the TUI show the local state of the device only after the server
   calls end (up to 20 seconds each). The web GUI repeats them every 5 seconds behind one lock, so "Disconnect" also
   waits. The Android app polls every 2 seconds without a backoff.
2. **A large network.** With 2000 devices the page Devices has 5.2 MB and loads again every 5 seconds (measured);
   `tools/list` of MCP has 190 KB (measured); each open TUI loads 12 full lists in a minute.
3. **A person in the loop.** A deadline of the CLI includes the time of the questions (CLI-01); a debug query holds
   the lock of the GUI for up to 2 minutes 20 seconds; MCP has no deadline for a tool call.
4. **No feedback.** The tray loop blocks for up to 35 seconds (60 with polkit); Android shows "Not connected" for up
   to 15 seconds after "Connect"; the TUI accepts keys while an action runs.
5. **Background cost.** The polls of the app, the tray and NetworkManager do not stop when nobody looks.

The targets (question 585; the numbers are a proposal). Each target has a Go test in `check`; only the Android parts
need the emulator.

| # | Target | Test |
|---|--------|------|
| R1 | The local state of the device shows in 500 ms when no server node answers (the GUI "This device", the first screen of the TUI, the tray menu, Android Home, `status`) | a fake backend whose server calls block |
| R2 | Each action that can take more than 1 second shows a progress text in 200 ms, and its control is disabled | model tests of the TUI and the tray; a test of `gui.js`; an emulator test |
| R3 | Each server call has a timeout: 10 seconds for one page or one refresh, 20 seconds for a change; no deadline runs while a person answers | a test with a slow `Confirm`; a page with a blocked backend |
| R4 | At most one update of a view runs at a time; after a failure the interval doubles up to 60 seconds | a test with a fake clock; a count of the requests of `gui.js` |
| R5 | A list answer has at most 100 rows (a GUI page) or 200 KB (an MCP result) by default, and gives the total | a fake backend with 2000 devices |
| R6 | An idle frontend makes at most 2 server calls in a minute, and none when it is hidden | a counting fake client; `repeatOnLifecycle` on Android |
| R7 | `tools/list` of MCP stays below a fixed size | a size test of `NewServer` |
| R8 | A render of the TUI takes less than 16 ms with 2000 devices | the benchmark of the reviewer (6.4 ms) as a test with a limit |

## 5. The batches

One commit for each batch, a failing test first ("T": the test is simple). The order of §7.

| Batch | Content | Severity |
|-------|---------|----------|
| B1 | TUI: `merge` copies `approvals`, so Features shows the approval requirements. T | high |
| B2 | CLI: the deadline starts after the last question; no deadline while `-root-detached` waits; a text for an ended deadline. T | high |
| B3 | Web GUI: one update at a time in `gui.js` (abort, backoff); the local agent calls outside the lock; the local state before `WhoAmI`; one deadline for a page; the debug query outside the lock. T | high |
| B4 | TUI: the local status as its own message; the remote calls in parallel; no second refresh while one runs; the age of the data from a good fetch. T | medium |
| B5 | Web GUI lists: a page limit with a count, the action panels on request, no update without a change, an interval for each page, a size test with 2000 devices. T | high |
| B6 | MCP lists: a state filter, an owner, a group, a limit, `truncated`; a limit and filters for the audit; the groups one time for each call (question 584) | high |
| B7 | One count call (waiting devices, proposals) for the badge of the GUI, the TUI, the tray and the Android Admin tab; a slower rate; keep the last good value (question 586) | medium |
| B8 | One shared error text package (from `internal/gui/errtext.go`) for all frontends: the message, then the next step of each frontend | medium |
| B9 | A busy state and progress in each frontend; a review runs one time | medium |
| B10 | One label table and the term fixes of §3 | medium |
| B11 | The status of a waiting device: the verification code in `GetStatusResponse`, a notice with the next step for each state, the fingerprint for the admin in the GUI and the TUI; one renderer for `status` | medium |
| B12 | Lost input: the filter in the back path and the form by its action (GUI); the user in the login form; the read-only fields after an idle stop; a policy edit stays (TUI); the selection by ID (TUI); the error of an action stays; long notices wrap; secrets in the AppModel (Android) | medium |
| B13 | Web GUI: "Roll back …" for each row that shows it. T | medium |
| B14 | TUI keys and scroll: the clamp of `G`, the keys of the details view, `q` in details, `l` in Monitor, `x` in Settings (question 583), the help with all keys and "service". T | medium |
| B15 | TUI: the step-up for each change (question 582) | medium |
| B16 | Windows tray: a queue of notifications; a close removes only the shown one. T | medium |
| B17 | Tray: the state "no agent"; the network name from the status; `device/add`; the join page; a mark for the attention lines; the end of a session stays; NetworkManager without the poll of all profiles | medium |
| B18 | Android: the polls follow the lifecycle with a backoff; work off the main thread; the result of a download; two password fields; a second invitation; live regions; FlowRow and the QR size; buttons on the Home cards; the debug section; the camera settings | medium |
| B19 | Documentation: Reports and Monitor in the navigation; four or five frontends; the tray events (with a test against `tray.Events`); the NetworkManager entry; Android uploads and documents; `-show email`; long sentences; a page `doc/user/problems.md` | medium |
| B20 | CLI help: the usage and a sentence for `join`, `up`, `status` and the others; hidden wrapper flags; `admin -h` by noun; one command on each line | medium |
| B21 | MCP texts: no plan or release references (with a test); enums and one input type for each tool; errors that name the object and the list tool; a refusal of a value out of range; the order of logs | medium |
| B22 | CLI output: `admin profile list` (parity); headers and tabwriter; the filters of `device list`; `-json` (question 587); completion values; `-out` aliases; the duration flag | medium |
| B23 | The confirmation by risk, one rule for all frontends (question 581) | low |
| B24 | Exit codes (question 577), the verbs and nouns of the CLI and the place of `-yes` (question 578, the table below), MCP tool names | low |
| B25 | Accessibility: an ASCII mode and the colors of the TUI, the repeated alert of the GUI, a small terminal in the onboarding, the 48 dp test of Android | low |

Rule violations (fixed in the batches): "may not" in the tray title (B10); "from release 0.14" in
`cmd/magrathea/status.go` (B20; `doc/` and the texts have no history); plan references in MCP descriptions (B21);
`doc/frontends.md` and the navigation behind the code (B19); the parity gaps `admin profile list` (B22) and the
approval requirements in the TUI (B1); `x` against question 430 (B14).

## 6. The decisions of the owner (questions 577 to 588)

All recommendations, with three changes: the CLI renames its verbs now (578); `-json` for all commands (587); the
whole plan in release 0.54 (588), also the later group.

The verbs and the nouns of the CLI (question 578; a proposal of the agent, confirmed by the owner on 2026-12-25):

| Verb | Meaning | Commands (today → then) |
|------|---------|-------------------------|
| `create` | makes a new object with an ID or a secret that the server makes; fails when it exists | `token create`, `proposer create` (no change) |
| `put` | makes or replaces a named object from its full definition; the same input gives the same result | `profile`, `idp`, `route`, `exit`, `service`, `document`, `k8s cluster` (no change); `user create` → `user put`, `group create` → `group put`, `webhook set` → `webhook put`, `backup target set` → `backup target put`, `dns record add` → `dns record put`, `unmanaged add` → `unmanaged put`, `wireguard add` → `wireguard put` |
| `set` | changes one value of an object or one setting | `setting set` (no change) |
| `add`, `remove` | adds or removes a member of a set | the members of a group; `node add` stays (a server node joins the cluster, not a definition) |

- The nouns are singular: `admin approval`, `admin feature`, `admin report`, `admin setting` (also for the
  `settings` of a device and a node: `admin device setting`), `magrathea service`.
- An old form gives an error that names the new form, for one release; then it goes. The CHANGELOG lists each rename.
- The table is checked against the code at the start of B24: a command whose current verb has another meaning
  (for example a `put` that fails when the object exists) keeps its verb or gets the right one.

The check of the table against the code (B24, 2026-12-25). The exceptions:

| Command | Result | Reason |
|---------|--------|--------|
| `user create`, `group create` | keep `create` | The command fails when the login or the group name exists (`CreateUser`, `CreateGroup`). It does not replace the object: a `put` would have another meaning. |
| `dns record add` | keeps `add` | A record is a member of the set of records of a name (more A records for one name). The command fails for the same record, and `dns record remove` removes it from the set. |
| `unmanaged add` | → `unmanaged create` | The command makes a new device with a new ID and a certificate (with `-make-key` also the key), and it fails when the name exists. This is `create`, not `put`. |
| `wireguard add` | → `wireguard create` | The command makes a new peer with a key pair and addresses, and it fails when the name exists. This is `create`, not `put`. |
| `magrathea services` | keeps the plural | `magrathea service` is the command of the agent service of the host. |
| `magrathea settings`, `magrathea reports` | keep the plural | They are commands of this device, not nouns of `admin`; the decision names only the nouns of `admin`. |
| `admin paths reports` | keeps the plural | It is the switch of the path reports, a word of `paths`, not a noun. |
| `admin node add` | keeps `add` | As the table says: a server node joins the cluster. |
| `admin feature setting` | singular | The settings of the device features follow `admin device setting`. |

`-yes` is a flag of `admin`, `change`, `config`, `settings` and `consent`; the subcommands also accept it (the help of
the subcommand does not show it).

The names of the MCP tools (MCP-16, decided by the agent): the names stay. A client permission names the tools, and
an MCP client gets no message with a new name (the CLI gives one for an old form). The rule for new tools: a read is
`list_<things>` or `get_<thing>`; a proposal is `propose_` and the words of its CLI command without `admin` (for
example `propose_dns_record_add`). The tests `TestToolNames` (internal/mcp) and `TestProposeToolNames`
(cmd/magrathea) check the rule; their lists of older names only become shorter. The tool subsets of MCP-03 are
IDEA-0063 (question 584).

The JSON output of the CLI (question 587, the shape decided by the agent in B22): `-json` on each command except the
daemons, the interactive programs and the streams (the list `noJSON` in `cmd/magrathea/jsonout.go`; `monitor logs`
keeps its own `-json` of one object for each line). One registration in the dispatcher (`exec`), one printer
(`jsonOut`); `TestJSONEachCommand` checks each command. The shape, version 1: one object on one line on stdout at the
end, `{"version": 1, "command": "<words>", "exit_code": <n>, "result": {...}, "output": ["<line>", ...]}`. `result`
has the data of the command (absent without data): `change` for each change set (`state`, `change_set`, `revision`,
`needs`, `guard`), the lists of devices, users, groups, profiles, revisions and proposed change sets, and the device
of `status`. The API objects are in the protobuf JSON mapping. `output` has the text lines, which also go to stderr at
once (a review, a link, a question). A new field keeps the version; a removed or changed field increments it. Other
commands get fields in `result` when a script needs them; until then their data is in `output`.

## 7. Steps

The release: 0.54, together with plan 66 (question 588).

- [x] (a) The review (§2), the batches and the questions (2026-12-25).
- [x] (b) The decisions of questions 577 to 588 (2026-12-25).
- [x] (c) The small bugs with a failing test: B1, B13, B16. Done: cb88a703, 42894e63, 7132381b.
- [x] (d) The unreachable server node: B2, B3, B4; the targets R1, R3 and R4 for the CLI, the web GUI and the TUI
  (the tray and Android: B9, B18). Done: e8e21345, 41e0eb2a, cfa597a2.
- [x] (e) The consistency: B8 (the shared error text), B10 (the label table). Done: 875084e2, 23b7a619, 67664569,
  9a106750, a717d4fb, 35663bd7, 2ddd95ee, 937e3990, 80795857, d481730e, 31774d37. The confirmation with the verb
  and "…" (§3) goes with B23.
- [x] (f) B11, B12, B14, B19, B20, B21 (without the schema change). Done: 4bf1a82f (B11); 232c47eb, ed98db97,
  220b500c, ce699272, 2ed313cd, 407bc589, dbe3fb7f, 6968b6b9, 00a09ca8, 662302d6, dc70c91a (B12); 029dab68 (B14);
  1c1785e4, 968f9621 (B19); c46f4d21 (B20); 161b4b3c, ad8f4f77, 71072c9a, 73920dab (B21). MCP-09 (the enums and one
  input type for each tool) goes with B24.
- [x] (g) The lists: B5 and B6 with a page limit, the state filter and `truncated`; the targets R5 and R7. Done:
  8c5eba58 (B5, R5 for the web GUI), 26d2382f (B6, R5 for MCP, R7).
- [x] (h) The later group: B7 (a feature gate, plan 23), B9, B15, B17, B18, B22, B23, B24, B25; the targets R2, R6
  and R8. Done: 1c652e06 (B7: the call CountWaiting with the gate `api/count-waiting`; the TUI keeps its lists, because
  its tabs and the count of the idle service devices need them); a472aad4, 76d4da20, c0b34ea7 (B9); 339f668b (B15);
  cc5387a8, 68001b68, 3e8353fe, 05004be1, d4980ef0, d49ff1ab, 56004e8e, 05653250, e3e2e899, ab30f493, 141bdb54 (B17);
  c3f07843, d38dfa22, 11d796e2, 30192fa4, ff9c5c1e (B18); 98fde018, a4d5904c, b50627cd (B23); adab828b, b2592696,
  a0e95ee2 (B24); 23bf8d66, 1fd09b81 (B25); 76d4da20 (R2); b71c98b7, af8700f9, 7e085943 (R6); de6f89ae (R8); 442c620a, 8286e8c2, 83796e3c, 956d4940, 7597d4bd, cc247181,
  bd5d66a9, 0a8b511d, 72e1e681 (B22). Known limits: "Add device" in the TUI under the step-up for each change names the command palette (the token
  is signed in the client library); the agent answers a disconnect only after its last report (DOCS-FLOWS-13, the
  agent part); GUI-04 (a new TLS connection for each call) and the audit list of the GUI without a limit (GUI-06)
  stay for a later round.
- [x] (i) A second look with the gallery of the web GUI (the skill `gui-review`) and the VM tests of the frontends.
  The VM tests (2026-12-25, at aefa1923): 31 tests; fixed on the way: c3d097a1 (connect waits until Nebula runs, the
  test nm-plugin), aefa1923 (governance: the exit code 4), 6628e0e5 (debug-mode: the header of the tables);
  getting-started failed once under the load of the host and passed again without a change. The gallery: 7c9dd6e8
  (the gallery waits for the update of a page). The review: about 100 findings in the groups A to G (the owner: fix
  all of them); merge f6c8d420 (5687d8fc, 2f19bc50: A and B; 36f86fd4 to ecaa7540: E, F and the texts of G;
  dd6bf092, 91c51f5d: C, D and the layout of G; f441a5d8, 1054beae: each duration field accepts days; 143ad5dd,
  16340121: the findings of the second gallery). The automatic findings of the gallery: 60 before, 2 after. Not
  fixed: a list of the join tokens (R2 M11: the API has no call; a new function), the lowercase enum summaries (R4
  L3: they are the names of the CLI). Later (the rule of AGENTS.md: a finding that is worth its cost goes into the
  current release): 993fe65c (R2 M8, the names in the details), 5990c848 (R4 M9, a select for each client setting
  with fixed values), merge 3c946f48. Stays: the value of "Set a setting" is a text field (a select would need
  JavaScript that follows the selected setting; the server refuses a wrong value with the list of the values, and the
  page names the values); the lists of values of Advanced are in the templates, because `internal/gui` does not
  import `internal/fsm` (a shared package is a refactoring without a defect).

Ideas, not in this plan: an update of the GUI only when the data changed (HTTP 304) and the action panels on request;
a name lookup on the server; MCP tool subsets and progress notifications; an ASCII mode of the TUI; the Android file
chooser; the signals of NetworkManager in place of the poll.

## 8. The findings

The ID, the severity, the kind (usability, consistency, rules, responsiveness, docs, parity, accessibility), the
finding and its batch. "(plausible)": the code does not show it completely. The details are in the reports of the
reviewers (`.cache/usability-round/<area>.md`).

### The tray and the desktop

| ID | Severity | Kind | Finding | Batch |
|----|----------|------|---------|-------|
| TRAY-01 | medium | responsiveness | Menu actions and "Open" block the loop of the tray, without a deadline or feedback | B9 |
| TRAY-02 | medium | usability | Agent down: "Disconnect (the network does not permit it)" and a wrong next step | B17 |
| TRAY-03 | medium | usability | Windows: one notification slot; a close removes another notification | B16 |
| TRAY-04 | medium | consistency | "Disconnected (by you)" also when another user disconnected | B10 |
| TRAY-05 | medium | responsiveness | The admin poll lists all devices and all proposals each minute | B7 |
| TRAY-06 | low | responsiveness | The NetworkManager sync polls the agent and all profiles each 5 seconds | B17 |
| TRAY-07 | low | responsiveness | After a login, "Changes (log in as an admin)" stays disabled for up to 60 seconds | B7 |
| TRAY-08 | low | usability | "The session ended" disappears after at most one minute | B17 |
| TRAY-09 | low | docs | The notification list of the docs lacks two events and one daily repeat | B19 |
| TRAY-10 | low | consistency | The network name of the title comes from the server nodes, not from the status | B17 |
| TRAY-11 | low | usability | "Add a device…" opens the top of "This device", not the section | B17 |
| TRAY-12 | low | usability | After a join from the tray, the page promises a new window; the menu lags up to 10 s | B17 |
| TRAY-13 | low | usability | Lines that need attention and info lines look the same in the menu | B17 |
| TRAY-14 | low | usability | A failed connect in the network menu gives no reason, after up to 60 s (plausible) | B17 |
| TRAY-15 | low | docs | The docs do not tell how to get the NetworkManager entry back | B19 |
| TRAY-16 | nit | rules | trayUsage has a line longer than 120 characters and does not explain -browser | B20 |

### MCP

| ID | Severity | Kind | Finding | Batch |
|----|----------|------|---------|-------|
| MCP-01 | high | responsiveness | list_devices and the other list tools have no filter, limit or pagination | B6 |
| MCP-02 | medium | responsiveness | list_audit_events returns all events of up to 720 hours | B6 |
| MCP-03 | medium | responsiveness | 149 tools and 190 KB of tool list, with no option to select a subset | B24 |
| MCP-04 | medium | consistency | The texts for the AI name only "the CLI or TUI" for the approval | B10 |
| MCP-05 | medium | rules | Plan, release and finding references in tool descriptions and errors | B21 |
| MCP-06 | medium | usability | Only the missing session gets an error with a next step (plausible) | B8 |
| MCP-07 | medium | responsiveness | No deadline for a tool call; a debug query blocks 60 s without progress (plausible) | B9 |
| MCP-08 | low | responsiveness | A name lookup loads the full list; one list call for each group | B6 |
| MCP-09 | low | usability | No enums or ranges in the input schemas; shared inputs show fields without effect | B21 |
| MCP-10 | low | consistency | Different names for the same value in inputs and results | B10 |
| MCP-11 | low | usability | Terse errors without the object or the next step | B21 |
| MCP-12 | low | usability | list_proposals shows only waiting proposals, without the origin, at most 100 (plausible) | B6 |
| MCP-13 | low | usability | Inputs are clamped silently; a repeated propose call makes a second proposal | B21 |
| MCP-14 | low | rules | reports_device has the read-only hint but has effects for other users | B23 |
| MCP-15 | low | docs | The help of -show email says less than the doc and the code | B19 |
| MCP-16 | nit | consistency | Tool names mix several patterns | B24 |
| MCP-17 | nit | consistency | "Newest" logs and spans come oldest first; audit and revisions newest first (plausible) | B21 |

### The Android app

| ID | Severity | Kind | Finding | Batch |
|----|----------|------|---------|-------|
| ANDROID-01 | medium | usability | Secrets that show one time are lost at a rotation or another configuration change | B12 |
| ANDROID-02 | medium | responsiveness | Polling of the core and of the server nodes does not stop in the background (battery, mobile data) | B18 |
| ANDROID-03 | medium | responsiveness | "Connect" gives no feedback for up to 15 seconds: the card stays on "Not connected" | B9 |
| ANDROID-04 | medium | responsiveness | Core calls and I/O on the main thread that can wait for seconds (ANR risk) (plausible) | B18 |
| ANDROID-05 | medium | usability | A failed download in the web GUI of the app is silent | B18 |
| ANDROID-06 | medium | usability | No progress indicator in the app; lists show their empty state while they load | B9 |
| ANDROID-07 | medium | consistency | Errors are the raw text of the core without the next step; the web GUI maps the same errors | B8 |
| ANDROID-08 | medium | consistency | The new password is one hidden field; the web GUI asks two times | B18 |
| ANDROID-09 | low | usability | An invitation for a phone that has a network already is dropped without a message | B18 |
| ANDROID-10 | low | parity | The web GUI in the app can not upload a file, and neither the page nor the doc says so | B19 |
| ANDROID-11 | low | docs | The screen "Documents" and the Home card "Documents" are not in the Android guide | B19 |
| ANDROID-12 | low | consistency | "admin" and "administrator" for the same concept in one app | B10 |
| ANDROID-13 | low | usability | Client settings: "Remove all my changes" without a question, "Save" without feedback, fields without a label | B12 |
| ANDROID-14 | low | responsiveness | Large networks: the Admin tab loads all devices; the peer list is not lazy and has no search | B7 |
| ANDROID-15 | low | accessibility | Errors and changes of the state are not announced to TalkBack | B18 |
| ANDROID-16 | low | accessibility | Large fonts and narrow screens: rows that do not wrap, a fixed QR code, a dialog without a scroll (plausible) | B18 |
| ANDROID-17 | low | usability | The cards on Home name a place in the app but do not go there | B18 |
| ANDROID-18 | low | usability | The section "Debug mode" disappears without a text when its read fails; two controls mislead | B18 |
| ANDROID-19 | low | usability | After a refused camera permission the scanner has no way to the app settings | B18 |
| ANDROID-20 | nit | consistency | Internal values appear in the texts | B10 |
| ANDROID-21 | nit | usability | Small points of the forms (TOTP field, session time, old start error, QR close) | B18 |
| ANDROID-22 | nit | docs | The 48dp statement of the guide holds, but no test keeps it true | B25 |

### The web GUI

| ID | Severity | Kind | Finding | Batch |
|----|----------|------|---------|-------|
| GUI-01 | high | responsiveness | The list pages have no page limit, and the full list comes again every 5 s | B5 |
| GUI-02 | high | responsiveness | Updates pile up behind the one-call lock when a server node is slow or does not answer | B3 |
| GUI-03 | medium | responsiveness | "This device" waits for a server node before it shows the local state | B3 |
| GUI-04 | medium | responsiveness | Too many calls for each page, repeated calls, and a new TLS connection for each call | B5 |
| GUI-05 | medium | responsiveness | Topology updates every 5 s, but its data changes at most each minute, and the update repeats the path explanation | B5 |
| GUI-06 | medium | responsiveness | Audit gets all events of the span without a limit, every 5 s (plausible) | B5 |
| GUI-07 | medium | usability | An action from a filtered list loses the filter, the open row and the input | B12 |
| GUI-08 | medium | usability | "Roll back …" shows for up to 1000 revisions, but works only for the newest 20 | B13 |
| GUI-09 | medium | usability | A double click on the button of the review page runs the change two times; the user sees an error after a success (plausible) | B9 |
| GUI-10 | medium | usability | The idle stop of the tray and of the app discards a long edit, and the message names the wrong next step | B12 |
| GUI-11 | medium | rules | The errors of a page load are raw and have no next step | B8 |
| GUI-12 | medium | usability | The login form loses the user after a refused login | B12 |
| GUI-13 | medium | usability | A paused update and a failed update are not visible; the header never updates | B9 |
| GUI-14 | medium | docs | doc/frontends.md does not have the pages Reports and Monitor in the navigation, and no text for Reports | B19 |
| GUI-15 | low | consistency | Two marks for "the review comes first": "<verb> …" and "Review" | B10 |
| GUI-16 | low | rules | Local actions that delete act at once, without a confirmation | B23 |
| GUI-17 | low | consistency | The header and Account show CLI commands where the GUI has a page | B8 |
| GUI-18 | low | consistency | The dashboard shows UTC in RFC 3339; each other page shows the local time | B10 |
| GUI-19 | low | usability | "Cancel" of a review shows as an error; an expired review goes to "This device" | B12 |
| GUI-20 | low | responsiveness | A debug query holds the lock of all pages for up to 2 min 20 s, without a progress text | B3 |
| GUI-21 | nit | accessibility | A persistent load error comes again with role="alert" at each update (plausible) | B25 |
| GUI-22 | nit | responsiveness | The gallery and the tests have no large network | B5 |

### The CLI

| ID | Severity | Kind | Finding | Batch |
|----|----------|------|---------|-------|
| CLI-01 | high | responsiveness | The 2-minute deadline of admin/change/config includes the time of the questions; -root-detached can not finish at the speed of a person | B2 |
| CLI-02 | medium | responsiveness | Device commands have the same defect: 60 s to read a document before `Type yes`, 2 minutes for the whole TOTP setup | B2 |
| CLI-03 | medium | usability | -h of join, up, status, login, connect, forget and others shows only "usage: magrathea <command> [flags]" | B20 |
| CLI-04 | medium | parity | The CLI can not list the profiles | B22 |
| CLI-05 | medium | usability | Most tables have no header, fixed column widths and one filter; no machine-readable output | B22 |
| CLI-06 | medium | consistency | The exit code 3 has two meanings, and a waiting proposal gives 3 or 0 | B24 |
| CLI-07 | low | consistency | -yes is before the subcommand in some commands and after it in others | B24 |
| CLI-08 | low | docs | The help of `admin user create -roles` does not have the role debugger | B10 |
| CLI-09 | low | consistency | `consent save` uses -o and -n; all other commands use -out; one usage writes -socket <path> | B22 |
| CLI-10 | low | usability | The completion does not give fixed values that the code has | B22 |
| CLI-11 | low | usability | connect, disconnect and forget print the socket error without the hint; the hint has no next step | B8 |
| CLI-12 | low | usability | `magrathea admin -h` has 359 lines and the commands of one noun are in up to three places | B20 |
| CLI-13 | low | consistency | Four verbs make an object; the nouns are singular and plural | B24 |
| CLI-14 | low | rules | The question is the same for each risk class (plausible) | B23 |
| CLI-15 | nit | usability | The overview `magrathea -h`: four names are longer than the column; gateway is not complete | B20 |
| CLI-16 | nit | usability | Some scoped help texts are cut or empty | B20 |
| CLI-17 | nit | consistency | Two formats for the default of a duration | B22 |

### The TUI

| ID | Severity | Kind | Finding | Batch |
|----|----------|------|---------|-------|
| TUI-01 | high | rules | Features never shows the section APPROVALS (the merge drops the fetched approval requirements) | B1 |
| TUI-02 | medium | usability | The error of an action disappears at the next automatic refresh | B12 |
| TUI-03 | medium | usability | The status line and the notices of This device cut long texts together with their next step | B12 |
| TUI-04 | medium | usability | After a failed refresh, the footer shows a wrong age of the data | B4 |
| TUI-05 | medium | usability | G/end and j scroll a text view past its end; k then seems dead | B14 |
| TUI-06 | medium | consistency | The details views and previews name keys that do nothing in the details view | B14 |
| TUI-07 | medium | usability | A policy edit is lost when the review is cancelled or the submit fails | B12 |
| TUI-08 | medium | rules | With the step-up for each change, each native action ends in an error after the review; the TUI recommends this setting and the doc does not tell the limit | B15 |
| TUI-09 | medium | usability | The selection is a row index: an automatic refresh moves it to another object | B12 |
| TUI-10 | medium | responsiveness | One sequential fetch: the local status waits for the server nodes, up to 20 s | B4 |
| TUI-11 | medium | responsiveness | Each open TUI loads the full lists every 5 seconds in each view; no pause on idle, and refreshes can overlap (plausible) | B4 |
| TUI-12 | medium | responsiveness | Long actions show no progress, have no cancel, and the keys stay active (type-ahead reaches the review) | B9 |
| TUI-13 | low | consistency | l is "next view" everywhere but opens the logs in Monitor; h/l and other keys are not in the help or the doc | B14 |
| TUI-14 | low | consistency | x is "reset" in Settings, against the rule that x is "reject" in each view (question 430) | B14 |
| TUI-15 | low | docs | The help of s does not list the state filter "service" | B14 |
| TUI-16 | low | consistency | q in a details view quits the program; in each other sub-screen it only closes that screen | B14 |
| TUI-17 | low | consistency | The filter "waiting" shows devices for which the TUI gives no key and no next step | B11 |
| TUI-18 | low | consistency | The exit node is a cycle that applies each step, and C disconnects without a question | B23 |
| TUI-19 | low | usability | The guided onboarding and the command form do not fit a small terminal; esc ends the join without a question (plausible) | B25 |
| TUI-20 | low | accessibility | No ASCII form of the signs, and dark-background colors on a light terminal that does not answer (plausible) | B25 |
| TUI-21 | low | rules | The token screen has no warning that the text is a secret, and esc, q and enter all close it | B23 |
| TUI-22 | nit | usability | Small points: empty state under a state filter, Certificates rows without an object, column order, the group input, repeated rows() | B14 |

### The user journeys and the documentation

| ID | Severity | Kind | Finding | Batch |
|----|----------|------|---------|-------|
| DOCS-FLOWS-01 | medium | usability | A waiting device cannot show its verification code again, and gives no next step | B11 |
| DOCS-FLOWS-02 | medium | consistency | The network fingerprint shows only in the CLI of the admin, and in two formats | B11 |
| DOCS-FLOWS-03 | medium | responsiveness | Each web GUI page waits for a server node (WhoAmI) behind one global lock | B3 |
| DOCS-FLOWS-04 | medium | responsiveness | The TUI shows "loading ..." until all server calls of a refresh end | B4 |
| DOCS-FLOWS-05 | medium | usability | "No server node is reachable" has no clear text outside the GUI and no page in the user guide | B8 |
| DOCS-FLOWS-06 | medium | consistency | An expired certificate shows as "0 min" in `magrathea status`; the other frontends say "expired" | B10 |
| DOCS-FLOWS-07 | medium | consistency | `magrathea status` has two different outputs (files or socket), and the label `State:` means two things | B10 |
| DOCS-FLOWS-08 | low | consistency | Reject, revoke and deny are used for the same decision about a new device | B10 |
| DOCS-FLOWS-09 | low | docs | The difference between pending and quarantined is not explained; the frontends call the sum "pending devices" | B10 |
| DOCS-FLOWS-10 | low | consistency | Admin, administrator, "your IT" and approver name the same person in the join texts | B10 |
| DOCS-FLOWS-11 | low | consistency | Join and enroll are mixed; the join with flags and the guided join report the same result differently | B10 |
| DOCS-FLOWS-12 | low | docs | doc/frontends.md and doc/admin/README.md disagree with the code and with each other | B19 |
| DOCS-FLOWS-13 | low | responsiveness | "Disconnect" waits up to 10 s for the last report; "Connected" prints before Nebula runs | B9 |
| DOCS-FLOWS-14 | low | usability | The guided join in the web GUI shows only "..." while it waits (plausible) | B9 |
| DOCS-FLOWS-15 | nit | rules | Frontend texts with history, a word outside STE, or a CLI command for all frontends | B8 |
| DOCS-FLOWS-16 | nit | docs | Some doc sentences are longer than the 25-word limit | B19 |
