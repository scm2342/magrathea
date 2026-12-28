# 72. Release 0.58: the fallback of the exit node on Android

Status: parts A, B, C and R are done (2026-12-28); the security round and the full `check` are open. Question 623 is
decided (option A).
Related: plan 24 (exit nodes), plan 28 (the Android app, "Field findings"), `internal/gateway/tunnel.go` (the rule on
Linux), ADR-0002, ADR-0014.

## 1. The scope

| Part | What | Source |
|------|------|--------|
| A | The Android app sends the traffic and the names directly while the exit node has no tunnel (no kill switch) | question 623 |
| B | The status of all frontends says that the traffic goes directly, on Linux too | found with part A |
| C | The backlog of plan 30: S-464, S-513 to S-519 (all low) | plan 30 |
| D | The docs of S-621 (TLS with a server certificate does not protect the identity), its test; IDEA-0070, IDEA-0071 | a report of 2026-12-28, question 624 |
| R | The rotation after v0.57.0 (`release/README.md` step 4) | done |

## 2. Part A: the fallback on Android

The rule is the rule of `gateway.Keeper` on Linux:

1. While an exit node is in use and Nebula runs, the core looks every 5 seconds for the tunnel to the exit node. Without
   a tunnel it starts one: at each look, and after the fallback at most every 30 seconds (the battery).
2. After 30 seconds without a tunnel, the core falls back. The VPN configuration is then the one of "No exit node": no
   default routes and no excluded networks of the full tunnel; the rule of question 534 applies to the unsafe routes.
   A mode full of the DNS that comes from the exit node (`exit_full`) becomes the mode split. The app makes a new TUN.
3. With a tunnel, the exit node comes back in the same way.
4. No fallback with the kill switch of the offer, and none with "Block connections without VPN" of Android: Android
   would block the direct traffic, so a fallback has no use.
5. The fallback belongs to one exit node. Another selection of the user uses its exit node at once. A stop of the VPN
   ends the fallback.

A new TUN starts all tunnels again. After the return, the 30 seconds start again, so the restart is not a loss of the
exit node. During the fallback, the restart has no effect on it. The core changes the fallback and the VPN
configuration under the lock of `Restart`: a change during a restart gives one more new TUN, not an old one.

**The conflict (ADR-0002):** a network that blocks the exit node moves the traffic out of the tunnel. The admin selects
the secure side with the kill switch, or the user with "Block connections without VPN".

## 3. Part B: the status

On Linux only the DNS part of the status showed the fallback; the line of the exit node said that it is in use.
`LocalExit.fall_back` is true while the traffic goes directly. On Linux, `magrathea nebula` writes the name of the exit
node into its status file; on Android the core gives it to the agent. The name must be the name of the active exit node:
a status from before a new selection does not count. The CLI, the TUI, the web GUI, the tray, MCP and the app show it.
The scope `network` of the debug mode has it with the exit node.

Not in the scope: the hooks (`exit-changed` stays the change of the selection).

## 4. Part C: the backlog

The open findings of SR-2026-12-23 (S-513 to S-519) and S-464 have fixes that are worth their cost (AGENTS.md, "Rules
for agents"). Each one gets its own commit with a failing test first; plan 30 has the fixes. Not in the scope: the rest
of S-205 (a new field in the signed change set of the author) and the CIDRs of S-355 (a new value of the chart).

## 5. The steps

1. The rotation.
2. Part B: the proto field, the status file, the frontends, the docs.
3. Part A: the core (tests first), the app, `doc/admin/routing.md`, `doc/user/android.md`.
4. Part C, one commit for each finding.
5. The security round, the full `check`, the release.

The tests: the core with a false tunnel (the loss, the return, the kill switch, the lockdown, another exit node, a
stop), and the look and the start of a tunnel with two real Nebulas in one process. The test `android-emulator` does
not lose an exit node: the test has no admin session outside the phone. The behavior on a phone is not tested until
the owner tests it.
