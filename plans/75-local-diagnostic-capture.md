# 75. The local diagnostic capture

Status: implemented (steps a to g, 2026-12-29), in release 0.59 with the fixes of SR-2026-12-29b; ADR-0103
accepted; questions 640 to 645 are decided (the owner, 2026-12-29: the recommendations, except 645: the alternative,
a client setting that an admin can lock).
Release: 0.59 (question 640).
Related: ADR-0103 (the decision), IDEA-0075 (promoted to this plan), ADR-0022 (the debug mode), ADR-0077 (the debug
grant), plan 11 (the debug mode), plan 47 (the debug grant), plan 65 (the measurement of the first connect),
IDEA-0074 (the log lines of an outage).

## 1. The reason

The owner wants to examine a bug of the network on the own devices with as much data as possible (the owner,
2026-12-29; the example: "the network does not operate on Android"). The debug mode gives only a small part of the
data, and only while the device can reach the server nodes:

- The lines of the agent are in a ring of 2000 lines in memory, the lines of Nebula in a ring of 1000 lines. A
  restart, a reboot or many new lines lose the old lines.
- The scope `logs` gives at most 256 KiB, at the level that the client setting `log.level` permits.
- The debug grant and the user documentation promise data that does not have the names of the DNS queries. Thus the
  debug mode can not take more data without a new text of the grant.
- The Android core writes its lines at the level info and higher to logcat (the tag `Magrathea`), not the lines at
  the level debug (they can come for each packet). `onAvailable` and
  `onLost` of the underlay network are not in the log.

A separate debug build is not the answer: on Android it has another signature and another application ID (another
VPN app, a new enrollment, other timing). A separate tool can not see the VPN of the app on Android without root.

## 2. The decision (ADR-0103)

The release build has a **local diagnostic capture**. The user of the device starts it on the device, for a limited
time. It writes all its data into one file on the device. The user exports the file and gives it to the receiver
that the user selects. Nothing of the capture goes to the server nodes, and an admin can not start it (also not
with the debug grant). An admin can forbid it with the client setting `debug.capture` (§7).

```mermaid
sequenceDiagram
    participant U as User of the device
    participant F as Frontend (CLI, app)
    participant A as Agent (or the core of the app)
    participant N as Nebula
    U->>F: Start the capture (time)
    F->>A: Start (local socket; check: the rights of the settings, the setting debug.capture)
    A->>N: Log level debug for the time of the capture
    loop until the end or the stop
        A->>A: Write lines, events and snapshots into the capture file
    end
    U->>F: Export
    F->>A: Export (check: the rights of the settings)
    A-->>F: The file (after a warning about its content)
```

## 3. The content of the capture

| Part | Data | Linux, BSDs, macOS, Windows | Android |
|------|------|-----------------------------|---------|
| Header | The version, the platform, the start and the end, the effective settings, the configuration version and hash, the certificates (metadata) | agent | core |
| Log | The lines of the agent and of Nebula at the level `debug`, written into the file at once (not only into the ring) | agent; `magrathea nebula` writes its lines into a second file | core (one ring for all) |
| Events | The changes of the underlay networks (an interface up or down, a new address, a new default route); on Android `onAvailable`, `onLost`, `onCapabilitiesChanged`, `onLinkPropertiesChanged` and the restarts of the VPN | agent (a poll of the interfaces each second on all platforms: no netlink, the same code everywhere; decided by the agent) | app (`NetworkCallback`) to core |
| Snapshots | The host configuration of the scope `network` (the object `host`), the tunnels, the DNS status, the exit node: at the start, at each event, and each 60 seconds | agent | core |
| Connects | The new tunnels (`connects` of plan 65) with all tries | agent | core |
| DNS (question 641: always) | Each query of the resolver of Magrathea: the time, the name, the type, the path (the agent: `zone`, `forward`, `refused`; Android: `zone`, `underlay`, `tunnel`), the server, the result and the time until the answer | agent (the resolver of the zone) | core (the resolver of the app) |
| Metrics | The Prometheus text at the start and at the end | agent | core |
| Packet headers (question 642: not in 0.59) | The IP and TCP/UDP headers of the packets in the tunnel, without the content | no (`tcpdump` on the Nebula interface) | a later step, when a capture without them is not enough |

Never in the file: keys, tokens, passwords, the content of the traffic, the values of the credentials.

The format: one gzip file with JSON lines (`{"t":…,"kind":"log|event|snapshot|connect|dns|metrics|packet",…}`), so
that a tool and an AI can read it. `magrathea debug capture show <file>` prints it as text.

## 4. The limits (small defaults; decided by the agent)

- The time: default 30 minutes, at most 24 hours. The end can not be removed. A new start replaces the open capture.
- The size: at most 64 MiB of compressed data; then the capture keeps the newest part (two halves that rotate) and
  writes a line about the cut.
- One capture on the device at a time; the file of the last capture stays until the next start or until the user
  deletes it (`magrathea debug capture delete`). It is never in a backup and never in the export of the settings.
- The file: in the state folder of the agent (Linux: `/var/lib/magrathea/capture/`, mode 0600, the user of the
  agent; the other platforms: the same folder as the state of the agent), on Android in the private folder of the
  app. After a reboot, the file of a capture that was not finished stays, with a line about the cut.
- During the capture, the log level of Nebula and of the agent is `debug`; after it, the level of the setting
  `log.level` comes back. A change of the level reloads the configuration of Nebula (SIGHUP), not a restart of the
  tunnels (to check in step b).

## 5. The frontends

| Frontend | Function |
|----------|----------|
| CLI | `magrathea debug capture start [-for 30m]`, `status`, `stop`, `export <file>` (`-` for stdout), `delete`, `show <file>` |
| Web GUI and TUI of the device | "This device": the state of the capture, start, stop, export (download), delete |
| Tray | the notice while a capture runs; start, stop and the rest through the web GUI (SR-2026-12-29b: the tray has no stop) |
| Android | "Debug mode": "Capture", the time, stop, "Share the capture" (the share sheet of Android, after the warning), delete; a notification while it runs, with "Stop" |
| MCP | none (question 644: the data never goes through the server nodes; an exception of the parity rule of plan 55) |

The rights: start and export need the rights of a change of the settings (root, the group `magrathea-settings`, the
user of `magrathea up`; on Linux the polkit action of the settings), because the file has the names of the DNS
queries of all users of the computer. `stop` and `delete` need only the right to use the agent (the safe direction).
On Android (one user): the lock of the phone for the share of the file; start, stop and delete without it (ADR-0103).

The device shows the capture while it runs: `magrathea status` (`Capture: until …`), the tray, the web GUI, the TUI,
the notification of Android.

## 6. Logcat on Android (question 643: only during a capture)

While a capture runs, the core also writes its lines at the level debug to logcat (the tag `Magrathea`, as its other
lines), also the lines of Nebula. Then `adb logcat` gives the log of Android and the log of the app together. Without
a capture, only the lines of today go to logcat: the level info and higher. (Correction of 2026-12-29: the draft said
that the log of the Go core is not in logcat; it is there from the level info.)

## 7. Security and privacy

The client setting `debug.capture` (question 645): `allow` (the default) or `deny`. The rule `Simple`: the user can
set it, and an admin can set it for a profile or lock it (refer to the client settings, plan 24). It has the gate
`setting/debug-capture` (as `connection.user_disconnect`), so that an older agent does not get a setting that it does
not know. With `deny`, the agent refuses a start, and stops an open capture when the setting changes to `deny`; the
file of an earlier capture stays until the user deletes it. It is not a control (ADR-0014): a person with root on the
device can capture with other tools, or with a modified client.

- The capture is local. No new data goes to the server nodes; the scopes of the debug mode and the text of the debug
  grant do not change (ADR-0022, ADR-0077).
- An admin can not start a capture or read its file through Magrathea. A person with root on the device can read the
  file, as the person can read the memory of the agent now.
- The export shows a warning: the file has the names that the device looked up, the addresses of the local networks
  and of the peers, and the names of the devices of the network. Only the receiver that the user selects gets it.
- The threat model (plan 39): a new asset (the capture file) on the device, with the same attackers as the state of
  the agent. Update plan 39 in step a.
- `doc/privacy.md` and the documentation of the debug mode describe the capture.

## 8. The steps

| Step | Content |
|------|---------|
| a | The decisions of questions 640 to 645, ADR-0103; plan 39. **Done** (2026-12-29) |
| b | **Done** (2026-12-29). The client setting `debug.capture` with its gate; the writer of the capture (`internal/capture`: JSON lines, gzip, the size limit, the rotation, the cut line) and the agent: start, stop, status, export, delete through the local API; the log level of the agent and of Nebula |
| c | **Done** (2026-12-29; the stream file `nebula-capture.log`, at most 8 MiB, while the key `magrathea.capture` is in the configuration; the observer of the stub resolver). The data of the agent: the log, the snapshots, the connects, the metrics, the DNS queries of the resolver of the zone; `magrathea nebula` writes its lines into the capture |
| d | **Done** (2026-12-29). The events of the underlay network: a poll of the interfaces each second, and a snapshot after each change |
| e | **Done** (2026-12-29; the commands `magrathea debug capture status`, `start`, `stop`, `export`, `show`, `delete`; the web GUI of the device: the section on "This device", the export as a download; the TUI through the command palette; the notice in `magrathea status`, the tray and the TUI). The CLI, the web GUI, the TUI and the tray; `magrathea status`; the docs |
| f | **Done** (2026-12-29; decided by the agent: the core keeps one writer for all its agents (`agent.Options.Capture`); the events come from the existing `NetworkCallback` of the VPN service and from the start, the stop and the new TUN of the VPN, so a capture while the VPN is off has few records; the notification with "Stop" shows while the VPN is on; the share needs a question and the lock of the phone). Android: the core (the same writer), the events of the `NetworkCallback`, the DNS of the app, the screen, the share, the notification, logcat |
| g | **Done** (2026-12-29; the VM test `debug-mode`: a capture on the box with a DNS query, an outage of `eth1` and a restart of the agent; it found that the agent read the stream file of Nebula and the connects again after a restart: the fix is the cursor `cursor.json` in the capture folder; the Android section, its notification and the share are not tested on a phone or in the emulator). The tests: the unit tests of the writer and of the limits; the VM test `debug` gets a capture with an outage of the network (the events, the log across a restart of the agent); the Android tests of the core; the docs |

## 9. Tests

- The writer: the size limit, the rotation, a cut after a crash, the end of the time, a damaged `meta.json`, a long
  line and a large part in the repair with a limit of the memory.
- No key in the file: `TestCaptureNoSecrets` (S-660) searches the export of a joined device after a renewal at the
  level debug for each line of the key files and each part of the join token.
- The rights: start and export without the rights of the settings are refused; stop works with the right to use the
  agent. `debug.capture deny` (also locked by an admin) refuses a start and stops an open capture.
- The VM test: a capture, then the network of the device goes down and comes back; the file has the events, the
  lines of the outage, and the lines after a restart of the agent.
- Android: the tests of the core in Go. Not tested: the screen of the app (no instrumented test; the build of the APK
  only).
