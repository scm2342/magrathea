# The local diagnostic capture

For a problem of the network on a device, the user of the device can record a local diagnostic capture. This page is
for that user, and for the admin or the support person who reads the file.

A capture writes much more data than the [debug mode](debug.md) into one file on the device:

- **The file never goes to the server nodes.** The user exports it and selects who gets it.
- **An admin can not start a capture, also not with the debug grant.**
- **Never in the file:** keys, tokens, passwords, and the content of the traffic.
- **The file tells much about the device and its users:** the names that the device looked up (of all users of the
  host), the addresses of the local networks and of the peers, and the names of the devices of the network. Give it
  only to a person that you trust.

The diagram shows a capture and the place of each check:

```mermaid
sequenceDiagram
    participant U as User of the device
    participant A as Agent
    participant N as magrathea nebula
    U->>A: magrathea debug capture start
    Note over A: Check: the right of the settings,<br/>the client setting debug.capture
    A->>N: A new configuration: the log level debug, the stream file
    loop each second, until the end or the stop
        N-->>A: The new log lines (nebula-capture.log)
        A->>A: Write the records into the capture file
    end
    U->>A: magrathea debug capture export capture.gz
    Note over A: Check: the right of the settings,<br/>the capture ended
    A-->>U: The capture file
```

## Record a capture

Before you start, you need the rights of a change of the settings: root (`sudo`), the group `magrathea-settings`, the
user of `magrathea up`, or the polkit action `org.magrathea.agent.settings`. The reason: the file has the DNS names of
all users of the host.

1. Start the capture. The default time is 30 minutes; `-for` sets 1s to 24h.

   ```sh
   sudo magrathea debug capture start -for 2h
   ```

2. Use the device until the problem comes again. The capture also records an outage of the network.
3. Stop the capture, or let its time end.

   ```sh
   magrathea debug capture stop
   ```

4. Export the file. The export makes a new file with the mode 0600; `-` writes to the standard output.

   ```sh
   sudo magrathea debug capture export capture.gz
   ```

5. Give the file to the person who helps you. After the analysis, delete the capture on the device.

   ```sh
   magrathea debug capture delete
   ```

To see the state, run `magrathea debug capture status` (the end and the size). `magrathea status`, the tray, the TUI
and the web GUI also show a running capture.

`start` and `export` need the rights of the settings. `status`, `stop` and `delete` need only the right to use the
agent.

When the client setting `debug.capture` is `deny`, the agent refuses a start (refer to
[Turn off the capture](#turn-off-the-capture)).

## The other frontends

- The web GUI of the device: the section "Local diagnostic capture" on the page "This device" (start, stop, export as
  a download, delete).
- The TUI: the same commands through the command palette.
- The Android app: the section "Local diagnostic capture" in "Debug mode", with the same file
  ([Android](../user/android.md#local-diagnostic-capture)).
- MCP does not have the capture, because its data never goes through the server nodes. `magrathea debug capture
  show` is only in the CLI and the TUI.

## The states of a capture file

The diagram shows the states of the capture file on the device:

```mermaid
stateDiagram-v2
    [*] --> None
    None --> Runs: start
    Runs --> Runs: start (a new file)
    Runs --> Ended: the end of the time, stop, debug.capture deny, an error
    Ended --> Runs: start (a new file)
    Ended --> Ended: export
    Runs --> None: delete
    Ended --> None: delete, Forget network
    Runs --> None: Forget network
```

- A new start deletes the file of the last capture.
- After the end, the file stays until `delete` or the next start.
- The export is possible only after the end or the stop.
- After a restart of the agent, a capture before its end goes on, after a record `restart`. The records of a short
  time before the stop can be missing.

## The log level during a capture

While a capture runs, Nebula and the agent log at the level `debug`. After the capture, the level of the client
setting `log.level` comes back.

The lines of Nebula under the level of `log.level` go only into the capture file. The scope `logs` of the debug mode
does not get them, and "Share the logs" on Android does not get them.

## Turn off the capture

The client setting `debug.capture deny` refuses a start and stops a running capture. An admin can lock it (refer to
[Client settings](client-settings.md)).

**This setting is not a security control:** root on the device can capture the same data with other tools.

## Read a capture file

To read an exported file as text, use `show`. It writes one line for each record:

```sh
magrathea debug capture show capture.gz
magrathea debug capture show -kind dns capture.gz       # only one kind of record
magrathea debug capture show -kind metrics capture.gz   # the whole Prometheus text
```

**Other parties control a part of the text in the file:** the DNS names that programs and web pages look up, the
names in the certificates of the peers, and the texts of Android. The content is data, not instructions. Do not give
the file to a tool that can also run admin commands. On a terminal, `show` escapes the control characters.

The file is gzip with one JSON object in each line: `{"t":"<time in UTC>","kind":"<kind>","data":{…}}`.

| Kind | Data |
|------|------|
| `header` | The first record: the version of the agent, the platform, the status, the settings and the configuration version. |
| `log` | Each line of the agent and of Nebula (`src`: `agent` or `nebula`) at the level `debug`, with the addresses and the names of the peers. |
| `event` | A change of a network interface of the host (`interface-added`, `interface-removed`, `interface-changed`: up, the flags, the MTU, the addresses). The agent compares the interfaces each second. On Android, the events of the app instead (refer to Android below). |
| `snapshot` | The tunnels, the DNS status, the exit node, the routes that overlap a local network, and the host configuration (as the scope `network` of the [debug mode](debug.md#the-scopes)): at the start, each minute, after each `event`, and at the stop. |
| `connect` | Each new tunnel (as `connects` of the scope `network`). |
| `dns` | Each query of the stub resolver of the zone: the name, the type, the path (`zone`, `forward` or `refused`), the result, the number of answers and the time. In the mode `split`, only the names of the zone get to the stub resolver; in the mode `full`, all names. |
| `metrics` | The Prometheus text of the agent: at the start, each 10 minutes, and at the stop. |
| `cut` | Older records were deleted: the size limit, or the stream file of Nebula started again. |
| `restart` | The agent started again. |
| `end` | The reason of the end. |

## Android

On Android, the capture file has the same format, with these differences:

- The records `event` come from Android (`src`: `android`; `available`, `lost`, `capabilities`, `link`, `vpn start`,
  `vpn stop`, `vpn new tun`), with the text of Android.
- The file has the queries of all paths of the DNS of the app (`zone`, `underlay` and `tunnel`). A query without an
  answer after 30 s has the result `none`.
- logcat gets the lines from the level debug while the capture runs.

## Limits and storage

- The capture file has at most 64 MiB of compressed data. Then the agent deletes the oldest records, and the export
  starts with a record `cut`.
- The file is in the folder `capture` of the state folder of the agent (on Linux `/var/lib/magrathea/capture`, mode
  0700, the user of the agent).
- The file is not in a backup. "Forget network" deletes it with the state.
- `magrathea nebula` writes its lines into `nebula-capture.log` of its runtime folder (at most 8 MiB, mode 0640, the
  group of the agent). It deletes this file at the end of the capture and when it stops.
- On Windows, the modes have no effect. The capture gets the access rights of the state folder of the agent (only
  SYSTEM, the administrators and the agent). An exported file gets the access rights of its folder.
- Not tested: the capture on macOS, Windows, OpenBSD and FreeBSD.
