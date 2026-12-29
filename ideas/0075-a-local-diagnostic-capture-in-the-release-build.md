# IDEA-0075: A local diagnostic capture in the release build

- Status: Promoted to plan 75 / ADR-0103
- Date: 2026-12-29
- Related ADRs: ADR-0103 (promotes it), ADR-0022 (the debug mode: no change; the capture is local and does not use
  the debug sessions), ADR-0077 (the debug grant: no change; the data of the capture never goes into a scope of a
  session)

## Idea

The user of a device starts a diagnostic capture on the device, for a limited time. The capture collects much more
data than the scopes of the debug mode, writes it into one file on the device, and the user shares the file. Nothing
goes to the server nodes.

- Start and end: `magrathea debug capture -for 30m` (Linux, the BSDs, macOS, Windows); a switch in "Debug mode" of
  the Android app. A visible state while it runs (the status, the tray, a notification on Android), and an end that
  the user can not remove (for example at most 24 hours).
- The data:
  - the lines of the agent and of Nebula at the level `debug`, written into the file (not only into a ring in
    memory), so that a restart or an outage does not lose them;
  - the events of the network: on Android the callbacks of `ConnectivityManager`, the restarts of the VPN, the change
    of the underlay network; on the other platforms the changes of the interfaces and of the routes;
  - the routing table, the interfaces and the DNS configuration at each change;
  - the handshakes, the relays and the data of the measurement of the first connect;
  - the DNS queries of the resolver of the app with the names and the answers;
  - optional (a second switch): the headers of the packets in the tunnel, without the content.
- Never in the file: keys, tokens, passwords, the content of the traffic.
- Before the share: a text that says what the file contains (the names that the user looked up, the addresses of
  the local network and of the peers). The user selects the receiver (the share sheet of Android, a file on the
  other platforms).

A possible first part: the Android app writes its log also to logcat at the level debug while a capture runs.
(Correction of 2026-12-29, plan 75: the core already writes its lines at the level info and higher to logcat with
the tag `Magrathea`, through the platform of the app; only the lines at the level debug are not there.) Then `adb
logcat` with the developer options gives the network events of Android and the log of the app together, with the
release build.

## Reason

A bug of the network (for example "the network does not operate on Android") must be examined on the build and the
device where it occurs. A separate debug build changes the timing and the treatment of the app by Android; on Android
it has another signature and another application ID, so it is another VPN app, needs a new enrollment, and does not
have the state of the release app. A separate tool can not see the VPN of the app on Android without root. Thus the
data must come from the release app.

The debug mode can not take this data: the text of the debug grant and the user documentation promise, for example,
no names that the user looked up. A capture that the user starts on the own device does not change these promises.

## Notes

- A debuggable build (the build type `debug` of `android/`) stays for a debugger, `run-as` and patches for one bug;
  it is local and never published.
- The file can be large: a size limit, a rotation, and the compression of the file.
- The privacy page (`doc/privacy.md`) and the Android documentation describe the capture.
- Security: the capture is an action of the local user (the rights of a change of the settings on a computer, the lock
  of the phone on Android). An admin can not start it, also not with the debug grant.
- On a computer, the capture can also add the output of standard tools (for example `ip route`, `resolvectl status`)
  so that one file has the data of the system too.
- Related to IDEA-0074 (a debug query that waits for an offline device): its note about the log lines of an outage
  in a file has the same question of the privacy.
