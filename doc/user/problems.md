# Messages and problems

Each frontend (the CLI, the TUI, the web GUI, MCP and the Android app) shows an error with the same text: what
occurred, then the next step in that frontend. The technical cause is at the end, in `(details: …)`. This page
explains each message.

## No server node answered

> No server node answered. This device continues to operate until its certificate ends. Try again; if it stays,
> tell your admin

The device did not get an answer from a server node of your network in time. This does not stop your device:

- Nebula continues, and the tunnels to your other devices stay up.
- The agent renews the certificates when a server node is reachable again. After a long time offline, the device
  uses its bootstrap certificate to get a new one ([Daily use](daily-use.md)).
- Only the functions of the server nodes wait: the login, the admin functions, the documents and the lists of the
  network.

What to do:

1. Make sure that the device has a connection to the internet.
2. Look at the state of the device: `magrathea status`, the view "This device" of the TUI or of the web GUI, or Home in
   the Android app.
3. Try again after some minutes.
4. If the message stays, tell your admin. The admin finds the next steps in the
   [runbooks](../admin/runbooks.md).

When no server node answers, the TUI and the web GUI show the state of this device at once and the last data of the
server nodes. The footer of the TUI shows the time of the last good data.

## The agent of this device does not answer

> The agent of this device does not answer. Is the agent running, and are you in its group (magrathea-users)?

The frontend did not get an answer from the agent on this device. The message gives the commands of your system:

| System | Check the agent | Start the agent | Who can use the agent |
|--------|-----------------|-----------------|-----------------------|
| Linux (systemd) | `systemctl status magrathea-agent` | `sudo systemctl start magrathea-agent` | the members of the group `magrathea-users` |
| macOS | `sudo launchctl print system/org.magrathea.service` | `sudo launchctl kickstart system/org.magrathea.service` | the administrators of the Mac (the group `admin`) |
| Windows | `Get-Service MagratheaAgent` | `Start-Service MagratheaAgent` in a PowerShell as administrator | the user who joined, or an administrator |
| OpenBSD | `rcctl check magrathea` | `rcctl start magrathea` as root | the group `wheel` |
| FreeBSD | `service magrathea status` | `service magrathea start` as root | the group `wheel` |

## Login necessary

The server node needs a session of your user. Log in:

| Frontend | Login |
|----------|-------|
| CLI | `magrathea login` |
| TUI | the key `L` |
| Web GUI | "Log in" in the header |
| Android app | Settings, Account |
| MCP | the user runs `magrathea login` in a terminal |

For the login and the credentials, refer to [Your account](account.md).

## Step-up necessary

The change or the function needs a recent step-up: a new proof with your second factor. Do a step-up:

| Frontend | Step-up |
|----------|---------|
| CLI | `magrathea login -step-up` |
| TUI | the review of the change asks for it; else log in again with the key `L` |
| Web GUI | the page Account |
| Android app | Settings, Account |
| MCP | the user runs `magrathea login -step-up` in a terminal |

## Your roles do not permit this

Your user does not have the role for this function. Ask an owner of the network for the role. `magrathea whoami`
and the tool `whoami` of MCP show your roles.
