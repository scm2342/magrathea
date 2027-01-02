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
| Web GUI | **Log in** in the header |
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

## You have too many devices

A join stops with "the user … has 20 devices, and the limit is 20". The network permits a number of devices for each
user, and you have this number. Pending devices count too. Do one of these steps, then join again:

- Use **Forget network** on a device that you do not need ([Daily use](daily-use.md#forget-network)).
- Ask an admin to revoke a device that you do not have any more, or to set a higher limit for you.

`magrathea whoami`, the page Account of the web GUI and the TUI show a notice before you are at the limit.

The message "the user … has 40 revoked devices whose addresses are not free yet" comes after many joins and "Forget
network" in the last 90 days. Ask an admin to set a higher limit for you, or wait.

## A join or a start fails

| Message | Meaning and next step |
|---------|-----------------------|
| "unknown token", "token … is revoked", "token … is expired" or "token … has no uses left" | The invitation is not valid any more. Ask your admin for a new invitation. |
| "the certificates of this device are expired and no server node answered …" | The device was offline for too long. Connect to the internet and try again. When it stays, use [Forget network](daily-use.md#forget-network) and join again with a new invitation. |
| "this device is already enrolled" | A device is in one network. Use [Forget network](daily-use.md#forget-network) first. |

## Your device is restricted or off the network

`magrathea status` (the line `Notice:`) tells the next step.

| State | Meaning | Next step |
|-------|---------|-----------|
| restricted by a document or a grant | The device reaches only the server nodes of the network, not the other hosts. | Accept the document or the grant ([Documents of your network](documents.md)). The access comes back in some minutes. |
| restricted by a gatekeeper | A system of your organization (for example, the device management) reported a problem of this device. The device reaches only the server nodes and the hosts that your admins set for the repair (for example, the server of the device management). | Refer to [A gatekeeper restricted your device](#a-gatekeeper-restricted-your-device). |
| `lapsed` | Your identity provider does not confirm your account any more. Your devices are off the network; nothing is lost. | Log in again with the IdP ([Your account](account.md#log-in-with-the-account-of-your-organization-oidc)). All your devices come back. |
| `pending`, `quarantined`, `auto-restricted`, `suspended` or `revoked` | The state of the device after the join, or a decision of an admin. | Refer to [After the join](join.md#after-the-join). |

### A gatekeeper restricted your device

A gatekeeper is a system of your organization that checks the devices, for example the device management. It can
restrict your device, and it ends the restriction when the problem is solved. `magrathea status` (the lines
`Restricted:`), the TUI, the page **This device** of the web GUI and the tab **Home** of the Android app show the same
lines. The tray shows a notification with only the name of the gatekeeper; a click opens the page **This device**.

```text
Restricted:  restricted by wonko since 2027-01-02 10:00 (reason: disk-unencrypted)
Restricted:  Message of wonko, not verified: Turn on the disk encryption.
Restricted:  Help: Ask the service desk, phone 1234
```

- `restricted by <gatekeeper> since <time>`: the gatekeeper and the start. `until <time>`: the restriction ends then.
  The reason is a short code of the gatekeeper.
- `Message of <gatekeeper>, not verified`: the gatekeeper wrote this text, not your admins, and Magrathea did not
  check it. Do not trust a link or a phone number in it more than the help line.
- `Help:`: the text of your admins for this gatekeeper. Use it first when you need help.
- `<gatekeeper> has no current report of this device: after <time>, this device is restricted`: a notice. The
  gatekeeper needs a new report of this device before that time (for example, start the agent of the device management).
- `has no report of this device yet`: a new device waits for its first report.
- `an admin exempted this device`: the restriction has no effect until the exemption ends.

Solve the problem that the message or the help names. The gatekeeper then ends the restriction, and the device gets
its full access back in some minutes, without a new join. A device can have more than one restriction; each one ends
alone. When the device reaches only the server nodes and the status shows no reason, the agent can be too old to
show it: update Magrathea, or ask your admin (the device list of the admins shows the reason).

## A configuration was rolled back

> A new configuration was rolled back; the device uses the last good one

The device continues to operate with its last good configuration. Tell your admin
([Rollback of a broken configuration](../admin/policy.md#rollback-of-a-broken-configuration)).

## The network access

These messages come after a login or a join on a device whose network has a confirmation limit
([Your network access](daily-use.md#your-network-access)). The web GUI and the TUI show a failure as a warning,
after the message "Logged in.":

| Message | Meaning and next step |
|---------|-----------------------|
| "Network access until 17:30." | The login started a new network access of this device. |
| "The network access did not change (it started less than 1 h ago)." | The last login on this device was a short time before. The end stays as it was. |
| "The server nodes can not start your network access now (no quorum). Try again later." | The server nodes have no quorum. The login works, but the end of the network access stays. Try again later; when it stays, tell your admin. |
| "Your identity provider did not ask for your login again. Tell your admin." | Your IdP did not ask for your credentials again. `magrathea login -idp` tries once more and asks the IdP for a new login; the web GUI, the TUI and the Android app do not. When the message stays, your admin must configure the IdP. |
| "Your identity provider did not ask for your login again. Log in with the browser on this device (magrathea login -idp <name>, without -device)." | Use the login in the browser on this device. |
| "… the IdP did not ask for the login again (auth_time), and this network gives the device a confirmation limit of 8 hours: start magrathea join again (the IdP must ask for the credentials)" | A join through the IdP stopped: the IdP did not ask for your credentials again. No device was made. Start the join again with `-device` or `-web` (then the IdP must ask), or log out at the IdP first ([Join a network](join.md#with-the-account-of-your-organization-oidc)). When the message stays, tell your admin. |
| "This device belongs to another user: its network access did not change." | Only the owner of the device continues its network access. |
| "The server nodes did not start the network access of this device." | Another refusal of the server nodes. Tell your admin. |

### The connection ends each evening

Your admin set a confirmation limit of 24 hours or shorter, for example 10 hours for one login each work day. At the
end of the network access, the tunnels of the device end; the device itself stays connected to the server nodes.

1. Look at the state: `magrathea status` shows "Access: Network access ended. Log in to connect again.".
2. Log in on the device: `magrathea login`, or **Log in** in the TUI, the web GUI, the tray or the Android app.
3. The tunnels come back in some seconds. Your WireGuard peers need a renewal too
   (`magrathea wireguard renew -all`).

When the device uses an exit node with the kill switch (`magrathea status` shows it), the browser on the device can
not reach your identity provider after the end. Log in with a browser on another device: `magrathea login -idp
<name> -device` shows a code for it (or `-web`, a link). Log in before the end to avoid this.

When the connection ends at each disconnect, your admin turned on `connection.end_session`
([Daily use](daily-use.md#connect-and-disconnect)). When the end is at a bad time for your work, ask your admin for
another limit.

## A problem that you can not explain

When a problem comes and goes (for example, a name does not resolve some times), and the messages and the logs do
not explain it, record it with a local diagnostic capture:

1. Start it: `sudo magrathea debug capture start -for 2h` (it needs the right of the settings), **Local diagnostic
   capture** in the web GUI of the device, or the section of the same name in the Android app.
2. Use the device until the problem comes again. The capture also records an outage of the network.
3. Stop it (`magrathea debug capture stop`), export the file (`sudo magrathea debug capture export capture.gz`) and
   give it to a person that you select, for example your admin.

The file stays on the device; nothing goes to the server nodes. **It has the names that the device looked up, the
addresses of the local networks and of the peers, and the names of the devices: give it only to a person that you
trust.** Delete it after the analysis (`magrathea debug capture delete`). Your admin can turn off the capture with the
client setting `debug.capture`. Details: [The local diagnostic capture](../admin/capture.md).
