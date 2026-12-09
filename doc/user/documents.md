# Documents of your network

Your admin can publish documents, for example the terms of use of the network, and ask you to accept them. You
accept a document once for all your devices.

```sh
magrathea consent list                 # the documents, with the deadline or the date of your acceptance
magrathea consent show <document>      # the text, in a pager
magrathea consent accept <document>    # the text, then the question; type yes
magrathea consent withdraw <document>
```

- `accept` shows the text first and asks. Your device signs the acceptance with its key, with your session (a login
  is necessary: `magrathea login`). The server nodes record which version (its hash) you accepted, and when.
- `magrathea status` shows "Documents: …" when a document waits for you.
- A **required** document has a deadline. After it, your devices are restricted: they reach only the server nodes of
  the network, not the other hosts, until you accept. Then they get their access back in some minutes.
- When the admin changes the text, you accept the new version again. An acceptance can also have an end, which the
  admin sets.
- You can withdraw your acceptance. For a required document, your devices are then restricted at the next step (about
  one hour): the command asks first.
- Some documents are written by Magrathea from the settings of the network: the privacy notice (what the network
  records about you; each part names its setting) and the notice before the full tunnel (when all the internet traffic
  of your device goes through an exit node). When a setting changes, the text changes, and you accept the new version.
- A guest document ends: after its end, your devices are restricted at the next step (about each hour), until the admin
  extends your access.
- An announcement can have an end of display: after it, the frontends do not show it.
- On the minimal build `magrathea-agent` (Alpine), accept on another device of yours.
- The same in the web GUI (the page "Documents") and in the Android app (the tab Settings, "Documents"). The tray
  shows a notice when a document waits.

The admins see who accepted which version and when. Refer to [Security and privacy](security.md) for what the admins
can see.

## The debug grant

Your network can have a debug grant. When you accept it on a device, an owner or an admin of the network can start a
debug session on this device without you, in the limits of the grant: the longest session, the data that a debugger
can read (the scopes), and whether an AI tool (MCP) can read it. The grant is for one device: accept it on each
device where you want it. Without it, only you turn on a debug session (refer to
[the debug mode](../admin/debug.md)).

```sh
magrathea debug grant                  # the text with the limits, and whether this device accepted it
magrathea debug grant accept           # the text, then the question; type yes (your own password)
magrathea debug grant withdraw         # this device answers no session of an admin from then on
magrathea debug status                 # the session, the admin who started it, the grant and the pause
magrathea debug off                    # end the session now
```

- This device shows each session of an admin: `magrathea status` ("Debug: …"), the tray (a notification and the menu
  item "End the debug session now"), the web GUI ("This device", "End now"), and the Android app (a notification with
  "End now", a card on the tab Home; the tab Settings, "Debug mode", "End now"). The notifications do not name the
  admin; `magrathea debug status` does.
- When you end a session, no admin can start a new one for the pause of the grant (for example 24 hours).
- The agent of the device checks each query against its own copy of the grant. A server node cannot make the grant
  larger.
- A debugger never gets keys, tokens or the content of your traffic, and cannot run commands on the device.
- When the admin changes the grant, it is a new version: the old acceptance does not apply, and an admin cannot start
  a session until you accept the new version.
- The same in the web GUI ("This device", "The debug grant of the network") and in the Android app (the tab Settings,
  "Debug mode", "Debug grant"; the lock of the phone).

## The grants of this device

Two more grants name the roles or the settings of this device:

- **The carrier grant:** your admin made this device a subnet gateway or an exit node. Then the traffic of other users
  goes through it. When your network requires the grant, the device does it only after you accept; the text names each
  route with its networks. A new route, new networks of a route or a new exit node wait for a new acceptance. The
  withdrawal stops the roles at once.
- **The locked settings:** your admin fixes some settings of this device (for example the DNS mode). A lock applies
  only after you accept; until then, you can change the setting. When your network requires the grant, a device
  that does not accept is restricted after the grace period.

```sh
magrathea consent show carrier          # the text with the roles of this device, and whether it accepted it
magrathea consent accept carrier        # the text, then the question; type yes (your own password)
magrathea consent withdraw carrier
magrathea consent accept locked-settings
```

The web GUI has the page "Grants of this device" (on "This device"); the Android app shows the grants in the
settings, "Debug mode". The agent applies only what this device accepted.
