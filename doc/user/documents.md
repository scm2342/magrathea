# Documents of your network

Your admin can publish documents, for example the terms of use of the network, and ask you to accept them. You accept
a document once for all your devices.

```sh
magrathea consent list                 # the documents, with the deadline or the date of your acceptance
magrathea consent show <document>      # the text, in a pager
magrathea consent accept <document>    # the text, then the question; type yes
magrathea consent withdraw <document>
```

- `accept` shows the text first, then asks. Your device signs the acceptance with its key and your session (log in
  first: `magrathea login`). The server nodes record which version (its hash) you accepted, and when.
- `magrathea status` shows "Documents: …" when a document waits for you.
- A **required** document has a deadline. After it, your devices are restricted until you accept: they reach only the
  server nodes of the network, not the other hosts. After the acceptance, they get their access back in some minutes.
- When the admin changes the text, accept the new version. The admin can also set an end of an acceptance.
- You can withdraw your acceptance. For a required document, your devices are then restricted at once. The command
  asks first.
- Magrathea writes some documents from the settings of the network: the privacy notice (what the network records
  about you; each part names its setting) and the notice before the full tunnel (when all the internet traffic of
  your device goes through an exit node). When a setting changes, the text changes, and you accept the new version.
- A guest document ends. After its end, your devices are restricted at the next step (about each hour), until the
  admin extends your access.
- An announcement can have an end of display. After it, the frontends do not show it.
- On the minimal build `magrathea-agent` (Alpine), accept on another device of yours.
- The web GUI (the page "Documents") and the Android app (the tab Settings, "Documents") have the same functions. The
  tray shows a notice when a document waits.

The admins see who accepted which version and when ([Security and privacy](security.md)).

## A certificate of your network

An announcement can have an attachment: the certificate of the CA of the web sites of your network. When your
device trusts it, your browser accepts these web sites without a warning.

```sh
magrathea consent show <document>               # the text, then each attachment that the agent checked
magrathea consent save <document> [-attachment 1] [-out <file>]
```

- The agent of your device checks the certificate first: the server nodes agree on it, and its limits are correct.
  Only then the frontends show it: the label, a root or an intermediate CA, the subject, the SHA-256 fingerprint, the
  validity, the web sites and the addresses for which it is valid, and this text of Magrathea:
  "A device that trusts this certificate accepts the web sites of `<names>` that the admins of this network make. The
  certificate is not valid for other web sites. Magrathea does not install it. Trust it only for web sites, and
  remove it when you leave the network."
- `save` writes the file `<network>-ca-<fingerprint>.crt` (PEM) in the current directory, or the file of `-out`. It
  does not replace a file. Then add the file to the trust store of your device, as the text of the admin tells you.
  Select only the trust for web sites where the platform asks.
- The web GUI: the page of the document, the section "Attachments" and the button "Save the certificate". The TUI:
  the view Documents, `a` (show) and `s` (save). The Android app shows the attachments without save.
- On Android, OpenBSD and FreeBSD, there is no "save": the trust store there does not apply the limits of the
  certificate, and a trusted certificate would be valid for all web sites.
- A certificate of your network is always an attachment with the text of Magrathea under it. Do not trust a
  certificate from the text of a document or from a link.
- When you leave the network, remove the certificate from the trust store. Outside the network, a person with the
  key of the CA could show you a false web site of these names.

## The debug grant

Your network can have a debug grant. When you accept it on a device, an owner or an admin of the network can start a
debug session on this device without you, in the limits of the grant: the longest session, the data that a debugger
can read (the scopes), and whether an AI tool (MCP) can read it. The grant is for one device: accept it on each device
where you want it. Without it, only you turn on a debug session ([The debug mode](../admin/debug.md)).

```sh
magrathea debug grant                  # the text with the limits, and whether this device accepted it
magrathea debug grant accept           # the text, then the question; type yes (your own password)
magrathea debug grant withdraw         # this device answers no session of an admin from then on
magrathea debug status                 # the session, the admin who started it, the grant and the pause
magrathea debug off                    # end the session now
```

- This device shows each session of an admin: `magrathea status` ("Debug: …"), the tray (a notification and the menu
  item "End the debug session now"), the web GUI ("This device", "End now"), and the Android app (a notification with
  "End now", a card on the tab Home; the tab Settings, "Debug mode", "End now"). A session longer than one day gives a
  new notification each day. Under a grant without your end of a session, there is no "End now": only the withdrawal of
  the grant ends it, and you cannot start your own session (`magrathea debug on`) while it is open. You can turn the
  notifications off; `magrathea status` and the app always show the session. The notifications do not name the admin;
  `magrathea debug status` does.
- 14 days before the end of the grant, the device shows the end ("the debug grant of this device ends on …").
- When you end a session, no admin can start a new one for the pause of the grant (for example 24 hours).
- The agent of the device checks each query against its own copy of the grant. A server node can not make the grant
  larger.
- A debugger never gets keys, tokens or the content of your traffic, and can not run commands on the device. The
  text of the grant names the data of each scope. The network data and the logs tell where the device is: the local
  networks and the DNS servers of the Wi-Fi or the network that the device uses, and the addresses in the internet
  of the devices that it talks to.
- A change of the grant by the admin makes a new version. The old acceptance does not apply: an admin can not start a
  session until you accept the new version.
- Your network can require the grant. Then each of your devices must accept it before the deadline, else the device
  is restricted: it reaches only the server nodes of the network. When you withdraw a required grant, the device is
  restricted at once. `magrathea consent list` shows the grant and its deadline; `magrathea consent accept <doc>`
  accepts it for this device.
- A grant without an end of a session, or without your end of a session, shows in the documents at once, also when
  it is not required. The text of the grant names these limits.
- The web GUI ("This device", "The debug grant of the network") and the Android app (the tab Settings, "Debug mode",
  "Debug grant"; the lock of the phone) have the same functions.

## The reporting grant

Your network can have a reporting grant. It names the data that this device sends to the server nodes of your
network on a schedule: for example the health of the device and the times until new tunnels carried traffic. The text
has a summary first, then each field, the level of each class (`identified`: with the name of the device and your
name; `anonymous`: only in statistics of several users), how long the server nodes keep it, and who can read it. The
grant is for one device: accept it on each device.

```sh
magrathea reports                      # the grant of this device and whether it accepted it
magrathea reports grant show           # the text
magrathea reports grant accept         # the text, then the question; type yes (your own password)
magrathea reports grant withdraw       # this device sends no report from then on
```

- The agent of the device keeps a copy of the accepted version. A server node can not make it larger.
- A change of the grant makes a new version. A version that sends less (narrower in each setting) the agent accepts
  itself, and `magrathea reports` says "the admin reduced the data that this device reports". A version that sends
  more waits for you; until then the device uses the old version.
- Your network can require the grant. Then each of your devices must accept it before the deadline, else the device is
  restricted. When you withdraw a required grant, the device is restricted at once.
- The web GUI (the page "Grants of this device"), the command palette of the TUI and the Android app (the tab
  Settings, "Debug mode", "Grants of this phone"; the lock of the phone) have the same functions. The page of the
  document and the Android screen "Documents" do not accept a grant: they send you to the grants of the device.

You can see what your devices sent and who read it:

```sh
magrathea reports sent      # the reports that this device sent in the last 24 hours (the agent keeps them in memory)
magrathea reports reads     # who read the identified values of your devices: login, origin, classes, time
magrathea reports export    # the reads and the stored identified values of your devices, as JSON
```

- `magrathea reports sent` shows the reports only to root, the user of the agent and the user who joined the device.
  For another user of the host, the list is empty.
- Each read of identified values is an audit event. You see the reads that name one of your devices, and the reads of
  all devices that were made while your device existed, for the retention of the audit log of your network. The
  origin "mcp: …" is an AI tool: the data can have gone to the provider of that tool.
- `magrathea reports reads` also names the persons who can read identified values now (the login and the classes,
  from their roles), when the reporting grant applies to one of your devices. They read only the classes that your
  device accepted.
- The web GUI has the page "Reports" with the same data, and a link for the export. The Android app shows this page
  in its web GUI. The MCP tool `list_own_report_reads` gives the reads and the persons.
- The device tells you about a read of its identified values in the last 24 hours: `magrathea status` ("Reports:
  …"), the page "This device" of the web GUI, the TUI, a notification of the tray (the event "A person read the
  identified values of this device" on the page "Desktop") and a notification of the Android app (the channel "Reads
  of the reports of this phone"). A new reader gives a new notification; more reads of the same reader do not. The
  notifications do not name the readers; `magrathea reports reads` does. The device learns of a read when it reads
  its grants from a server node: while it sends reports, at most one hour after the read, and at each `magrathea
  reports` (or the page "Grants of this device").
- The reads come from the server nodes, and the values come from the devices: both are not verified. A compromised
  server node can read the values in its store without an audit event.

## The grants of this device

Two more grants name the roles or the settings of this device:

- **The carrier grant:** your admin made this device a subnet gateway or an exit node, so the traffic of other users
  goes through it. When your network requires the grant, the device takes these roles only after you accept. The text
  names each route with its networks. A new route, new networks of a route or a new exit node wait for a new
  acceptance. The withdrawal stops the roles at once.
- **The locked settings:** your admin fixes some settings of this device (for example the DNS mode). A lock applies
  only after you accept; until then, you can change the setting. When your network requires the grant, a device that
  does not accept is restricted after the grace period.

```sh
magrathea consent show carrier          # the text with the roles of this device, and whether it accepted it
magrathea consent accept carrier        # the text, then the question; type yes (your own password)
magrathea consent withdraw carrier
magrathea consent accept locked-settings
```

The web GUI has the page "Grants of this device" (on "This device"). The Android app shows the grants in the
settings, "Debug mode". The agent applies only what this device accepted.
