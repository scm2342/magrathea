# The web GUI

`magrathea gui` shows the functions of Magrathea in a browser on this device. Read this page for the daily work in
the web GUI. The other frontends are in [Frontends](frontends.md).

## Start the web GUI

```sh
magrathea gui
```

`magrathea gui` starts a local web server on `localhost` (127.0.0.1 and ::1, a random port) and opens the browser.
The GUI has the views and the actions of the [TUI](tui.md). It uses the agent socket and the session of the device: a
login in another frontend is a login in the GUI too.

- `-no-browser` only prints the link. Open the link in your browser.
- The GUI stops after 12 hours without a request (`-idle-stop`), or with `ctrl+c`. Text that you type into a field of
  an open page counts as a use, also before you send the form.
- A new browser session needs a new start of `magrathea gui`.

The link contains a secret. For the protections, refer to [Protections](#protections).

## Join a network

On a host that did not join yet, the GUI shows only the page "Join a network". This page is for a systemd or NixOS
installation, for a member of `magrathea-users` or for the user of the desktop session.

1. Answer the questions of [the guided way](user/join.md#the-guided-way), or upload a join file.
2. While the agent waits for the network, the page shows "Waiting for the network … This page updates by itself."
3. After the join, the page opens the GUI of the device with a new link.

## The layout

The navigation on the left has these groups:

- "My device": This device, Desktop (only in the GUI of the tray), Account, Documents, WireGuard and Reports (the
  last four after a login).
- "Network": Dashboard, Devices, Topology, Policy, DNS, Routes, Exit nodes, Kubernetes, Services and Workloads.
- "People": Users, Groups, Profiles and tokens, and Invitations.
- "Security": Changes, Certificates, Audit and Gatekeepers.
- "Advanced": Client settings, Configuration, Advanced, Debug and Monitor.

The navigation shows only the pages of your roles. On a screen narrower than approximately 800 pixels, it is a list
above the page.

The header shows the network, your login, your roles, and the end of the session and of the step-up. "no step-up"
means that there is none. The badge of the header shows the work that waits: the waiting devices and the proposals
that wait for you.

The colors follow the light or dark mode of the system. A state and a risk class show as a word and as a color. Each
page has the link "Skip to the content" for the keyboard.

## Buttons and errors

- A button that ends with "…" (for example "Save the webhook …") shows the review page first. A button without "…"
  acts at once.
- When you click a button, the form shows "Sending …" next to it, and its buttons stop until the answer comes.
- A second click on the button of a review does not do the change again. It shows the result of the first click.
- A notice, an error or a warning after an action stays on the page until you go to another page.

When a server node refuses an action, the page shows the message of the node and then the next step. Examples of the
next step: "Do a step-up on the page Account", "Log in again" or "ask an owner". The code of the API is at the end.
The form stays open with your values, and the error is next to it.

A page that can not load its data shows the same text, one line for each error. When no server node answers, the
page shows one line for all calls. The CLI, the TUI, MCP and the Android app use the same texts, with the next step in
their frontend: [Messages and problems](user/problems.md).

## Updates

Some pages update by themselves: This device, the guided join, the dashboard, the lists, Audit, Topology and the live
view of Monitor. The page changes only when its data changed. A hidden page (another tab, a minimized window) does
not update. When you use or show the page again, it updates at once if its data is old.

The pages do not update while you work on the page:

- while a field has the focus;
- while a panel that you opened ("Actions", "Details" or a form) is open;
- while a refused form shows its error;
- while you select text.

The header of a page with updates shows their state:

- "Updated 12:04:05";
- "Updates paused while a panel is open";
- "Updates paused while you work on the page";
- "No answer since 12:04:10; the page shows the data of 12:04:05".

An update also changes the header (the badge and the session).

When no server node answers:

- a page or an update stops with an error;
- **This device** shows the state of this device at once, with the account and the session of the last answer and
  the warning "No server node answered yet";
- the actions of this device ("Disconnect", "Connect", the exit node, the settings, the debug mode) do not wait for
  the server nodes.

## The start page and the dashboard

The start page is the **Dashboard** for a user with a session and the role `owner`, `admin`, `approver` or `viewer`.
For the other users, it is **This device**.

The dashboard has no actions. It shows:

- the counts of the proposals that wait for you, the waiting devices, the server nodes, and the certificates that end
  in the next 24 hours. The tile of the waiting devices opens the device list with the state filter "waiting";
- the table "Pending work", with a link to the page of each item. "Review" of a proposal opens its review on the page
  Changes. A change of a backup target or of the backup recipients that waits, and a lowering of the approval
  requirements that waits, are pending work too;
- the server nodes with their warnings, and the counts of devices and users.

## The review page

Each change has a review page:

- On the left: the risk class, the effects, the warnings, and for a proposal its operations.
- On the right: the panel "Your decision" with the notes, the step-up (when the change needs one), and two buttons.

The two buttons:

- The action, for example "Approve", "Revoke", "Remove", "Cancel", "Turn on" or "Apply". The button is red for a
  removal, a revocation, a rejection, and for each change of risk high or critical.
- "Back": the review closes, and nothing changes.

When your change needs a second approver, the action button is "Propose": the change waits in Changes for the
approval.

A change of risk critical can need a typed name. This applies when no second approver and no step-up on the review
confirm the change. Type the name of its object (for example the device), or the name of the network for a setting
of the network.

On a narrow screen, the panel is below the effects.

## Durations and times

- The operations of a review show each field. A time shows as a date, a duration in full ("30m", "1h30m", "2d"), and
  keys and pins in base64.
- The other texts of the pages show a duration as "40 s", "12 min", "27 h" or "2 days 3 h".
- A duration field accepts a duration such as "90m" or "24h", days ("1d", "30d", "1d12h"), and the text form
  ("2 days 3 h").

## The pages of your device

- **This device**: at the top, the device, its state and the connection. The connection is "connected", or
  "connected" in yellow with "server nodes only" after the end of the network access, or "disconnected" with who
  disconnected it and when. Then:
  - the card "Connection" with "Connect" or "Disconnect" (when the setting permits the switch, or when the device is
    disconnected);
  - the certificates, DNS, and the exit node with the selection;
  - "Network access" ([Daily use](user/daily-use.md#the-status-of-your-device)): the end of the network access of the
    device, or that it ended. The button "Log in" shows when a login on this device continues it, also while your
    session is valid. The end is information, the warning is yellow, and the ended network access is red. The page
    Account shows the same in the warning and after the end;
  - the debug mode: on (with the duration, the scopes and MCP), off, and the queries. A session of an admin under the
    debug grant has "End now". Under a grant without the end by the user, the page says that only the withdrawal ends
    the session. The page "The debug grant of the network" lets you read, accept or withdraw the grant;
  - the Nebula tunnels with their path (direct or through a relay), "Reconnect" for each tunnel, and "Reconnect all";
  - the card "Forget network".
- **Desktop** (only in the GUI of the tray): the switches of the notifications and "The network menu"
  ([The tray](tray.md)).
- **Log in**: with the password and the TOTP code, a recovery code, or a passkey.
- **Credentials** (linked from the login page; [Your account](user/account.md)):
  - Without a session, it does the first setup: a password, the TOTP secret as a QR code and as text, and the
    confirmation with a code. Then it shows the recovery codes once.
  - With a session and a step-up, it changes the password, and makes a new TOTP secret and new recovery codes.
- **Account**: register and remove passkeys ([Your account](user/account.md#passkeys)), and log out on this device.
- **Add a device**: the review, then the token as a QR code, as a join file to download, and as `MGJ1:` text. When
  the change needs a step-up, the review page asks for the password and the TOTP code.
- **Documents** (after a login): read and accept the documents of the network, or withdraw an acceptance
  ([Documents](user/documents.md)). An admin also sees the documents of the network and who accepted them
  ([Documents](admin/consent.md)).
- **WireGuard** (after a login): your peers and the bridges that you can use ([WireGuard peers](user/wireguard.md)).
  - "Add a peer" makes the key pair in the GUI, or takes the public key of the client.
  - "Configuration" shows the file, its QR code and "Download <name>.conf", without the private key.
  - "Renew", "Rekey" and "Revoke" do the same as `magrathea wireguard`.
  - An admin reader also sees "The bridges (admin)": the ranges, the gate, the bridges, the offers and all peers, with
    "Set the ranges", "Set the gate", "Add or change a bridge", "New keys", "Remove the bridge", "Set an offer",
    "Remove the offer" and "Approve" ([WireGuard bridges](admin/wireguard.md), `magrathea admin wireguard`).
- **Reports** (after a login; [The reporting grant](user/documents.md#the-reporting-grant)): see the next list.

The page **Reports** shows:

- who read the identified values of your devices, and who can read them now;
- the values that the server nodes keep, and "Export the reads and the values (JSON)";
- what this device sent in the last 24 hours.

The CLI has the same data: `magrathea reports reads`, `sent` and `export`. The roles `owner`, `admin` and `viewer` also
see the statistics of the last 7 days (`magrathea admin report show`). **These roles and the role `debugger` can read
the identified values of devices** (`magrathea admin report device`). Each read is in the audit log, and the users of
the devices see it. An owner can request the reports of a service device ([Reports of the devices](admin/reports.md)).

## The admin pages

A user with a session and the role `owner`, `admin`, `approver` or `viewer` also gets these pages. Each page does the
same as the CLI command in brackets; the linked page explains the function.

- Each list has a filter. The actions of a row are under "Actions".
- A page of a list has at most 100 rows. Above the list, the count of all rows shows (for example "Rows 1 to 100 of
  2000"). Below it, "Previous page" and "Next page" show.
- After an action, the list comes back with the same filter and page. This is also true after a review or after a
  refused form.

### Network

- **Devices** ([Devices](admin/devices.md)): approve or reject a pending device with its verification code. A pending
  device has no "Revoke": "Reject" removes it. Also: revoke, rename, suspend and activate a device, set its groups,
  and "Promote" an auto-restricted device. For a server node, set the groups and the strict outbound rules. The page
  also has the access requests and "Confirm the OIDC device".
- Devices and Certificates have a state filter. By default, they do not show the revoked devices ("Show all" shows
  them). The filter can also show only one state, or the devices that wait.
- **Topology** ([Topology and live paths](admin/topology.md#the-topology-and-the-path-between-two-hosts)): a drawing of
  the server nodes, the groups, the gateways and the exit nodes, the table of the server nodes with their roles, and the
  hosts of each group. On a small screen, the drawing scrolls. The page shows the path between two hosts (`magrathea
  admin topology` and `admin path`). It also shows the live paths as a graph, with filters by host and group, and the
  switch of the reports of the devices (`admin paths` and `admin paths reports`).
- **Policy**: "Edit" opens the policy in a text area, and "Review the change" shows the review. When the node refuses
  the text, the page shows the error with your text, so that you can correct it. "Without the canary phase" sends the
  change to all hosts at once (`magrathea admin policy set -now`).
- **DNS** ([Overlay DNS](admin/dns.md)): the admin records of the overlay zone. "Add a record" (A, AAAA or CNAME) and
  "Remove" (`magrathea admin dns record`).
- **Routes** ([Routing](admin/routing.md#subnet-gateways)): the routes to site networks with their gateways. "Add a
  route" adds one; under "Actions", change or remove it. The fields: the networks, the gateways as `name` or
  `name:weight` (the complete list), routed or NAT, and new connections from the site (`magrathea admin route`).
- **Exit nodes** ([Routing](admin/routing.md#exit-nodes)): the exit nodes and the offers of the profiles and groups.
  "Add an exit node" adds one. "Set an offer" sets the mode, the exit nodes, the kill switch, the local network and
  the priority. Under "Actions", change or remove an entry (`magrathea admin exit`).
- **Kubernetes** ([Kubernetes Services](admin/kubernetes.md)): the clusters, their published Services and the requests
  that wait. For a cluster: the values of the Helm chart, a change, and the removal. For a Service: "Unpublish". For a
  request: "Approve" (`magrathea admin k8s`).
- **Services** ([Services of a device](admin/services.md)): the gate, the offers, the services and their identities on
  the hosts (`magrathea admin service`). "Add or change a service" and "Set an offer" add one. You can add and change
  only a service of an admin. Under "Actions", a service has "Remove" and, while it waits, "Approve".
- **Workloads** ([Workload classes](admin/workloads.md)): the workload classes and their open tokens
  (`magrathea admin workload`). Add, change, suspend, resume and remove a class, "Make a token", and "Revoke the
  token". **The join text of a token is a
  secret.** After the apply of "Make a token", the page shows the class, the uses, the end and the join text. It also
  shows them after the approval of a proposal on the page Changes. For a
  class with a ServiceAccount, "Download the join text" gets it.

### People

- **Users** ([Users](admin/users.md)): add, disable, enable and remove a user, and set the roles, the IdP account, the
  limits and the device limit (`magrathea admin user`). The column Devices shows the number of devices and the device
  limit. The column Limits shows the effective limits of each user. Then invite the user with a join token for the
  user. "Also the removed users" shows the removed users with the date of the removal (`magrathea admin user list
  -removed`).
- **Groups**: the users and the limits of a group, "Add a group", and under "Actions" "Set the limits" (`admin group
  idle`).
- **Profiles and tokens** ([Devices](admin/devices.md#join-tokens)):
  - the profiles, and "Add a profile". Under "Actions", change a profile: outage budget, bootstrap lifetime, mode,
    groups, key rotation and strict outbound. The form has all fields of `magrathea admin profile put`.
  - "Make a join token" has the options of `magrathea admin token create`: for a profile or a user; the mode, the uses
    (0: no limit), the validity, a fixed IPv4 address, or a device that the new device replaces. After the review,
    the page shows the token as a QR code, as a join file and as text.
  - The value of the token stays on this device. When the token needs a second approval, "Changes" shows the join
    text after the approval.
- **Invitations** ([Devices](admin/devices.md#invitations-without-a-token)): the invitation without a token of the
  network, as a link, a QR code and text to copy, and the fingerprint of the network to give with it. For an IdP,
  "Make the invitation" makes it, with the validity ("Valid for", default 365d).

### Security

- **Changes** ([Changes and audit](admin/changes.md)):
  - The proposals. "Review" shows the effects, the operations and the approvals of a proposal. "Approve" and "Reject"
    show the review page first. With the step-up policy `webauthn`, the review page shows "Approve with a passkey".
  - A halted staged rollout has "Continue to all hosts".
  - Your change sets in conflict have "Propose again": it proposes them again at the current revision (`magrathea
    change rebase`).
  - The newest 20 revisions, with the check of the hash chain ("The revisions link to each other"), their operations
    and their undo operations. The field "Number of revisions" shows more, at most 1000 (`magrathea change list -n`).
    "Roll back" shows the review of the undo operations (`magrathea change rollback`).
- **Certificates**: the earliest end first. A certificate that ends in less than 24 hours is marked, with this reason
  in the column "Remaining".
- **Audit**: the events of a span (field "Span", for example 30d; default the last 24 hours), and the retention (the
  current value and the form to change it). The column "Action" shows the action in words ("Alert: login failures").
  The details show the name of the action (`alert.login_failures`), as the webhooks and the audit export use it.
- **Gatekeepers** ([Gatekeepers](admin/gatekeepers.md#the-commands-of-the-admins)): the gatekeepers with their state,
  the held causes of the brake ("held by"), and the exemptions of the devices of the last 30 days (`magrathea admin
  gatekeeper` and `magrathea admin device exempt|unexempt`). "Add a gatekeeper" and "Exempt a device" add one. Under
  "Actions", a gatekeeper has "Change" (an empty field keeps its value), "Pause", "Resume", "New key" and "Revoke";
  while the brake holds, also "Apply the held causes" and "Drop the held causes". An active exemption has "End the
  exemption". **The token of a gatekeeper is a secret:** the result of "Add a gatekeeper" and of "New key" gives it
  one time as a download.

### Advanced

- **Client settings** ([Client settings](admin/client-settings.md)): the client settings of all layers.
  - "Set a setting" has the layer, the profile, group or device, the priority of a group, the setting from the
    catalogue, the value and the override rule.
  - "The settings" lists the catalogue, with the values of each setting that has a fixed set of values.
  - Under "Actions", change or remove an entry (`magrathea admin setting set|clear`). For a setting with a fixed set
    of values, the value is a list with the current value selected.
  - "The effective settings of a device" shows the values of one device with their source and the conflicts
    (`setting list -device`).
- **Configuration** ([The network configuration as a document](admin/config.md)): the object types of the network
  document with their managed scope, and the last document with its drift (`magrathea config status`).
  - "Save the managed scopes …" sets the managed types (`config manage`).
  - "Download" exports the document (`config export`).
  - "Plan" shows the plan of a document, and its review proposes it (`config plan` and `config propose`).
  - The proposers, with "Create the proposer …" and "Revoke" (`magrathea admin proposer`).
- **Debug** (the read roles and the role `debugger`; [The debug mode](admin/debug.md)): the open debug sessions. A
  debugger can send a query of each scope and read its answer. For the scope state, the answer also has the
  configuration that the server node compiled for the device. An owner or admin also has the switch of the network
  (with its current value) and the debug session of a service device.
- **Monitor** (roles `owner`, `admin`, `viewer` and `monitor`; [Monitoring](admin/monitoring.md)): the server nodes,
  their logs and their traces (`magrathea monitor top|logs|traces`).
- **Advanced**: refer to [The page Advanced](#the-page-advanced).

### The page Advanced

The page Advanced is behind a warning. At the top, it shows the warnings of the cluster and the list "Needs
attention", with a link from each item to its section. Examples of items:

- a recommendation of a voter, or the mass brake of SCIM;
- a change of a backup target that waits, or a lowering of the approval requirements that waits;
- a webhook that fails, or a device feature in its notice or grace period.

Each section folds, and its title shows a summary of the current values. A section is open when it needs attention,
or when a protection in it is off.

| Section | Content |
|---------|---------|
| **Server nodes** | Make a voter or a non-voter, relay, credential node, new keys, and remove. "Add a server node" takes the `MGN1:` request of the new node. A new CA of a node that waits for the offline root shows the CLI command. |
| **Cluster** | The voter management and target, the max staleness, the OTLP export, and the recommendation. The switches: server nodes as gateways and exit nodes, the view of the connected devices, the agreement of a second node, and the requirement of the entitlements. Each switch shows its current value and a button for the other value. |
| **Authentication** | The methods, the step-up of critical changes, and a step-up for each change set. |
| **Identity providers (OIDC)** ([Users](admin/users.md#identity-providers-oidc)) | The IdPs, the SCIM token and the mass brake of an IdP, the settings `oidc.role_device` ("A new OIDC device of a user with a role") and `oidc.local_credentials` ("A password and TOTP for the users of an IdP"), and the identity rules. The test of the rules is only in the GUI of the `magrathea` binary, because it needs CEL. The Android app gives the CLI command. |
| **The edge** ([The edge](admin/edge.md)) | Attach and detach. |
| **Versions and the feature gate** | The versions of the server nodes and of the agents, and the feature gate. |
| **Device features** ([Server nodes](admin/server-nodes.md#device-features)) | The quota, the grace period, hold, and enable at once. |
| **Backup** | The recipients and the holders of the recipient keys ([The backup keys](admin/governance-documents.md#the-backup-keys)). "Download a backup" needs an owner with a step-up. The automatic backups ([Backups](admin/backups.md)): the status, the targets, the policy, the cancel of a change that waits, and "Backup now". |
| **Approvals** ([Changes](admin/changes.md#approval-requirements)) | The requirements of each risk class, a folded group "Change the requirements of a risk class" with a form for each class and its current values, and the cancel of a lowering. |
| **Webhook** ([Webhooks](admin/webhooks.md)) | The URL, the events and the secret. |
| **Idle devices and network access** ([Idle devices and network access](admin/network-access.md#the-idle-limit-and-the-confirmation-limit)) | The idle limit and the confirmation limit of the user devices and of the service devices. |
| **New devices** | The mode `auto-restricted`, the pending expiry, and the device limit of each user. |
| **Unmanaged devices** ([Unmanaged devices](admin/unmanaged-clients.md)) | The gate, and add with the public key in PEM. Under "Actions": renew, and "Get the certificate" after an approval. The result has `host.crt`, `ca.crt` and `nebula.yml` to download. |

## What the GUI does not do

**The GUI is only ease of use: the server nodes check each change, as from the CLI.**

- Some changes need the signature of the offline root, for example a new node in a network with an offline root. For
  such a change, the GUI shows the CLI command with `-root-key`. The key file stays offline.
- These functions are not in the GUI: the commands on a server node itself (`server init`, `prepare-join`, `join`,
  `recover`), the offline root key, `root set` and `monitor serve`. Refer to
  [Only in the CLI](frontends.md#only-in-the-cli).

## Protections

**The link of the GUI is a secret.** These protections apply:

- The link that `magrathea gui` prints (and gives to the browser) contains a secret, valid once and for 60 seconds.
  The browser changes it into a cookie for this browser session.
- The pages are below a random path (`/s/<random>/`), and the cookie is only for this path. Other web servers on
  `localhost` do not get it.
- The browser gets the link from a file of mode 0600, not from the arguments of a process. On Windows, the file and
  its folder get a DACL instead of the mode: only your user, SYSTEM and the Administrators can read them.
- On Windows, a command in a shell with "Run as administrator" opens no browser, because the browser would run with
  the rights of the administrator. The command prints the link, and you open it in your browser.
- When the link is used a second time, the GUI ends all its sessions and stops: another program possibly used the
  link first. Start the GUI again.
- The GUI refuses requests for other host names and form posts from other pages. It does not permit frames or
  scripts of other origins.
- The GUI uses a port only when it can bind it on 127.0.0.1 and on ::1. On a host without the IPv6 loopback, it binds
  only 127.0.0.1. Thus a program of another user on ::1 can not get the link.

When the GUI stopped, its open pages do not use the answers of another program on the port:

- While it is visible, each page checks the GUI each 5 seconds and before each form post. The key of this check is
  only in the answers to the browser with the cookie of the GUI.
- After a stop, the page shows "The GUI stopped", and its forms send nothing. The buttons are disabled, and the
  fields are read-only, so that you can copy a long input.
- Then start `magrathea gui` again. The message of the tray and of the Android app names their step.
- A click on a link of a stopped page can still open a page of the other program.

### In the Android app

The Android app shows the same web GUI in a screen of its own. [Android](user/android.md#the-web-gui-in-the-app) lists
the differences and the limits. The Go core of the app serves the GUI on `127.0.0.1` only, not on `localhost` or `::1`.
Another app on the phone can send any `Host` and `Origin`. These protections apply:

- The link with the single-use secret goes from the core to the screen in the same process, never through an
  intent.
- Each path outside the random base gets HTTP 404 without text.
- The screen sends requests only to the base of this start, and not after the GUI stopped. Thus another app can not
  take the port and answer.
- The screen has `FLAG_SECURE`.

## Not tested

Other browsers than Chromium, and a real security key, are not tested.
