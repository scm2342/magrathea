# Privacy

This page tells which data Magrathea sends, and to whom. It is the privacy statement of the project and of the
Android app.

## The project gets no data

- Magrathea has no telemetry, no analytics, no crash reports and no update check. No part of Magrathea (the binary,
  the packages, the Android app, the tray) connects to a service of the project or of its maintainer.
- The project does not operate a network, a server or an account for you. Thus it can not see your devices, your
  users or your traffic.

## The downloads come from GitHub

The releases, the apt and dnf repositories and the Homebrew tap are on GitHub (GitHub Releases, GitHub Pages and a
GitHub repository). A host connects to GitHub when it downloads a release, and at each `apt update`, dnf refresh or
`brew update` when its package manager has the repositories or the tap. A timer of the host often does this each
day. GitHub, not the project, then gets the address of the host, the time and the user agent of the package manager.
The project gets no logs of it: GitHub shows it only the number of downloads of each release file. To prevent this,
install the files of a release and update them manually, or use your own mirror.

## The network gets the data that it needs

Magrathea is self-hosted: the server nodes of a network belong to the organization (or the person) that operates
the network. A device sends data only to its network:

- to the server nodes and the edge of the network (when the network has an edge): the join, the certificates, the
  reports of the device, the logins;
- to the lighthouses and the other hosts of the network through Nebula: the tunnels and the traffic that the policy
  permits;
- to the DNS servers of the network (`dns.servers`) and to an exit node, when the admins set them and you use them.

What the admins of a network can see and can not see: refer to [Security and privacy for users](user/security.md).

## The data that an admin can require

The admins of a network can require consent documents, and two of them send more data:

- The **reporting grant**: the devices send the health of the device and the times until new tunnels carried traffic
  to the server nodes of the network on a schedule. The text names each class, each field, the level (`identified`
  or `anonymous`), the retention, the readers and the minimum group size. A device sends nothing before it accepted
  the grant. You see what your device sent (`magrathea reports sent`), who read the identified values
  (`magrathea reports reads`) and who can read them now ([Documents](user/documents.md#the-reporting-grant)).
- The **debug grant**: an admin can start a debug session on the device in the limits of the grant. The device shows
  each session ([Documents](user/documents.md#the-debug-grant)).

When the network requires a grant, a device that does not accept it is restricted after the grace period. The data
goes only to the server nodes of the network, not to the project. A reader can read the data through an AI tool (an
MCP session) when the version of the grant permits it: the data then goes to the provider of that tool. This controls
only the MCP server of Magrathea: a reader can copy the data into other programs.

## The local diagnostic capture stays on the device

The user of a device can start a local diagnostic capture
([The local diagnostic capture](admin/capture.md)). It writes much more data than the debug mode into a
file on the device: the log at the level `debug`, the changes of the network interfaces, the DNS queries with the
names that the device looked up, the addresses of the local networks and of the peers, and the names of the devices
of the network. **The file never goes to the server nodes, and an admin can not start a capture.** The user exports
the file and selects who gets it. An admin can forbid new captures with the client setting `debug.capture`.

## Other services, only when an admin sets them

The admins of a network can connect it to other services. Each service then gets the data of its function:

- an identity provider (OIDC, SCIM): the logins and the accounts of the users;
- a certificate authority (ACME, for example Let's Encrypt, in the TLS mode `acme` of the edge): the names of the
  edge;
- the host of a service with the identity of the caller (a service of a device, the cluster of a Kubernetes
  Service, or an instance of a workload class with the option `identity`): it gets the login, the device names, the
  groups, the overlay addresses and the Nebula public keys of each user whom the policy admits to the service. It
  gets them also before a connection. Its backend (or the application of the instance) gets the login, the device
  name and the groups of the caller at each connection;
- an instance of a workload class, also without the option `identity`: Nebula runs in the process of the
  application. At each tunnel, the instance gets the certificate of the caller: the device name with the login, and
  all groups of the device. It also gets the underlay address of the caller: its public IP address and port, or the
  address of a relay. The operator of the application can read them, as on each other Nebula host;
- a device management system as a [gatekeeper](admin/gatekeepers.md): it gets the IDs, the names, the states and the
  key IDs of the devices of its scope. Its verdicts restrict a device; the network keeps each verdict with its reason
  and text, and the user of the device and the admins see them. With the right `presence` (and the view of the
  connected devices on), it also gets the time when the server nodes last saw each device of its scope;
- the targets of the automatic backups, webhooks, a log or metrics collector (OpenTelemetry, syslog);
- the provider of an AI tool (an MCP session, `magrathea mcp`): the data that the tools of the session read, for
  example the devices, the audit log or the reports that a version of the reporting grant permits for MCP.

## The Android app

- The app uses `VpnService` of Android only for the tunnels of your network. It does not use the services of Google
  Play.
- The camera is only for the QR code of an invitation. The app reads the code on the phone and does not keep the
  pictures.
- The login with an identity provider opens your browser (a Custom Tab). The browser and the identity provider then
  get the data of the login.

## Contact

Send questions about privacy to the address in [`SECURITY.md`](../SECURITY.md).
