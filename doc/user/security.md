# Security and privacy for users

This page tells what Magrathea protects on your device, and what the admins of a network can see and can not see.

## The join: compare the fingerprint

Before your device joins, it shows the network name, the **network fingerprint**, the server nodes (their addresses),
and, when the network has an offline root, that the root confirmed the node. Your device makes its keys only after you
confirm. The keys never leave the device.

- The fingerprint is the protection. Compare it with the fingerprint that your admin told you through another channel
  (a chat, a phone call, a printed page). Do not trust a fingerprint in the same message as the invitation.
- A false invitation can put your device into the network of an attacker. That network can then send the DNS names
  of your device to its DNS servers (`dns.mode full`), send your internet traffic through its exit node, and reach
  the services on your device that its policy permits. Thus: no fingerprint, no join.
- An invitation is a secret for a limited time (default 24 hours, one device). Do not give it to other persons.

## What the admins of the network can see

| They see | Details |
|----------|---------|
| Your devices | the name, the overlay addresses, the state, the groups, the end of the certificates |
| Which devices are connected | "online via n1" or "seen 3h ago": a server node saw a tunnel or the agent (the admins can turn it off). Only the newest time, no history. |
| The posture report | the platform, the agent version, the client settings that you changed, the advanced mode, how your device keeps its keys (the TPM, the host key, plain files or the Android Keystore), and on Android the switches "Always-on VPN" and "Block connections without VPN" |
| Your documents | which version of each document of the network you accepted or withdrew, when, and on which device, with the signature of that device ([Documents](documents.md)) |
| The audit log | your logins, your changes and approvals, with the time |
| The public addresses | the lighthouses (the server nodes) see the internet address of each device, as in each Nebula network |
| DNS names | with `dns.mode full`, the DNS servers of the network get all names that your device looks up; with `split` (the default), only the names of the network zone |
| Internet traffic through an exit node | when you use an exit node, that host carries your internet traffic (as a VPN provider). Without an exit node, your internet traffic does not go through the network. |
| Your paths | the server nodes see the tunnels that they carry as a relay (as in each Nebula network). Only when the admins turn the reports on, your device also reports the paths of its tunnels: which devices it talks to, directly or through a relay (no traffic, no addresses). |
| Your identity at a service | only when an admin turned on the identity of the caller for a service of a device or a Kubernetes Service: the host of the service (or its Kubernetes cluster) keeps a table with the login, the device names, the groups, the overlay addresses and the Nebula public keys of each of your devices that the policy admits to the service, also before a connection and also when you never connect. The backend gets your login, the name of your device and your groups at each connection. The operator of the host, of the cluster or of the backend can record them. |
| Traffic to a site through a gateway | the gateway host carries the traffic to the networks of its route |
| The traffic of a [WireGuard peer](wireguard.md) | the host of the bridge decrypts the traffic of each of its peers before it goes into the network, also the traffic of a device of the network to a peer: root on that host can read it |
| The last handshake of a WireGuard peer | the bridge reports it; the admins see it (only the day when they turned off the view of the connected devices) |
| The DNS names of a WireGuard peer | the configuration of a peer makes the DNS of the bridge the resolver of the client: the bridge gets the names that the client looks up while the tunnel is on. With the option `-dns-forward` of the bridge, it sends the names outside the network zone to the resolvers of its host. |
| The reports of your device | only when your device accepted the reporting grant of the network: the classes of the grant ([Documents](documents.md#the-reporting-grant)). The values of the level `identified` name the device; the owners, the admins, the role `debugger` or the role `viewer` read them, as the text of the grant says. Each read is in the audit log, and you see it (`magrathea reports reads`, a notification of the device without the name of the reader). |
| The state of your device in a debug session | only when you turn on the debug mode, or when you accepted the debug grant on the device and an admin starts a session in its limits: a user with the role `debugger` reads the state, the network data, the logs or the metrics of that device until the end (`magrathea debug status` shows who read what). The network data and the logs tell where the device is: the local networks, the DNS servers of the local network and the addresses in the internet of the peers. |

## What they can not see

- The data in the tunnels between two devices with the agent. Nebula encrypts it from device to device. A server node
  that relays a tunnel forwards only encrypted packets. A WireGuard peer is different: refer to the table above.
- Your passkeys: a passkey stays on your device or your security key.
- Your password, in the state: the server nodes keep only a hash of it (Argon2id). But at each login, your device
  sends the password through TLS to one server node (a credential node), which checks it. Thus a compromised
  credential node can see the password of a login. Use a passkey when you can.
- The keys of your device. A server node never gets them.
- What you do on your device outside the network.
- A local diagnostic capture: the file stays on your device, and you decide who gets it. It has the names that your
  device looked up and the addresses of your local networks ([A problem that you can not
  explain](problems.md#a-problem-that-you-can-not-explain)).

Magrathea does not record your traffic. The admins decide what a server node logs; ask them for the rules of your
organization.

## What the admins of the network can change on your device

The admins set the client settings of the network ([Daily use](daily-use.md#settings)). With the rule `locked`, the
agent does not use your value of a setting. These settings change where your traffic goes:

- the exit node (`exit.selection`, `exit.mode`): your internet traffic can go through an exit node that the admins
  select;
- the DNS mode (`dns.mode full`): refer to "DNS names" in the table above;
- the routes (`routes.additional`, `routes.forced`): more networks go into the tunnel, also a network with the prefix
  of your local network.

A lock is not a control against you: with root rights on your device, you control the agent.

`magrathea status` shows the state of your device, its certificates, and the exit node and the DNS settings in use.
When you do not trust the admins of a network with your internet traffic, do not join it on a device that you use for
other things.

## Services of your device and certificates of the network

- A service of your device is a port of your device in the network ([Services of your device](services.md)). Each
  person in its audience can connect to it, and the program behind the port sees each connection from a loopback
  address: a program that trusts local connections then trusts these persons too. Publish only a program that has its
  own login, and stop a service that you do not use (`magrathea services stop`, or "Stop all services" in the tray).
- A disconnect and "Forget network" stop the services of your device. A pre-approval lets programs of your device
  publish without your password: keep its ports, its audience and its time small.
- A document of the network can have the CA certificate of the web sites of the network
  ([A certificate of your network](documents.md#a-certificate-of-your-network)). When you add it to the trust store
  of your device, your browser trusts each web site that this CA signs, inside the limits of the certificate. Check
  the fingerprint and the limits before you add it, and remove it when you leave the network.

## What you can do

- Use a passkey for your account when the admins permit it: a passkey protects you against phishing
  ([Your account](account.md)).
- Keep the clock of your device correct (NTP). A wrong clock can stop the renewal of the certificates.
- When you lose a device, tell your admin at once: a revocation stops it at once. Without a revocation, the device
  keeps its access until its next confirmation is due: with a confirmation limit of 24 hours or shorter, until the end
  of its network access ([Your network access](daily-use.md#your-network-access)). Lock the screen of your devices:
  on an unlocked device with a valid login at the IdP of your organization, a thief can log in and start a new network
  access. Log in at the IdP only for a login that you started, and type a code of `magrathea login -device` only at
  the address that the command shows.
- On a computer with more persons, the members of the group `magrathea-users` can use the device for Magrathea (for
  example, log in as themselves). With polkit (the default of the installation), each person who is logged in at the
  screen of the computer (the active local session) can do this too: read the status, log in as themselves, use the
  admin commands with their own login, and join the computer to a network while it has none. Without the password of
  an admin, a person outside the group can not sign the calls of the device, set the first password of your user,
  connect, disconnect or forget the network. Ask the admin of the computer who is in the group and whether polkit is
  on ([Devices](../admin/devices.md#who-can-join-a-host)). A person with the right to change the settings (root,
  the group `magrathea-settings`) can start a local diagnostic capture: it records the names that all users of the
  computer look up through the DNS of the network.
- On a Mac, root and each administrator of the Mac (the group `admin`) can use the device for Magrathea, also change
  its settings, connect, disconnect and forget the network, without a password dialog. The user who joined the Mac can
  also connect, disconnect and forget. Other users of the Mac can not use the device
  ([macOS](../installation.md#macos)).
- On Windows, SYSTEM and each administrator in a shell with "Run as administrator" can use the device for Magrathea,
  also change its settings, connect, disconnect and forget the network, without a password of Magrathea. The Windows
  user who joined can use the device without elevation, also connect, disconnect and forget. Other users of the
  computer can not use the device ([Windows](../installation.md#windows)).
