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

The admins always see these data:

| They see | Details |
|----------|---------|
| Your devices | the name, the overlay addresses, the state, the groups, the end of the certificates |
| Which devices are connected | "online via n1" or "seen 3h ago": a server node saw a tunnel or the agent. Only the newest time, no history. The admins can turn this view off. |
| The posture report | the platform, the agent version, the client settings that you changed, the advanced mode, how your device keeps its keys (the TPM, the host key, plain files or the Android Keystore), and on Android the switches **Always-on VPN** and **Block connections without VPN** |
| Your documents | which version of each document of the network you accepted or withdrew, when, and on which device, with the signature of that device ([Documents](documents.md)) |
| The audit log | your logins, your changes and approvals, with the time |
| The public addresses | the lighthouses (the server nodes) see the internet address of each device, as in each Nebula network |
| The relayed tunnels | the server nodes see the tunnels that they carry as a relay, as in each Nebula network |
| DNS names | with `split` (the default), the DNS servers of the network get only the names of the network zone. With `dns.mode full`, they get all names that your device looks up. |

The admins see these data only when a feature is on, or when you use it:

| They see | Details |
|----------|---------|
| Internet traffic through an exit node | when you use an exit node, that host carries your internet traffic (as a VPN provider). Without an exit node, your internet traffic does not go through the network. |
| Traffic to a site through a gateway | the gateway host carries the traffic to the networks of its route |
| Your paths | only when the admins turn the reports on: your device reports the paths of its tunnels, that is which devices it talks to, directly or through a relay. No traffic, no addresses. |
| Your identity at a service | only when an admin turned on the identity of the caller for a service of a device or a Kubernetes Service. The host of the service (or its Kubernetes cluster) keeps a table with the login, the device names, the groups, the overlay addresses and the Nebula public keys of each of your devices that the policy admits to the service. **It has the table also before a connection, and also when you never connect.** The backend gets your login, the name of your device and your groups at each connection. **The operator of the host, of the cluster or of the backend can record them.** |
| The reports of your device | only when your device accepted the reporting grant of the network: the classes of the grant ([Documents](documents.md#the-reporting-grant)). The values of the level `identified` name the device. The owners, the admins, the role `debugger` or the role `viewer` read them, as the text of the grant says. Each read is in the audit log, and you see it (`magrathea reports reads`, and a notification of the device without the name of the reader). |
| The state of your device in a debug session | only when you turn on the debug mode, or when you accepted the debug grant on the device and an admin starts a session in its limits. A user with the role `debugger` reads the state, the network data, the logs or the metrics of that device until the end (`magrathea debug status` shows who read what). **The network data and the logs tell where the device is:** the local networks, the DNS servers of the local network and the addresses in the internet of the peers. |
| The traffic of a [WireGuard peer](wireguard.md) | the host of the bridge decrypts the traffic of each of its peers before it goes into the network, also the traffic of a device of the network to a peer. **Root on that host can read it.** |
| The last handshake of a WireGuard peer | the bridge reports it, and the admins see it. When they turned off the view of the connected devices, they see only the day. |
| The DNS names of a WireGuard peer | the configuration of a peer makes the DNS of the bridge the resolver of the client. The bridge gets the names that the client looks up while the tunnel is on. With the option `-dns-forward` of the bridge, it sends the names outside the network zone to the resolvers of its host. |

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
- On a computer with more persons, other persons can use the device for Magrathea. Who can do what is in
  [Who can use this device](#who-can-use-this-device).

## Who can use this device

On a computer with more persons, these persons can use the device for Magrathea:

| Action | Linux | macOS | Windows |
|--------|-------|-------|---------|
| Read the status, log in as themselves, admin commands with their own login | root, the members of `magrathea-users`; with polkit (the default), each person who is logged in at the screen (the active local session) | root, the administrators of the Mac (the group `admin`) | SYSTEM, the administrators in a shell with **Run as administrator**, the user who joined (without elevation) |
| Connect and disconnect | the user who joined, root, the members of `magrathea-users`; other users need the password of an admin (polkit) | root, the administrators, the user who joined; no password dialog | SYSTEM, the administrators (**Run as administrator**), the user who joined |
| Forget the network | the user who joined (polkit asks for the password), root, the members of `magrathea-users`; other users need the password of an admin | as connect | as connect |
| Consent to proofs of the device ID for another system (`magrathea device prove`) | the user who joined (polkit asks for the password, except for a member of `magrathea-users`), root; other users, also in `magrathea-users`, need the password of an admin | as connect | as connect |
| Read the settings | the members of `magrathea-users`; with polkit, the active local session | the administrators | the user who joined, the administrators |
| Change the settings, `magrathea exit use`, `magrathea tunnel close` | root, the group `magrathea-settings` (NixOS: `services.magrathea.agent.settingsUsers`), the user of `magrathea up` | the administrators | the administrators (**Run as administrator**) |

- With polkit, each person at the screen can also join the computer to a network while it has none.
- Without the password of an admin, a person outside the group `magrathea-users` can not sign the calls of the
  device, set the first password of your user, connect, disconnect or forget the network.
- **On Linux, a person with the right to change the settings (root, the group `magrathea-settings`) can start a local
  diagnostic capture. It records the names that all users of the computer look up through the DNS of the network.**
- On macOS and Windows, other users of the computer can not use the device
  ([macOS](../installation/macos.md), [Windows](../installation/windows.md)).

Ask the admin of the computer who is in the groups and whether polkit is on
([The host of a device](../admin/hosts.md#who-can-join-a-host)).
