# WireGuard bridges

A WireGuard bridge gives a device with a standard WireGuard client access to the overlay: the WireGuard app on iOS,
iPadOS, Android, macOS, Windows and ChromeOS, or `wg-quick` on Linux and on routers. The device (a "peer") has no
software of Magrathea. Use a bridge for a platform without a client of Magrathea, for a device where the user can
not install software, or for a guest. The diagram shows the path of a packet from a peer to a host of the overlay,
the place of each check, and where the traffic is decrypted:

```mermaid
flowchart LR
    P["Peer<br/>a WireGuard client"]
    subgraph B["Bridge: a network namespace on its host"]
        W["WireGuard device<br/>check: the key of the peer and its addresses<br/>the traffic is decrypted here"]
        F["nftables<br/>only into the overlay and to the DNS of the bridge<br/>nothing between two peers"]
        N["Nebula<br/>the identity of the bridge"]
    end
    H["Host of the overlay<br/>check: a policy rule for the peer"]
    P ==>|"WireGuard tunnel (encrypted), UDP"| W
    W --> F
    F --> N
    N ==>|"Nebula tunnel (encrypted)"| H
```

A peer has weaker guarantees than a device with the agent (refer to [Security](#security)). The function is off until
an admin turns on the gate.

```sh
magrathea admin wireguard range 10.99.0.0/16 fd99::/48        # critical, once
magrathea admin wireguard gate 30d                             # critical: on, a peer lives at most 30 days
magrathea admin wireguard bridge put -name home -device gw -endpoint vpn.example.org:51820   # critical
magrathea admin wireguard offer -group family -bridges home   # high: the users of the group add own peers
magrathea admin policy set policy.txt                          # for example: allow from wireguard:home to device:nas tcp/445
magrathea admin wireguard list
```

## The ranges and the gate

- `admin wireguard range <IPv4 range> <IPv6 range>` sets one range for each address family. Each bridge gets a `/24`
  and a `/64` of them (its pools); each peer gets an IPv4 and an IPv6 address with the same host number. The ranges
  must be outside the overlay networks, outside each route and outside the public ranges. They change only while the
  gate is off and no bridge has a pool (also a bridge that was deleted in the last 30 days). `range none` removes
  them.
- `admin wireguard gate <days>d` turns the function on: a peer lives at most this time (1 to 90 days) after its last
  renewal. `-peers-per-user` is the quota of a user on all bridges together (0 to 100; without it, the current
  quota: 3 in a new network). The gate needs release 0.50 or later on all server nodes. `gate off` stops all peers
  until the gate is on again.

## The bridge

`admin wireguard bridge put -name <name> -device <device or server node> -endpoint <host:port>` adds a bridge or
changes it. The host of a bridge does not change.

- The host is a Linux device with the agent (a service device of a profile, or a device of a user with an admin
  role), or a server node. Root on the host can read the traffic of all peers of the bridge: select the host as you
  select a server node. The rule applies at all times: when the user of the host loses the admin role, or the device
  or the server node is not active, the bridge stops, and the review of the change that causes it shows a warning.
- The host runs the bridge only in the firewall mode `managed` ([Host integration](hooks.md)), and only when its agent
  reports the capability `wireguard-bridge` (Linux, not Android: a host with the program `nft` and the unit
  `magrathea-wgbridge`, a server node with the unit `magrathea-server-wgbridge`). `admin wireguard list` shows a host
  that can not run the bridge. A disconnected device (`magrathea disconnect`) stops its bridges.
- The host also needs the kernel module `wireguard`. Refer to [Installation](../installation.md) for the units.
- **The state of a bridge.** The agent of a device that hosts a bridge reports the state of the bridge (with each
  posture report: at each change, else each hour), and the newest handshake of a peer. `admin wireguard list`, the
  page WireGuard of the web GUI, the TUI (through its command palette) and the MCP tool `list_wireguard` show it:
  - `runs`, with the last handshake of a peer;
  - `stopped` and the reason: the firewall mode of the host is not `managed`, the device is disconnected, or the
    unit `magrathea-wgbridge` does not run;
  - `fails` and the reason: the bridge process stops again and again (for example the UDP port is in use, or the
    kernel has no module `wireguard`). The log of the unit `magrathea-wgbridge` on the host has the details;
  - `starts`: the unit did not start the bridge yet;
  - `the state is unknown`: the host sent no report for two hours (for example it is off), or it sent a state that
    is not one of these.

  The state and the reason come from the host. The server gives only the states above, and at most 200 characters
  of the reason, with each control character as a visible escape (for example `\x1b`).

  An agent older than release 0.52 does not report the state. A bridge on a server node has its state only in the
  metric `magrathea_wireguard_bridge_up` of that node. The metric and the alert `MagratheaWireGuardBridgeDown` are in
  [Monitoring](monitoring.md); the steps are in [Runbooks](runbooks.md#a-wireguard-bridge-does-not-run).
- A bridge on a server node needs `admin node routing on` ([Routing](routing.md)). A separate device is the better
  place; in a small network the server node can be the only host with a public address.
- The endpoint is the address that the clients use: a DNS name or an address, and the UDP port (`[IPv6]:port` for an
  IPv6 address). Open this UDP port on the host and on the firewall in front of it.
- Each bridge has its own Nebula identity and its own network namespace on the host. The packets of a peer go only
  into the overlay and to the DNS of the bridge: not to the host, its local network or the internet.
- `-dns-forward`: the DNS of the bridge also answers the names outside the overlay zone with the resolvers of the
  host. Without it, the DNS of the bridge refuses them.
- `admin wireguard list` shows the public WireGuard key of each bridge. The users compare it with the line
  `PublicKey` of the configuration of a peer: tell them the key through another channel.
- `admin wireguard bridge rekey <name>`: the host makes new keys of the bridge. The blocklist then has the old
  certificates of the bridge identity. Each peer then needs its configuration again; the frontends show its
  configuration as outdated.
- `admin wireguard bridge remove <name>`: the peers of the bridge end. Its pool stays blocked for 30 days. A rollback
  of the removal brings back the bridge (not its peers) only while its pool and its address are blocked for it.
- A host keeps the keys of a bridge for 30 days after the bridge left its configuration (a removal, `node routing
  off`, a host that does not satisfy the rule for a bridge host). When the bridge comes back in this time, the
  configurations of its peers stay valid. After this time the host deletes the keys.

## The offers and the peers

`admin wireguard offer -group <name> -bridges a,b` gives the users of the group the right to add own peers on these
bridges (up to the quota). `admin wireguard offer -profile <name> -bridges a,b` gives no user a right: it sets the
groups of the peers that an admin adds for the profile. The groups setting of each peer follows the present offers
(of the groups of its owner, or of its profile): a change of an offer changes the existing peers too.

- `-groups none` (default): a peer has no groups. The policy names the peers of a bridge with `wireguard:<bridge>`.
  `-groups inherit` (critical): a peer also gets the groups of its owner and `user:<login>` selects it, as a device of
  the owner.
- `-approval admin` (default): a new peer waits until an approver approves it (`admin wireguard approve <peer>`).
  A peer that waits ends after 30 days. `-approval none` (critical): a new peer needs no approver.
- An offer has the risk class high; with `-groups inherit` or `-approval none`, critical.
- `admin wireguard offer -clear (-profile <name> | -group <name>)` removes the offer (medium). A peer that a user
  added under an offer stops when no offer of the groups of its owner has its bridge. It starts again with a new
  offer, until its normal end.
- An admin adds a peer for another user or for a profile: `magrathea wireguard create -name <name> -bridge <bridge>
  -user <login>` (or `-profile <name>`). The [user page](../user/wireguard.md) has the commands of a peer.
- `any` never selects a peer, as a source or as a destination. A rule for peers names `wireguard:<bridge>`, or a group
  or a user with `-groups inherit`.

Each new peer, each renewal and each new key of a peer has the risk class high (a step-up). In a network with two or
more owners and admins, a change of this class by a user also waits for the approval of one of them (a proposal), also
with `-approval none`. A revocation is low. When the owner is removed or the bridge is deleted, the peers end at once;
when the owner is disabled, or a required [document](consent.md) of the owner is past its deadline, the peers stop. A
peer ends at its end. An ended peer keeps its addresses for 30 days. A user without a role holds at most the quota plus
3 of these ended peers on a bridge: then the user adds a new peer there only after 30 days (an admin can add one at
once).

**Revocation without quorum:** an owner or admin (with a step-up) can revoke a peer on the node that answers:
`magrathea wireguard revoke -local <peer>`, or in the web GUI on the page WireGuard, "Actions" of the peer, "Revoke on
this node (without quorum)" (type the name of the peer; there is no review). The hosts that get their configuration
from this node leave the peer out at once. The revocation stays on this node: when the cluster has quorum again,
revoke the peer (`magrathea wireguard revoke <peer>`).

## The policy and the hosts

```
allow from wireguard:home to device:nas tcp/445
allow from wireguard:home to route:office tcp/443
allow from user:alice to wireguard:home icmp
```

- A host reaches a peer, or a peer reaches a host, only with the rules of a host whose agent reports the device feature
  `firewall-cidr` (release 0.50 or later). The check of the policy warns about each host without it. Unmanaged
  Nebula clients never get these rules.
- A peer can reach the networks of a route through its gateway. A peer can not reach another peer, and it can not use
  an exit node. A rule with peers on both sides (for example `from user:alice to wireguard:home` with `-groups
  inherit`) applies to the other sources, with a warning.

## DNS

The DNS of the bridge answers on the first address of each pool (the configuration of a peer has them). It has the
names of the overlay zone that the peer can reach, and the names of the peers (`<peer>.<login>.<zone>`, or
`<peer>.<zone>` for a peer of a profile). Each peer can send at most 50 queries a second.

## Presence and the limits

The bridge reports the last handshake of each peer. `magrathea wireguard list` shows it, and the
[idle limit](devices.md) of the owner (the user and the groups of the user, or the profile, then the network) applies
as to a device: an idle peer stops until its owner renews it. With the view of the connected devices off, the state
keeps only the day of the last handshake.

The [confirmation limit](devices.md) of the owner of a peer (the user, the groups of the user, then the network) gives
the peer a network access: from the creation, the approval or the last renewal of the peer, for the duration of the
limit. At the end of the network access the bridge stops the peer, and the list shows the state `access-ended`. The
peer does not end: a renewal (a step-up) starts a new network access. A peer of a profile has no network access limit.
The review of a change of a limit gives the number of peers that then end with the network access of their owners.
With a limit of 24 hours or shorter, the owners must renew their peers at each network access: `magrathea wireguard
renew -all` renews all peers of the user with one step-up (the web GUI: "Renew all my peers" on the page WireGuard;
the TUI: `wireguard renew -all` in the command palette; the tray: "Renew all my WireGuard peers…" opens that page;
MCP: the action `renew_all` of `propose_wireguard_peer`). After a login, `magrathea login` names the peers that end
with the network access. A renewal is a change set: it needs the quorum, and in a network with two or more owners
and admins, the renewal of a user also waits for an approval (below). When this is not acceptable for a user, give
the user a longer value of their own (`magrathea admin user idle <login> -confirm 30d`, high). Tested in the VM test
`wireguard` (a group with a confirmation limit of 1 hour, the review, "Renew all my peers"); the removal of a peer at
the end of its network access is a unit test.

The confirmation limit of the host applies to the bridge too. When the host is a device of a user, the certificate of
the bridge ends with the network access of that user: the bridge stops for all its peers until the user logs in on
the host. The review of a limit of 24 hours or shorter names such a bridge (and an exit node or a subnet gateway on a
user device). Give the host its own value (`magrathea admin device idle <device> -confirm 180d`, high), or use a
service device of a profile or a server node as the host.

## Security

- The bridge decrypts the traffic of its peers. Root on the host of the bridge can read this traffic and send as each
  peer of the bridge.
- The bridge is a single point of access: when it stops, its peers have no access. Its UDP port is open to the
  internet; WireGuard answers only known keys.
- A peer has no agent: no managed settings, no kill switch, no exit node, no debug mode, no posture report, and no
  protection of the key. A stolen key operates until the revocation or the end of the peer.
- The server nodes never make or see a private key of a peer. MCP never makes one.
- A frontend gets the configuration of a peer from one server node. It refuses a configuration with a very large
  network (a full tunnel) or a DNS server outside the tunnel, but one compromised node can give the key and the
  endpoint of another host. The users compare the key of the bridge.

## In the network document

`magrathea config export` has the type `wireguard`: the ranges, the gate, the bridges and the offers, not the peers
([The network configuration as a document](config.md)).
