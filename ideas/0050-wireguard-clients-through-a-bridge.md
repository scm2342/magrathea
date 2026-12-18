# IDEA-0050: Standard WireGuard clients through a bridge into the overlay

- Status: Promoted to plan 58 / ADR-0089, superseded by ADR-0090 (release 0.50)
- Date: 2026-12-18
- Related ADRs: ADR-0089 and ADR-0090 (the decision of this idea), ADR-0014 (the bridge and the destinations are the
  controls, not the WireGuard client), ADR-0036 (the same model as unmanaged devices: a gate, a maximum lifetime, a key that the
  device makes), ADR-0016 and ADR-0038 (the bridge is a gateway of the address pool of its peers; on a server node only
  behind the gate of ADR-0038), ADR-0085 (one host represents the identities of devices without Nebula), ADR-0059 (the
  confirmation limit replaces the renewal of a certificate), ADR-0002 (a conflict of ease of use and security: off by
  default), ADR-0004 (no cgo: the WireGuard control in pure Go), ADR-0040 (no patch of Nebula is necessary: the spike
  wireguard-bridge)

## Idea

A **WireGuard bridge** connects standard WireGuard clients to the Nebula overlay. The client is the official
WireGuard app or `wg-quick` (Linux, Windows, macOS, iOS, Android, OpenWrt). It needs no software of Magrathea.

- **The bridge** is a managed Linux device (the agent) with a profile that permits it. It has a WireGuard interface
  with a public UDP port, and an address pool **outside the overlay network** (Nebula drops a source address of an
  unsafe network inside the own overlay network; spike `wireguard-bridge`). In the overlay, the
  bridge is the gateway of this pool (a route of plan 24): its certificate has the pool as an unsafe network, and the
  other devices get the route to the pool through the bridge. The bridge forwards without NAT, so the address of
  each peer stays visible.
- **A WireGuard peer is a device of Magrathea** with a new kind `wireguard`: an owner, a name, an address from the
  pool, its public key, and the groups of the device. Its names are in the overlay zone as the names of other devices
  (`<device>.<login>.<zone>`).
- **The key.** Two ways, as for unmanaged devices (ADR-0036): the client makes the key, and the user gives the public
  key (recommended); or the frontend makes the key and shows a complete configuration (a file and a QR code for the
  app). The second way is the same conflict as in ADR-0036: the private key leaves the frontend.
- **The configuration of the client** is a standard `wg-quick` file: the address of the peer, the DNS server (the
  bridge), the public key and the endpoint of the bridge, and `AllowedIPs` with the overlay network and the routes
  that the policy permits. The frontends show it as a file and as a QR code. Shell scripts are not necessary: the
  official apps and `wg-quick` import the file on each platform.
- **The policy.** The policy compiler handles a peer as a device with its groups. Two controls apply, both on hosts
  that the client does not control (ADR-0014):
  1. The bridge: WireGuard accepts a packet of a peer only from its own address (cryptokey routing). The Nebula
     firewall of the bridge permits only the destinations that the policy gives to the peer: outbound rules with
     `local_cidr` = the address of the peer (spike `wireguard-bridge`, W7).
  2. The destination: its Nebula firewall permits the packets of a peer with a rule `cidr` = the address of the peer
     (`/32`). Nebula checks the source address against the certificate of the sender before the rules, so only the
     bridge can send from it. Not a rule with the groups of the bridge: it permits each peer of the bridge (W6).
- **DNS.** The bridge answers the DNS queries of its peers from the overlay zone, filtered by the policy of each peer
  (as the stub resolver of a device).
- **Lifetime and revocation.** A WireGuard key has no end. The bridge removes a peer at once on a revocation, which
  is faster than a certificate. A gate of the network turns the function on (off by default; to turn it on is
  critical) and sets a maximum lifetime. The confirmation limit of ADR-0059 applies: the owner confirms with a login
  (the web GUI, the edge), and else the bridge stops the peer.
- **Presence.** The bridge reports the last handshake of each peer as its last contact.

## Reason

- A user asked if a device can connect to a Magrathea network with WireGuard. Today the answer is no.
- WireGuard is on many platforms where Magrathea has no client: iOS and iPadOS, ChromeOS, routers with OpenWrt
  (IDEA-0016), and managed devices of a company where the user can not install software.
- It is a step between "no access" and "a full device": a guest, a phone without the app, a router of a site.

## Notes

- **Weaker guarantees.** Write them in the documentation and show them in the review and in the device lists:
  - The bridge decrypts all the traffic of its peers and encrypts it again for Nebula. It is not end to end. A
    compromised bridge can read the traffic of its peers and can send traffic as any of its peers.
  - The bridge is a single entry point. When it stops, its peers have no access. A WireGuard client has one endpoint
    for each peer; a second bridge is a second configuration, not an automatic fallback.
  - The bridge needs a public UDP port. WireGuard has no lighthouse and no hole punching.
  - No agent on the client: no managed settings, no kill switch, no exit node choice, no debug mode, no posture
    report, no documents that the device accepts (the owner accepts them in a frontend), no key protection.
- **Risk classes (a proposal).** To turn on the gate: critical. A new bridge: critical (it holds the traffic of other
  devices). A new peer: high with step-up, as an unmanaged device.
- **A bridge on a server node** only behind the gate of ADR-0038, with the class critical. The recommendation is a
  separate device: a server node has the CA keys and the signer.
- **Nebula (spike `wireguard-bridge`, 2026-12-18, `plans/spikes/wireguard-bridge.md`).** The design operates with
  Nebula 1.12 without a patch: the destination matches the address of a peer with `cidr`; the bridge controls each
  peer with `local_cidr`; WireGuard drops a peer that sends from another address. Two rules for the design: the pool
  is outside the overlay network, and the pools of two bridges do not overlap.
- **Alternative:** one Nebula identity for each peer on the bridge (as the proxies of ADR-0085). Each peer then has a
  real certificate and the destinations need no `/32` rules, but the bridge runs one Nebula instance for each peer.
  This scales badly; possibly for a small number of peers.
- **Implementation:** the kernel WireGuard of Linux, controlled through netlink with a pure Go library (ADR-0004).
  Only Linux as a bridge at first.
- **Later:** an exit node through the bridge (`0.0.0.0/0` in `AllowedIPs`); more than one bridge for a peer.
- **Open points:** the size of the address pools and their range outside the overlay network; the name of the device
  kind; how the confirmation of the owner reaches the bridge when no server node is reachable; the feature gate of
  the agent on the bridge; IPv6 addresses of the peers.
