# WireGuard peers

A WireGuard peer is a device with a standard WireGuard app: for example an iPhone, an iPad, a Chromebook or a router.
The peer reaches the network through a bridge of your network. It has no software of Magrathea. You can add peers when
your admin gives you an offer for a bridge. `magrathea wireguard list` shows the bridges that you can use.

The policy of the network decides which hosts a peer reaches. Usually it is less than your devices with the agent
reach.

## Add a peer

You need: a computer with the agent, an offer for a bridge (`magrathea wireguard list` shows the bridges), and the key
of the bridge from your admin.

1. Log in: `magrathea login`.
2. Make the peer:

   ```sh
   magrathea wireguard create -name phone -bridge home
   ```

   The command makes a key pair and shows the configuration: in a terminal as a QR code, and as text. A new peer has
   the risk class high: give your second factor again if the command asks for it.
3. Compare the line `PublicKey` of the section `[Peer]` with the key of the bridge that your admin tells you. Do not
   import the configuration when the keys are different.
4. In the WireGuard app, add a tunnel from the QR code, or import the text as a file (`-out phone.conf` writes it with
   mode 0600). **The file has the private key of the peer: do not keep a copy.**
5. Run `magrathea wireguard list`. It shows the peer, its address, its state and its end.

**Why the check of step 3:** the frontend gets the configuration from one server node. A compromised server node can
give the key and the endpoint of another host, which then gets the traffic of the peer.

The web GUI has the same functions on the page **WireGuard**, with the QR code and a download of the file.

### When the peer needs an approval

- The offer needs an approver: the command shows the configuration, and the peer waits. It works after the approval.
- The network has two or more owners and admins: the change itself waits for the approval of one of them (a
  proposal). **The command then shows no configuration, and its private key is lost.** After the approval, make a new
  key with `magrathea wireguard rekey phone`.

The same approval applies to `renew` and `rekey`.

### The private key only on the client

To keep the private key only on the client, make the key pair in the WireGuard app (or `wg genkey | tee private |
wg pubkey` on Linux) and give the public key:

```sh
magrathea wireguard create -name laptop -bridge home -public-key <public key>
```

The configuration then has a line `# PrivateKey = <the private key of this peer>`: put the private key there on the
client.

## Use a peer

- `magrathea wireguard list`: your peers, their addresses, their state and their end.
- `magrathea wireguard config [-out <file>] <peer>`: the configuration again, without the private key.
- `magrathea wireguard renew <peer>`: a peer has a lifetime that your admin sets. Renew it before its end; the
  lifetime then starts again. An idle limit can stop a peer that does not connect for some time; a renewal starts it
  again. `magrathea wireguard renew -all` renews all your peers with one step-up (**Renew all my peers** in the web
  GUI; the tray opens this page with **Renew all my WireGuard peers…**).
- `magrathea wireguard rekey [-public-key <key>] <peer>`: a new key, for example when you lose the phone and get a new
  one. Each configuration with the old key stops.
- `magrathea wireguard revoke <peer>`: the peer stops at once.

When the admin makes new keys for the bridge, the list shows your peer as outdated: get the configuration again
(`config`) and import it on the client.

### The network access of a peer

Each peer also has a network access, as your devices ([Your network access](daily-use.md#your-network-access)). It
starts at the creation of the peer and at each renewal. It ends after the confirmation limit of your user (by default
180 days, longer than the life of a peer).

- When it ends before the end of the peer, the list shows `network access until 17:30`, and after the end `network
  access ended at 17:30 (renew it)`. Then the bridge stops the peer.
- The peer does not end: renew it (`magrathea wireguard renew -all` after your login), and a new network access
  starts. The login on a device does not renew the peers.
- With a limit of 24 hours or shorter (for example 8 hours), renew your peers at each network access. The login in
  the CLI, the web GUI and the TUI tells the number of the peers that end with the network access. When this is too
  frequent for you, ask your admin for a longer limit.

## Names

The line `DNS =` of the configuration makes the DNS of the bridge the resolver of the client while the tunnel is on.
The bridge answers the names of the network zone. It answers other names only when the admin turned on `-dns-forward`
for the bridge; else the client can not resolve internet names while the tunnel is on. Then remove the line `DNS =`
and use the addresses of the network, or ask your admin.

The DNS of the bridge gives the names of the hosts that the peer can reach. Your peer has the name
`<peer>.<your login>.<zone>`; the hosts that can reach the peer resolve it.

## Limits

- A peer has no agent: no exit node, no kill switch, no managed settings, and no protection of the key on the device.
  Who has the configuration file with the private key can use the peer until its end or the revocation.
- A peer can not reach another peer.
- **The host of the bridge decrypts the traffic of the peer before it goes into the overlay. Its admin can read it.**
- A required [document](documents.md) that you did not accept in time stops your peers, as it restricts your
  devices. Accept it, and the peers work again.
- Revoke a peer at once when you lose the device.
