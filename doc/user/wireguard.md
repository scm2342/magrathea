# WireGuard peers

A WireGuard peer is a device with a standard WireGuard app: for example an iPhone, an iPad, a Chromebook or a router.
The peer reaches the network through a bridge of your network. It has no software of Magrathea. You can add peers when
your admin gives you an offer for a bridge. `magrathea wireguard list` shows the bridges that you can use.

The policy of the network decides which hosts a peer reaches. Usually it is less than your devices with the agent
reach.

## Add a peer

On a computer with the agent (you log in first: `magrathea login`):

```sh
magrathea wireguard add -name phone -bridge home
```

The command makes a key pair and shows the configuration: in a terminal as a QR code, and as text. In the WireGuard
app, add a tunnel from the QR code, or import the text as a file (`-out phone.conf` writes it with mode 0600). The file
has the private key of the peer: do not keep a copy.

A new peer has the risk class high: give your second factor again if the command asks for it. When the offer needs an
approver, the peer waits. The private key of the command is then lost: after the approval, make a new key with
`magrathea wireguard rekey phone`.

To keep the private key only on the client, make the key pair in the WireGuard app (or `wg genkey | tee private |
wg pubkey` on Linux) and give the public key:

```sh
magrathea wireguard add -name laptop -bridge home -public-key <public key>
```

The configuration then has a line `# PrivateKey = <the private key of this peer>`: put the private key there on the
client.

The web GUI has the same functions on the page **WireGuard**, with the QR code and a download of the file.

## Use a peer

- `magrathea wireguard list`: your peers, their addresses, their state and their end.
- `magrathea wireguard config [-out <file>] <peer>`: the configuration again, without the private key.
- `magrathea wireguard renew <peer>`: a peer has a lifetime that your admin sets. Renew it before its end; the
  lifetime then starts again. An idle limit can stop a peer that does not connect for some time; a renewal starts it
  again.
- `magrathea wireguard rekey [-public-key <key>] <peer>`: a new key, for example when you lose the phone and get a new
  one. Each configuration with the old key stops.
- `magrathea wireguard revoke <peer>`: the peer stops at once.

When the admin makes new keys for the bridge, the list shows your peer as outdated: get the configuration again
(`config`) and import it on the client.

## Names

The DNS of the bridge gives the names of the hosts that the peer can reach. Your peer has the name
`<peer>.<your login>.<zone>`; the hosts that can reach the peer resolve it.

## Limits

- A peer has no agent: no exit node, no kill switch, no managed settings, and no protection of the key on the device.
  Who has the configuration file with the private key can use the peer until its end or the revocation.
- A peer can not reach another peer.
- The host of the bridge decrypts the traffic of the peer before it goes into the overlay. Its admin can read it.
- Revoke a peer at once when you lose the device.
