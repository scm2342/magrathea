# Getting started

> Magrathea is early software without guarantees. Use a test network for this tutorial (refer to the
> [status](../README.md#status)).

In this tutorial, you make a network with one server node and two devices. Then you write a policy that lets one
device reach a web service on the other device. It takes about 30 minutes.

```
                 vpn.example.com
               ┌──────────────────┐
               │ server node      │  CA, API, state, lighthouse
               └──────────────────┘
                 ▲              ▲
   ┌─────────────┴──┐        ┌──┴─────────────┐
   │ laptop         │ ─────► │ nas            │
   │ alice (owner)  │  tcp/  │ web service    │
   └────────────────┘  8080  └────────────────┘
```

- **server node** (`vpn.example.com`): the CA, the API, the state of the network, and the lighthouse.
- **laptop**: the device of the owner `alice`. You do the admin work on it.
- **nas**: a server with a web service on port 8080.

The VM test `getting-started` runs these steps ([Tested](#tested)).

## Before you start

- Three Linux hosts with systemd. The server host has a public address or host name (here `vpn.example.com`) with
  TCP 4242 and UDP 4242 open. The devices need only an outgoing connection to it.
- On the devices (`laptop`, `nas`): polkit (`polkitd` on Debian and Ubuntu, `polkit` on Fedora; most desktops have
  it). `magrathea install` refuses a device without it ([Installation](installation.md)).
- The release of Magrathea on each host, verified and unpacked ([Installation](installation.md#get-the-release)).
  Run the commands below in the unpacked directory.
- An authenticator app (TOTP) on your phone, for example a password manager or an app for one-time codes.
- On `nas`: a program for the web service. This tutorial uses Python (`python3 -m http.server`).

The tutorial uses the systemd installation. For NixOS and for `magrathea up`, refer to
[Installation](installation.md); the other steps do not change.

## Step 1: make the network on the server host

The **offline root key** confirms the server nodes of the network. Make it on the laptop, never on a server node.
In the unpacked release on the laptop:

```sh
./magrathea root init -out ~/magrathea-root.key
```

The command asks for a passphrase two times and prints the public key (`MGK1:…`). Later, keep the key file offline
(for example on a USB drive): you need it to add server nodes and for emergencies. Keep a backup of the key file and
of its passphrase in a second place. Without the key, you can not restore a backup of the network.

On the server host, with the public key:

```sh
sudo ./magrathea install -server
sudo magrathea-server-init -network home -owner alice -endpoint vpn.example.com -root-pub MGK1:…
```

- `install -server` installs the binary, the users and the units of a server node.
- `magrathea-server-init` makes the network `home` with the owner `alice`. The root must sign the first manifest of
  the network. The command writes a request file (`root-request-1.mgroot`), shows its path, and waits for the path of
  the signature file. Copy the request to the laptop (for example with `scp`) and sign it there:

  ```sh
  ./magrathea root sign -root-key ~/magrathea-root.key root-request-1.mgroot
  ```

  `root sign` shows what it signs (the manifest of the network `home` with one node, and the key of the node) and
  asks for confirmation. Then it writes `root-request-1.mgroot.sig` (mode 0644: a signature is not secret). Copy it
  back into the directory of the request on the server host, and type its path at the command. The command runs as
  the user `magrathea`. When it can not read the file, or the path or the signature is wrong, it gives the reason and
  asks again.
- The command shows the **network fingerprint**: write it down. It also writes the invitation for the first device
  of `alice` to `/var/lib/magrathea-server/owner.mgjoin` (valid for 24 hours and one device).

Check that the node runs:

```sh
systemctl status magrathea-server magrathea-server-nebula
curl -sk https://127.0.0.1:4242/healthz
```

Copy `/var/lib/magrathea-server/owner.mgjoin` to the laptop (for example with `scp`).

## Step 2: join the laptop

On the laptop:

```sh
sudo ./magrathea install
sudo usermod -a -G magrathea-users alice
sudo magrathea-join -name laptop owner.mgjoin
```

- `usermod` lets `alice` use the admin commands through the agent. To apply the new group, log out and log in again
  (or start a new login shell).
- `magrathea-join` shows the network name and the fingerprint. Compare the fingerprint with step 1, then type `y`.
  The laptop makes its keys (they never leave it), joins, and starts Nebula and the agent. The output shows
  `State: active`.

Check it:

```sh
sudo magrathea status
```

`status` shows the device, its overlay address, its certificates and the tunnels (`Nebula: running`).

## Step 3: set the credentials of alice

As `alice` on the laptop:

```sh
magrathea credential setup
magrathea login
magrathea whoami
```

- `credential setup` asks two times for a new password (at least 12 characters). Then it shows a QR code for your
  authenticator app and asks for a code from the app. At the end, it shows 10 **recovery codes**: keep them offline.
- `login` asks for the password and a code from the app. The session is valid for 12 hours.

## Step 4: invite nas

As `alice` on the laptop:

```sh
magrathea admin profile put -name servers -outage-budget 72h
magrathea admin token create -profile servers -mode holding -out nas.mgjoin
```

- `profile put` makes the profile `servers`: the settings of the service devices. The outage budget is the time
  that these devices operate when no server node is reachable.
- `token create … -mode holding` makes an invitation for one device of this profile. The device stays in quarantine
  until you approve it.

Each command first shows a **review** of the change (here `Review: risk medium`) and asks you to confirm it.
Copy `nas.mgjoin` to `nas`.

## Step 5: join nas and approve it

On `nas`:

```sh
sudo ./magrathea install
sudo magrathea-join -name nas nas.mgjoin
```

Compare the fingerprint and type `y`. The output shows `State: quarantined` and a **verification code**. In
quarantine, `nas` can reach only the API of the server node.

On the laptop, as `alice`:

```sh
magrathea admin device list
magrathea admin device approve nas
```

`device list` shows `nas` with its state, its overlay address and the verification code. Compare the code with the
output on `nas`, then approve the device. When your login is older than 10 minutes, Magrathea first asks for a new
login (`magrathea login -step-up`).

## Step 6: start the service on nas

On `nas`, start a web server on port 8080:

```sh
mkdir -p /tmp/www && echo "hello from nas" > /tmp/www/index.html
python3 -m http.server 8080 --directory /tmp/www
```

Keep it open. When `nas` has a host firewall (for example firewalld or ufw), let it accept tcp/8080 on the interface
`mg0`. Nebula filters the overlay traffic.

On the laptop, try to reach the service at the overlay address of `nas` (from `device list`, for example
`10.87.0.17`):

```sh
curl --max-time 5 http://10.87.0.17:8080/
```

This fails: the policy is empty, and it denies all traffic that it does not allow.

## Step 7: allow the laptop to reach the service

On the laptop, as `alice`, write the policy file `home.mgpolicy`:

```
allow from device:laptop to device:nas tcp/8080
```

Set it:

```sh
magrathea admin policy set home.mgpolicy
```

The review shows the risk class (`medium`) and the effect (`host:laptop.alice.home.internal gets tcp/8080 on 1
host`). Confirm it. The server node compiles a Nebula firewall for each host, and the agents apply it in some
seconds. Then:

```sh
curl http://10.87.0.17:8080/
```

shows `hello from nas`. With systemd-resolved on the laptop, the name `nas.home.internal` also works (not tested
with the systemd installation; refer to [Overlay DNS](admin/dns.md)).

The rule has one direction: `nas` can not open connections to the laptop. To allow more, add lines, for example
`allow from user:alice to device:nas icmp, tcp/22`.

## Tested

The VM test `getting-started` (`nix/tests/getting-started.nix`) runs these steps with three NixOS VMs and the
systemd installation. The differences:

- `install -runtime`, because NixOS has a read-only `/etc/systemd/system`.
- `-yes` instead of the comparison of the fingerprint and the confirmation of each change (`magrathea admin -yes`:
  the test has no terminal).
- Files for the passphrase and the password.
- `oathtool` instead of the authenticator app.
- A FIFO for the path of the signature file.
- The overlay address instead of the name.

Other distributions are not tested.

## Next steps

- Make a backup of the network, and turn on the automatic backups: [Backups](admin/backups.md).
- Give the network a second owner, so that the owner rule and four-eyes can operate:
  [Changes and audit](admin/changes.md#risk-classes-and-approvals).
- Add a user: [Users and authentication](admin/users.md). Add devices of users: [Join a device](user/join.md).
- Groups and a larger policy: [Policy](admin/policy.md).
- A second and third server node for resilience: [Server nodes](admin/server-nodes.md).
- The TUI and the web GUI: [Frontends](frontends.md).
- To remove the test network: [Remove a whole network](installation.md#remove-a-whole-network).
