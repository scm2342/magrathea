# Devices

A device is a host with the agent: a laptop of a user, a server of a profile, a phone. Refer to
[Concepts](../concepts.md#devices-and-enrollment) for the terms. The design is in
[plan 03](../../plans/03-onboarding.md).

## Profiles

A profile has the settings of a group of service devices:

```sh
magrathea admin profile put -name servers -outage-budget 72h -groups servers -mode holding
```

- `-outage-budget`: the time that the devices of the profile operate without any server node; the certificates
  then live 4/3 × (72 h + 2 min). Default 24 h.
- `-groups`: the groups of each device of the profile. `-mode`: the approval mode of the devices.
- `-bootstrap-lifetime`, `-key-rotation`: the lifetime of the bootstrap certificate and the interval of the key
  rotation. `-strict-outbound`: the outbound rules of the devices only to the hosts that accept them.

A device of a profile belongs to the profile, not to a user. Its name in the DNS is `<device>.<zone>`.

## Join tokens

```sh
magrathea admin token create -profile servers -mode holding -out db.mgjoin   # a device of the profile
magrathea admin token create -user alice -out phone.mgjoin                   # a device of a user
```

- `-mode auto|holding|approval`: `auto` (the device is `active` at once), `holding` (the device stays in quarantine
  until you approve it), `approval` (the device is `pending` until you approve it).
- `-uses N` (default 1), `-valid 24h`: the number of devices and the lifetime of the token.
- `-out` writes the join file; the command also prints the `MGJ1:` text. The TUI and the GUI show a QR code
  ("add device").
- A token for a device of another user, and a profile token with the mode `auto` and more than one use, have the
  risk class high.
- `-ip4 <address>` (from release 0.15): a fixed overlay address for the device, for example the address that a host
  had in a plain Nebula network. Only a single-use token. The address must be in the network of the overlay and
  not of a server node, and free: not in use, not in its reuse time, not in the IP pool lease of a server node,
  and not reserved by another valid token. While the token is valid, no other device gets the address; the IPv6
  address has the same host number. A join with this token needs the quorum of the cluster.
  Limit of release 0.15 (question 175): each server node leases the highest free 64 addresses of the network for
  the joins without quorum, some seconds after its start. In a `/24`, the first node has `.191` to `.254`, the
  second `.127` to `.190`. `-ip4` refuses these addresses ("in the IP pool lease of node …"). If you need them, make
  the network one size larger from the same start (for example `-cidr4 10.23.42.0/23` for the old
  `10.23.42.0/24`): the leases then are in the upper half, and all old addresses are free.
- `-replace <device>` (from release 0.15; risk high): a token for a new device that replaces `<device>` (a name or
  an ID), for example a host that you installed again. The new device gets the name, the owner (user or profile),
  the groups and the address of the old one. When the old device is not revoked, the same change set revokes it:
  its certificates go on the blocklist, so its address is free at once (not after its reuse time). The token is
  single-use; `-profile`, `-user`, `-ip4` and `-uses` are not possible with it.

The new device joins with the token (refer to [Join a device](../user/join.md)). The output shows a
**verification code**. In quarantine, the device can reach only the API of the server nodes.

## Approve a device

```sh
magrathea admin device list
magrathea admin device approve db
```

- `device list`: the devices with their state, overlay address, verification code, owner and groups; the pending
  and quarantined devices first, the server nodes last. It also marks the devices with custom settings and the
  unmanaged devices.
- Compare the verification code with the code that the device showed. Then `device approve db`: `db` becomes
  `active` and gets its certificate with its groups.

## Groups, names, states

```sh
magrathea admin device groups db servers postgres     # the complete list of groups of the device
magrathea admin device rename db db1
magrathea admin device suspend db1                    # the certificates go on the blocklist; activate undoes it
magrathea admin device activate db1
magrathea admin device revoke db1
```

A revoked device loses all its tunnels at once: its certificates go on the blocklist of all hosts. A revocation
can not be rolled back; enroll the device again with a new token. Without quorum, refer to
[Server nodes](server-nodes.md#without-quorum).
