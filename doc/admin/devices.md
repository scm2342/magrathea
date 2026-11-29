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

- `-mode auto|auto-restricted|holding|approval`: `auto` (the device is `active` at once), `auto-restricted`
  (refer to [Restricted devices](#restricted-devices)), `holding` (the device stays in quarantine until you approve
  it), `approval` (the device is `pending` until you approve it).
- `-uses N` (default 1), `-valid 24h`: the number of devices and the lifetime of the token.
- `-out` writes the join file; the command also prints the `MGJ1:` text. The TUI and the GUI show a QR code
  ("add device").
- A token for a device of another user, and a profile token with the mode `auto` and more than one use, have the
  risk class high.
- `-ip4 <address>` (from release 0.15): a fixed overlay address for the device, for example the address that a host
  had in a plain Nebula network. Only a single-use token. The address must be in the network of the overlay and
  not of a server node, and free: not in use, not in its reuse time, and not reserved by another valid token.
  While the token is valid, no other device gets the address; the IPv6 address has the same host number. A join
  with this token needs the quorum of the cluster.
  Each server node leases the highest free addresses of the network for the joins without quorum (its IP pool: at
  most 1/8 of the free addresses, at most 64). From release 0.16 (question 175), `-ip4` also takes an address of a
  lease: the command tells you which node has it, and that node gives it back some seconds later (when it is
  reachable). A join before that is refused ("it waits for the release by that node"); try again. If the node
  gave the address to a join without quorum, it refuses, and the token is revoked: make a token for another
  address. Release 0.15 refused these addresses; the workaround was a network of the next size from the same start
  (for example `-cidr4 10.23.42.0/23` for `10.23.42.0/24`).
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
- A pending or quarantined device that nobody approves is revoked after the pending expiry (default 30 days;
  `device settings -pending-expiry`, from release 0.17).

## Restricted devices

From release 0.17, a token or a profile with the mode `auto-restricted` (owners and admins) makes a device that is
`active` at once, but restricted: its certificate has only the group `mg:new-device`. It reaches the API of the
server nodes and has the overlay DNS, but `any` in the policy does not select it, as source or destination. Give it
more with rules for `group:mg:new-device`, for example `allow from group:mg:new-device to exit:home any`.

- `device list` shows "restricted until <date>". `device approve <name>` (the TUI: `a`; the GUI: "Promote")
  ends the restriction: the device gets the groups of its owner or profile, and its agent renews at once.
- Without a promotion, the device becomes `pending` at the end of the period (default 7 days): only the bootstrap
  certificate, and the approvers see it in the badge.
- The settings of the network (risk high; the GUI: Advanced, "New devices"):

```sh
magrathea admin device settings                                  # the current values
magrathea admin device settings -restricted 3d -pending-expiry 14d
magrathea admin device settings -restricted-for-users on         # "add device" of a user without a role
```

With `-restricted-for-users on`, "add device" of a user without a role makes an `auto-restricted` device instead
of a pending one. The end of the period and the pending expiry use the time that a majority of the voters signed
(each hour), not the clock of one node.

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

## Which devices are connected

The state `active` does not say that a device is connected. From release 0.19 (plan 33), each server node reports
every 5 minutes the devices that it sees: a tunnel to the node, or an open connection of the agent to its API. The
device list shows the result:

```sh
magrathea admin device list
# laptop  active  10.87.0.16  …  (online via n1, n2)
# phone   active  10.87.0.17  …  (seen 3h ago)
```

- "online via …": the server nodes that saw the device in the last 10 minutes. "seen … ago": the newest
  observation. Nothing: never seen. A device that has no tunnel to a server node (for example, it only talks to
  other devices) and no agent connection is not seen.
- The state keeps only the newest time of each device and node, no history.
- The owners, admins and viewers see all devices; each user sees the own devices (a user without a role gets only
  the own devices in `admin device list`). The web GUI (Devices, the column Seen), the TUI (the column SEEN), MCP
  (`list_devices`: `last_seen`, `online_via`) and the Android app (the devices that wait) show the same.
- The view is on by default. To turn it off (risk high; the server nodes delete all observations):

  ```sh
  magrathea admin device presence off       # on: again
  ```

  In the web GUI: Advanced, Cluster.
