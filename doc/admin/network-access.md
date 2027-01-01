# Idle devices and network access

A lost or stolen device that nobody revoked keeps its access while it renews its certificates. Two limits make a person
confirm the device again. To stop a device at once, [revoke it](devices.md#suspend-revoke-or-reject-a-device): a limit
does not replace a revocation.

## The idle limit and the confirmation limit

- **The idle limit:** the device did not renew for longer than this time.
- **The confirmation limit:** the device had no confirmation for longer than this time, also when it renews all the
  time (a device that stays on). For a user device, a confirmation is a login of its owner on the device. The users
  see the time until the confirmation is due as their **network access** ("Network access until 17:30").

The defaults: user devices idle 30 days, confirmation 180 days. Service devices (of a profile, without a user): off. A
server must not stop without a person: set a value for a profile only when a person can confirm its devices.

The diagram shows the states of the certificates of an active device and who changes them:

```mermaid
stateDiagram-v2
    Renews: The device renews its certificates
    Refused: Limit reached<br/>check: the server nodes refuse
    Bootstrap: Only the bootstrap certificate
    [*] --> Renews
    Renews --> Refused: idle limit or confirmation limit
    Refused --> Bootstrap: the operational certificate ends
    Refused --> Renews: confirmed
    Bootstrap --> Renews: confirmed
```

At a limit, the server nodes refuse new certificates for the device. Its state stays `active`. It keeps its bootstrap
certificate: it reaches the server nodes and the login. The agent still applies a new configuration, the manifests and
the blocklist. When the tunnels end:

- At the idle limit: when the operational certificate expires (at most about 1.4 days with the default outage
  budget).
- At the confirmation limit: at the due time. After the due time, no certificate of the device is valid, also not of
  its bridges and services. The server nodes refuse a new operational certificate in the last 10 minutes before it.

Not included: the server nodes, the devices that are not active, and the unmanaged devices (also when they have an
owner user).

## Confirm a device

- **A user device** (with an owner user): the owner logs in on the device (`magrathea login`, **Log in** in the TUI,
  the web GUI, the tray or the Android app). The login confirms the device, and the agent renews at once.
- **A service device** (of a profile, without a user): an admin or an approver confirms it (risk medium):

  ```sh
  magrathea admin device confirm-idle web1
  ```

- The approval of a device counts as a confirmation. The end of a lapse or of a suspension of its owner does not. A
  step-up, and a login of another user on the device, do not confirm it.

In the web GUI, use the action **Confirm the idle device**. MCP: `propose_device_confirm`. The TUI: the key `c` (refer
to [Set the limits](#set-the-limits)).

## Set the limits

```sh
magrathea admin device idle-defaults                             # show the network defaults
magrathea admin device idle-defaults -user-devices 30d -confirm-user-devices 180d
magrathea admin user idle bob -idle 60d                          # longer than the layer above: high
magrathea admin group idle contractors -confirm 8h               # the users of the group log in each 8 hours
magrathea admin profile idle servers -idle 14d -confirm 90d      # a limit for the servers of a profile
magrathea admin device idle laptop                               # show the values and the effective ones
magrathea admin device idle laptop -confirm inherit              # the device takes the value of the layer above again
```

The web GUI: the defaults are on the page **Advanced** (**Idle devices and network access**); the form **Set the
limits** is in the actions of a device, a user, a group and a profile. The TUI: the key `c` (on a device, and on a
group for its limits). MCP: `propose_group_idle`.

### The layers

The most specific value applies. `inherit` takes the value of the next layer. The idle limit and the confirmation limit
are separate.

| Device | The layers, from the most general |
|--------|-----------------------------------|
| A user device (also with a profile) | the network default, the groups of its owner, the user, the device |
| A service device | the network default, the profile, the device |

The group layer:

- The active groups of the owner count: the local groups, and the groups of the identity rules and of SCIM.
- A membership that waits for an approver gives no value. A device as a member of a group gets no value from it.
- When the user is in more groups with a value, the shortest duration applies. `off` on a group applies only when no
  other group of the user has a duration.
- A value of the user or of the device applies before the groups.
- The client settings also have a group layer, but there the group with the highest priority applies
  ([Client settings](client-settings.md)).

### The values

- A value is at most 10 years. `off`: no limit.
- The confirmation limit of a user device (on each layer) is at least 1 hour. It can be shorter than the idle limit;
  then the idle limit has no effect.
- Each other value is at least 7 days, and at least two operational lifetimes of the device.
- The confirmation limit of a profile or a service device is not shorter than its idle limit.

### The risk classes

- A value of a user, a group, a profile or a device: longer than the layer above, or `off` under a duration, is high,
  with a warning in the review. Shorter is low.
- The network default: longer is critical, shorter is medium.
- Each change that makes the effective limit of a user device longer is high. This also applies when a user comes
  into a group with a longer value, leaves a group with a shorter value, or a group is removed.
- It also applies to `inherit` under a longer layer, and to a longer value that is still shorter than the layer above.
- The review of a group value names its users, and the users and devices that keep their own values.

## See the state

- `magrathea admin device list` marks `idle: …`, `confirmation due: …` and a confirmation that is due soon.
  `-state waiting` includes the idle devices. It does not include a user device with a short limit whose network
  access ended: `-state short-limit` lists the devices with a short limit.
- The device itself warns in the last quarter of the limit, at most 14 days before its confirmation is due
  (`magrathea status`, the TUI, the web GUI, the tray, the Android app). For example, a limit of 7 days warns 42 hours
  before. `device list` marks the device at the same time.
- `magrathea admin user list` shows the effective confirmation limit of the devices of each user and its layer (for
  example `8 h (group:contractors)`). `magrathea admin user idle <login>` shows both effective limits.
  `magrathea admin group list` shows the values of each group.
- The metric `magrathea_device_idle{kind}` counts the refused devices: `user`, `service`, and `access-ended` (the end
  of the network access of a user device with a short limit; [Monitoring](monitoring.md)).

## Security

- The server node that renews makes the check (as the state of the device). **A compromised server node can renew an
  idle device.** That helps only an attacker who also has the signing key of the device.
- A confirmation is the statement of one credential node.

## A short limit: a login each work day

A **short limit** is a confirmation limit of a user device of 24 hours or shorter. With it, the users log in on each
device again at the end of each network access. A stolen or lost device that nobody revoked loses its network access
at the end of the limit, not after months. Each user logs in once for each network access, mostly at the start of
the work day.

### Set a short limit

```sh
magrathea admin device idle-defaults -confirm-user-devices 12h        # all users: one login each work day
magrathea admin group idle trusted -confirm 180d                      # a longer value for some users (high)
magrathea admin group idle contractors -confirm 8h                    # only the contractors log in each 8 hours
```

- For one login each work day, use 10 to 12 hours: the network access then ends in the night, not during the work.
- A value of more than 24 hours is not a short limit. The texts of the network access, the fresh login at the IdP and
  `connection.end_session` do not apply to it. The review tells it for a value of at most 48 hours.
- **Use the fail-closed pattern:** put the short limit on the network default, and a longer value on a group of trusted
  users. A user who leaves the group (also through the IdP or SCIM) then gets the short limit. With the other order (a
  short limit on a group), a user who leaves the group gets the longer value.
- The IdP is trusted for the group memberships: a membership change of the identity rules or of SCIM is not a change
  set. When it makes the limit of a device longer, the node writes the audit event `device.limit_longer` and counts
  it in `magrathea_device_limit_longer_total` ([Monitoring](monitoring.md)).
- A join token for a user with a short limit needs a step-up (medium), also for an own device: a new device gets a new
  network access without a login on it.
- The client setting `connection.end_session` ends the network access at an explicit disconnect of the user
  ([Client settings](client-settings.md)). It is not a control.

### Before you set it

A change that makes a limit shorter does not end a network access at once. Each affected device keeps its network
access for at least the warning time (1/4 of the new limit, at most 14 days) after the change, but not longer than
before. The same applies when a user comes into a group with a shorter value. The review tells it, for example:
"42 devices of 30 users are over this limit: their network access ends at … unless the users log in."

The review also lists the decisions that you must make first:

1. The users without credentials (no password, no passkey, no IdP account): the server nodes refuse the change until
   each of them has credentials, or until the user or the device has its own value.
2. The user devices that never had a login of the owner on the device (for example a home server of a user): give
   such a device its own value (`magrathea admin device idle <device> -confirm 180d`, high), or move it to a profile.
   Then it is a service device.
3. The WireGuard bridges, the exit nodes and the subnet gateways on the affected user devices: they stop for all their
   users at the end of the network access of the owner of the host. Give the host its own value, or move it to a
   profile.
4. The WireGuard peers that end with the network access of their owners ([WireGuard bridges](wireguard.md)).
5. The devices of IdP users with `exit.mode required` or the kill switch: after the end of the network access, the
   kill switch blocks all traffic outside the tunnel, so the browser on the device can not reach the IdP. These users
   must log in before the end, or with `magrathea login -idp <name> -device` (or `-web`) and a browser on another
   device, or with a password where the network permits it.
6. The IdPs that did not send `auth_time` in the last login of the affected users ([IdP users](#idp-users)).
7. The unmanaged devices of the affected users: they have no limit.

The limit applies to all certificates after at most one operational lifetime (about 32 hours with the default outage
budget). A server node without contact to the cluster issues with the old limit for up to the outage budget.

### What the users see

The users see the end of their network access in `magrathea status` (`Access:`), the TUI, the web GUI, the tray and
the Android app:

| When | The text |
|------|----------|
| From the start | "Network access until 17:30" |
| From 1/4 of the limit before the end (2 hours for 8 hours) | "Network access until 17:30. Log in to continue." |
| After the end | "Network access ended. Log in to connect again." |

The login on the device tells the result ("Network access until …"). A login in the first 1/8 of the limit (at most 1
hour) does not start a new network access.

### IdP users

With a short limit, Magrathea asks the IdP for a fresh authentication. The network access starts at the `auth_time` of
the IdP, not at the time of the login. With a limit of more than 24 hours, it starts at the time of the login.

- The login in the browser on the device asks with `max_age` = 1/2 of the limit. The device grant (`-device`) and the
  login through the edge (`-web`) ask with `prompt=login` and `max_age`.
- An IdP that does not send a fresh `auth_time` can not start a network access. The login works, but the device stays
  as it was ("Your identity provider did not ask for your login again"). The node writes the audit event
  `idp.auth_time` (one for each IdP and day). `magrathea admin idp list` counts the users whose last login had no
  `auth_time`.
- An enrollment through an IdP needs the same fresh authentication. Without it, the server nodes refuse the join ("the
  IdP did not ask for the login again (auth_time) …"), and no device is made. `magrathea join` and `magrathea up` do
  not try again with a new login at the IdP. With `-device` or `-web`, they ask the IdP for `prompt=login`.

For the differences to the liveness settings of an IdP, refer to
[Users and authentication](users.md#the-confirmation-limit-and-the-liveness-of-an-idp).

### Security and resilience

- **A short limit needs the server nodes.** A new network access needs the Raft quorum and a credential node. For IdP
  users, it also needs the IdP, and the edge for `-web`.
- There is no queue for a confirmation. Without quorum, the login tells the user "The server nodes can not start your
  network access now (no quorum). Try again later.", and the devices stop at the end of their network access.
- An admin with credentials is not locked out while the server nodes have a quorum. Tell the users through another
  channel (for example a status page) when the server nodes have no quorum
  ([Runbooks](runbooks-server-nodes.md#the-loss-of-the-quorum)).
- The devices of the admins stop too. Keep a path to the server nodes outside the overlay, or give the devices that
  you use for a repair a long value of their own. The default (180 days) is the resilient choice.
- **A stolen user device keeps its access for at most the rest of its network access.** On an unlocked device with a
  valid session at the IdP (younger than 1/2 of the limit), the thief can log in through the IdP. The network access
  then ends at the `auth_time` of that session plus the limit.
- That login gives no step-up, so a join token for a new device and each other change need the credentials at the
  IdP. With `-device` and `-web`, the thief needs the owner to type the credentials at the IdP (a phishing link).
- A modified client keeps its certificate until the end of its network access, also with `connection.end_session`.

Not tested: the texts and the login with a short limit in the TUI, the web GUI, the tray and the Android app (only
unit tests), and the devices on macOS, Windows, OpenBSD and FreeBSD.

## Networks with older server nodes

- The limits start when all server nodes have release 0.28 or later (the feature gate): no device is idle at the
  update.
- The approval as a confirmation, and no confirmation at the end of a lapse or a suspension, need release 0.30 or later
  on all server nodes. With older nodes, a login on another device restarts the limits of a lost device.
- Without the feature gate `check/session-limit`, the tunnels end up to one operational lifetime after the due time.
- The values in hours, the group layer, and a confirmation limit shorter than the idle limit need the feature gate
  `check/session-limit`.
- The risk classes for a change that makes the effective limit longer need the feature gate `check/session-limit`.
- An agent before release 0.55 shows "The confirmation of this device is due on …" for the whole network access.
