# 33 – Which devices are connected (release 0.19)

The state `active` of a device is an administrative state: it does not say that the device is connected. The user
asked for a view of the connected devices (2026-11-29, question 206). Each server node already knows a part: its
Nebula hostmap has the devices with a tunnel to the node, and its API has the agents with an open long-poll
(`WatchConfig`). No frontend shows it, and no node knows the observations of the other nodes. Release 0.19 adds
this view; Phase 7 moves to the releases 0.20 to 0.23 (refer to 05 and 32).

## Decisions (question 206)

- Release 0.19, before Phase 7.
- Visibility: the roles `owner`, `admin` and `viewer` see all devices; each user sees the own devices. The state
  keeps only the newest time of each device and node, no history.
- On by default; an owner or an admin can turn it off for the network (risk high, an audit event). When it is off,
  the nodes send nothing, and the state deletes all observations.
- Precision: 5 minutes. "Online" is a device that a node saw in the last 10 minutes.

## Design (technical defaults, decided by the agent, 2026-11-29)

- **Observations.** Every 5 minutes, each server node collects the devices that it sees: a tunnel in the hostmap of
  its own Nebula (the overlay address and the certificate name give the device), and an open long-poll of an agent
  (the device of the session). It sends one node command `ReportPresence` (a batch: the device, the time, and the
  way `tunnel` or `api`), only for the devices whose time in its replica is older than 4 minutes. The command is
  signed by the node, as the other node commands; the state machine accepts only observations of the node that
  sends them, and only times that are not in the future (the tolerance of the clock).
- **The state** (a new table): for each device and node the newest time and the way. A device is online when one
  time is newer than 10 minutes (the time of the reader). The removal of a device deletes its rows.
- **The switch**: a field of the network (`presence`, default on), operation `SetPresence` (risk high). The command,
  the operation and the switch are behind a feature gate (refer to 23).
- **API and frontends**: `Device` gets `last_seen_ms` (the newest time over all nodes) and `seen_via` (the nodes of
  the newest 10 minutes). `admin device list` shows a column `Seen` ("online via n1", "3h ago", "never", or "-"
  when the switch is off); the web GUI, the TUI, the Android app and MCP (`list_devices`) show the same. A user sees
  the own devices in the device view of the frontends (`magrathea devices`, the GUI "My devices"). Unmanaged devices
  (refer to 25) have only tunnels; server nodes are in `node list`, not here.
- **Load**: 1000 devices online are at most 1000 small entries per node every 5 minutes, in batches.

## Also in release 0.19

- A frontend that is newer than the agent on its device (for example the GUI of 0.18 with an agent of 0.16) shows a
  clear message ("the agent on this device is older: restart or upgrade it"), not the raw error `unimplemented`
  (found by the user, 2026-11-29).

- The feature gate and the ratchet in all frontends (request of the user, 2026-11-29): `admin features list` also
  names the enabled node features (the ratchet: an enabled feature stays enabled), the device list shows the agent
  version of each device (from its posture report), and the TUI and MCP get the view of the features (the web GUI
  has it in Advanced).

## Steps

1. The state, the command, the switch and the gate; the observations of the nodes.
2. The API and the frontends; the documentation.
3. The features and the versions in all frontends.
4. The message for an older agent; a VM test (a device goes offline: "online" ends after 10 minutes, with a short
   time in the test).
