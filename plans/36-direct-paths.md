# 36 – Direct paths first, relays only as the fallback (release 0.28)

The owner wants: the traffic between two hosts goes directly when this is possible; a relay is only the fallback.
ADR-0060 has the decision; questions 244 to 250. The draft of 2026-12-02 (the branch `plan-direct-paths`) had the
analysis.

## 1. The problem

On the network "home" (2026-12-01), laptop, desktop and exit1 are in the same home LAN (192.168.178.0/24),
and the LAN operates (a ping between them: 2 ms). But each tunnel between them goes through the relay n1 (the
live paths, plan 34). The tunnels to n1 are direct.

## 2. The cause

From the source of Nebula 1.12.0 with the Magrathea patches, the configuration that Magrathea makes
(`internal/generation`), and the NixOS configurations of the hosts:

1. **The direct handshake does not get through.** A device listens on a random UDP port (`listen.port` default
   `0`, plan 31). The NixOS firewall of each host drops a handshake that comes in without an earlier packet out (a
   stateful firewall; the NixOS module opens no UDP port for the agent, only for a server node). Magrathea does not
   set `punchy` for the devices (only the export for unmanaged clients, plan 25, sets `punch` and `respond`), so the
   other host does not send a packet back that opens its firewall.
2. **The relay wins the race.** Nebula sends each handshake attempt to all known underlay addresses and, in the same
   step, asks the relays (`handshake_manager.go`: `StartRelays` in each attempt, also in the first one).
3. **A relayed tunnel stays relayed.** It changes to direct only when an authenticated data packet comes directly
   (`handleHostRoaming`), and the peer sends all packets through the relay.

The work-around of the owner (2026-12-02): the client setting `listen.port 4242` and UDP 4242 from the home LAN in
the NixOS firewall of the three hosts.

## 3. Release 0.28 (questions 244 to 250)

- **Hole punching on by default (question 246).** The configuration of each managed device (Linux and Android) gets
  `punchy.punch: true` and `punchy.respond: true` (the values of the export for unmanaged clients). The peer of a
  host that starts a handshake sends a packet back through its own firewall or NAT, so a direct path is possible
  without an open port. `punchy.target_all_remotes` stays off. The client setting `punchy` (advanced: `on`, `off`)
  turns it off for a network that does not permit it. Not for the server nodes (they have an open port).
- **The NixOS module (question 247).** `services.magrathea.agent.nebulaPort` (default `null`: the client setting
  decides; else the local value of `listen.port`) and `services.magrathea.agent.openFirewall` (default `[]`; a list
  of source networks, for example the home LAN, for the UDP port). `contrib/` has no firewall: nothing to keep
  equal.
- **The hint "should be direct" (question 248).** The live paths mark a relayed path between two hosts with the same
  underlay network (the same public address, or both in the same private prefix of their underlay addresses) as
  "should be direct": the list, the graph (a red curve), `admin paths`, the TUI and MCP. The server nodes know the
  underlay addresses from the lighthouse. The other designs of the graph are a separate decision.
- **Not in this release (question 244, 245; the owner, 2026-12-02):** the patches of Nebula (a relay that starts
  after a delay, and the change of a relayed tunnel to direct) are IDEA-0028. Without them, a tunnel that started
  through a relay stays on the relay until a new handshake (for example a restart of Nebula); hole punching makes the
  direct handshake succeed first in most cases.
- **Upstream (question 249):** report the behavior of §2 (items 2 and 3) to Nebula with IDEA-0028.

- **Done (2026-12-02; defaults by the agent):** `punchy.delay` is `0s`, not the default of Nebula (1 s): with the
  delay, the relay answered first and the tunnel stayed relayed (the VM test `direct-paths` failed with punch and
  respond alone); without it, the punch comes before the relay and the tunnel is direct. The client setting
  `punchy` has `Since: op/74` (the state machine refuses a newer key until all nodes know it). The NixOS options use
  the new agent flag `-listen-port` and rules for iptables and nftables. The hint needs the new field `same_lan` of
  the live paths (state migration 55, after the gate). The relay data of a direct tunnel is not reported any more
  (the bug report of 2026-12-02: a direct path with a relay stopped all live paths).
- **Done (2026-12-26, release 0.55; the bug report of 2026-12-25):** Nebula keeps a relay entry
  (`RelaysThroughMe`) on the server node after the two peers made a direct tunnel, and the control API gives only
  the addresses, not the use. So the server node reported old relays as "should be direct" (red in the graph). No
  patch of Nebula: `ListPaths` hides such a relay row of a node when the newest device row of the pair at or before
  it is direct and not older than `fsm.PathStale` (a device reports a change at once, so a real relay after a
  direct tunnel has a newer device row; the history stays). The device report is not verified; this is acceptable
  because the live paths are only information (no decision of the cluster uses them). A device is never a relay:
  the agent does not count its old relay entries (`relayed_peers` is not set; `status -peers` does not show "relay
  for 1 peers"). Tests: `TestHideStaleRelays`, `TestLocalTunnels`.

## 3a. Close a tunnel (question 251)

A tunnel that started through a relay stays relayed (§2, item 3). The owner (2026-12-02): a local function of the
device closes a tunnel, so that the next packet builds it again (Nebula also tells the peer).

- Linux: `magrathea tunnel close <peer>` (a device name, a server node, or an overlay address) and `magrathea
  tunnel close -all` (all tunnels but the ones to the server nodes, as after a change of the networks of the
  certificate; not a restart of Nebula); the TUI keys `t` and `T` in "This device"; the web GUI "Reconnect" for
  each tunnel and "Reconnect all".
- Android: only one tunnel ("Reconnect" in the tab Network); Disconnect and Connect close all.
- Through the agent socket (`CloseTunnel`), with the right of the local settings (root, the user of the agent, the
  settings group; as `magrathea exit`); no change set, no step-up; the log of the agent has each close. An older
  agent answers "unimplemented": the frontends say "update it". No gate: the call stays on the device.
- Defaults by the agent: the prompt of the TUI asks for the peer (the view "This device" has no cursor on the
  tunnels); the forms of the web GUI are local (they stay on a device of another user, release 0.27).
- Tests: the unit tests of the agent (the names, all without the server nodes, a peer without a tunnel, the right),
  the TUI, the web GUI and the Android core; the VM test `direct-paths` (a blocked direct path gives a relayed
  tunnel; after the block, `tunnel close` gives a direct tunnel; `-all` keeps the tunnel to n1).

## 3b. The reported addresses (release 0.39.2, question 421)

The field test of 2026-12-08 found that each device reported all its interface addresses, and that each peer tried
each of them: on a network without IPv6, each try to an IPv6 address failed at once and gave an `ERROR` in the log.
The agent now sets `lighthouse.local_allow_list` (`generation.LocalAllowList`): not the interfaces of containers and
virtual machines and the Nebula interface, not link-local addresses, not NAT64 addresses of private, shared or
link-local IPv4 addresses, not the local NAT64 prefix `64:ff9b:1::/48`. The private IPv4 addresses and the ULAs stay:
the direct path in one local network needs them. `magrathea nebula` logs a handshake that fails with "network is
unreachable" at the level debug. Open: a client setting for more networks, and a report to Nebula upstream about the
level of the log line.

## 4. Steps

1. A VM test that shows the problem first (it fails today): two devices behind the default NixOS firewall in one
   LAN, with random ports, and a relay node; the test expects a direct path between the two devices.
2. Hole punching in the configuration and the client setting.
3. The NixOS options.
4. The hint in the live paths and the frontends.
5. The documentation (`doc/admin/routing.md`, `doc/admin/client-settings.md`, `doc/installation.md`).

## 5. Related

- ADR-0051 (relays on the server nodes that the admin selects): not changed; the relays stay the fallback.
- Plan 31 (`listen.port`, `listen.advertise`): not changed; a fixed port stays possible.
- Plan 34 (the live paths) and the design proposals of 2026-12-01.
- IDEA-0028: the two patches of Nebula.
