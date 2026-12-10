# 54 – Host integration: the firewall mode of a host and local hooks (draft for release 0.41)

Status: draft. The design of IDEA-0043 and IDEA-0044 for release 0.41 (the owner, 2026-12-10). Open questions:
437 to 441 of `06-open-questions.md`. Related: S-243 (plan 30).

## 1. Facts of the current code

- Linux, a gateway or an exit node: the keeper in `magrathea nebula` (`internal/gateway`) writes the nftables table
  `inet magrathea` in one transaction: the chain `forward` (replies; from the overlay only to the networks of the
  routes, or for an exit node to the public addresses; no new connections from the site, ADR-0027), the chain
  `input` (from the overlay only the overlay addresses of the host and the networks of its routes, F27), the chain
  `postrouting` (NAT), and the chain `output` of the kill switch. All base chains have the policy `accept`. The
  keeper writes the table again when another program removes it.
- The keeper turns on `net.ipv4.ip_forward` and `net.ipv6.conf.all.forwarding` when a route or the exit needs
  them. When they were off, it keeps a marker (the chains `forwarding_v4`, `forwarding_v6`) and turns them off
  again when the routes are gone.
- nftables runs each base chain of a hook. A `drop` in one table wins over an `accept` in another table.
- The processes: the agent runs as the user `magrathea` (no root, no network capabilities); `magrathea nebula`
  runs as `magrathea-nebula` with the network capabilities (the units in `contrib/systemd/`). The agent socket has
  `WatchStatus`.

## 2. The problems

1. A forward chain of the host admin with the policy `drop` stops the traffic of the gateway or the exit node.
   Nothing tells the admin why (the status shows a connected exit node; the traffic does not pass).
2. S-243: the forwarding is for all interfaces. When Magrathea turned it on, the host also forwards between its other
   interfaces (its chain `forward` only decides the traffic of the overlay interface).
3. The host admin can not put the rules of Magrathea into an own ruleset: the keeper always writes its table.
4. The host admin can not run local programs at the events of the overlay (connected, disconnected, a new exit
   node) without a watch of their own.

## 3. The firewall mode (IDEA-0043)

The host admin selects the mode with a flag of `magrathea nebula` (`-firewall <mode>`; in NixOS an option of the
module; in the packages a drop-in file of the unit). Only root changes it. The network can not change it.

| Mode | The table `inet magrathea` | The host admin |
|------|-----------------------------|----------------|
| `managed` (default) | all rules, as now | nothing |
| `protect` | only the rules that protect (the drops of `forward` and `input`, the kill switch); no accept, no NAT | the accept of the traffic, the NAT and the forwarding (sysctl) |

- `magrathea gateway rules` shows the rules of the mode `managed` for the current routes: the host admin can copy
  the accept and the NAT rules into the own ruleset.
- In `protect`, the keeper does not change the forwarding; the status warns when the routes need it and it is off.
- A mode without any rule of Magrathea (`off`) is not in 0.41 (ADR-0002: the protections stay; question 438).
- The agent reports the mode; the frontends show it on the device ("firewall: protect").

## 4. The diagnosis (both modes)

The keeper reads the ruleset (`nft -j list ruleset`) at each step and finds the base chains of other tables on the
hooks `forward`, `input` and `postrouting` with the policy `drop`, or with a rule that drops all. When such a
chain exists and the routes or the exit node need the hook, the status names the chain:
"the chain filter/FORWARD (policy drop) of the table ip filter can stop the exit traffic". The frontends show it as
a warning of the device. Question 440.

## 5. S-243: the forwarding of the other interfaces

When the keeper turned the forwarding on (the marker), the chain `forward` ends with a drop of all other forwarded
traffic of that IP version. Risk: Docker, libvirt or LXD that start later forward between their bridges and the
network card; their accept rules do not help, because the drop of Magrathea wins (section 1). Thus a flag of
`magrathea nebula` (`-forward-other`, the old behavior) and a warning in the status when the counter of that
drop increases. Question 437.

## 6. Local hooks (IDEA-0044)

- A separate small service `magrathea hooks` (unit `magrathea-hooks.service`, root; off by default) watches the
  agent (`WatchStatus`) and runs the files of `/etc/magrathea/hooks.d/` at each event, in the order of the names.
  The agent stays without privileges, and only an admin who turns the unit on gets hooks that run as root.
- The input: the name of the event in `argv[1]`, the event as JSON on stdin (`version`, `event`, `time`, the
  device, the interface, the overlay addresses, the exit node), an environment with only `PATH` and
  `MAGRATHEA_HOOK_VERSION`.
- The checks: root owns each file and each parent directory, and the group and the others can not write them; else
  the service does not run the file and logs the reason. A timeout (30 s), no wait of the agent.
- The first events: `connected`, `disconnected`, `exit-changed`, `addresses-changed`. Later events only with a new
  version of the JSON. Question 441.
- The network can not start, name, change or send a hook.

## 7. Not in 0.41

The reported hash of local files (IDEA-0042); an expected hash for a group; hooks on macOS (the same service with
launchd: after Linux).

## 8. Tests

- Unit tests of `internal/gateway`: the script of `protect` (no accept, no NAT, all drops), the drop of S-243 only
  with the marker, the parser of the ruleset (base chains of other tables with the policy drop).
- VM tests: `gateway-exit` with a host firewall that drops the forwarding (the status names the chain), with
  `protect` and the rules of the host admin (the traffic passes, the site block stays), and a second LAN interface
  (S-243: no forwarding between the LANs). A VM test `hooks`: the events, the JSON, a file that the group can write
  (not run).
